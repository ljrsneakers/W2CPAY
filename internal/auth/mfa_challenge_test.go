package auth

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
	"time"
)

type adminMFAChallengeStoreStub struct {
	createResult   adminMFAChallengeCreateResult
	loadResult     adminMFAChallengeLoadResult
	failureResult  adminMFAChallengeFailureResult
	completeResult adminMFALoginCompleteResult
	createErr      error
	loadErr        error
	failureErr     error
	completeErr    error

	createCalls   int
	loadCalls     int
	failureCalls  int
	completeCalls int

	createdUserID            string
	createdCredentialVersion int64
	createdIP                netip.Addr
	createdPreauthHash       [32]byte
	createdClientHash        AdminMFAClientBindingHash
	createdTTLSeconds        int
	createdMaxAttempts       int
	loadedPreauthHash        [32]byte
	loadedClientHash         AdminMFAClientBindingHash
	failedPreauthHash        [32]byte
	failedClientHash         AdminMFAClientBindingHash
	completedPreauthHash     [32]byte
	completedClientHash      AdminMFAClientBindingHash
	completedTimeStep        int64
	mutationContextCancelled bool
}

func (store *adminMFAChallengeStoreStub) createAdminMFAChallenge(
	_ context.Context,
	userID string,
	credentialVersion int64,
	requestIP netip.Addr,
	preauthTokenHash [32]byte,
	clientBindingHash AdminMFAClientBindingHash,
	ttlSeconds int,
	maxAttempts int,
) (adminMFAChallengeCreateResult, error) {
	store.createCalls++
	store.createdUserID = userID
	store.createdCredentialVersion = credentialVersion
	store.createdIP = requestIP
	store.createdPreauthHash = preauthTokenHash
	store.createdClientHash = clientBindingHash
	store.createdTTLSeconds = ttlSeconds
	store.createdMaxAttempts = maxAttempts
	return store.createResult, store.createErr
}

func (store *adminMFAChallengeStoreStub) loadAdminMFAChallenge(
	_ context.Context,
	preauthTokenHash [32]byte,
	clientBindingHash AdminMFAClientBindingHash,
	_ netip.Addr,
) (adminMFAChallengeLoadResult, error) {
	store.loadCalls++
	store.loadedPreauthHash = preauthTokenHash
	store.loadedClientHash = clientBindingHash
	return store.loadResult, store.loadErr
}

func (store *adminMFAChallengeStoreStub) recordAdminMFAChallengeFailure(
	ctx context.Context,
	preauthTokenHash [32]byte,
	clientBindingHash AdminMFAClientBindingHash,
	_ netip.Addr,
) (adminMFAChallengeFailureResult, error) {
	store.failureCalls++
	store.failedPreauthHash = preauthTokenHash
	store.failedClientHash = clientBindingHash
	store.mutationContextCancelled = ctx.Err() != nil
	return store.failureResult, store.failureErr
}

func (store *adminMFAChallengeStoreStub) completeAdminMFALogin(
	ctx context.Context,
	preauthTokenHash [32]byte,
	clientBindingHash AdminMFAClientBindingHash,
	timeStep int64,
	_ netip.Addr,
	_ AdminMFASessionMaterial,
) (adminMFALoginCompleteResult, error) {
	store.completeCalls++
	store.completedPreauthHash = preauthTokenHash
	store.completedClientHash = clientBindingHash
	store.completedTimeStep = timeStep
	store.mutationContextCancelled = ctx.Err() != nil
	return store.completeResult, store.completeErr
}

type adminMFAChallengeLimiterStub struct {
	decision RateLimitDecision
	err      error
	policies []RateLimitPolicy
	calls    int
}

func (limiter *adminMFAChallengeLimiterStub) Check(
	_ context.Context,
	policies ...RateLimitPolicy,
) (RateLimitDecision, error) {
	limiter.calls++
	limiter.policies = append([]RateLimitPolicy(nil), policies...)
	return limiter.decision, limiter.err
}

type adminMFASecretResolverStub struct {
	manager    *MFASecretManager
	err        error
	keyVersion int32
	calls      int
}

func (resolver *adminMFASecretResolverStub) ResolveMFASecretManager(
	keyVersion int32,
) (*MFASecretManager, error) {
	resolver.calls++
	resolver.keyVersion = keyVersion
	return resolver.manager, resolver.err
}

func TestAdminMFAChallengeIssueReturnsTwoIndependentCarriers(t *testing.T) {
	expiresAt := time.Date(2026, 7, 28, 12, 30, 0, 0, time.UTC)
	store := &adminMFAChallengeStoreStub{
		createResult: adminMFAChallengeCreateResult{
			Status:       adminMFAChallengeCreateStatusCreated,
			ExpiresAt:    expiresAt,
			HasExpiresAt: true,
		},
	}
	service := newTestAdminMFAChallengeService(
		t,
		store,
		&adminMFAChallengeLimiterStub{
			decision: RateLimitDecision{Allowed: true},
		},
		&adminMFASecretResolverStub{},
		time.Date(2026, 7, 28, 12, 25, 0, 0, time.UTC),
	)

	challenge, err := service.IssueFromPasswordAuthentication(
		context.Background(),
		AdminPasswordAuthentication{
			UserID:            testAdminUserID,
			CredentialVersion: 7,
			Stage:             AdminPasswordStageTOTPRequired,
		},
		netip.MustParseAddr("::ffff:192.0.2.101"),
	)
	preauthHash, preauthErr := HashAdminMFAPreauthToken(
		challenge.PreauthToken,
	)
	clientHash, clientErr := HashAdminMFAClientBindingToken(
		challenge.ClientBindingCookieValue(),
	)
	if err != nil ||
		preauthErr != nil ||
		clientErr != nil ||
		challenge.PreauthToken == challenge.ClientBindingCookieValue() ||
		!challenge.ExpiresAt.Equal(expiresAt) ||
		store.createCalls != 1 ||
		store.createdUserID != testAdminUserID ||
		store.createdCredentialVersion != 7 ||
		store.createdIP.String() != "192.0.2.101" ||
		store.createdPreauthHash != preauthHash ||
		store.createdClientHash != clientHash ||
		store.createdTTLSeconds != 300 ||
		store.createdMaxAttempts != 5 {
		t.Fatalf("challenge=%#v store=%#v error=%v", challenge, store, err)
	}

	if _, err := service.IssueFromPasswordAuthentication(
		context.Background(),
		AdminPasswordAuthentication{
			UserID:            testAdminUserID,
			CredentialVersion: 7,
			Stage:             AdminPasswordStageMFAEnrollmentRequired,
		},
		netip.MustParseAddr("192.0.2.101"),
	); !errors.Is(err, ErrAdminMFAChallengeRejected) {
		t.Fatalf("enrollment-stage error=%v", err)
	}
	if store.createCalls != 1 {
		t.Fatalf("untrusted stage reached database: calls=%d", store.createCalls)
	}
}

func TestAdminMFAChallengeVerifyDecryptsWipesWithoutDBTransaction(
	t *testing.T,
) {
	fixture := newAdminMFAVerificationFixture(t)
	code, expectedStep, err := fixture.totp.CodeAt(
		fixture.secret,
		fixture.now,
	)
	if err != nil {
		t.Fatalf("code: %v", err)
	}

	verification, decision, err := fixture.service.verifyPreauth(
		context.Background(),
		testAdminPreauthToken,
		testAdminClientBindingToken,
		code,
		netip.MustParseAddr("::ffff:192.0.2.102"),
	)
	if err != nil ||
		!decision.Allowed ||
		verification.preauthTokenHash != testAdminPreauthTokenHash ||
		verification.clientBindingHash != testAdminClientBindingHash ||
		verification.timeStep != expectedStep ||
		verification.UserID != testAdminUserID ||
		verification.CredentialVersion != 3 ||
		fixture.store.loadCalls != 1 ||
		fixture.store.completeCalls != 0 ||
		fixture.store.failureCalls != 0 ||
		fixture.resolver.calls != 1 ||
		fixture.resolver.keyVersion != 4 {
		t.Fatalf(
			"verification=%#v store=%#v resolver=%#v error=%v",
			verification,
			fixture.store,
			fixture.resolver,
			err,
		)
	}
	if len(fixture.limiter.policies) != 3 ||
		fixture.limiter.policies[0].Scope !=
			adminMFAChallengeRateLimitScope ||
		fixture.limiter.policies[0].Identifier !=
			hex.EncodeToString(testAdminPreauthTokenHash[:]) ||
		fixture.limiter.policies[1].Scope != adminMFAIPRateLimitScope ||
		fixture.limiter.policies[1].Identifier != "192.0.2.102" ||
		fixture.limiter.policies[2].Scope != adminMFAGlobalRateLimitScope {
		t.Fatalf("unexpected policies=%#v", fixture.limiter.policies)
	}
	if !allZero(fixture.store.loadResult.SecretCiphertext) ||
		!allZero(fixture.store.loadResult.SecretNonce) {
		t.Fatal("loaded encrypted MFA material was not wiped")
	}
}

func TestAdminMFAChallengeVerifyRecordsWrongCodeDurably(t *testing.T) {
	fixture := newAdminMFAVerificationFixture(t)
	fixture.store.failureResult = adminMFAChallengeFailureResult{
		Status:          adminMFAChallengeFailureStatusExhausted,
		AttemptCount:    5,
		HasAttemptCount: true,
	}
	correct, _, err := fixture.totp.CodeAt(fixture.secret, fixture.now)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	wrong := "000000"
	if wrong == correct {
		wrong = "000001"
	}

	verification, decision, err := fixture.service.verifyPreauth(
		context.Background(),
		testAdminPreauthToken,
		testAdminClientBindingToken,
		wrong,
		netip.MustParseAddr("192.0.2.103"),
	)
	if !errors.Is(err, ErrAdminMFAChallengeRejected) ||
		!decision.Allowed ||
		!verification.FailureRecorded ||
		!verification.AttemptsExhausted ||
		fixture.store.failureCalls != 1 ||
		fixture.store.completeCalls != 0 ||
		fixture.store.failedPreauthHash != testAdminPreauthTokenHash ||
		fixture.store.failedClientHash != testAdminClientBindingHash ||
		fixture.store.mutationContextCancelled {
		t.Fatalf(
			"verification=%#v store=%#v error=%v",
			verification,
			fixture.store,
			err,
		)
	}
}

func TestAdminMFAChallengeMalformedCarriersStillUseLimiterAndDB(
	t *testing.T,
) {
	fixture := newAdminMFAVerificationFixture(t)
	fixture.store.loadResult = adminMFAChallengeLoadResult{
		Status: "INVALID_INPUT",
	}

	_, decision, err := fixture.service.verifyPreauth(
		context.Background(),
		"malformed-preauth",
		"malformed-binding",
		"000000",
		netip.MustParseAddr("192.0.2.104"),
	)
	if !errors.Is(err, ErrAdminMFAChallengeRejected) ||
		!decision.Allowed ||
		fixture.limiter.calls != 1 ||
		len(fixture.limiter.policies) != 3 ||
		fixture.store.loadCalls != 1 ||
		fixture.store.loadedPreauthHash != ([32]byte{}) ||
		fixture.store.loadedClientHash != (AdminMFAClientBindingHash{}) ||
		fixture.resolver.calls != 0 {
		t.Fatalf(
			"decision=%#v store=%#v error=%v",
			decision,
			fixture.store,
			err,
		)
	}
}

func TestAdminMFAChallengeRateLimitAndRejectedLoad(t *testing.T) {
	fixture := newAdminMFAVerificationFixture(t)
	fixture.limiter.decision = RateLimitDecision{
		Allowed:    false,
		RetryAfter: time.Minute,
	}
	_, decision, err := fixture.service.verifyPreauth(
		context.Background(),
		testAdminPreauthToken,
		testAdminClientBindingToken,
		"000000",
		netip.MustParseAddr("192.0.2.105"),
	)
	if !errors.Is(err, ErrAdminMFAChallengeRateLimited) ||
		decision.RetryAfter != time.Minute ||
		fixture.store.loadCalls != 0 {
		t.Fatalf("decision=%#v error=%v", decision, err)
	}

	fixture = newAdminMFAVerificationFixture(t)
	fixture.store.loadResult = adminMFAChallengeLoadResult{
		Status: "CHALLENGE_NOT_FOUND",
	}
	_, _, err = fixture.service.verifyPreauth(
		context.Background(),
		testAdminPreauthToken,
		testAdminClientBindingToken,
		"000000",
		netip.MustParseAddr("192.0.2.105"),
	)
	if !errors.Is(err, ErrAdminMFAChallengeRejected) ||
		fixture.resolver.calls != 0 ||
		fixture.store.completeCalls != 0 {
		t.Fatalf("rejected-load error=%v store=%#v", err, fixture.store)
	}
}

func TestAdminMFAChallengeServiceRejectsUnsafeOptions(t *testing.T) {
	store := &adminMFAChallengeStoreStub{}
	limiter := &adminMFAChallengeLimiterStub{}
	resolver := &adminMFASecretResolverStub{}
	totp, err := NewTOTP(TOTPOptions{Window: 1})
	if err != nil {
		t.Fatalf("totp: %v", err)
	}
	invalid := []AdminMFAChallengeOptions{
		{},
		{
			ChallengeTTL:            time.Minute - time.Second,
			MaxAttempts:             5,
			ChallengeLimit:          10,
			IPLimit:                 30,
			GlobalLimit:             500,
			RateLimitWindow:         time.Minute,
			DatabaseMutationTimeout: time.Second,
		},
		{
			ChallengeTTL:            time.Minute,
			MaxAttempts:             5,
			ChallengeLimit:          4,
			IPLimit:                 30,
			GlobalLimit:             500,
			RateLimitWindow:         time.Minute,
			DatabaseMutationTimeout: time.Second,
		},
	}
	for _, options := range invalid {
		if _, err := newAdminMFAChallengeService(
			store,
			limiter,
			resolver,
			options,
			totp,
		); !errors.Is(err, ErrInvalidAdminMFAChallengeConfig) {
			t.Fatalf("options=%#v error=%v", options, err)
		}
	}
}

func TestAdminMFAChallengeMutationContextIsDetachedButBounded(t *testing.T) {
	service := &AdminMFAChallengeService{
		databaseMutationTimeout: 250 * time.Millisecond,
	}
	parent, cancelParent := context.WithCancel(context.Background())
	cancelParent()
	startedAt := time.Now()
	ctx, cancel := service.databaseMutationContext(parent)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if ctx.Err() != nil ||
		!ok ||
		deadline.Before(startedAt.Add(100*time.Millisecond)) ||
		deadline.After(startedAt.Add(time.Second)) {
		t.Fatalf(
			"detached mutation context is invalid: err=%v deadline=%v",
			ctx.Err(),
			deadline,
		)
	}
}

type adminMFAVerificationFixture struct {
	service  *AdminMFAChallengeService
	store    *adminMFAChallengeStoreStub
	limiter  *adminMFAChallengeLimiterStub
	resolver *adminMFASecretResolverStub
	manager  *MFASecretManager
	totp     *TOTP
	secret   []byte
	now      time.Time
}

func newAdminMFAVerificationFixture(t *testing.T) adminMFAVerificationFixture {
	t.Helper()
	now := time.Date(2026, 7, 28, 12, 25, 0, 0, time.UTC)
	secret := bytes.Repeat([]byte{0x5a}, DefaultTOTPSecretSize)
	rootKey := bytes.Repeat([]byte{0x6b}, MFASecretEncryptionKeySize)
	manager, err := NewMFASecretManager(rootKey, 4)
	wipeMFAChallengeBytes(rootKey)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	t.Cleanup(manager.Wipe)
	t.Cleanup(func() { wipeMFAChallengeBytes(secret) })

	envelope, err := manager.Encrypt(secret, MFASecretBinding{
		UserID:      testAdminUserID,
		MFAMethodID: testAdminMFAMethodID,
	})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	store := &adminMFAChallengeStoreStub{
		loadResult: adminMFAChallengeLoadResult{
			Status:               adminMFAChallengeLoadStatusReady,
			UserID:               testAdminUserID,
			MFAMethodID:          testAdminMFAMethodID,
			SecretCiphertext:     envelope.Ciphertext,
			SecretNonce:          envelope.Nonce,
			SecretKeyVersion:     envelope.KeyVersion,
			ExpiresAt:            now.Add(5 * time.Minute),
			AttemptCount:         0,
			MaxAttempts:          5,
			CredentialVersion:    3,
			HasUserID:            true,
			HasMFAMethodID:       true,
			HasSecretCiphertext:  true,
			HasSecretNonce:       true,
			HasSecretKeyVersion:  true,
			HasExpiresAt:         true,
			HasAttemptCount:      true,
			HasMaxAttempts:       true,
			HasCredentialVersion: true,
		},
	}
	limiter := &adminMFAChallengeLimiterStub{
		decision: RateLimitDecision{Allowed: true},
	}
	resolver := &adminMFASecretResolverStub{manager: manager}
	totp, err := NewTOTP(TOTPOptions{
		Window: 1,
		Clock:  TOTPClockFunc(func() time.Time { return now }),
	})
	if err != nil {
		t.Fatalf("totp: %v", err)
	}
	service, err := newAdminMFAChallengeService(
		store,
		limiter,
		resolver,
		DefaultAdminMFAChallengeOptions(),
		totp,
	)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	return adminMFAVerificationFixture{
		service:  service,
		store:    store,
		limiter:  limiter,
		resolver: resolver,
		manager:  manager,
		totp:     totp,
		secret:   secret,
		now:      now,
	}
}

func newTestAdminMFAChallengeService(
	t *testing.T,
	store adminMFAChallengeStore,
	limiter AdminMFAChallengeRateLimiter,
	resolver AdminMFASecretManagerResolver,
	now time.Time,
) *AdminMFAChallengeService {
	t.Helper()
	totp, err := NewTOTP(TOTPOptions{
		Window: 1,
		Clock:  TOTPClockFunc(func() time.Time { return now }),
	})
	if err != nil {
		t.Fatalf("totp: %v", err)
	}
	service, err := newAdminMFAChallengeService(
		store,
		limiter,
		resolver,
		DefaultAdminMFAChallengeOptions(),
		totp,
	)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	return service
}

func allZero(value []byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined == 0
}
