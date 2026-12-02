package auth

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestAdminMFALoginCoordinatorCompletesWithSingleDatabaseBoundary(
	t *testing.T,
) {
	fixture := newAdminMFALoginCoordinatorFixture(t)

	completion, decision, err := fixture.coordinator.Complete(
		context.Background(),
		fixture.input,
	)
	if err != nil ||
		!decision.Allowed ||
		completion.UserID != testAdminUserID ||
		completion.CredentialVersion != 3 ||
		completion.SessionID != testAdminSessionID ||
		completion.RefreshTokenID != testAdminRefreshID ||
		completion.MFASatisfiedAt.IsZero() ||
		fixture.store.loadCalls != 1 ||
		fixture.store.completeCalls != 1 ||
		fixture.store.failureCalls != 0 ||
		fixture.store.completedPreauthHash != testAdminPreauthTokenHash ||
		fixture.store.completedClientHash != testAdminClientBindingHash {
		t.Fatalf(
			"completion=%#v store=%#v decision=%#v error=%v",
			completion,
			fixture.store,
			decision,
			err,
		)
	}
}

func TestAdminMFALoginCoordinatorWrongCodeRecordsWithoutCompletion(
	t *testing.T,
) {
	fixture := newAdminMFALoginCoordinatorFixture(t)
	fixture.store.failureResult = adminMFAChallengeFailureResult{
		Status:          adminMFAChallengeFailureStatusRecorded,
		AttemptCount:    1,
		HasAttemptCount: true,
	}
	fixture.input.Code = "000000"
	if fixture.input.Code == fixture.correctCode {
		fixture.input.Code = "000001"
	}

	completion, _, err := fixture.coordinator.Complete(
		context.Background(),
		fixture.input,
	)
	if !errors.Is(err, ErrAdminMFAChallengeRejected) ||
		!errors.Is(err, ErrAdminMFAChallengeRetryable) ||
		completion != (AdminMFALoginCompletion{}) ||
		fixture.store.loadCalls != 1 ||
		fixture.store.failureCalls != 1 ||
		fixture.store.completeCalls != 0 {
		t.Fatalf("completion=%#v store=%#v error=%v", completion, fixture.store, err)
	}
}

func TestAdminMFALoginCoordinatorExhaustedWrongCodeIsTerminal(
	t *testing.T,
) {
	fixture := newAdminMFALoginCoordinatorFixture(t)
	fixture.store.failureResult = adminMFAChallengeFailureResult{
		Status:          adminMFAChallengeFailureStatusExhausted,
		AttemptCount:    5,
		HasAttemptCount: true,
	}
	fixture.input.Code = "000000"
	if fixture.input.Code == fixture.correctCode {
		fixture.input.Code = "000001"
	}

	_, _, err := fixture.coordinator.Complete(
		context.Background(),
		fixture.input,
	)
	if !errors.Is(err, ErrAdminMFAChallengeRejected) ||
		errors.Is(err, ErrAdminMFAChallengeRetryable) ||
		fixture.store.failureCalls != 1 ||
		fixture.store.completeCalls != 0 {
		t.Fatalf("store=%#v error=%v", fixture.store, err)
	}
}

func TestAdminMFALoginCoordinatorMapsCompletionOutcomes(t *testing.T) {
	fixture := newAdminMFALoginCoordinatorFixture(t)
	fixture.store.completeResult = adminMFALoginCompleteResult{
		Status: "CHALLENGE_CONSUMED",
	}
	_, _, err := fixture.coordinator.Complete(
		context.Background(),
		fixture.input,
	)
	if !errors.Is(err, ErrAdminMFAChallengeRejected) {
		t.Fatalf("consumed challenge error=%v", err)
	}

	fixture = newAdminMFALoginCoordinatorFixture(t)
	fixture.store.completeResult = adminMFALoginCompleteResult{
		Status: "SESSION_REJECTED",
	}
	_, _, err = fixture.coordinator.Complete(
		context.Background(),
		fixture.input,
	)
	if !errors.Is(err, ErrAdminMFALoginUnavailable) {
		t.Fatalf("session rollback error=%v", err)
	}
}

func TestAdminMFALoginCoordinatorFailsClosedOnIdentityConfusion(
	t *testing.T,
) {
	fixture := newAdminMFALoginCoordinatorFixture(t)
	fixture.store.completeResult.UserID =
		"019fa822-1234-7123-8123-1234567890ab"

	_, _, err := fixture.coordinator.Complete(
		context.Background(),
		fixture.input,
	)
	if !errors.Is(err, ErrAdminMFALoginUnavailable) {
		t.Fatalf("identity-confusion error=%v", err)
	}
}

func TestAdminMFALoginCoordinatorRateLimitSkipsDatabaseLoad(t *testing.T) {
	fixture := newAdminMFALoginCoordinatorFixture(t)
	fixture.limiter.decision = RateLimitDecision{
		Allowed:    false,
		RetryAfter: time.Minute,
	}

	_, decision, err := fixture.coordinator.Complete(
		context.Background(),
		fixture.input,
	)
	if !errors.Is(err, ErrAdminMFAChallengeRateLimited) ||
		decision.RetryAfter != time.Minute ||
		fixture.store.loadCalls != 0 ||
		fixture.store.completeCalls != 0 {
		t.Fatalf(
			"store=%#v decision=%#v error=%v",
			fixture.store,
			decision,
			err,
		)
	}
}

func TestAdminMFALoginCoordinatorRejectsInvalidMaterialBeforeDependencies(
	t *testing.T,
) {
	fixture := newAdminMFALoginCoordinatorFixture(t)
	fixture.input.Session.SessionID = ""
	_, _, err := fixture.coordinator.Complete(
		context.Background(),
		fixture.input,
	)
	if !errors.Is(err, ErrAdminMFALoginUnavailable) ||
		fixture.limiter.calls != 0 ||
		fixture.store.loadCalls != 0 {
		t.Fatalf(
			"limiter=%d load=%d error=%v",
			fixture.limiter.calls,
			fixture.store.loadCalls,
			err,
		)
	}
}

func TestAdminMFALoginCoordinatorRejectsUnsafeOptions(t *testing.T) {
	fixture := newAdminMFALoginCoordinatorFixture(t)
	_, err := newAdminMFALoginCoordinator(
		fixture.store,
		fixture.limiter,
		&adminMFASecretResolverStub{manager: fixture.manager},
		DefaultAdminMFAChallengeOptions(),
		AdminMFALoginCoordinatorOptions{
			CompletionTimeout: 100 * time.Millisecond,
		},
	)
	if !errors.Is(err, ErrInvalidAdminMFALoginCoordinatorConfig) {
		t.Fatalf("options error=%v", err)
	}
}

type adminMFALoginCoordinatorFixture struct {
	coordinator *AdminMFALoginCoordinator
	store       *adminMFAChallengeStoreStub
	limiter     *adminMFAChallengeLimiterStub
	manager     *MFASecretManager
	input       CompleteAdminMFALoginInput
	correctCode string
}

func newAdminMFALoginCoordinatorFixture(
	t *testing.T,
) adminMFALoginCoordinatorFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	secret := bytes.Repeat([]byte{0x71}, DefaultTOTPSecretSize)
	t.Cleanup(func() { wipeMFAChallengeBytes(secret) })
	key := bytes.Repeat([]byte{0x72}, MFASecretEncryptionKeySize)
	manager, err := NewMFASecretManager(key, 6)
	wipeMFAChallengeBytes(key)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	t.Cleanup(manager.Wipe)
	envelope, err := manager.Encrypt(secret, MFASecretBinding{
		UserID:      testAdminUserID,
		MFAMethodID: testAdminMFAMethodID,
	})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	totp, err := NewTOTP(TOTPOptions{Window: 1})
	if err != nil {
		t.Fatalf("totp: %v", err)
	}
	correctCode, _, err := totp.Code(secret)
	if err != nil {
		t.Fatalf("code: %v", err)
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
		completeResult: adminMFALoginCompleteResult{
			Status:               adminMFALoginCompleteStatusCompleted,
			UserID:               testAdminUserID,
			CredentialVersion:    3,
			SessionID:            testAdminSessionID,
			RefreshTokenID:       testAdminRefreshID,
			MFASatisfiedAt:       now,
			HasUserID:            true,
			HasCredentialVersion: true,
			HasSessionID:         true,
			HasRefreshTokenID:    true,
			HasMFASatisfiedAt:    true,
		},
	}
	limiter := &adminMFAChallengeLimiterStub{
		decision: RateLimitDecision{Allowed: true},
	}
	resolver := &adminMFASecretResolverStub{manager: manager}
	coordinator, err := newAdminMFALoginCoordinator(
		store,
		limiter,
		resolver,
		DefaultAdminMFAChallengeOptions(),
		DefaultAdminMFALoginCoordinatorOptions(),
	)
	if err != nil {
		t.Fatalf("coordinator: %v", err)
	}

	return adminMFALoginCoordinatorFixture{
		coordinator: coordinator,
		store:       store,
		limiter:     limiter,
		manager:     manager,
		correctCode: correctCode,
		input: CompleteAdminMFALoginInput{
			PreauthToken:       testAdminPreauthToken,
			ClientBindingToken: testAdminClientBindingToken,
			Code:               correctCode,
			RequestIP:          netip.MustParseAddr("192.0.2.120"),
			Session:            testAdminMFASessionMaterial(now),
		},
	}
}
