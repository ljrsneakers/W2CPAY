package auth

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	testAdminUserID       = "019fa811-1234-7123-8123-1234567890ab"
	testAdminPasswordHash = "$argon2id$v=19$m=19456,t=2,p=1$" +
		"MDEyMzQ1Njc4OWFiY2RlZg$" +
		"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"
)

type loginStoreStub struct {
	credential        AdminLoginCredential
	lookupErr         error
	failureErr        error
	lookupIdentifier  string
	failureIdentifier string
	failureIP         netip.Addr
	lookupCalls       int
	failureCalls      int
}

func (store *loginStoreStub) LookupAdminLoginCredential(
	_ context.Context,
	identifier string,
) (AdminLoginCredential, error) {
	store.lookupCalls++
	store.lookupIdentifier = identifier
	return store.credential, store.lookupErr
}

func (store *loginStoreStub) RecordAdminLoginFailure(
	_ context.Context,
	identifier string,
	requestIP netip.Addr,
) (AdminLoginFailureResult, error) {
	store.failureCalls++
	store.failureIdentifier = identifier
	store.failureIP = requestIP
	return AdminLoginFailureResult{Status: "RECORDED", FailedLoginCount: 1}, store.failureErr
}

func (*loginStoreStub) RecordAdminLoginSuccess(
	_ context.Context,
	userID string,
	_ int64,
	_ netip.Addr,
) (AdminLoginSuccessResult, error) {
	return AdminLoginSuccessResult{Status: "RECORDED", UserID: userID}, nil
}

type loginLimiterStub struct {
	decision RateLimitDecision
	err      error
	policies []RateLimitPolicy
	calls    int
}

func (limiter *loginLimiterStub) Check(
	_ context.Context,
	policies ...RateLimitPolicy,
) (RateLimitDecision, error) {
	limiter.calls++
	limiter.policies = append([]RateLimitPolicy(nil), policies...)
	return limiter.decision, limiter.err
}

func validLoginOptions() AdminPasswordLoginOptions {
	return DefaultAdminPasswordLoginOptions()
}

func newTestAdminPasswordAuthenticator(
	t *testing.T,
	store *loginStoreStub,
	limiter *loginLimiterStub,
	verify adminPasswordVerifier,
) *AdminPasswordAuthenticator {
	t.Helper()
	authenticator, err := newAdminPasswordAuthenticator(
		store,
		limiter,
		validLoginOptions(),
		verify,
		"dummy-hash",
	)
	if err != nil {
		t.Fatalf("new authenticator: %v", err)
	}
	return authenticator
}

func TestAdminPasswordAuthenticatorRequiresTOTPWithoutResettingFailures(t *testing.T) {
	store := &loginStoreStub{credential: AdminLoginCredential{
		Status:            AdminLoginCredentialFound,
		UserID:            testAdminUserID,
		PasswordHash:      testAdminPasswordHash,
		TwoFactorEnabled:  true,
		CredentialVersion: 1,
	}}
	limiter := &loginLimiterStub{decision: RateLimitDecision{Allowed: true}}
	var verifiedHash string
	authenticator := newTestAdminPasswordAuthenticator(
		t,
		store,
		limiter,
		func(password []byte, encodedHash string) (bool, error) {
			verifiedHash = encodedHash
			password[0] = 'X'
			return true, nil
		},
	)
	password := []byte("correct password")

	result, decision, err := authenticator.AuthenticatePassword(
		context.Background(),
		"  ADMIN@Example.COM ",
		password,
		netip.MustParseAddr("::ffff:192.0.2.8"),
	)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if !decision.Allowed ||
		result.UserID != testAdminUserID ||
		result.CredentialVersion != 1 ||
		result.Stage != AdminPasswordStageTOTPRequired {
		t.Fatalf("unexpected result: %#v, %#v", result, decision)
	}
	if verifiedHash != testAdminPasswordHash || store.lookupIdentifier != "admin@example.com" {
		t.Fatalf("lookup/verifier inputs are wrong: %q %q", store.lookupIdentifier, verifiedHash)
	}
	if store.failureCalls != 0 {
		t.Fatal("password success reset or recorded a failure before MFA")
	}
	if string(password) != "correct password" {
		t.Fatal("authenticator mutated caller-owned password bytes")
	}
	if len(limiter.policies) != 3 ||
		limiter.policies[0].Scope != "login_account" ||
		limiter.policies[0].Identifier != "admin@example.com" ||
		limiter.policies[1].Scope != "login_ip" ||
		limiter.policies[1].Identifier != "192.0.2.8" ||
		limiter.policies[2].Scope != "login_global" ||
		limiter.policies[2].Identifier != "all" {
		t.Fatalf("unexpected policies: %#v", limiter.policies)
	}
}

func TestAdminPasswordAuthenticatorRequiresEnrollmentWithoutSessionSuccess(t *testing.T) {
	store := &loginStoreStub{credential: AdminLoginCredential{
		Status:            AdminLoginCredentialFound,
		UserID:            testAdminUserID,
		PasswordHash:      testAdminPasswordHash,
		CredentialVersion: 1,
	}}
	limiter := &loginLimiterStub{decision: RateLimitDecision{Allowed: true}}
	authenticator := newTestAdminPasswordAuthenticator(
		t,
		store,
		limiter,
		func([]byte, string) (bool, error) { return true, nil },
	)

	result, _, err := authenticator.AuthenticatePassword(
		context.Background(),
		"admin",
		[]byte("correct password"),
		netip.MustParseAddr("192.0.2.9"),
	)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if result.Stage != AdminPasswordStageMFAEnrollmentRequired || store.failureCalls != 0 {
		t.Fatalf("unexpected enrollment result: %#v", result)
	}
}

func TestAdminPasswordAuthenticatorUsesDummyAndRecordsEveryOrdinaryFailure(t *testing.T) {
	statuses := []AdminLoginCredentialStatus{
		AdminLoginCredentialNotFound,
		AdminLoginCredentialInactive,
		AdminLoginCredentialLocked,
		AdminLoginCredentialInvalid,
	}
	for _, status := range statuses {
		t.Run(string(status), func(t *testing.T) {
			store := &loginStoreStub{credential: AdminLoginCredential{Status: status}}
			limiter := &loginLimiterStub{decision: RateLimitDecision{Allowed: true}}
			var verifiedHash string
			authenticator := newTestAdminPasswordAuthenticator(
				t,
				store,
				limiter,
				func(_ []byte, encodedHash string) (bool, error) {
					verifiedHash = encodedHash
					return true, nil
				},
			)

			_, _, err := authenticator.AuthenticatePassword(
				context.Background(),
				"missing@example.com",
				[]byte("any password"),
				netip.MustParseAddr("2001:db8::10"),
			)
			if !errors.Is(err, ErrAdminAuthenticationFailed) {
				t.Fatalf("error = %v", err)
			}
			if verifiedHash != "dummy-hash" ||
				store.failureCalls != 1 ||
				store.failureIdentifier != "missing@example.com" ||
				store.failureIP.String() != "2001:db8::10" {
				t.Fatalf("failure path mismatch: %#v, hash=%q", store, verifiedHash)
			}
		})
	}
}

func TestAdminPasswordAuthenticatorWrongPasswordRecordsFailure(t *testing.T) {
	store := &loginStoreStub{credential: AdminLoginCredential{
		Status:            AdminLoginCredentialFound,
		UserID:            testAdminUserID,
		PasswordHash:      testAdminPasswordHash,
		TwoFactorEnabled:  true,
		CredentialVersion: 1,
	}}
	limiter := &loginLimiterStub{decision: RateLimitDecision{Allowed: true}}
	authenticator := newTestAdminPasswordAuthenticator(
		t,
		store,
		limiter,
		func([]byte, string) (bool, error) { return false, nil },
	)

	_, _, err := authenticator.AuthenticatePassword(
		context.Background(),
		"admin",
		[]byte("wrong password"),
		netip.MustParseAddr("192.0.2.10"),
	)
	if !errors.Is(err, ErrAdminAuthenticationFailed) || store.failureCalls != 1 {
		t.Fatalf("error = %v, failure calls = %d", err, store.failureCalls)
	}
}

func TestAdminPasswordAuthenticatorFailsClosedOnDependencies(t *testing.T) {
	testCases := []struct {
		name       string
		store      *loginStoreStub
		limiter    *loginLimiterStub
		verify     adminPasswordVerifier
		wantLookup int
		wantVerify bool
	}{
		{
			name:       "limiter error",
			store:      &loginStoreStub{},
			limiter:    &loginLimiterStub{err: errors.New("redis down")},
			verify:     func([]byte, string) (bool, error) { return true, nil },
			wantLookup: 0,
		},
		{
			name:       "lookup error",
			store:      &loginStoreStub{lookupErr: errors.New("database down")},
			limiter:    &loginLimiterStub{decision: RateLimitDecision{Allowed: true}},
			verify:     func([]byte, string) (bool, error) { return true, nil },
			wantLookup: 1,
		},
		{
			name: "corrupt real hash",
			store: &loginStoreStub{credential: AdminLoginCredential{
				Status:            AdminLoginCredentialFound,
				UserID:            testAdminUserID,
				PasswordHash:      strings.Repeat("x", 64),
				TwoFactorEnabled:  true,
				CredentialVersion: 1,
			}},
			limiter:    &loginLimiterStub{decision: RateLimitDecision{Allowed: true}},
			verify:     func([]byte, string) (bool, error) { return false, ErrInvalidHash },
			wantLookup: 1,
			wantVerify: true,
		},
		{
			name: "failure recorder error",
			store: &loginStoreStub{
				credential: AdminLoginCredential{Status: AdminLoginCredentialNotFound},
				failureErr: errors.New("database down"),
			},
			limiter:    &loginLimiterStub{decision: RateLimitDecision{Allowed: true}},
			verify:     func([]byte, string) (bool, error) { return false, nil },
			wantLookup: 1,
			wantVerify: true,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			verified := false
			verify := func(password []byte, hash string) (bool, error) {
				verified = true
				return testCase.verify(password, hash)
			}
			authenticator := newTestAdminPasswordAuthenticator(
				t,
				testCase.store,
				testCase.limiter,
				verify,
			)
			_, _, err := authenticator.AuthenticatePassword(
				context.Background(),
				"admin",
				[]byte("password"),
				netip.MustParseAddr("192.0.2.11"),
			)
			if !errors.Is(err, ErrAdminAuthenticationUnavailable) {
				t.Fatalf("error = %v", err)
			}
			if testCase.store.lookupCalls != testCase.wantLookup || verified != testCase.wantVerify {
				t.Fatalf(
					"lookup=%d verify=%t, want lookup=%d verify=%t",
					testCase.store.lookupCalls,
					verified,
					testCase.wantLookup,
					testCase.wantVerify,
				)
			}
		})
	}
}

func TestAdminPasswordAuthenticatorRateLimitStopsBeforeLookup(t *testing.T) {
	store := &loginStoreStub{}
	limiter := &loginLimiterStub{decision: RateLimitDecision{
		Allowed:    false,
		RetryAfter: 30 * time.Second,
	}}
	authenticator := newTestAdminPasswordAuthenticator(
		t,
		store,
		limiter,
		func([]byte, string) (bool, error) {
			t.Fatal("verifier must not run for a rate-limited attempt")
			return false, nil
		},
	)

	_, decision, err := authenticator.AuthenticatePassword(
		context.Background(),
		"admin",
		[]byte("password"),
		netip.MustParseAddr("192.0.2.12"),
	)
	if !errors.Is(err, ErrAdminAuthenticationRateLimited) ||
		decision.RetryAfter != 30*time.Second ||
		store.lookupCalls != 0 {
		t.Fatalf("decision=%#v error=%v lookup=%d", decision, err, store.lookupCalls)
	}
}

func TestAdminPasswordAuthenticatorBoundsConcurrentVerification(t *testing.T) {
	store := &loginStoreStub{credential: AdminLoginCredential{
		Status:            AdminLoginCredentialFound,
		UserID:            testAdminUserID,
		PasswordHash:      testAdminPasswordHash,
		TwoFactorEnabled:  true,
		CredentialVersion: 1,
	}}
	limiter := &loginLimiterStub{decision: RateLimitDecision{Allowed: true}}
	entered := make(chan struct{})
	release := make(chan struct{})
	verifyCalls := 0
	options := DefaultAdminPasswordLoginOptions()
	options.MaxConcurrentVerifications = 1
	authenticator, err := newAdminPasswordAuthenticator(
		store,
		limiter,
		options,
		func([]byte, string) (bool, error) {
			verifyCalls++
			close(entered)
			<-release
			return true, nil
		},
		"dummy-hash",
	)
	if err != nil {
		t.Fatalf("new authenticator: %v", err)
	}

	firstResult := make(chan error, 1)
	go func() {
		_, _, authenticateErr := authenticator.AuthenticatePassword(
			context.Background(),
			"admin",
			[]byte("correct password"),
			netip.MustParseAddr("192.0.2.40"),
		)
		firstResult <- authenticateErr
	}()
	<-entered

	if _, _, err := authenticator.AuthenticatePassword(
		context.Background(),
		"other-admin",
		[]byte("correct password"),
		netip.MustParseAddr("192.0.2.41"),
	); !errors.Is(err, ErrAdminAuthenticationCapacity) {
		t.Fatalf("second authentication error = %v", err)
	}
	close(release)
	if err := <-firstResult; err != nil {
		t.Fatalf("first authentication: %v", err)
	}
	if verifyCalls != 1 {
		t.Fatalf("concurrent verifier calls = %d; want 1", verifyCalls)
	}
}

func TestAdminPasswordAuthenticatorBoundsOversizedPasswordBeforeCopy(t *testing.T) {
	store := &loginStoreStub{credential: AdminLoginCredential{
		Status: AdminLoginCredentialNotFound,
	}}
	limiter := &loginLimiterStub{decision: RateLimitDecision{Allowed: true}}
	var verifierLength int
	authenticator := newTestAdminPasswordAuthenticator(
		t,
		store,
		limiter,
		func(password []byte, _ string) (bool, error) {
			verifierLength = len(password)
			return true, nil
		},
	)

	oversized := make([]byte, maxPasswordBytes+1)
	if _, _, err := authenticator.AuthenticatePassword(
		context.Background(),
		"missing-admin",
		oversized,
		netip.MustParseAddr("192.0.2.42"),
	); !errors.Is(err, ErrAdminAuthenticationFailed) {
		t.Fatalf("error = %v", err)
	}
	if verifierLength != 0 || store.failureCalls != 1 {
		t.Fatalf("verifier length=%d failure calls=%d", verifierLength, store.failureCalls)
	}
}

func TestAdminPasswordAuthenticatorInvalidIdentifierUsesBoundedSentinel(t *testing.T) {
	store := &loginStoreStub{credential: AdminLoginCredential{
		Status: AdminLoginCredentialInvalid,
	}}
	limiter := &loginLimiterStub{decision: RateLimitDecision{Allowed: true}}
	authenticator := newTestAdminPasswordAuthenticator(
		t,
		store,
		limiter,
		func([]byte, string) (bool, error) { return false, nil },
	)

	_, _, err := authenticator.AuthenticatePassword(
		context.Background(),
		"bad identifier with spaces",
		[]byte("password"),
		netip.MustParseAddr("192.0.2.13"),
	)
	if !errors.Is(err, ErrAdminAuthenticationFailed) ||
		store.lookupIdentifier != "" ||
		store.failureIdentifier != "" ||
		limiter.policies[0].Identifier != dummyAdminLoginIdentifier {
		t.Fatalf(
			"error=%v lookup=%q failure=%q policies=%#v",
			err,
			store.lookupIdentifier,
			store.failureIdentifier,
			limiter.policies,
		)
	}
}

func TestAdminPasswordAuthenticatorRejectsMalformedTrustedInputs(t *testing.T) {
	store := &loginStoreStub{}
	limiter := &loginLimiterStub{decision: RateLimitDecision{Allowed: true}}
	authenticator := newTestAdminPasswordAuthenticator(
		t,
		store,
		limiter,
		func([]byte, string) (bool, error) { return false, nil },
	)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, testCase := range []struct {
		name string
		ctx  context.Context
		ip   netip.Addr
	}{
		{name: "nil context", ctx: nil, ip: netip.MustParseAddr("192.0.2.14")},
		{name: "cancelled context", ctx: cancelled, ip: netip.MustParseAddr("192.0.2.14")},
		{name: "invalid IP", ctx: context.Background(), ip: netip.Addr{}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, _, err := authenticator.AuthenticatePassword(
				testCase.ctx,
				"admin",
				[]byte("password"),
				testCase.ip,
			)
			if !errors.Is(err, ErrAdminAuthenticationUnavailable) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestNewAdminPasswordAuthenticatorRejectsUnsafePolicy(t *testing.T) {
	store := &loginStoreStub{}
	limiter := &loginLimiterStub{}
	testCases := []AdminPasswordLoginOptions{
		{AccountLimit: 0, IPLimit: 20, GlobalLimit: 200, Window: time.Minute},
		{AccountLimit: 10, IPLimit: 5, GlobalLimit: 200, Window: time.Minute},
		{AccountLimit: 1, IPLimit: 2, GlobalLimit: 1, Window: time.Minute},
		{
			AccountLimit: 1,
			IPLimit:      2,
			GlobalLimit:  maxRateLimitRequests + 1,
			Window:       time.Minute,
		},
		{AccountLimit: 1, IPLimit: 2, GlobalLimit: 20, Window: time.Millisecond},
	}
	for _, options := range testCases {
		if _, err := newAdminPasswordAuthenticator(
			store,
			limiter,
			options,
			func([]byte, string) (bool, error) { return false, nil },
			"dummy",
		); !errors.Is(err, ErrInvalidAdminLoginConfig) {
			t.Fatalf("options %#v error = %v", options, err)
		}
	}
}

func TestValidAdminLoginCredentialFailsClosed(t *testing.T) {
	invalid := []AdminLoginCredential{
		{Status: "SURPRISE"},
		{Status: AdminLoginCredentialFound, UserID: "not-a-uuid", PasswordHash: "hash"},
		{Status: AdminLoginCredentialFound, UserID: testAdminUserID},
		{Status: AdminLoginCredentialNotFound, UserID: testAdminUserID},
		{Status: AdminLoginCredentialLocked, TwoFactorEnabled: true},
	}
	for _, credential := range invalid {
		if validAdminLoginCredential(credential) {
			t.Fatalf("credential unexpectedly valid: %#v", credential)
		}
	}
}
