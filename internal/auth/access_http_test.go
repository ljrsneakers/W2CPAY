package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type adminSessionValidatorStub struct {
	session   ActiveAdminSession
	err       error
	userID    string
	sessionID string
	calls     int
}

func (validator *adminSessionValidatorStub) ValidateActive(
	_ context.Context,
	userID string,
	sessionID string,
) (ActiveAdminSession, error) {
	validator.calls++
	validator.userID = userID
	validator.sessionID = sessionID
	return validator.session, validator.err
}

func newAccessHTTPTestManager(t *testing.T) *AccessTokenManager {
	t.Helper()
	manager, err := NewAccessTokenManager(
		[]byte("01234567890123456789012345678901"),
		AccessTokenOptions{
			Issuer:   "https://api-pay.example.com",
			Audience: "w2cpay-admin",
			TTL:      10 * time.Minute,
			Clock: AccessTokenClockFunc(func() time.Time {
				return time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
			}),
		},
	)
	if err != nil {
		t.Fatalf("new access-token manager: %v", err)
	}
	t.Cleanup(manager.Wipe)
	return manager
}

func issueAccessHTTPTestToken(
	t *testing.T,
	manager *AccessTokenManager,
) string {
	t.Helper()
	token, _, err := manager.Issue(AccessTokenIdentity{
		Subject:   testAdminUserID,
		SessionID: testAdminSessionID,
		TokenID:   "019fa815-1234-7123-8123-1234567890ab",
	})
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return token
}

func TestAdminAccessAuthenticatorRequiresTokenAndLiveSession(t *testing.T) {
	manager := newAccessHTTPTestManager(t)
	token := issueAccessHTTPTestToken(t, manager)
	validator := &adminSessionValidatorStub{session: ActiveAdminSession{
		UserID:         testAdminUserID,
		SessionID:      testAdminSessionID,
		FamilyID:       testAdminFamilyID,
		MFASatisfiedAt: time.Date(2026, 7, 28, 11, 59, 0, 0, time.UTC),
		ExpiresAt:      time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC),
	}}
	authenticator, err := NewAdminAccessAuthenticator(manager, validator)
	if err != nil {
		t.Fatalf("new authenticator: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/me", nil)
	request.Header.Set("Authorization", authorizationBearerPrefix+token)

	principal, err := authenticator.AuthenticateRequest(request)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if principal.UserID != testAdminUserID ||
		principal.SessionID != testAdminSessionID ||
		principal.Session.FamilyID != testAdminFamilyID ||
		validator.calls != 1 ||
		validator.userID != testAdminUserID ||
		validator.sessionID != testAdminSessionID {
		t.Fatalf("unexpected principal: %#v, validator=%#v", principal, validator)
	}
}

func TestAdminAccessAuthenticatorRejectsAmbiguousAuthorization(t *testing.T) {
	manager := newAccessHTTPTestManager(t)
	token := issueAccessHTTPTestToken(t, manager)
	testCases := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "missing", mutate: func(*http.Request) {}},
		{name: "wrong scheme case", mutate: func(r *http.Request) {
			r.Header.Set("Authorization", "bearer "+token)
		}},
		{name: "leading whitespace", mutate: func(r *http.Request) {
			r.Header.Set("Authorization", " "+authorizationBearerPrefix+token)
		}},
		{name: "comma merged", mutate: func(r *http.Request) {
			r.Header.Set("Authorization", authorizationBearerPrefix+token+","+authorizationBearerPrefix+token)
		}},
		{name: "duplicate", mutate: func(r *http.Request) {
			r.Header.Add("Authorization", authorizationBearerPrefix+token)
			r.Header.Add("Authorization", authorizationBearerPrefix+token)
		}},
		{name: "case variant duplicate", mutate: func(r *http.Request) {
			r.Header["Authorization"] = []string{authorizationBearerPrefix + token}
			r.Header["authorization"] = []string{authorizationBearerPrefix + token}
		}},
		{name: "trailing whitespace", mutate: func(r *http.Request) {
			r.Header.Set("Authorization", authorizationBearerPrefix+token+" ")
		}},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			validator := &adminSessionValidatorStub{}
			authenticator, err := NewAdminAccessAuthenticator(manager, validator)
			if err != nil {
				t.Fatalf("new authenticator: %v", err)
			}
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			testCase.mutate(request)
			if _, err := authenticator.AuthenticateRequest(request); !errors.Is(
				err,
				ErrAdminAccessDenied,
			) {
				t.Fatalf("error = %v", err)
			}
			if validator.calls != 0 {
				t.Fatal("session store called for malformed Authorization")
			}
		})
	}
}

func TestAdminAccessAuthenticatorMapsSessionFailures(t *testing.T) {
	manager := newAccessHTTPTestManager(t)
	token := issueAccessHTTPTestToken(t, manager)
	for _, testCase := range []struct {
		name     string
		storeErr error
		want     error
	}{
		{name: "inactive", storeErr: ErrAdminSessionNotActive, want: ErrAdminAccessDenied},
		{name: "database down", storeErr: ErrAdminSessionStoreUnavailable, want: ErrAdminAccessUnavailable},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			validator := &adminSessionValidatorStub{err: testCase.storeErr}
			authenticator, err := NewAdminAccessAuthenticator(manager, validator)
			if err != nil {
				t.Fatalf("new authenticator: %v", err)
			}
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Authorization", authorizationBearerPrefix+token)
			if _, err := authenticator.AuthenticateRequest(request); !errors.Is(err, testCase.want) {
				t.Fatalf("error = %v, want %v", err, testCase.want)
			}
		})
	}
}

func TestAdminAccessAuthenticatorRejectsInvalidTokenBeforeSessionLookup(t *testing.T) {
	manager := newAccessHTTPTestManager(t)
	validator := &adminSessionValidatorStub{}
	authenticator, err := NewAdminAccessAuthenticator(manager, validator)
	if err != nil {
		t.Fatalf("new authenticator: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer not-a-token")

	if _, err := authenticator.AuthenticateRequest(request); !errors.Is(
		err,
		ErrAdminAccessDenied,
	) {
		t.Fatalf("error = %v", err)
	}
	if validator.calls != 0 {
		t.Fatal("session store called for an invalid token")
	}
}

func TestAdminAccessAuthenticatorFailsClosedOnIdentityMismatch(t *testing.T) {
	manager := newAccessHTTPTestManager(t)
	token := issueAccessHTTPTestToken(t, manager)
	validator := &adminSessionValidatorStub{session: ActiveAdminSession{
		UserID:    testAdminUserID,
		SessionID: "019fa816-1234-7123-8123-1234567890ab",
		FamilyID:  testAdminFamilyID,
	}}
	authenticator, err := NewAdminAccessAuthenticator(manager, validator)
	if err != nil {
		t.Fatalf("new authenticator: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", authorizationBearerPrefix+token)

	if _, err := authenticator.AuthenticateRequest(request); !errors.Is(
		err,
		ErrAdminAccessUnavailable,
	) {
		t.Fatalf("error = %v", err)
	}
}
