package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	adminLoginHTTPUserID         = "019fa900-1234-7123-8123-1234567890ab"
	adminLoginHTTPSessionID      = "019fa901-1234-7123-8123-1234567890ab"
	adminLoginHTTPFamilyID       = "019fa902-1234-7123-8123-1234567890ab"
	adminLoginHTTPRefreshTokenID = "019fa903-1234-7123-8123-1234567890ab"
	adminLoginHTTPAccessTokenID  = "019fa904-1234-7123-8123-1234567890ab"
)

var adminLoginHTTPNow = time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)

type adminPasswordAuthenticationStub struct {
	result       AdminPasswordAuthentication
	decision     RateLimitDecision
	err          error
	inputContext context.Context
	identifier   string
	passwordCopy []byte
	passwordRef  []byte
	requestIP    netip.Addr
	callCount    int
}

func (stub *adminPasswordAuthenticationStub) AuthenticatePassword(
	ctx context.Context,
	identifier string,
	password []byte,
	requestIP netip.Addr,
) (AdminPasswordAuthentication, RateLimitDecision, error) {
	stub.callCount++
	stub.inputContext = ctx
	stub.identifier = identifier
	stub.passwordCopy = append([]byte(nil), password...)
	stub.passwordRef = password
	stub.requestIP = requestIP
	return stub.result, stub.decision, stub.err
}

type adminMFAChallengeIssuerStub struct {
	result         AdminMFAChallenge
	err            error
	authentication AdminPasswordAuthentication
	requestIP      netip.Addr
	callCount      int
}

func (stub *adminMFAChallengeIssuerStub) IssueFromPasswordAuthentication(
	_ context.Context,
	authentication AdminPasswordAuthentication,
	requestIP netip.Addr,
) (AdminMFAChallenge, error) {
	stub.callCount++
	stub.authentication = authentication
	stub.requestIP = requestIP
	return stub.result, stub.err
}

type adminMFALoginCompleterStub struct {
	result                AdminMFALoginCompletion
	decision              RateLimitDecision
	err                   error
	input                 CompleteAdminMFALoginInput
	deadline              time.Time
	hasDeadline           bool
	callCount             int
	useInputIDs           bool
	blockUntilContextDone bool
}

func (stub *adminMFALoginCompleterStub) Complete(
	ctx context.Context,
	input CompleteAdminMFALoginInput,
) (AdminMFALoginCompletion, RateLimitDecision, error) {
	stub.callCount++
	stub.input = input
	stub.deadline, stub.hasDeadline = ctx.Deadline()
	if stub.blockUntilContextDone {
		<-ctx.Done()
		return AdminMFALoginCompletion{}, RateLimitDecision{}, ctx.Err()
	}
	result := stub.result
	if stub.useInputIDs {
		result.UserID = adminLoginHTTPUserID
		result.CredentialVersion = 3
		result.MFASatisfiedAt = adminLoginHTTPNow
		result.SessionID = input.Session.SessionID
		result.RefreshTokenID = input.Session.RefreshTokenID
	}
	return result, stub.decision, stub.err
}

func newAdminLoginHTTPBrowser(t *testing.T) *BrowserSecurity {
	t.Helper()
	browser, err := NewBrowserSecurity(BrowserSecurityOptions{
		RefreshTTL:     8 * time.Hour,
		AllowedOrigins: []string{"https://admin-pay.example.com"},
		Clock: AccessTokenClockFunc(func() time.Time {
			return adminLoginHTTPNow
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return browser
}

func newAdminLoginHTTPAccessTokens(t *testing.T) *AccessTokenManager {
	t.Helper()
	manager, err := NewAccessTokenManager(
		bytes.Repeat([]byte{0x6f}, sha256.Size),
		AccessTokenOptions{
			Issuer:   "w2cpay-admin-login-test",
			Audience: "w2cpay-admin-web-test",
			TTL:      10 * time.Minute,
			Clock: AccessTokenClockFunc(func() time.Time {
				return adminLoginHTTPNow
			}),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)
	return manager
}

func deterministicAdminLoginCSRF(t *testing.T, value byte) string {
	t.Helper()
	token, err := GenerateCSRFTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{value}, CSRFTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func deterministicAdminLoginPreauth(t *testing.T, value byte) string {
	t.Helper()
	token, _, err := GenerateAdminMFAPreauthTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{value}, AdminMFAPreauthTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func deterministicAdminLoginBinding(t *testing.T, value byte) string {
	t.Helper()
	token, _, err := GenerateAdminMFAClientBindingTokenWithEntropy(
		bytes.NewReader(bytes.Repeat(
			[]byte{value},
			AdminMFAClientBindingTokenEntropySize,
		)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func newAdminPasswordLoginRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	csrf := deterministicAdminLoginCSRF(t, 0x41)
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/admin/v1/auth/login",
		strings.NewReader(body),
	)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://admin-pay.example.com")
	request.Header.Set(AdminCSRFHeaderName, csrf)
	request.Header.Set("User-Agent", "W2C Admin Login Test/1.0")
	request.AddCookie(&http.Cookie{Name: AdminCSRFCookieName, Value: csrf})
	return request
}

func newAdminMFALoginRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	request := newAdminPasswordLoginRequest(t, body)
	request.URL.Path = "/api/admin/v1/auth/mfa"
	request.AddCookie(&http.Cookie{
		Name:  AdminMFABindingCookieName,
		Value: deterministicAdminLoginBinding(t, 0x42),
	})
	return request
}

func adminLoginHTTPIPResolver() *adminClientIPResolverStub {
	return &adminClientIPResolverStub{
		address: netip.MustParseAddr("192.0.2.140"),
	}
}

func validAdminPasswordLoginFixture(
	t *testing.T,
) (
	*AdminPasswordLoginHTTPHandler,
	*adminPasswordAuthenticationStub,
	*adminMFAChallengeIssuerStub,
) {
	t.Helper()
	preauth := deterministicAdminLoginPreauth(t, 0x43)
	binding := deterministicAdminLoginBinding(t, 0x44)
	authenticator := &adminPasswordAuthenticationStub{
		result: AdminPasswordAuthentication{
			UserID:            adminLoginHTTPUserID,
			CredentialVersion: 3,
			Stage:             AdminPasswordStageTOTPRequired,
		},
		decision: RateLimitDecision{Allowed: true},
	}
	issuer := &adminMFAChallengeIssuerStub{result: AdminMFAChallenge{
		PreauthToken:       preauth,
		ExpiresAt:          adminLoginHTTPNow.Add(5 * time.Minute),
		clientBindingToken: binding,
	}}
	handler, err := newAdminPasswordLoginHTTPHandler(
		newAdminLoginHTTPBrowser(t),
		authenticator,
		issuer,
		adminLoginHTTPIPResolver(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return handler, authenticator, issuer
}

func validAdminMFALoginFixture(
	t *testing.T,
	completer *adminMFALoginCompleterStub,
) (*AdminMFALoginHTTPHandler, string, [sha256.Size]byte, string) {
	t.Helper()
	refreshToken, refreshHash, err := GenerateRefreshTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{0x45}, RefreshTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	rotatedCSRF := deterministicAdminLoginCSRF(t, 0x46)
	ids := []string{
		adminLoginHTTPSessionID,
		adminLoginHTTPFamilyID,
		adminLoginHTTPRefreshTokenID,
		adminLoginHTTPAccessTokenID,
	}
	nextID := 0
	handler, err := newAdminMFALoginHTTPHandler(
		newAdminLoginHTTPBrowser(t),
		completer,
		newAdminLoginHTTPAccessTokens(t),
		adminLoginHTTPIPResolver(),
		func() (string, [sha256.Size]byte, error) {
			return refreshToken, refreshHash, nil
		},
		func() (string, error) {
			return rotatedCSRF, nil
		},
		func() (string, error) {
			if nextID >= len(ids) {
				return "", errors.New("unexpected UUID request")
			}
			value := ids[nextID]
			nextID++
			return value, nil
		},
		AdminMFALoginHTTPOptions{SessionTTL: 24 * time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	return handler, refreshToken, refreshHash, rotatedCSRF
}

func TestAdminPasswordLoginHTTPHandlerIssuesBoundTOTPChallenge(t *testing.T) {
	handler, authenticator, issuer := validAdminPasswordLoginFixture(t)
	request := newAdminPasswordLoginRequest(
		t,
		`{"identifier":"admin@example.com","password":"correct horse"}`,
	)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	assertAdminLoginNoStoreHeaders(t, recorder)
	if authenticator.callCount != 1 ||
		authenticator.identifier != "admin@example.com" ||
		string(authenticator.passwordCopy) != "correct horse" ||
		authenticator.requestIP != netip.MustParseAddr("192.0.2.140") {
		t.Fatalf("password input = %+v", authenticator)
	}
	if !allZeroBytes(authenticator.passwordRef) {
		t.Fatal("handler-owned password bytes were not wiped")
	}
	if issuer.callCount != 1 ||
		issuer.authentication != authenticator.result ||
		issuer.requestIP != authenticator.requestIP {
		t.Fatalf("challenge input = %+v", issuer)
	}
	if strings.Contains(recorder.Body.String(), issuer.result.ClientBindingCookieValue()) {
		t.Fatal("client binding leaked in JSON response")
	}
	if !strings.Contains(recorder.Body.String(), issuer.result.PreauthToken) ||
		!strings.Contains(
			recorder.Body.String(),
			issuer.result.ExpiresAt.Format(time.RFC3339),
		) {
		t.Fatalf("unexpected response body %s", recorder.Body.String())
	}
	cookie := findAdminLoginResponseCookie(
		t,
		recorder.Result().Cookies(),
		AdminMFABindingCookieName,
	)
	if cookie.Value != issuer.result.ClientBindingCookieValue() ||
		!cookie.Secure ||
		!cookie.HttpOnly ||
		cookie.SameSite != http.SameSiteStrictMode ||
		cookie.Path != "/" ||
		cookie.Domain != "" {
		t.Fatalf("binding cookie = %#v", cookie)
	}
}

func TestAdminPasswordLoginHTTPHandlerDoesNotChallengeMissingMFA(
	t *testing.T,
) {
	handler, authenticator, issuer := validAdminPasswordLoginFixture(t)
	authenticator.result.Stage = AdminPasswordStageMFAEnrollmentRequired
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(
		recorder,
		newAdminPasswordLoginRequest(
			t,
			`{"identifier":"admin@example.com","password":"valid"}`,
		),
	)

	if recorder.Code != http.StatusUnauthorized ||
		recorder.Body.String() != adminLoginRejectedBody ||
		issuer.callCount != 0 ||
		len(recorder.Result().Cookies()) != 0 {
		t.Fatalf(
			"status=%d body=%q issuer_calls=%d cookies=%v",
			recorder.Code,
			recorder.Body.String(),
			issuer.callCount,
			recorder.Result().Cookies(),
		)
	}
}

func TestAdminPasswordLoginHTTPHandlerOrdinaryFailuresAreUniform(t *testing.T) {
	for _, authenticationErr := range []error{
		ErrAdminAuthenticationFailed,
		ErrAdminMFAChallengeRejected,
	} {
		t.Run(authenticationErr.Error(), func(t *testing.T) {
			handler, authenticator, issuer := validAdminPasswordLoginFixture(t)
			if errors.Is(authenticationErr, ErrAdminMFAChallengeRejected) {
				issuer.err = authenticationErr
			} else {
				authenticator.err = authenticationErr
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newAdminPasswordLoginRequest(
					t,
					`{"identifier":"nobody@example.com","password":"wrong"}`,
				),
			)
			if recorder.Code != http.StatusUnauthorized ||
				recorder.Body.String() != adminLoginRejectedBody {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestAdminPasswordLoginHTTPHandlerRateLimitAndDependencyFailures(
	t *testing.T,
) {
	t.Run("rate limited", func(t *testing.T) {
		handler, authenticator, _ := validAdminPasswordLoginFixture(t)
		authenticator.err = ErrAdminAuthenticationRateLimited
		authenticator.decision = RateLimitDecision{
			Allowed:    false,
			RetryAfter: 1501 * time.Millisecond,
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(
			recorder,
			newAdminPasswordLoginRequest(
				t,
				`{"identifier":"admin@example.com","password":"wrong"}`,
			),
		)
		if recorder.Code != http.StatusTooManyRequests ||
			recorder.Header().Get("Retry-After") != "2" ||
			recorder.Body.String() != adminLoginRateLimitedBody {
			t.Fatalf(
				"status=%d retry=%q body=%q",
				recorder.Code,
				recorder.Header().Get("Retry-After"),
				recorder.Body.String(),
			)
		}
	})

	t.Run("dependency", func(t *testing.T) {
		handler, authenticator, _ := validAdminPasswordLoginFixture(t)
		authenticator.err = ErrAdminAuthenticationUnavailable
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(
			recorder,
			newAdminPasswordLoginRequest(
				t,
				`{"identifier":"admin@example.com","password":"secret"}`,
			),
		)
		if recorder.Code != http.StatusServiceUnavailable ||
			recorder.Body.String() != adminLoginUnavailableBody {
			t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
		}
	})
}

func TestAdminPasswordLoginHTTPHandlerRejectsBrowserBoundaryAnomalies(
	t *testing.T,
) {
	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "wrong method", mutate: func(r *http.Request) {
			r.Method = http.MethodGet
		}},
		{name: "wrong origin", mutate: func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.example")
		}},
		{name: "duplicate origin", mutate: func(r *http.Request) {
			r.Header.Add("Origin", "https://admin-pay.example.com")
		}},
		{name: "duplicate CSRF header", mutate: func(r *http.Request) {
			r.Header.Add(AdminCSRFHeaderName, r.Header.Get(AdminCSRFHeaderName))
		}},
		{name: "duplicate CSRF cookie", mutate: func(r *http.Request) {
			r.AddCookie(&http.Cookie{
				Name:  AdminCSRFCookieName,
				Value: deterministicAdminLoginCSRF(t, 0x41),
			})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, authenticator, _ := validAdminPasswordLoginFixture(t)
			request := newAdminPasswordLoginRequest(
				t,
				`{"identifier":"admin@example.com","password":"secret"}`,
			)
			test.mutate(request)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusUnauthorized ||
				recorder.Body.String() != adminLoginRejectedBody ||
				authenticator.callCount != 0 {
				t.Fatalf(
					"status=%d body=%q auth_calls=%d",
					recorder.Code,
					recorder.Body.String(),
					authenticator.callCount,
				)
			}
		})
	}
}

func TestAdminPasswordLoginHTTPHandlerRejectsNonCanonicalJSON(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		contentType string
		mutate      func(*http.Request)
	}{
		{name: "array", body: `["admin","secret"]`},
		{name: "unknown", body: `{"identifier":"a","password":"b","role":"admin"}`},
		{name: "duplicate", body: `{"identifier":"a","password":"b","password":"c"}`},
		{name: "missing", body: `{"identifier":"a"}`},
		{name: "wrong type", body: `{"identifier":"a","password":1}`},
		{name: "trailing", body: `{"identifier":"a","password":"b"} {}`},
		{name: "empty", body: ``},
		{name: "media type parameter", body: `{}`, contentType: "application/json; charset=utf-8"},
		{name: "duplicate content type", body: `{}`, mutate: func(r *http.Request) {
			r.Header.Add("Content-Type", "application/json")
		}},
		{name: "over limit", body: strings.Repeat("a", maxAdminLoginHTTPBodyBytes+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, authenticator, _ := validAdminPasswordLoginFixture(t)
			request := newAdminPasswordLoginRequest(t, test.body)
			if test.contentType != "" {
				request.Header.Set("Content-Type", test.contentType)
			}
			if test.mutate != nil {
				test.mutate(request)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusBadRequest ||
				recorder.Body.String() != adminLoginInvalidBody ||
				authenticator.callCount != 0 {
				t.Fatalf(
					"status=%d body=%q auth_calls=%d",
					recorder.Code,
					recorder.Body.String(),
					authenticator.callCount,
				)
			}
		})
	}
}

func TestAdminMFALoginHTTPHandlerCreatesSessionAndCookies(t *testing.T) {
	completer := &adminMFALoginCompleterStub{
		useInputIDs: true,
		decision:    RateLimitDecision{Allowed: true},
	}
	handler, refreshToken, refreshHash, rotatedCSRF :=
		validAdminMFALoginFixture(t, completer)
	preauth := deterministicAdminLoginPreauth(t, 0x47)
	request := newAdminMFALoginRequest(
		t,
		`{"preauth_token":"`+preauth+`","code":"123456"}`,
	)
	recorder := httptest.NewRecorder()

	startedAt := time.Now()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	assertAdminLoginNoStoreHeaders(t, recorder)
	if completer.callCount != 1 ||
		completer.input.PreauthToken != preauth ||
		completer.input.ClientBindingToken !=
			deterministicAdminLoginBinding(t, 0x42) ||
		completer.input.Code != "123456" ||
		completer.input.RequestIP != netip.MustParseAddr("192.0.2.140") {
		t.Fatalf("completion input = %+v", completer.input)
	}
	if !completer.hasDeadline ||
		completer.deadline.Sub(startedAt) < 9*time.Second ||
		completer.deadline.Sub(startedAt) >
			DefaultAdminMFALoginOperationTimeout+time.Second {
		t.Fatalf(
			"completion deadline=%v started=%v",
			completer.deadline,
			startedAt,
		)
	}
	session := completer.input.Session
	if session.SessionID != adminLoginHTTPSessionID ||
		session.FamilyID != adminLoginHTTPFamilyID ||
		session.RefreshTokenID != adminLoginHTTPRefreshTokenID ||
		session.RefreshTokenHash != refreshHash ||
		len(session.DeviceFingerprintHash) != 0 ||
		session.UserAgentHash !=
			sha256.Sum256([]byte("W2C Admin Login Test/1.0")) ||
		!session.SessionExpiresAt.Equal(adminLoginHTTPNow.Add(24*time.Hour)) ||
		!session.RefreshExpiresAt.Equal(adminLoginHTTPNow.Add(8*time.Hour)) {
		t.Fatalf("session material = %+v", session)
	}
	if strings.Contains(recorder.Body.String(), refreshToken) ||
		strings.Contains(recorder.Body.String(), preauth) ||
		!strings.Contains(recorder.Body.String(), `"token_type":"Bearer"`) ||
		!strings.Contains(recorder.Body.String(), rotatedCSRF) {
		t.Fatalf("unsafe or invalid response body %q", recorder.Body.String())
	}
	var response adminMFALoginSuccess
	if err := jsonUnmarshalAdminLoginTest(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.CSRFToken != rotatedCSRF {
		t.Fatalf("rotated CSRF response = %q", response.CSRFToken)
	}
	claims, err := handler.accessTokens.Verify(response.AccessToken)
	if err != nil ||
		claims.Subject != adminLoginHTTPUserID ||
		claims.SessionID != adminLoginHTTPSessionID ||
		claims.TokenID != adminLoginHTTPAccessTokenID {
		t.Fatalf("access claims=%+v err=%v", claims, err)
	}

	cookies := recorder.Result().Cookies()
	refreshCookie := findAdminLoginResponseCookie(
		t,
		cookies,
		AdminRefreshCookieName,
	)
	if refreshCookie.Value != refreshToken ||
		!refreshCookie.HttpOnly ||
		!refreshCookie.Secure ||
		refreshCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("refresh cookie = %#v", refreshCookie)
	}
	csrfCookie := findAdminLoginResponseCookie(
		t,
		cookies,
		AdminCSRFCookieName,
	)
	if csrfCookie.Value != rotatedCSRF ||
		csrfCookie.HttpOnly ||
		!csrfCookie.Secure ||
		csrfCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("CSRF cookie = %#v", csrfCookie)
	}
	bindingCookie := findAdminLoginResponseCookie(
		t,
		cookies,
		AdminMFABindingCookieName,
	)
	if bindingCookie.Value != "" ||
		bindingCookie.MaxAge != -1 ||
		!bindingCookie.HttpOnly {
		t.Fatalf("cleared binding cookie = %#v", bindingCookie)
	}
}

func TestAdminMFALoginHTTPHandlerFailureCookiePolicy(t *testing.T) {
	tests := []struct {
		name             string
		err              error
		decision         RateLimitDecision
		status           int
		body             string
		wantClearBinding bool
		wantRetryAfter   string
	}{
		{
			name: "durably recorded wrong code retains binding",
			err: errors.Join(
				ErrAdminMFAChallengeRejected,
				ErrAdminMFAChallengeRetryable,
			),
			decision: RateLimitDecision{Allowed: true},
			status:   http.StatusUnauthorized,
			body:     adminLoginRejectedBody,
		},
		{
			name:             "challenge rejected terminalized",
			err:              ErrAdminMFAChallengeRejected,
			decision:         RateLimitDecision{Allowed: true},
			status:           http.StatusUnauthorized,
			body:             adminLoginRejectedBody,
			wantClearBinding: true,
		},
		{
			name: "rate limited retains binding",
			err:  ErrAdminMFAChallengeRateLimited,
			decision: RateLimitDecision{
				Allowed:    false,
				RetryAfter: 2200 * time.Millisecond,
			},
			status:         http.StatusTooManyRequests,
			body:           adminLoginRateLimitedBody,
			wantRetryAfter: "3",
		},
		{
			name:             "dependency uncertainty clears binding",
			err:              ErrAdminMFALoginUnavailable,
			status:           http.StatusServiceUnavailable,
			body:             adminLoginUnavailableBody,
			wantClearBinding: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			completer := &adminMFALoginCompleterStub{
				err:      test.err,
				decision: test.decision,
			}
			handler, _, _, _ := validAdminMFALoginFixture(t, completer)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newAdminMFALoginRequest(
					t,
					`{"preauth_token":"token","code":"000000"}`,
				),
			)
			if recorder.Code != test.status ||
				recorder.Body.String() != test.body ||
				recorder.Header().Get("Retry-After") != test.wantRetryAfter {
				t.Fatalf(
					"status=%d body=%q retry=%q",
					recorder.Code,
					recorder.Body.String(),
					recorder.Header().Get("Retry-After"),
				)
			}
			_, found := lookupAdminLoginResponseCookie(
				recorder.Result().Cookies(),
				AdminMFABindingCookieName,
			)
			if found != test.wantClearBinding {
				t.Fatalf(
					"binding clear cookie found=%v, want %v",
					found,
					test.wantClearBinding,
				)
			}
			if _, found := lookupAdminLoginResponseCookie(
				recorder.Result().Cookies(),
				AdminRefreshCookieName,
			); found {
				t.Fatal("failure response exposed refresh cookie")
			}
		})
	}
}

func TestAdminMFALoginHTTPHandlerBoundsWholeOperation(t *testing.T) {
	completer := &adminMFALoginCompleterStub{
		blockUntilContextDone: true,
	}
	handler, _, _, _ := validAdminMFALoginFixture(t, completer)
	handler.operationTimeout = minAdminMFALoginOperationTimeout
	request := newAdminMFALoginRequest(
		t,
		`{"preauth_token":"`+
			deterministicAdminLoginPreauth(t, 0x71)+
			`","code":"123456"}`,
	)
	recorder := httptest.NewRecorder()

	startedAt := time.Now()
	handler.ServeHTTP(recorder, request)
	elapsed := time.Since(startedAt)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf(
			"status=%d body=%q",
			recorder.Code,
			recorder.Body.String(),
		)
	}
	if elapsed < minAdminMFALoginOperationTimeout ||
		elapsed > minAdminMFALoginOperationTimeout+time.Second {
		t.Fatalf("operation elapsed=%s", elapsed)
	}
	if !completer.hasDeadline {
		t.Fatal("coordinator context had no deadline")
	}
	clearBinding := findAdminLoginResponseCookie(
		t,
		recorder.Result().Cookies(),
		AdminMFABindingCookieName,
	)
	if clearBinding.Value != "" || clearBinding.MaxAge != -1 {
		t.Fatalf("uncertain operation did not clear binding: %#v", clearBinding)
	}
}

func TestAdminMFALoginHTTPHandlerRejectsBoundaryAndJSONBeforeCoordinator(
	t *testing.T,
) {
	tests := []struct {
		name       string
		body       string
		mutate     func(*http.Request)
		wantStatus int
	}{
		{
			name: "duplicate binding cookie",
			body: `{"preauth_token":"token","code":"000000"}`,
			mutate: func(r *http.Request) {
				r.AddCookie(&http.Cookie{
					Name:  AdminMFABindingCookieName,
					Value: deterministicAdminLoginBinding(t, 0x42),
				})
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "wrong origin",
			body: `{"preauth_token":"token","code":"000000"}`,
			mutate: func(r *http.Request) {
				r.Header.Set("Origin", "https://evil.example")
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "unknown JSON field",
			body:       `{"preauth_token":"token","code":"000000","user_id":"x"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "duplicate JSON field",
			body:       `{"preauth_token":"token","code":"1","code":"2"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "trailing JSON",
			body:       `{"preauth_token":"token","code":"1"}[]`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "over limit",
			body:       strings.Repeat("x", maxAdminLoginHTTPBodyBytes+1),
			wantStatus: http.StatusBadRequest,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			completer := &adminMFALoginCompleterStub{}
			handler, _, _, _ := validAdminMFALoginFixture(t, completer)
			request := newAdminMFALoginRequest(t, test.body)
			if test.mutate != nil {
				test.mutate(request)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != test.wantStatus || completer.callCount != 0 {
				t.Fatalf(
					"status=%d coordinator_calls=%d body=%q",
					recorder.Code,
					completer.callCount,
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestAdminMFALoginHTTPHandlerNeverReportsUncertainSuccess(t *testing.T) {
	completer := &adminMFALoginCompleterStub{
		err: ErrAdminMFALoginUnavailable,
	}
	handler, _, _, _ := validAdminMFALoginFixture(t, completer)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(
		recorder,
		newAdminMFALoginRequest(
			t,
			`{"preauth_token":"may-have-committed","code":"123456"}`,
		),
	)

	if recorder.Code != http.StatusServiceUnavailable ||
		strings.Contains(recorder.Body.String(), "access_token") {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if _, found := lookupAdminLoginResponseCookie(
		recorder.Result().Cookies(),
		AdminRefreshCookieName,
	); found {
		t.Fatal("uncertain outcome exposed a refresh carrier")
	}
	binding := findAdminLoginResponseCookie(
		t,
		recorder.Result().Cookies(),
		AdminMFABindingCookieName,
	)
	if binding.MaxAge != -1 {
		t.Fatalf("binding cookie was not terminalized: %#v", binding)
	}
}

func TestAdminCSRFBootstrapHTTPHandlerIssuesReadableToken(t *testing.T) {
	token := deterministicAdminLoginCSRF(t, 0x48)
	handler, err := newAdminCSRFBootstrapHTTPHandler(
		newAdminLoginHTTPBrowser(t),
		func() (string, error) { return token, nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/auth/csrf",
		nil,
	)
	request.Header.Set("Origin", "https://admin-pay.example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK ||
		!strings.Contains(recorder.Body.String(), token) {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	assertAdminLoginNoStoreHeaders(t, recorder)
	cookie := findAdminLoginResponseCookie(
		t,
		recorder.Result().Cookies(),
		AdminCSRFCookieName,
	)
	if cookie.Value != token ||
		cookie.HttpOnly ||
		!cookie.Secure ||
		cookie.SameSite != http.SameSiteStrictMode ||
		cookie.Path != "/" ||
		cookie.Domain != "" {
		t.Fatalf("CSRF cookie = %#v", cookie)
	}

	withoutOrigin := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/auth/csrf",
		nil,
	)
	withoutOrigin.Header.Set("Sec-Fetch-Site", "same-origin")
	withoutOriginRecorder := httptest.NewRecorder()
	handler.ServeHTTP(withoutOriginRecorder, withoutOrigin)
	if withoutOriginRecorder.Code != http.StatusOK {
		t.Fatalf(
			"same-origin Fetch Metadata without Origin status=%d body=%q",
			withoutOriginRecorder.Code,
			withoutOriginRecorder.Body.String(),
		)
	}
}

func TestAdminMFALoginHTTPOptionsEnforceSessionBoundary(t *testing.T) {
	browser := newAdminLoginHTTPBrowser(t)
	completer := &adminMFALoginCompleterStub{}
	tests := []struct {
		name             string
		sessionTTL       time.Duration
		operationTimeout time.Duration
		wantSuccess      bool
	}{
		{name: "equal refresh", sessionTTL: 8 * time.Hour, wantSuccess: true},
		{name: "longer than refresh", sessionTTL: 24 * time.Hour, wantSuccess: true},
		{name: "shorter than refresh", sessionTTL: 8*time.Hour - time.Second},
		{name: "fractional second", sessionTTL: 8*time.Hour + time.Nanosecond},
		{name: "over maximum", sessionTTL: MaxBrowserSessionTTL + time.Second},
		{
			name:             "operation below minimum",
			sessionTTL:       8 * time.Hour,
			operationTimeout: minAdminMFALoginOperationTimeout - time.Millisecond,
		},
		{
			name:             "operation over maximum",
			sessionTTL:       8 * time.Hour,
			operationTimeout: maxAdminMFALoginOperationTimeout + time.Millisecond,
		},
		{
			name:             "operation fractional millisecond",
			sessionTTL:       8 * time.Hour,
			operationTimeout: time.Second + time.Nanosecond,
		},
		{name: "zero"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, err := newAdminMFALoginHTTPHandler(
				browser,
				completer,
				newAdminLoginHTTPAccessTokens(t),
				adminLoginHTTPIPResolver(),
				GenerateRefreshToken,
				GenerateCSRFToken,
				func() (string, error) {
					return adminLoginHTTPSessionID, nil
				},
				AdminMFALoginHTTPOptions{
					SessionTTL:       test.sessionTTL,
					OperationTimeout: test.operationTimeout,
				},
			)
			if test.wantSuccess {
				if err != nil || handler == nil {
					t.Fatalf("handler=%v err=%v", handler, err)
				}
				return
			}
			if handler != nil ||
				!errors.Is(err, ErrInvalidAdminMFALoginHTTPConfig) {
				t.Fatalf("handler=%v err=%v", handler, err)
			}
		})
	}
}

func TestAdminCSRFBootstrapHTTPHandlerRejectsBoundaryAndEntropyFailures(
	t *testing.T,
) {
	tests := []struct {
		name       string
		method     string
		origin     []string
		fetchSite  []string
		body       string
		entropyErr error
		wantStatus int
	}{
		{
			name:       "post",
			method:     http.MethodPost,
			origin:     []string{"https://admin-pay.example.com"},
			fetchSite:  []string{"same-origin"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "wrong origin",
			method:     http.MethodGet,
			origin:     []string{"https://evil.example"},
			fetchSite:  []string{"same-origin"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:   "duplicate origin",
			method: http.MethodGet,
			origin: []string{
				"https://admin-pay.example.com",
				"https://admin-pay.example.com",
			},
			fetchSite:  []string{"same-origin"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "missing fetch metadata",
			method:     http.MethodGet,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "cross site fetch metadata",
			method:     http.MethodGet,
			fetchSite:  []string{"cross-site"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "duplicate fetch metadata",
			method:     http.MethodGet,
			fetchSite:  []string{"same-origin", "same-origin"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "illegal fetch metadata",
			method:     http.MethodGet,
			fetchSite:  []string{"Same-Origin"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "body",
			method:     http.MethodGet,
			origin:     []string{"https://admin-pay.example.com"},
			fetchSite:  []string{"same-origin"},
			body:       "x",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "entropy",
			method:     http.MethodGet,
			origin:     []string{"https://admin-pay.example.com"},
			fetchSite:  []string{"same-origin"},
			entropyErr: errors.New("entropy unavailable"),
			wantStatus: http.StatusServiceUnavailable,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, err := newAdminCSRFBootstrapHTTPHandler(
				newAdminLoginHTTPBrowser(t),
				func() (string, error) {
					if test.entropyErr != nil {
						return "", test.entropyErr
					}
					return deterministicAdminLoginCSRF(t, 0x49), nil
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(
				test.method,
				"/api/admin/v1/auth/csrf",
				strings.NewReader(test.body),
			)
			for _, origin := range test.origin {
				request.Header.Add("Origin", origin)
			}
			for _, fetchSite := range test.fetchSite {
				request.Header.Add("Sec-Fetch-Site", fetchSite)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != test.wantStatus ||
				len(recorder.Result().Cookies()) != 0 {
				t.Fatalf(
					"status=%d body=%q cookies=%v",
					recorder.Code,
					recorder.Body.String(),
					recorder.Result().Cookies(),
				)
			}
		})
	}
}

func TestAdminLoginHTTPConstructorsFailClosed(t *testing.T) {
	browser := newAdminLoginHTTPBrowser(t)
	authenticator := &adminPasswordAuthenticationStub{}
	issuer := &adminMFAChallengeIssuerStub{}
	completer := &adminMFALoginCompleterStub{}
	clientIPs := adminLoginHTTPIPResolver()

	if handler, err := newAdminPasswordLoginHTTPHandler(
		nil,
		authenticator,
		issuer,
		clientIPs,
	); handler != nil || !errors.Is(err, ErrInvalidAdminPasswordLoginHTTPConfig) {
		t.Fatalf("password constructor handler=%v err=%v", handler, err)
	}
	if handler, err := newAdminMFALoginHTTPHandler(
		browser,
		completer,
		nil,
		clientIPs,
		GenerateRefreshToken,
		GenerateCSRFToken,
		func() (string, error) { return adminLoginHTTPSessionID, nil },
		AdminMFALoginHTTPOptions{SessionTTL: 8 * time.Hour},
	); handler != nil || !errors.Is(err, ErrInvalidAdminMFALoginHTTPConfig) {
		t.Fatalf("MFA constructor handler=%v err=%v", handler, err)
	}
	if handler, err := newAdminCSRFBootstrapHTTPHandler(
		browser,
		nil,
	); handler != nil || !errors.Is(err, ErrInvalidAdminCSRFBootstrapHTTPConfig) {
		t.Fatalf("CSRF constructor handler=%v err=%v", handler, err)
	}
}

func assertAdminLoginNoStoreHeaders(
	t *testing.T,
	recorder *httptest.ResponseRecorder,
) {
	t.Helper()
	header := recorder.Header()
	if header.Get("Cache-Control") != "no-store" ||
		header.Get("Pragma") != "no-cache" ||
		header.Get("X-Content-Type-Options") != "nosniff" ||
		header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("unsafe response headers: %v", header)
	}
}

func allZeroBytes(value []byte) bool {
	for _, current := range value {
		if current != 0 {
			return false
		}
	}
	return true
}

func lookupAdminLoginResponseCookie(
	cookies []*http.Cookie,
	name string,
) (*http.Cookie, bool) {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie, true
		}
	}
	return nil, false
}

func findAdminLoginResponseCookie(
	t *testing.T,
	cookies []*http.Cookie,
	name string,
) *http.Cookie {
	t.Helper()
	cookie, found := lookupAdminLoginResponseCookie(cookies, name)
	if !found {
		t.Fatalf("cookie %q not found in %v", name, cookies)
	}
	return cookie
}

func jsonUnmarshalAdminLoginTest(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}
