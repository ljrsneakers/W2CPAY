package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type adminMePrincipalProviderStub struct {
	principal AdminRequestPrincipal
	err       error
	request   *http.Request
	calls     int
}

func (provider *adminMePrincipalProviderStub) ResolveAdminRequestPrincipal(
	request *http.Request,
) (AdminRequestPrincipal, error) {
	provider.calls++
	provider.request = request
	return provider.principal, provider.err
}

func newAdminMeTestAuthorization(t *testing.T) *Authorization {
	t.Helper()
	authorization, err := NewAuthorization(
		[]string{"setting.write", "merchant.read", "invoice.read"},
		[]PermissionGrant{
			{
				Permission: "setting.write",
				Scope:      PermissionGrantScopePlatform,
			},
			{
				Permission: "merchant.read",
				Scope:      PermissionGrantScopeMerchant,
				MerchantID: authorizationMerchantB,
			},
			{
				Permission: "invoice.read",
				Scope:      PermissionGrantScopePlatform,
			},
		},
	)
	if err != nil {
		t.Fatalf("new authorization: %v", err)
	}
	return authorization
}

func validAdminMeTestPrincipal(t *testing.T) AdminRequestPrincipal {
	t.Helper()
	return AdminRequestPrincipal{
		UserID:    testAdminUserID,
		SessionID: testAdminSessionID,
		Username:  "admin",
		Email:     "admin@example.com",
		Roles: []AdminRoleAssignment{
			{
				Code:  "SUPER_ADMIN",
				Scope: PermissionGrantScopePlatform,
			},
			{
				Code:       "MERCHANT_ADMIN",
				Scope:      PermissionGrantScopeMerchant,
				MerchantID: authorizationMerchantB,
			},
			{
				Code:       "MERCHANT_ADMIN",
				Scope:      PermissionGrantScopeMerchant,
				MerchantID: authorizationMerchantA,
			},
		},
		Authorization: newAdminMeTestAuthorization(t),
	}
}

func TestAdminMeHTTPHandlerReturnsOnlyStableSafePrincipalData(t *testing.T) {
	provider := &adminMePrincipalProviderStub{
		principal: validAdminMeTestPrincipal(t),
	}
	handler, err := NewAdminMeHTTPHandler(provider)
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/me?role=ATTACKER",
		nil,
	)
	request.Header.Set("Authorization", "Bearer attacker-controlled")
	request.Header.Set("X-Admin-User-ID", testAdminSessionID)
	request.Header.Set("X-Admin-Role", "ATTACKER")
	request.Header.Set("X-Admin-Permission", "setting.write")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if provider.calls != 1 || provider.request != request {
		t.Fatalf("provider calls=%d request=%p; want one call with %p", provider.calls, provider.request, request)
	}
	want := `{"user":{"id":"019fa811-1234-7123-8123-1234567890ab","username":"admin","email":"admin@example.com"},"session":{"id":"019fa812-1234-7123-8123-1234567890ab"},"roles":[{"code":"MERCHANT_ADMIN","scope":"MERCHANT","merchant_id":"019fa811-1234-7123-8123-1234567890ab"},{"code":"MERCHANT_ADMIN","scope":"MERCHANT","merchant_id":"019fa812-1234-7123-8123-1234567890ab"},{"code":"SUPER_ADMIN","scope":"PLATFORM","merchant_id":null}],"permissions":[{"code":"invoice.read","scope":"PLATFORM","merchant_id":null},{"code":"merchant.read","scope":"MERCHANT","merchant_id":"019fa812-1234-7123-8123-1234567890ab"},{"code":"setting.write","scope":"PLATFORM","merchant_id":null}]}` + "\n"
	if recorder.Body.String() != want {
		t.Fatalf("body = %s\nwant = %s", recorder.Body.String(), want)
	}
	assertAdminMeSecurityHeaders(t, recorder)
	for _, forbidden := range []string{
		"attacker-controlled",
		"ATTACKER",
		"family_id",
		"token_id",
		"access_token",
		"refresh",
		"password",
		"mfa",
		"secret",
	} {
		if strings.Contains(strings.ToLower(recorder.Body.String()), strings.ToLower(forbidden)) {
			t.Fatalf("response disclosed forbidden value or field %q", forbidden)
		}
	}
}

func TestAdminMeHTTPHandlerUsesEmptyArraysForDenyAllPrincipal(t *testing.T) {
	authorization, err := NewAuthorization([]string{"invoice.read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	principal := validAdminMeTestPrincipal(t)
	principal.Roles = nil
	principal.Authorization = authorization
	provider := &adminMePrincipalProviderStub{principal: principal}
	handler, err := NewAdminMeHTTPHandler(provider)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(
		recorder,
		httptest.NewRequest(http.MethodGet, "/api/admin/v1/me", nil),
	)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"roles":[]`) ||
		!strings.Contains(recorder.Body.String(), `"permissions":[]`) {
		t.Fatalf("empty authority arrays were not encoded as arrays: %s", recorder.Body.String())
	}
}

func TestAdminMeHTTPHandlerEnforcesMethodAndEmptyBodyBeforeProvider(
	t *testing.T,
) {
	tests := []struct {
		name       string
		method     string
		body       io.Reader
		wantStatus int
		wantAllow  string
	}{
		{
			name:       "post",
			method:     http.MethodPost,
			wantStatus: http.StatusMethodNotAllowed,
			wantAllow:  http.MethodGet,
		},
		{
			name:       "head",
			method:     http.MethodHead,
			wantStatus: http.StatusMethodNotAllowed,
			wantAllow:  http.MethodGet,
		},
		{
			name:       "get with body",
			method:     http.MethodGet,
			body:       strings.NewReader("{}"),
			wantStatus: http.StatusBadRequest,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider := &adminMePrincipalProviderStub{
				principal: validAdminMeTestPrincipal(t),
			}
			handler, err := NewAdminMeHTTPHandler(provider)
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(
				test.method,
				"/api/admin/v1/me",
				test.body,
			)

			handler.ServeHTTP(recorder, request)

			if recorder.Code != test.wantStatus {
				t.Fatalf(
					"status=%d body=%s; want %d",
					recorder.Code,
					recorder.Body.String(),
					test.wantStatus,
				)
			}
			if provider.calls != 0 {
				t.Fatal("provider called before request transport validation")
			}
			if recorder.Header().Get("Allow") != test.wantAllow {
				t.Fatalf(
					"Allow=%q; want %q",
					recorder.Header().Get("Allow"),
					test.wantAllow,
				)
			}
			assertAdminMeSecurityHeaders(t, recorder)
		})
	}
}

func TestAdminMeHTTPHandlerFailsClosedForMissingOrInvalidTrustedPrincipal(
	t *testing.T,
) {
	duplicateRolePrincipal := validAdminMeTestPrincipal(t)
	duplicateRolePrincipal.Roles = append(
		duplicateRolePrincipal.Roles,
		duplicateRolePrincipal.Roles[0],
	)
	invalidUserPrincipal := validAdminMeTestPrincipal(t)
	invalidUserPrincipal.UserID = "not-a-uuid"
	invalidIdentityPrincipal := validAdminMeTestPrincipal(t)
	invalidIdentityPrincipal.Username = " admin "
	nilAuthorizationPrincipal := validAdminMeTestPrincipal(t)
	nilAuthorizationPrincipal.Authorization = nil

	tests := []struct {
		name      string
		principal AdminRequestPrincipal
		err       error
	}{
		{
			name:      "provider unavailable",
			principal: validAdminMeTestPrincipal(t),
			err:       ErrAdminRequestPrincipalUnavailable,
		},
		{
			name:      "invalid user id",
			principal: invalidUserPrincipal,
		},
		{
			name:      "invalid identity",
			principal: invalidIdentityPrincipal,
		},
		{
			name:      "nil authorization",
			principal: nilAuthorizationPrincipal,
		},
		{
			name:      "duplicate role",
			principal: duplicateRolePrincipal,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider := &adminMePrincipalProviderStub{
				principal: test.principal,
				err:       test.err,
			}
			handler, err := NewAdminMeHTTPHandler(provider)
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				httptest.NewRequest(http.MethodGet, "/api/admin/v1/me", nil),
			)
			if recorder.Code != http.StatusServiceUnavailable ||
				recorder.Body.String() != adminMeUnavailableBody {
				t.Fatalf(
					"status=%d body=%q; want generic unavailable",
					recorder.Code,
					recorder.Body.String(),
				)
			}
			assertAdminMeSecurityHeaders(t, recorder)
		})
	}
}

func TestAdminMeHTTPHandlerRejectsCancelledContextBeforeProvider(t *testing.T) {
	provider := &adminMePrincipalProviderStub{
		principal: validAdminMeTestPrincipal(t),
	}
	handler, err := NewAdminMeHTTPHandler(provider)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/me", nil).
		WithContext(ctx)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if provider.calls != 0 {
		t.Fatal("provider called after request context cancellation")
	}
}

func TestNewAdminMeHTTPHandlerRejectsNilDependencies(t *testing.T) {
	if _, err := NewAdminMeHTTPHandler(nil); !errors.Is(
		err,
		ErrInvalidAdminMeHTTPConfig,
	) {
		t.Fatalf("nil provider error=%v", err)
	}
	var typedNil *adminMePrincipalProviderStub
	if _, err := NewAdminMeHTTPHandler(typedNil); !errors.Is(
		err,
		ErrInvalidAdminMeHTTPConfig,
	) {
		t.Fatalf("typed-nil provider error=%v", err)
	}

	var nilHandler *AdminMeHTTPHandler
	recorder := httptest.NewRecorder()
	nilHandler.ServeHTTP(
		recorder,
		httptest.NewRequest(http.MethodGet, "/api/admin/v1/me", nil),
	)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil handler status=%d", recorder.Code)
	}
	assertAdminMeSecurityHeaders(t, recorder)
}

func assertAdminMeSecurityHeaders(
	t *testing.T,
	recorder *httptest.ResponseRecorder,
) {
	t.Helper()
	if recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("Pragma") != "no-cache" ||
		recorder.Header().Get("X-Content-Type-Options") != "nosniff" ||
		recorder.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("unexpected response headers: %#v", recorder.Header())
	}
}
