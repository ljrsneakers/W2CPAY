package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	adminAccessTestUserID    = "019fa814-1234-7123-8123-1234567890ab"
	adminAccessTestSessionID = "019fa815-1234-7123-8123-1234567890ab"
	adminAccessTestFamilyID  = "019fa816-1234-7123-8123-1234567890ab"
	adminAccessMerchantA     = "019fa817-1234-7123-8123-1234567890ab"
	adminAccessMerchantB     = "019fa818-1234-7123-8123-1234567890ab"
)

type adminAccessAuthenticatorStub struct {
	principal auth.AdminPrincipal
	err       error
	calls     int
	call      func(*http.Request) (auth.AdminPrincipal, error)
}

func (stub *adminAccessAuthenticatorStub) AuthenticateRequest(
	request *http.Request,
) (auth.AdminPrincipal, error) {
	stub.calls++
	if stub.call != nil {
		return stub.call(request)
	}
	return stub.principal, stub.err
}

type adminAuthorizationResolverStub struct {
	principal auth.AdminAuthorizationPrincipal
	err       error
	userID    string
	calls     int
	call      func(context.Context, string) (auth.AdminAuthorizationPrincipal, error)
}

func (stub *adminAuthorizationResolverStub) Resolve(
	ctx context.Context,
	userID string,
) (auth.AdminAuthorizationPrincipal, error) {
	stub.calls++
	stub.userID = userID
	if stub.call != nil {
		return stub.call(ctx, userID)
	}
	return stub.principal, stub.err
}

type adminMerchantScopeResolverStub struct {
	merchantID string
	err        error
	calls      int
	call       func(context.Context, *http.Request) (string, error)
}

func (stub *adminMerchantScopeResolverStub) ResolveAdminMerchantScope(
	ctx context.Context,
	request *http.Request,
) (string, error) {
	stub.calls++
	if stub.call != nil {
		return stub.call(ctx, request)
	}
	return stub.merchantID, stub.err
}

type adminURLMerchantScopeResolver struct{}

func (adminURLMerchantScopeResolver) ResolveAdminMerchantScope(
	_ context.Context,
	request *http.Request,
) (string, error) {
	if request == nil {
		return "", ErrAdminMerchantScopeDenied
	}
	const prefix = "/merchant/"
	if !strings.HasPrefix(request.URL.Path, prefix) {
		return "", ErrAdminMerchantScopeDenied
	}
	remainder := strings.TrimPrefix(request.URL.Path, prefix)
	merchantID, _, found := strings.Cut(remainder, "/")
	if !found || merchantID == "" {
		return "", ErrAdminMerchantScopeDenied
	}
	return merchantID, nil
}

type adminAccessSessionValidatorStub struct {
	session auth.ActiveAdminSession
	calls   int
}

func (stub *adminAccessSessionValidatorStub) ValidateActive(
	context.Context,
	string,
	string,
) (auth.ActiveAdminSession, error) {
	stub.calls++
	return stub.session, nil
}

func TestAdminAccessMiddlewareDelegatesStrictSingleBearerValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)

	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	tokenManager, err := auth.NewAccessTokenManager(
		[]byte("01234567890123456789012345678901"),
		auth.AccessTokenOptions{
			Issuer:   "https://api-pay.example.com",
			Audience: "w2cpay-admin",
			TTL:      10 * time.Minute,
			Clock: auth.AccessTokenClockFunc(func() time.Time {
				return now
			}),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tokenManager.Wipe)
	token, _, err := tokenManager.Issue(auth.AccessTokenIdentity{
		Subject:   adminAccessTestUserID,
		SessionID: adminAccessTestSessionID,
		TokenID:   "019fa819-1234-7123-8123-1234567890ab",
	})
	if err != nil {
		t.Fatal(err)
	}
	sessionValidator := &adminAccessSessionValidatorStub{
		session: validAdminAccessTestPrincipal().Session,
	}
	authenticator, err := auth.NewAdminAccessAuthenticator(
		tokenManager,
		sessionValidator,
	)
	if err != nil {
		t.Fatal(err)
	}
	authorizationResolver := &adminAuthorizationResolverStub{}
	middleware, err := NewAdminAccessMiddleware(
		authenticator,
		authorizationResolver,
	)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := middleware.Authenticate()
	if err != nil {
		t.Fatal(err)
	}

	engine := gin.New()
	engine.Use(handler)
	engine.GET("/", func(ginContext *gin.Context) {
		t.Fatal("ambiguous Authorization reached downstream handler")
	})
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Add("Authorization", "Bearer "+token)
	request.Header.Add("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized ||
		strings.TrimSpace(response.Body.String()) != `{"error":"unauthorized"}` {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	if sessionValidator.calls != 0 || authorizationResolver.calls != 0 {
		t.Fatalf(
			"ambiguous header reached dependencies session=%d authorization=%d",
			sessionValidator.calls,
			authorizationResolver.calls,
		)
	}
}

func TestAdminAccessMiddlewareInjectsOnlyPrivateSanitizedPrincipal(t *testing.T) {
	gin.SetMode(gin.TestMode)

	authorization := newAdminAccessTestAuthorization(t, []auth.PermissionGrant{{
		Permission: "invoice.read",
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminAccessMerchantA,
	}})
	roles := []auth.AdminRoleAssignment{{
		Code:       "MERCHANT_VIEWER",
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminAccessMerchantA,
	}}
	authenticator := &adminAccessAuthenticatorStub{
		principal: validAdminAccessTestPrincipal(),
	}
	resolver := &adminAuthorizationResolverStub{
		principal: validAdminAuthorizationTestPrincipal(authorization, roles),
	}
	middleware, err := NewAdminAccessMiddleware(authenticator, resolver)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := middleware.Authenticate()
	if err != nil {
		t.Fatal(err)
	}

	type originalContextKey struct{}
	originalContext := context.WithValue(
		context.Background(),
		originalContextKey{},
		"preserved",
	)
	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/me", nil).
		WithContext(originalContext)
	request.RemoteAddr = "not-an-ip"
	request.Header.Set("Authorization", "Bearer delegated-to-authenticator")
	request.Header.Set("X-W2CPay-Principal", adminAccessTestUserID)

	principalResolver := AdminRequestPrincipalContextResolver{}
	if _, err := principalResolver.ResolveAdminRequestPrincipal(request); !errors.Is(
		err,
		auth.ErrAdminRequestPrincipalUnavailable,
	) {
		t.Fatalf("raw request principal error = %v", err)
	}

	var downstreamCalls int
	engine := gin.New()
	engine.Use(handler)
	engine.GET("/api/admin/v1/me", func(ginContext *gin.Context) {
		downstreamCalls++
		if got := ginContext.Request.Context().Value(originalContextKey{}); got != "preserved" {
			t.Fatalf("original context value = %v", got)
		}
		if _, hasDeadline := ginContext.Request.Context().Deadline(); hasDeadline {
			t.Fatal("middleware operation timeout leaked into downstream context")
		}
		if err := ginContext.Request.Context().Err(); err != nil {
			t.Fatalf("downstream context is canceled: %v", err)
		}

		principal, err := principalResolver.ResolveAdminRequestPrincipal(
			ginContext.Request,
		)
		if err != nil {
			t.Fatalf("resolve trusted principal: %v", err)
		}
		if principal.UserID != adminAccessTestUserID ||
			principal.SessionID != adminAccessTestSessionID ||
			principal.Username != "admin" ||
			principal.Email != "admin@example.com" ||
			principal.Authorization != authorization ||
			len(principal.Roles) != 1 ||
			principal.Roles[0] != roles[0] {
			t.Fatalf("unexpected trusted principal: %#v", principal)
		}

		principal.Roles[0].Code = "mutated"
		second, err := principalResolver.ResolveAdminRequestPrincipal(
			ginContext.Request,
		)
		if err != nil {
			t.Fatal(err)
		}
		if second.Roles[0].Code != "MERCHANT_VIEWER" {
			t.Fatal("context principal roles were mutable through a returned slice")
		}
		ginContext.Status(http.StatusNoContent)
	})

	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, body=%q", response.Code, response.Body.String())
	}
	if downstreamCalls != 1 ||
		authenticator.calls != 1 ||
		resolver.calls != 1 ||
		resolver.userID != adminAccessTestUserID {
		t.Fatalf(
			"calls downstream=%d authenticate=%d authorization=%d user=%q",
			downstreamCalls,
			authenticator.calls,
			resolver.calls,
			resolver.userID,
		)
	}
	if _, err := principalResolver.ResolveAdminRequestPrincipal(request); !errors.Is(
		err,
		auth.ErrAdminRequestPrincipalUnavailable,
	) {
		t.Fatalf("original request was mutated with principal: %v", err)
	}
}

func TestAdminAccessMiddlewareMapsAuthenticationAndAuthorizationFailures(t *testing.T) {
	gin.SetMode(gin.TestMode)

	validAuthorization := newAdminAccessTestAuthorization(t, nil)
	tests := []struct {
		name                   string
		accessPrincipal        auth.AdminPrincipal
		accessErr              error
		authorizationPrincipal auth.AdminAuthorizationPrincipal
		authorizationErr       error
		wantStatus             int
		wantCode               string
	}{
		{
			name:                   "missing or invalid bearer is uniform unauthorized",
			accessPrincipal:        validAdminAccessTestPrincipal(),
			accessErr:              auth.ErrAdminAccessDenied,
			authorizationPrincipal: validAdminAuthorizationTestPrincipal(validAuthorization, nil),
			wantStatus:             http.StatusUnauthorized,
			wantCode:               "unauthorized",
		},
		{
			name:                   "session dependency failure is unavailable",
			accessPrincipal:        validAdminAccessTestPrincipal(),
			accessErr:              auth.ErrAdminAccessUnavailable,
			authorizationPrincipal: validAdminAuthorizationTestPrincipal(validAuthorization, nil),
			wantStatus:             http.StatusServiceUnavailable,
			wantCode:               "service_unavailable",
		},
		{
			name:                   "inactive live authorization principal is unauthorized",
			accessPrincipal:        validAdminAccessTestPrincipal(),
			authorizationPrincipal: validAdminAuthorizationTestPrincipal(validAuthorization, nil),
			authorizationErr:       auth.ErrAdminAuthorizationPrincipalNotActive,
			wantStatus:             http.StatusUnauthorized,
			wantCode:               "unauthorized",
		},
		{
			name:                   "authorization dependency failure is unavailable",
			accessPrincipal:        validAdminAccessTestPrincipal(),
			authorizationPrincipal: validAdminAuthorizationTestPrincipal(validAuthorization, nil),
			authorizationErr:       auth.ErrAdminAuthorizationUnavailable,
			wantStatus:             http.StatusServiceUnavailable,
			wantCode:               "service_unavailable",
		},
		{
			name:            "identity mismatch is unavailable",
			accessPrincipal: validAdminAccessTestPrincipal(),
			authorizationPrincipal: auth.AdminAuthorizationPrincipal{
				UserID:        "019fa819-1234-7123-8123-1234567890ab",
				Username:      "admin",
				Email:         "admin@example.com",
				Authorization: validAuthorization,
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "service_unavailable",
		},
		{
			name:            "malformed access principal is unavailable",
			accessPrincipal: auth.AdminPrincipal{},
			authorizationPrincipal: validAdminAuthorizationTestPrincipal(
				validAuthorization,
				nil,
			),
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "service_unavailable",
		},
		{
			name:            "nil authorization snapshot is unavailable",
			accessPrincipal: validAdminAccessTestPrincipal(),
			authorizationPrincipal: auth.AdminAuthorizationPrincipal{
				UserID:   adminAccessTestUserID,
				Username: "admin",
				Email:    "admin@example.com",
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "service_unavailable",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authenticator := &adminAccessAuthenticatorStub{
				principal: test.accessPrincipal,
				err:       test.accessErr,
			}
			resolver := &adminAuthorizationResolverStub{
				principal: test.authorizationPrincipal,
				err:       test.authorizationErr,
			}
			middleware, err := NewAdminAccessMiddleware(authenticator, resolver)
			if err != nil {
				t.Fatal(err)
			}
			handler, err := middleware.Authenticate()
			if err != nil {
				t.Fatal(err)
			}

			var downstreamCalls int
			engine := gin.New()
			engine.Use(handler)
			engine.GET("/protected", func(ginContext *gin.Context) {
				downstreamCalls++
				ginContext.Status(http.StatusNoContent)
			})
			request := httptest.NewRequest(http.MethodGet, "/protected", nil)
			request.Header.Set(
				"Authorization",
				"Bearer secret.jwt.payload-that-must-not-be-reflected",
			)
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, request)

			if response.Code != test.wantStatus ||
				!strings.Contains(
					response.Body.String(),
					`"error":"`+test.wantCode+`"`,
				) {
				t.Fatalf(
					"status=%d body=%q, want %d %q",
					response.Code,
					response.Body.String(),
					test.wantStatus,
					test.wantCode,
				)
			}
			assertAdminAccessRejectionHeaders(t, response)
			if test.wantStatus == http.StatusUnauthorized {
				if response.Header().Get("WWW-Authenticate") != "Bearer" {
					t.Fatalf("401 lacks Bearer challenge: %v", response.Header())
				}
			} else if response.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf(
					"non-401 response emitted Bearer challenge: %v",
					response.Header(),
				)
			}
			if strings.Contains(response.Body.String(), "secret.jwt") ||
				strings.Contains(response.Body.String(), adminAccessTestUserID) {
				t.Fatalf("sensitive authentication state reflected: %q", response.Body.String())
			}
			if downstreamCalls != 0 {
				t.Fatalf("downstream calls = %d", downstreamCalls)
			}
			if test.accessErr != nil && resolver.calls != 0 {
				t.Fatalf("authorization resolver called after authentication failure")
			}
		})
	}
}

func TestAdminAccessMiddlewarePermissionIsExactAndTenantOpaque(t *testing.T) {
	gin.SetMode(gin.TestMode)

	merchantAuthorization := newAdminAccessTestAuthorization(
		t,
		[]auth.PermissionGrant{{
			Permission: "invoice.read",
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: adminAccessMerchantA,
		}},
	)
	merchantAuthorizationB := newAdminAccessTestAuthorization(
		t,
		[]auth.PermissionGrant{{
			Permission: "invoice.read",
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: adminAccessMerchantB,
		}},
	)
	platformAuthorization := newAdminAccessTestAuthorization(
		t,
		[]auth.PermissionGrant{{
			Permission: "invoice.read",
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)

	tests := []struct {
		name             string
		authorization    *auth.Authorization
		merchantResource bool
		requestMerchant  string
		wantStatus       int
	}{
		{
			name:             "grant A and resource A",
			authorization:    merchantAuthorization,
			merchantResource: true,
			requestMerchant:  adminAccessMerchantA,
			wantStatus:       http.StatusNoContent,
		},
		{
			name:             "grant A and resource B is denied",
			authorization:    merchantAuthorization,
			merchantResource: true,
			requestMerchant:  adminAccessMerchantB,
			wantStatus:       http.StatusForbidden,
		},
		{
			name:             "grant B and resource B",
			authorization:    merchantAuthorizationB,
			merchantResource: true,
			requestMerchant:  adminAccessMerchantB,
			wantStatus:       http.StatusNoContent,
		},
		{
			name:          "merchant grant cannot access platform resource",
			authorization: merchantAuthorization,
			wantStatus:    http.StatusForbidden,
		},
		{
			name:             "platform grant accesses resource B",
			authorization:    platformAuthorization,
			merchantResource: true,
			requestMerchant:  adminAccessMerchantB,
			wantStatus:       http.StatusNoContent,
		},
		{
			name:          "platform grant accesses platform resource",
			authorization: platformAuthorization,
			wantStatus:    http.StatusNoContent,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authenticator := &adminAccessAuthenticatorStub{
				principal: validAdminAccessTestPrincipal(),
			}
			resolver := &adminAuthorizationResolverStub{
				principal: validAdminAuthorizationTestPrincipal(
					test.authorization,
					nil,
				),
			}
			middleware, err := NewAdminAccessMiddleware(authenticator, resolver)
			if err != nil {
				t.Fatal(err)
			}
			var handler gin.HandlerFunc
			if test.merchantResource {
				handler, err = middleware.RequireMerchantPermission(
					"invoice.read",
					adminURLMerchantScopeResolver{},
				)
			} else {
				handler, err = middleware.RequirePermission("invoice.read")
			}
			if err != nil {
				t.Fatal(err)
			}

			engine := gin.New()
			engine.Use(handler)
			path := "/platform/invoices"
			if test.merchantResource {
				path = "/merchant/" + test.requestMerchant + "/invoices"
			}
			engine.GET(path, func(ginContext *gin.Context) {
				if test.merchantResource {
					merchantID, err :=
						(AdminAuthorizedMerchantScopeContextResolver{}).
							ResolveAuthorizedAdminMerchantScope(
								ginContext.Request,
							)
					if err != nil {
						t.Fatalf("resolve authorized Merchant scope: %v", err)
					}
					if merchantID != test.requestMerchant {
						t.Fatalf(
							"authorized Merchant = %q, want %q",
							merchantID,
							test.requestMerchant,
						)
					}
				}
				ginContext.Status(http.StatusNoContent)
			})
			request := httptest.NewRequest(
				http.MethodGet,
				path,
				nil,
			)
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, request)

			if response.Code != test.wantStatus {
				t.Fatalf(
					"status=%d body=%q, want %d",
					response.Code,
					response.Body.String(),
					test.wantStatus,
				)
			}
			if test.wantStatus == http.StatusForbidden {
				assertAdminAccessRejectionHeaders(t, response)
				if strings.TrimSpace(response.Body.String()) != `{"error":"forbidden"}` {
					t.Fatalf("tenant-leaking forbidden body: %q", response.Body.String())
				}
				if strings.Contains(response.Body.String(), adminAccessMerchantA) ||
					strings.Contains(response.Body.String(), adminAccessMerchantB) {
					t.Fatalf("forbidden response exposed tenant: %q", response.Body.String())
				}
			}
		})
	}
}

func TestAdminAccessMiddlewareDuplicateApplicationFailsClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)

	authorization := newAdminAccessTestAuthorization(t, nil)
	authenticator := &adminAccessAuthenticatorStub{
		principal: validAdminAccessTestPrincipal(),
	}
	resolver := &adminAuthorizationResolverStub{
		principal: validAdminAuthorizationTestPrincipal(authorization, nil),
	}
	middleware, err := NewAdminAccessMiddleware(authenticator, resolver)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := middleware.Authenticate()
	if err != nil {
		t.Fatal(err)
	}

	var downstreamCalls int
	engine := gin.New()
	engine.Use(handler, handler)
	engine.GET("/", func(ginContext *gin.Context) {
		downstreamCalls++
		ginContext.Status(http.StatusNoContent)
	})
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))

	if response.Code != http.StatusServiceUnavailable ||
		strings.TrimSpace(response.Body.String()) !=
			`{"error":"service_unavailable"}` {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	assertAdminAccessRejectionHeaders(t, response)
	if authenticator.calls != 1 || resolver.calls != 1 || downstreamCalls != 0 {
		t.Fatalf(
			"calls authenticate=%d authorization=%d downstream=%d",
			authenticator.calls,
			resolver.calls,
			downstreamCalls,
		)
	}
}

func TestAdminAccessMiddlewareBoundsDependenciesWithoutLeakingTimeoutContext(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)

	authenticator := &adminAccessAuthenticatorStub{
		call: func(request *http.Request) (auth.AdminPrincipal, error) {
			<-request.Context().Done()
			return auth.AdminPrincipal{}, request.Context().Err()
		},
	}
	resolver := &adminAuthorizationResolverStub{}
	middleware, err := NewAdminAccessMiddlewareWithOptions(
		authenticator,
		resolver,
		AdminAccessMiddlewareOptions{
			OperationTimeout: minAdminAccessOperationTimeout,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := middleware.Authenticate()
	if err != nil {
		t.Fatal(err)
	}

	engine := gin.New()
	engine.Use(handler)
	engine.GET("/", func(ginContext *gin.Context) {
		t.Fatal("timed-out authentication reached downstream handler")
	})
	startedAt := time.Now()
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	elapsed := time.Since(startedAt)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	if elapsed < minAdminAccessOperationTimeout ||
		elapsed > minAdminAccessOperationTimeout+time.Second {
		t.Fatalf("operation elapsed %s", elapsed)
	}
	if authenticator.calls != 1 || resolver.calls != 0 {
		t.Fatalf(
			"calls authenticate=%d authorization=%d",
			authenticator.calls,
			resolver.calls,
		)
	}
}

func TestAdminAccessMiddlewareBoundsLiveRBACAndMerchantScope(t *testing.T) {
	gin.SetMode(gin.TestMode)

	authorization := newAdminAccessTestAuthorization(
		t,
		[]auth.PermissionGrant{{
			Permission: "invoice.read",
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	validAuthorizationPrincipal := validAdminAuthorizationTestPrincipal(
		authorization,
		nil,
	)
	tests := []struct {
		name        string
		lateSuccess bool
		merchant    bool
	}{
		{name: "live RBAC returns cancellation"},
		{name: "live RBAC returns late success", lateSuccess: true},
		{name: "Merchant scope returns cancellation", merchant: true},
		{
			name:        "Merchant scope returns late success",
			lateSuccess: true,
			merchant:    true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authenticator := &adminAccessAuthenticatorStub{
				principal: validAdminAccessTestPrincipal(),
			}
			authorizationResolver := &adminAuthorizationResolverStub{
				principal: validAuthorizationPrincipal,
			}
			scopeResolver := &adminMerchantScopeResolverStub{
				merchantID: adminAccessMerchantA,
			}
			if test.merchant {
				scopeResolver.call = func(
					ctx context.Context,
					_ *http.Request,
				) (string, error) {
					<-ctx.Done()
					if test.lateSuccess {
						return adminAccessMerchantA, nil
					}
					return "", ctx.Err()
				}
			} else {
				authorizationResolver.call = func(
					ctx context.Context,
					_ string,
				) (auth.AdminAuthorizationPrincipal, error) {
					<-ctx.Done()
					if test.lateSuccess {
						return validAuthorizationPrincipal, nil
					}
					return auth.AdminAuthorizationPrincipal{}, ctx.Err()
				}
			}

			middleware, err := NewAdminAccessMiddlewareWithOptions(
				authenticator,
				authorizationResolver,
				AdminAccessMiddlewareOptions{
					OperationTimeout: minAdminAccessOperationTimeout,
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			var handler gin.HandlerFunc
			if test.merchant {
				handler, err = middleware.RequireMerchantPermission(
					"invoice.read",
					scopeResolver,
				)
			} else {
				handler, err = middleware.Authenticate()
			}
			if err != nil {
				t.Fatal(err)
			}

			var downstreamCalls int
			engine := gin.New()
			engine.Use(handler)
			engine.GET("/", func(ginContext *gin.Context) {
				downstreamCalls++
				ginContext.Status(http.StatusNoContent)
			})
			startedAt := time.Now()
			response := httptest.NewRecorder()
			engine.ServeHTTP(
				response,
				httptest.NewRequest(http.MethodGet, "/", nil),
			)
			elapsed := time.Since(startedAt)

			if response.Code != http.StatusServiceUnavailable ||
				strings.TrimSpace(response.Body.String()) !=
					`{"error":"service_unavailable"}` {
				t.Fatalf(
					"status=%d body=%q",
					response.Code,
					response.Body.String(),
				)
			}
			if elapsed < minAdminAccessOperationTimeout ||
				elapsed > minAdminAccessOperationTimeout+time.Second {
				t.Fatalf("operation elapsed %s", elapsed)
			}
			if downstreamCalls != 0 {
				t.Fatalf("downstream calls = %d", downstreamCalls)
			}
			if test.merchant {
				if authorizationResolver.calls != 1 ||
					scopeResolver.calls != 1 {
					t.Fatalf(
						"authorization calls=%d scope calls=%d",
						authorizationResolver.calls,
						scopeResolver.calls,
					)
				}
			} else if authorizationResolver.calls != 1 ||
				scopeResolver.calls != 0 {
				t.Fatalf(
					"authorization calls=%d scope calls=%d",
					authorizationResolver.calls,
					scopeResolver.calls,
				)
			}
		})
	}
}

func TestAdminAccessMiddlewareRejectsInvalidAndTypedNilConfiguration(t *testing.T) {
	validAuthenticator := &adminAccessAuthenticatorStub{}
	validResolver := &adminAuthorizationResolverStub{}

	var typedNilAuthenticator *adminAccessAuthenticatorStub
	var typedNilResolver *adminAuthorizationResolverStub
	tests := []struct {
		name          string
		authenticator AdminAccessRequestAuthenticator
		resolver      AdminAuthorizationRequestResolver
		timeout       time.Duration
	}{
		{name: "nil authenticator", resolver: validResolver},
		{
			name:          "typed nil authenticator",
			authenticator: typedNilAuthenticator,
			resolver:      validResolver,
		},
		{name: "nil resolver", authenticator: validAuthenticator},
		{
			name:          "typed nil resolver",
			authenticator: validAuthenticator,
			resolver:      typedNilResolver,
		},
		{
			name:          "timeout too short",
			authenticator: validAuthenticator,
			resolver:      validResolver,
			timeout:       minAdminAccessOperationTimeout - time.Millisecond,
		},
		{
			name:          "timeout too long",
			authenticator: validAuthenticator,
			resolver:      validResolver,
			timeout:       maxAdminAccessOperationTimeout + time.Millisecond,
		},
		{
			name:          "timeout sub-millisecond",
			authenticator: validAuthenticator,
			resolver:      validResolver,
			timeout:       time.Second + time.Nanosecond,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewAdminAccessMiddlewareWithOptions(
				test.authenticator,
				test.resolver,
				AdminAccessMiddlewareOptions{
					OperationTimeout: test.timeout,
				},
			)
			if !errors.Is(err, ErrInvalidAdminAccessMiddleware) {
				t.Fatalf("error = %v", err)
			}
		})
	}

	var nilMiddleware *AdminAccessMiddleware
	if _, err := nilMiddleware.Authenticate(); !errors.Is(
		err,
		ErrInvalidAdminAccessMiddleware,
	) {
		t.Fatalf("nil middleware error = %v", err)
	}
	broken := &AdminAccessMiddleware{
		authenticator:    typedNilAuthenticator,
		authorization:    validResolver,
		operationTimeout: DefaultAdminAccessOperationTimeout,
	}
	if _, err := broken.Authenticate(); !errors.Is(
		err,
		ErrInvalidAdminAccessMiddleware,
	) {
		t.Fatalf("broken middleware error = %v", err)
	}
}

func TestAdminAccessMiddlewareRejectsInvalidPermissionPolicies(t *testing.T) {
	middleware, err := NewAdminAccessMiddleware(
		&adminAccessAuthenticatorStub{},
		&adminAuthorizationResolverStub{},
	)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		permission string
	}{
		{name: "empty permission"},
		{name: "wildcard permission", permission: "invoice.*"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := middleware.RequirePermission(test.permission); !errors.Is(
				err,
				ErrInvalidAdminAccessPolicy,
			) {
				t.Fatalf("error = %v", err)
			}
		})
	}

	var typedNilScope *adminMerchantScopeResolverStub
	if _, err := middleware.RequireMerchantPermission(
		"invoice.read",
		typedNilScope,
	); !errors.Is(err, ErrInvalidAdminAccessPolicy) {
		t.Fatalf("typed nil Merchant scope error = %v", err)
	}
	if _, err := middleware.RequireMerchantPermission(
		"invoice.*",
		&adminMerchantScopeResolverStub{},
	); !errors.Is(err, ErrInvalidAdminAccessPolicy) {
		t.Fatalf("invalid Merchant permission error = %v", err)
	}
}

func TestAdminMerchantScopeResolutionFailuresFailClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)

	authorization := newAdminAccessTestAuthorization(
		t,
		[]auth.PermissionGrant{{
			Permission: "invoice.read",
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	tests := []struct {
		name       string
		scope      *adminMerchantScopeResolverStub
		wantStatus int
		wantCode   string
	}{
		{
			name: "scope denied",
			scope: &adminMerchantScopeResolverStub{
				err: ErrAdminMerchantScopeDenied,
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "forbidden",
		},
		{
			name: "scope dependency unavailable",
			scope: &adminMerchantScopeResolverStub{
				err: errors.New("database unavailable"),
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "service_unavailable",
		},
		{
			name: "invalid resolver protocol",
			scope: &adminMerchantScopeResolverStub{
				merchantID: strings.ToUpper(adminAccessMerchantA),
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "service_unavailable",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			middleware, err := NewAdminAccessMiddleware(
				&adminAccessAuthenticatorStub{
					principal: validAdminAccessTestPrincipal(),
				},
				&adminAuthorizationResolverStub{
					principal: validAdminAuthorizationTestPrincipal(
						authorization,
						nil,
					),
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			handler, err := middleware.RequireMerchantPermission(
				"invoice.read",
				test.scope,
			)
			if err != nil {
				t.Fatal(err)
			}
			engine := gin.New()
			engine.Use(handler)
			engine.GET("/", func(ginContext *gin.Context) {
				t.Fatal("failed Merchant scope reached downstream")
			})
			response := httptest.NewRecorder()
			engine.ServeHTTP(
				response,
				httptest.NewRequest(http.MethodGet, "/", nil),
			)
			if response.Code != test.wantStatus ||
				strings.TrimSpace(response.Body.String()) !=
					`{"error":"`+test.wantCode+`"}` {
				t.Fatalf(
					"status=%d body=%q",
					response.Code,
					response.Body.String(),
				)
			}
			assertAdminAccessRejectionHeaders(t, response)
			if test.scope.calls != 1 {
				t.Fatalf("scope resolver calls = %d", test.scope.calls)
			}
		})
	}
}

func TestAdminRequestPrincipalContextResolverRejectsUntrustedOrCanceledContext(
	t *testing.T,
) {
	resolver := AdminRequestPrincipalContextResolver{}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-W2CPay-Principal", adminAccessTestUserID)
	request.Header.Set("Authorization", "Bearer forged")
	request = request.WithContext(context.WithValue(
		request.Context(),
		"admin_principal",
		validAdminAccessTestPrincipal(),
	))

	if _, err := resolver.ResolveAdminRequestPrincipal(nil); !errors.Is(
		err,
		auth.ErrAdminRequestPrincipalUnavailable,
	) {
		t.Fatalf("nil request error = %v", err)
	}
	if _, err := resolver.ResolveAdminRequestPrincipal(request); !errors.Is(
		err,
		auth.ErrAdminRequestPrincipalUnavailable,
	) {
		t.Fatalf("public context/header injection error = %v", err)
	}

	privateWrongType := request.WithContext(context.WithValue(
		request.Context(),
		adminRequestPrincipalContextKey{},
		"forged",
	))
	if _, err := resolver.ResolveAdminRequestPrincipal(privateWrongType); !errors.Is(
		err,
		auth.ErrAdminRequestPrincipalUnavailable,
	) {
		t.Fatalf("wrong private context type error = %v", err)
	}

	authorization := newAdminAccessTestAuthorization(t, nil)
	principal := auth.AdminRequestPrincipal{
		UserID:        adminAccessTestUserID,
		SessionID:     adminAccessTestSessionID,
		Username:      "admin",
		Email:         "admin@example.com",
		Authorization: authorization,
	}
	privateContext := context.WithValue(
		context.Background(),
		adminRequestPrincipalContextKey{},
		adminRequestPrincipalContextValue{principal: principal},
	)
	canceledContext, cancel := context.WithCancel(privateContext)
	cancel()
	canceledRequest := request.WithContext(canceledContext)
	if _, err := resolver.ResolveAdminRequestPrincipal(canceledRequest); !errors.Is(
		err,
		auth.ErrAdminRequestPrincipalUnavailable,
	) {
		t.Fatalf("canceled private context error = %v", err)
	}
}

func validAdminAccessTestPrincipal() auth.AdminPrincipal {
	return auth.AdminPrincipal{
		UserID:    adminAccessTestUserID,
		SessionID: adminAccessTestSessionID,
		Session: auth.ActiveAdminSession{
			UserID:    adminAccessTestUserID,
			SessionID: adminAccessTestSessionID,
			FamilyID:  adminAccessTestFamilyID,
		},
	}
}

func validAdminAuthorizationTestPrincipal(
	authorization *auth.Authorization,
	roles []auth.AdminRoleAssignment,
) auth.AdminAuthorizationPrincipal {
	return auth.AdminAuthorizationPrincipal{
		UserID:        adminAccessTestUserID,
		Username:      "admin",
		Email:         "admin@example.com",
		Roles:         roles,
		Authorization: authorization,
	}
}

func newAdminAccessTestAuthorization(
	t *testing.T,
	grants []auth.PermissionGrant,
) *auth.Authorization {
	t.Helper()
	authorization, err := auth.NewAuthorization(
		[]string{"invoice.read"},
		grants,
	)
	if err != nil {
		t.Fatalf("new test authorization: %v", err)
	}
	return authorization
}

func assertAdminAccessRejectionHeaders(
	t *testing.T,
	response *httptest.ResponseRecorder,
) {
	t.Helper()
	header := response.Header()
	if header.Get("Cache-Control") != "no-store" ||
		header.Get("Pragma") != "no-cache" ||
		header.Get("X-Content-Type-Options") != "nosniff" ||
		header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("unsafe rejection headers: %v", header)
	}
}
