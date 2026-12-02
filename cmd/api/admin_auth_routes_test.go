package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/httpserver"
)

type adminAuthIPCaptureHandler struct {
	mu       sync.Mutex
	calls    int
	address  netip.Addr
	err      error
	resolver AdminClientIPContextResolver
}

func (handler *adminAuthIPCaptureHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	address, err := handler.resolver.ResolveAdminClientIP(request)
	handler.mu.Lock()
	handler.calls++
	handler.address = address
	handler.err = err
	handler.mu.Unlock()
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *adminAuthIPCaptureHandler) result() (int, netip.Addr, error) {
	handler.mu.Lock()
	defer handler.mu.Unlock()
	return handler.calls, handler.address, handler.err
}

func TestAdminAuthAdapterUsesOnlyGinTrustedClientIP(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name            string
		trustedProxies  []string
		remoteAddress   string
		forwardedFor    string
		expectedAddress netip.Addr
	}{
		{
			name:            "direct request",
			remoteAddress:   "198.51.100.24:43210",
			expectedAddress: netip.MustParseAddr("198.51.100.24"),
		},
		{
			name:            "trusted proxy",
			trustedProxies:  []string{"192.0.2.10"},
			remoteAddress:   "192.0.2.10:43210",
			forwardedFor:    "203.0.113.9",
			expectedAddress: netip.MustParseAddr("203.0.113.9"),
		},
		{
			name:            "untrusted proxy cannot spoof forwarded address",
			trustedProxies:  []string{"192.0.2.11"},
			remoteAddress:   "192.0.2.10:43210",
			forwardedFor:    "203.0.113.9",
			expectedAddress: netip.MustParseAddr("192.0.2.10"),
		},
		{
			name:            "IPv4 mapped address is canonicalized",
			remoteAddress:   "[::ffff:192.0.2.44]:43210",
			expectedAddress: netip.MustParseAddr("192.0.2.44"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine := gin.New()
			if err := httpserver.ConfigureTrustedProxies(engine, test.trustedProxies); err != nil {
				t.Fatal(err)
			}
			capture := &adminAuthIPCaptureHandler{}
			if err := RegisterAdminAuthRoutes(engine, adminAuthHandlersFor(capture)); err != nil {
				t.Fatal(err)
			}

			request := httptest.NewRequest(http.MethodPost, AdminAuthLoginPath, nil)
			request.RemoteAddr = test.remoteAddress
			if test.forwardedFor != "" {
				request.Header.Set("X-Forwarded-For", test.forwardedFor)
			}
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, request)

			if response.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
			}
			calls, address, err := capture.result()
			if calls != 1 {
				t.Fatalf("handler calls = %d, want 1", calls)
			}
			if err != nil {
				t.Fatalf("resolver returned error: %v", err)
			}
			if address != test.expectedAddress {
				t.Fatalf("client IP = %s, want %s", address, test.expectedAddress)
			}
		})
	}
}

func TestAdminAuthAdapterRejectsInvalidOrZonedClientIP(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name          string
		remoteAddress string
	}{
		{name: "invalid address", remoteAddress: "not-an-ip"},
		{name: "zoned address", remoteAddress: "[fe80::1%eth0]:43210"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine := gin.New()
			if err := httpserver.ConfigureTrustedProxies(engine, nil); err != nil {
				t.Fatal(err)
			}
			capture := &adminAuthIPCaptureHandler{}
			if err := RegisterAdminAuthRoutes(engine, adminAuthHandlersFor(capture)); err != nil {
				t.Fatal(err)
			}

			request := httptest.NewRequest(http.MethodPost, AdminAuthLoginPath, nil)
			request.RemoteAddr = test.remoteAddress
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, request)

			if response.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusBadRequest)
			}
			if response.Header().Get("Cache-Control") != "no-store" ||
				response.Header().Get("Pragma") != "no-cache" ||
				response.Header().Get("X-Content-Type-Options") != "nosniff" ||
				response.Header().Get("Content-Type") !=
					"application/json; charset=utf-8" ||
				!strings.Contains(response.Body.String(), `"invalid_request"`) {
				t.Fatalf(
					"unsafe invalid-IP response headers=%v body=%q",
					response.Header(),
					response.Body.String(),
				)
			}
			calls, _, _ := capture.result()
			if calls != 0 {
				t.Fatalf("handler calls = %d, want 0", calls)
			}
		})
	}
}

func TestAdminClientIPContextResolverRejectsUntrustedSources(t *testing.T) {
	resolver := AdminClientIPContextResolver{}

	request := httptest.NewRequest(http.MethodPost, AdminAuthLoginPath, nil)
	request.RemoteAddr = "192.0.2.10:43210"
	request.Header.Set("X-Forwarded-For", "203.0.113.9")
	if _, err := resolver.ResolveAdminClientIP(request); !errors.Is(err, ErrAdminClientIPContextMissing) {
		t.Fatalf("raw request error = %v, want %v", err, ErrAdminClientIPContextMissing)
	}
	if _, err := resolver.ResolveAdminWriteClientIP(request); !errors.Is(
		err,
		ErrAdminClientIPContextMissing,
	) {
		t.Fatalf(
			"raw write request error = %v, want %v",
			err,
			ErrAdminClientIPContextMissing,
		)
	}
	if _, err := resolver.ResolveAdminClientIP(nil); !errors.Is(err, ErrAdminClientIPContextMissing) {
		t.Fatalf("nil request error = %v, want %v", err, ErrAdminClientIPContextMissing)
	}
	if _, err := resolver.ResolveAdminWriteClientIP(nil); !errors.Is(
		err,
		ErrAdminClientIPContextMissing,
	) {
		t.Fatalf(
			"nil write request error = %v, want %v",
			err,
			ErrAdminClientIPContextMissing,
		)
	}

	tests := []struct {
		name    string
		address netip.Addr
		want    netip.Addr
		err     error
	}{
		{
			name:    "invalid context address",
			address: netip.Addr{},
			err:     ErrInvalidTrustedAdminClientIP,
		},
		{
			name:    "zoned context address",
			address: netip.MustParseAddr("fe80::1%eth0"),
			err:     ErrInvalidTrustedAdminClientIP,
		},
		{
			name:    "mapped context address",
			address: netip.MustParseAddr("::ffff:192.0.2.44"),
			want:    netip.MustParseAddr("192.0.2.44"),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.WithValue(
				context.Background(),
				adminClientIPContextKey{},
				adminClientIPContextValue{address: test.address},
			)
			contextRequest := request.WithContext(ctx)
			got, err := resolver.ResolveAdminClientIP(contextRequest)
			if !errors.Is(err, test.err) {
				t.Fatalf("error = %v, want %v", err, test.err)
			}
			if got != test.want {
				t.Fatalf("address = %s, want %s", got, test.want)
			}
			writeAddress, writeErr := resolver.ResolveAdminWriteClientIP(
				contextRequest,
			)
			if !errors.Is(writeErr, test.err) {
				t.Fatalf("write error = %v, want %v", writeErr, test.err)
			}
			if writeAddress != test.want {
				t.Fatalf(
					"write address = %s, want %s",
					writeAddress,
					test.want,
				)
			}
		})
	}
}

func TestRegisterAdminAuthRoutesMountsOnlyExactMethodsAndPaths(t *testing.T) {
	gin.SetMode(gin.TestMode)

	type routeTest struct {
		name   string
		method string
		path   string
	}
	exactRoutes := []routeTest{
		{name: "csrf", method: http.MethodGet, path: AdminAuthCSRFPath},
		{name: "login", method: http.MethodPost, path: AdminAuthLoginPath},
		{name: "mfa", method: http.MethodPost, path: AdminAuthMFAPath},
		{name: "refresh", method: http.MethodPost, path: AdminAuthRefreshPath},
		{name: "logout", method: http.MethodPost, path: AdminAuthLogoutPath},
	}

	engine := gin.New()
	if err := httpserver.ConfigureTrustedProxies(engine, nil); err != nil {
		t.Fatal(err)
	}
	handlers := AdminAuthHTTPHandlers{}
	for index, route := range exactRoutes {
		status := 210 + index
		handler := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(status)
		})
		switch route.name {
		case "csrf":
			handlers.CSRF = handler
		case "login":
			handlers.Login = handler
		case "mfa":
			handlers.MFA = handler
		case "refresh":
			handlers.Refresh = handler
		case "logout":
			handlers.Logout = handler
		}
	}
	if err := RegisterAdminAuthRoutes(engine, handlers); err != nil {
		t.Fatal(err)
	}

	for index, route := range exactRoutes {
		t.Run(route.name, func(t *testing.T) {
			request := httptest.NewRequest(route.method, route.path, nil)
			request.RemoteAddr = "198.51.100.24:43210"
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, request)
			if want := 210 + index; response.Code != want {
				t.Fatalf("status = %d, want %d", response.Code, want)
			}
		})
	}

	rejected := []routeTest{
		{name: "csrf wrong method", method: http.MethodPost, path: AdminAuthCSRFPath},
		{name: "login wrong method", method: http.MethodGet, path: AdminAuthLoginPath},
		{name: "mfa wrong method", method: http.MethodGet, path: AdminAuthMFAPath},
		{name: "refresh wrong method", method: http.MethodGet, path: AdminAuthRefreshPath},
		{name: "logout wrong method", method: http.MethodGet, path: AdminAuthLogoutPath},
		{name: "missing path", method: http.MethodPost, path: "/api/admin/v1/auth"},
		{name: "nested path", method: http.MethodPost, path: AdminAuthLoginPath + "/extra"},
		{name: "trailing slash", method: http.MethodPost, path: AdminAuthLoginPath + "/"},
	}
	for _, route := range rejected {
		t.Run(route.name, func(t *testing.T) {
			request := httptest.NewRequest(route.method, route.path, nil)
			request.RemoteAddr = "198.51.100.24:43210"
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, request)
			if response.Code >= 210 && response.Code <= 214 {
				t.Fatalf("unexpected handler status %d", response.Code)
			}
		})
	}
}

func TestRegisterAdminAuthRoutesRejectsNilHandlersBeforeRegistration(t *testing.T) {
	gin.SetMode(gin.TestMode)

	validHandler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	valid := AdminAuthHTTPHandlers{
		CSRF:    validHandler,
		Login:   validHandler,
		MFA:     validHandler,
		Refresh: validHandler,
		Logout:  validHandler,
	}
	tests := []struct {
		name   string
		mutate func(*AdminAuthHTTPHandlers)
	}{
		{name: "csrf", mutate: func(handlers *AdminAuthHTTPHandlers) { handlers.CSRF = nil }},
		{name: "login", mutate: func(handlers *AdminAuthHTTPHandlers) { handlers.Login = nil }},
		{name: "mfa", mutate: func(handlers *AdminAuthHTTPHandlers) { handlers.MFA = nil }},
		{name: "refresh", mutate: func(handlers *AdminAuthHTTPHandlers) { handlers.Refresh = nil }},
		{name: "logout", mutate: func(handlers *AdminAuthHTTPHandlers) { handlers.Logout = nil }},
		{
			name: "typed nil",
			mutate: func(handlers *AdminAuthHTTPHandlers) {
				var typedNil http.HandlerFunc
				handlers.Login = typedNil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine := gin.New()
			handlers := valid
			test.mutate(&handlers)
			err := RegisterAdminAuthRoutes(engine, handlers)
			if !errors.Is(err, ErrInvalidAdminAuthRoutes) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidAdminAuthRoutes)
			}
			if routes := engine.Routes(); len(routes) != 0 {
				t.Fatalf("registered %d routes after rejected configuration", len(routes))
			}
		})
	}

	if err := RegisterAdminAuthRoutes(nil, valid); !errors.Is(err, ErrInvalidAdminAuthRoutes) {
		t.Fatalf("nil router error = %v, want %v", err, ErrInvalidAdminAuthRoutes)
	}
}

func adminAuthHandlersFor(handler http.Handler) AdminAuthHTTPHandlers {
	return AdminAuthHTTPHandlers{
		CSRF:    handler,
		Login:   handler,
		MFA:     handler,
		Refresh: handler,
		Logout:  handler,
	}
}
