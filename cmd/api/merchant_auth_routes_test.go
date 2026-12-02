package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type typedNilMerchantAuthHandler struct{}

func (*typedNilMerchantAuthHandler) ServeHTTP(
	http.ResponseWriter,
	*http.Request,
) {
}

func TestRegisterMerchantAuthRoutesRejectsInvalidConfiguration(t *testing.T) {
	valid := MerchantAuthHTTPHandlers{
		Probe: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	}
	if err := RegisterMerchantAuthRoutes(nil, valid); !errors.Is(
		err,
		ErrInvalidMerchantAuthRoutes,
	) {
		t.Fatalf("nil router error = %v", err)
	}

	router := newMerchantAuthRouteTestRouter(t, nil)
	var typedNil *typedNilMerchantAuthHandler
	if err := RegisterMerchantAuthRoutes(
		router,
		MerchantAuthHTTPHandlers{Probe: typedNil},
	); !errors.Is(err, ErrInvalidMerchantAuthRoutes) {
		t.Fatalf("typed-nil handler error = %v", err)
	}
}

func TestMerchantAuthRouteInstallsOnlyTrustedCanonicalClientIP(t *testing.T) {
	tests := []struct {
		name           string
		trustedProxies []string
		remoteAddress  string
		forwardedFor   string
		wantAddress    netip.Addr
	}{
		{
			name:          "direct peer ignores spoofed forwarding header",
			remoteAddress: "198.51.100.8:43120",
			forwardedFor:  "203.0.113.99",
			wantAddress:   netip.MustParseAddr("198.51.100.8"),
		},
		{
			name:           "configured proxy supplies client address",
			trustedProxies: []string{"192.0.2.0/24"},
			remoteAddress:  "192.0.2.10:43120",
			forwardedFor:   "203.0.113.17",
			wantAddress:    netip.MustParseAddr("203.0.113.17"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			router := newMerchantAuthRouteTestRouter(
				t,
				test.trustedProxies,
			)
			var resolved netip.Addr
			handler := http.HandlerFunc(func(
				writer http.ResponseWriter,
				request *http.Request,
			) {
				address, err := (AdminClientIPContextResolver{}).
					ResolveMerchantClientIP(request)
				if err != nil {
					t.Errorf("resolve merchant client IP: %v", err)
					writer.WriteHeader(http.StatusInternalServerError)
					return
				}
				resolved = address
				writer.WriteHeader(http.StatusNoContent)
			})
			if err := RegisterMerchantAuthRoutes(
				router,
				MerchantAuthHTTPHandlers{Probe: handler},
			); err != nil {
				t.Fatalf("register Merchant auth route: %v", err)
			}

			request := httptest.NewRequest(
				http.MethodPost,
				MerchantAPIAuthProbePath,
				strings.NewReader("{}"),
			)
			request.RemoteAddr = test.remoteAddress
			request.Header.Set("X-Forwarded-For", test.forwardedFor)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusNoContent {
				t.Fatalf(
					"status = %d, body = %s",
					recorder.Code,
					recorder.Body.String(),
				)
			}
			if resolved != test.wantAddress {
				t.Fatalf(
					"resolved address = %s, want %s",
					resolved,
					test.wantAddress,
				)
			}
		})
	}
}

func TestMerchantAuthClientIPResolverFailsClosedOutsideGinAdapter(
	t *testing.T,
) {
	request := httptest.NewRequest(
		http.MethodPost,
		MerchantAPIAuthProbePath,
		strings.NewReader("{}"),
	)
	request.RemoteAddr = "198.51.100.8:43120"
	request.Header.Set("X-Forwarded-For", "203.0.113.99")
	if _, err := (AdminClientIPContextResolver{}).
		ResolveMerchantClientIP(request); err == nil {
		t.Fatal("raw request unexpectedly supplied a trusted client IP")
	}
}

func TestMerchantAuthRouteRejectsInvalidClientIP(t *testing.T) {
	router := newMerchantAuthRouteTestRouter(t, nil)
	called := false
	if err := RegisterMerchantAuthRoutes(
		router,
		MerchantAuthHTTPHandlers{
			Probe: http.HandlerFunc(func(
				http.ResponseWriter,
				*http.Request,
			) {
				called = true
			}),
		},
	); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(
		http.MethodPost,
		MerchantAPIAuthProbePath,
		strings.NewReader("{}"),
	)
	request.RemoteAddr = "not-a-socket-address"
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if called ||
		recorder.Code != http.StatusBadRequest ||
		!strings.Contains(
			recorder.Body.String(),
			`"code":"INVALID_AUTH_REQUEST"`,
		) {
		t.Fatalf(
			"called = %t, status = %d, body = %s",
			called,
			recorder.Code,
			recorder.Body.String(),
		)
	}
	for name, expected := range map[string]string{
		"Cache-Control":          "no-store",
		"Content-Type":           "application/json; charset=utf-8",
		"Pragma":                 "no-cache",
		"X-Content-Type-Options": "nosniff",
	} {
		if actual := recorder.Header().Get(name); actual != expected {
			t.Fatalf("%s = %q, want %q", name, actual, expected)
		}
	}
}

func TestMerchantAuthRouteDoesNotNormalizeSignedPaths(t *testing.T) {
	router := newMerchantAuthRouteTestRouter(t, nil)
	called := false
	if err := RegisterMerchantAuthRoutes(
		router,
		MerchantAuthHTTPHandlers{
			Probe: http.HandlerFunc(func(
				http.ResponseWriter,
				*http.Request,
			) {
				called = true
			}),
		},
	); err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{
		MerchantAPIAuthProbePath + "/",
		"/api/v1//auth/probe",
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, target, nil)
		request.RemoteAddr = "198.51.100.8:43120"
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf(
				"target %q status = %d, want 404",
				target,
				recorder.Code,
			)
		}
	}
	if called {
		t.Fatal("normalized target reached the signed route")
	}
}

func newMerchantAuthRouteTestRouter(
	t *testing.T,
	trustedProxies []string,
) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.RedirectTrailingSlash = false
	router.RedirectFixedPath = false
	router.RemoveExtraSlash = false
	router.UseRawPath = true
	router.UnescapePathValues = false
	if err := router.SetTrustedProxies(trustedProxies); err != nil {
		t.Fatalf("set trusted proxies: %v", err)
	}
	return router
}
