package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/httpserver"
)

type witnessCredentialRouteRecorder struct {
	order   *[]string
	address netip.Addr
	calls   int
}

func (recorder *witnessCredentialRouteRecorder) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	recorder.calls++
	*recorder.order = append(*recorder.order, "rotate")
	address, err := (AdminClientIPContextResolver{}).ResolveAdminClientIP(request)
	if err != nil {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	recorder.address = address
	writer.WriteHeader(http.StatusNoContent)
}

func TestRegisterAdminWitnessCredentialRoutesProtectsExactPOSTV2(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	if err := httpserver.ConfigureTrustedProxies(router, []string{"192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	order := make([]string, 0, 2)
	handler := &witnessCredentialRouteRecorder{order: &order}
	err := RegisterAdminWitnessCredentialRoutes(router, AdminWitnessCredentialHTTPHandlers{
		Authenticate: func(context *gin.Context) {
			order = append(order, "authenticate")
			context.Next()
		},
		Rotate: handler,
	})
	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, AdminWitnessCredentialRotatePath, nil)
	request.RemoteAddr = "192.0.2.10:443"
	request.Header.Set("X-Forwarded-For", "203.0.113.51")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || handler.calls != 1 ||
		!reflect.DeepEqual(order, []string{"authenticate", "rotate"}) ||
		handler.address != netip.MustParseAddr("203.0.113.51") {
		t.Fatalf("status=%d calls=%d order=%v address=%v", response.Code, handler.calls, order, handler.address)
	}

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		response = httptest.NewRecorder()
		request = httptest.NewRequest(method, AdminWitnessCredentialRotatePath, nil)
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound || handler.calls != 1 {
			t.Fatalf("method=%s status=%d calls=%d", method, response.Code, handler.calls)
		}
	}
}

func TestRegisterAdminWitnessCredentialRoutesFailsClosedV2(t *testing.T) {
	gin.SetMode(gin.TestMode)
	valid := AdminWitnessCredentialHTTPHandlers{
		Authenticate: func(context *gin.Context) { context.Next() },
		Rotate:       http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	}
	if err := RegisterAdminWitnessCredentialRoutes(nil, valid); !errors.Is(err, ErrInvalidAdminWitnessCredentialRoutes) {
		t.Fatalf("nil router error=%v", err)
	}
	invalid := valid
	invalid.Authenticate = nil
	if err := RegisterAdminWitnessCredentialRoutes(gin.New(), invalid); !errors.Is(err, ErrInvalidAdminWitnessCredentialRoutes) {
		t.Fatalf("nil authentication error=%v", err)
	}
	invalid = valid
	invalid.Rotate = nil
	if err := RegisterAdminWitnessCredentialRoutes(gin.New(), invalid); !errors.Is(err, ErrInvalidAdminWitnessCredentialRoutes) {
		t.Fatalf("nil handler error=%v", err)
	}
}
