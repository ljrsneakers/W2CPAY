package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkoutview"
)

func TestRegisterCheckoutRoutesExactPublicGET(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	called := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(204) })
	if err := RegisterCheckoutRoutes(router, handler); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, checkoutview.PathPrefix+"token", nil))
	if rec.Code != 204 || !called {
		t.Fatalf("code=%d called=%v", rec.Code, called)
	}
	for _, path := range []string{"/api/v1/checkout/token", checkoutview.PathPrefix + "token/extra"} {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 404 {
			t.Fatalf("%s=%d", path, rec.Code)
		}
	}
}

func TestRegisterCheckoutRoutesFailsClosed(t *testing.T) {
	if RegisterCheckoutRoutes(nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})) == nil {
		t.Fatal("nil router accepted")
	}
	if RegisterCheckoutRoutes(gin.New(), nil) == nil {
		t.Fatal("nil handler accepted")
	}
}
