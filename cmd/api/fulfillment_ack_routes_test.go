package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmentack"
	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
)

type fulfillmentAckCredentialRepository struct {
	paymentIntentCredentialRepository
}

func (fulfillmentAckCredentialRepository) LookupCredential(ctx context.Context, command merchantauth.LookupCommand) (merchantauth.CredentialCandidate, error) {
	candidate, err := (paymentIntentCredentialRepository{}).LookupCredential(ctx, command)
	candidate.Permissions = []string{fulfillmentack.CreatePermission}
	return candidate, err
}

func TestRegisterFulfillmentAckRoutesInstallsMerchantAuthentication(t *testing.T) {
	authenticator, err := merchantauth.NewAuthenticator(fulfillmentAckCredentialRepository{}, paymentIntentSecretMAC{}, nil, merchantauth.AuthenticatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	httpAuthenticator, err := merchantauth.NewHTTPAuthenticator(authenticator, AdminClientIPContextResolver{}, merchantauth.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	router := newMerchantAuthRouteTestRouter(t, nil)
	called := false
	business := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authenticated, ok := merchantauth.AuthenticatedRequestFromContext(r.Context())
		if !ok || authenticated.Principal.StoreID == "" {
			t.Error("missing authenticated Store scope")
			return
		}
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	if err := RegisterFulfillmentAckRoutes(router, httpAuthenticator, business); err != nil {
		t.Fatal(err)
	}
	body := `{"invoice_no":"inv_public"}`
	request := httptest.NewRequest(http.MethodPost, fulfillmentack.CreatePath, strings.NewReader(body))
	request.RemoteAddr = "198.51.100.8:43120"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(merchantauth.APIKeyHeaderName, "w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567")
	request.Header.Set(merchantauth.TimestampHeaderName, strconv.FormatInt(time.Now().UTC().Unix(), 10))
	request.Header.Set(merchantauth.NonceHeaderName, strings.Repeat("A", 43))
	request.Header.Set(merchantauth.SignatureHeaderName, "v1="+hex.EncodeToString(bytes.Repeat([]byte{0x11}, sha256.Size)))
	request.Header.Set(merchantauth.IdempotencyHeaderName, "fulfillment-ack-idempotency-0001")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent || !called {
		t.Fatalf("status=%d called=%t body=%s", recorder.Code, called, recorder.Body.String())
	}
}

func TestRegisterFulfillmentAckRoutesRejectsInvalidConfiguration(t *testing.T) {
	router := newMerchantAuthRouteTestRouter(t, nil)
	err := RegisterFulfillmentAckRoutes(router, nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if !errors.Is(err, ErrInvalidFulfillmentAckRoutes) {
		t.Fatalf("error=%v", err)
	}
}

func TestFulfillmentAckRouteDoesNotAcceptAlternateSignedPath(t *testing.T) {
	router := newMerchantAuthRouteTestRouter(t, nil)
	router.POST(fulfillmentack.CreatePath, func(c *gin.Context) { c.Status(http.StatusNoContent) })
	request := httptest.NewRequest(http.MethodPost, "/api/v1//fulfillment-acks", nil)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status=%d", recorder.Code)
	}
}
