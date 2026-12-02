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
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

type paymentIntentCredentialRepository struct{}

func (paymentIntentCredentialRepository) LookupCredential(
	context.Context,
	merchantauth.LookupCommand,
) (merchantauth.CredentialCandidate, error) {
	return merchantauth.CredentialCandidate{
		Found:           true,
		Eligible:        true,
		APIKeyID:        "00000000-0000-7000-8000-000000000001",
		MerchantID:      "00000000-0000-7000-8000-000000000002",
		StoreID:         "00000000-0000-7000-8000-000000000003",
		APIKeyVersion:   1,
		MerchantVersion: 1,
		StoreVersion:    1,
		KeyID: "w2c_pk_live_" +
			"abcdefghijklmnopqrstuvwxyz234567",
		Permissions: []string{paymentintent.CreatePermission},
		Envelope: apikey.SecretEnvelope{
			Ciphertext:      []byte{1},
			Nonce:           bytes.Repeat([]byte{2}, apikey.SecretNonceSize),
			EnvelopeVersion: apikey.SecretEnvelopeVersion,
			KeyVersion:      1,
		},
	}, nil
}

func (paymentIntentCredentialRepository) ConsumeNonce(
	context.Context,
	merchantauth.ConsumeNonceCommand,
) (merchantauth.ConsumeNonceResult, error) {
	now := time.Now()
	return merchantauth.ConsumeNonceResult{
		Status:    merchantauth.ConsumeNonceStatusConsumed,
		CreatedAt: now,
		ExpiresAt: now.Add(10 * time.Minute),
	}, nil
}

type paymentIntentSecretMAC struct{}

func (paymentIntentSecretMAC) ComputeHMAC(
	apikey.SecretEnvelope,
	apikey.SecretBinding,
	[]byte,
) ([]byte, error) {
	return bytes.Repeat([]byte{0x11}, sha256.Size), nil
}

func (paymentIntentSecretMAC) ComputeDummyHMAC(
	[]byte,
) ([]byte, error) {
	return bytes.Repeat([]byte{0x22}, sha256.Size), nil
}

func TestRegisterPaymentIntentRoutesAlwaysInstallsMerchantAuthentication(
	t *testing.T,
) {
	authenticator, err := merchantauth.NewAuthenticator(
		paymentIntentCredentialRepository{},
		paymentIntentSecretMAC{},
		nil,
		merchantauth.AuthenticatorOptions{},
	)
	if err != nil {
		t.Fatalf("NewAuthenticator(): %v", err)
	}
	httpAuthenticator, err := merchantauth.NewHTTPAuthenticator(
		authenticator,
		AdminClientIPContextResolver{},
		merchantauth.HTTPOptions{},
	)
	if err != nil {
		t.Fatalf("NewHTTPAuthenticator(): %v", err)
	}
	router := newMerchantAuthRouteTestRouter(t, nil)
	called := false
	business := http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		authenticated, ok :=
			merchantauth.AuthenticatedRequestFromContext(
				request.Context(),
			)
		if !ok ||
			authenticated.Principal.StoreID == "" ||
			authenticated.IdempotencyKeyHash == [sha256.Size]byte{} {
			t.Error("business handler lacks authenticated Store context")
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		called = true
		writer.WriteHeader(http.StatusNoContent)
	})
	if err := RegisterPaymentIntentRoutes(
		router,
		httpAuthenticator,
		business,
	); err != nil {
		t.Fatalf("RegisterPaymentIntentRoutes(): %v", err)
	}

	body := `{"order_id":"ORDER-1"}`
	request := httptest.NewRequest(
		http.MethodPost,
		paymentintent.CreatePath,
		strings.NewReader(body),
	)
	request.RemoteAddr = "198.51.100.8:43120"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(
		merchantauth.APIKeyHeaderName,
		"w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567",
	)
	request.Header.Set(
		merchantauth.TimestampHeaderName,
		strconv.FormatInt(time.Now().UTC().Unix(), 10),
	)
	// 32 zero bytes in canonical unpadded base64url form.
	request.Header.Set(
		merchantauth.NonceHeaderName,
		strings.Repeat("A", 43),
	)
	request.Header.Set(
		merchantauth.SignatureHeaderName,
		"v1="+hex.EncodeToString(
			bytes.Repeat([]byte{0x11}, sha256.Size),
		),
	)
	request.Header.Set(
		merchantauth.IdempotencyHeaderName,
		"idempotency-key-0001",
	)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNoContent || !called {
		t.Fatalf(
			"status=%d called=%t body=%s",
			recorder.Code,
			called,
			recorder.Body.String(),
		)
	}
}

func TestRegisterPaymentIntentRoutesRejectsInvalidConfiguration(
	t *testing.T,
) {
	router := newMerchantAuthRouteTestRouter(t, nil)
	if err := RegisterPaymentIntentRoutes(
		router,
		nil,
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	); !errors.Is(err, ErrInvalidPaymentIntentRoutes) {
		t.Fatalf("nil authenticator error = %v", err)
	}
}

func TestPaymentIntentRouteDoesNotNormalizeSignedPath(t *testing.T) {
	// Registration is already covered with a real authenticator above. Gin's
	// global route hardening must keep alternate spellings away from the route.
	router := newMerchantAuthRouteTestRouter(t, nil)
	router.POST(
		paymentintent.CreatePath,
		func(context *gin.Context) {
			context.Status(http.StatusNoContent)
		},
	)
	for _, target := range []string{
		paymentintent.CreatePath + "/",
		"/api/v1//payment-intents",
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, target, nil)
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf(
				"target=%q status=%d",
				target,
				recorder.Code,
			)
		}
	}
}
