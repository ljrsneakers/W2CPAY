package paymentintent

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

	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
)

type creatorStub struct {
	calls  int
	input  CreateInput
	result CreatedPaymentIntent
	err    error
}

func (stub *creatorStub) Create(
	ctx context.Context,
	input CreateInput,
) (CreatedPaymentIntent, error) {
	stub.calls++
	stub.input = input
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return CreatedPaymentIntent{}, errors.New(
			"handler did not install a deadline",
		)
	}
	return stub.result, stub.err
}

type authenticatedResolverStub struct {
	value merchantauth.AuthenticatedRequest
	ok    bool
}

func (stub authenticatedResolverStub) ResolveAuthenticatedRequest(
	context.Context,
) (merchantauth.AuthenticatedRequest, bool) {
	return stub.value, stub.ok
}

func TestHTTPHandlerCreatesCryptoPricedPaymentIntent(t *testing.T) {
	body := validHTTPBody("USDT", "100")
	service := &creatorStub{result: validHTTPServiceResult(
		DispositionCreated,
	)}
	handler := newHTTPTestHandler(t, service, body)
	request := newPaymentIntentHTTPRequest(body)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusCreated {
		t.Fatalf(
			"status=%d body=%s",
			recorder.Code,
			recorder.Body.String(),
		)
	}
	if service.calls != 1 ||
		service.input.PricingCurrency != "USDT" ||
		service.input.PricingAmount != "100" ||
		service.input.PaymentNetwork != "TRON" ||
		service.input.PaymentAsset != "USDT" ||
		service.input.APIKeyID != testAPIKeyID ||
		service.input.StoreID != testStoreID {
		t.Fatalf("calls=%d input=%#v", service.calls, service.input)
	}
	if recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("Referrer-Policy") != "no-referrer" ||
		!strings.HasPrefix(
			recorder.Header().Get(RequestIDHeaderName),
			"req_",
		) {
		t.Fatalf("headers=%v", recorder.Header())
	}

	var response map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	data, ok := response["data"].(map[string]any)
	if !ok {
		t.Fatalf("response data=%#v", response["data"])
	}
	pricing := data["pricing"].(map[string]any)
	payment := data["payment"].(map[string]any)
	if _, amountIsString := pricing["amount"].(string); !amountIsString {
		t.Fatalf("pricing amount type=%T", pricing["amount"])
	}
	for _, field := range []string{
		"base_amount",
		"expected_amount",
		"received_amount",
		"confirmed_amount",
	} {
		if _, amountIsString := payment[field].(string); !amountIsString {
			t.Fatalf("%s type=%T", field, payment[field])
		}
	}
	encoded := recorder.Body.String()
	for _, internalID := range []string{
		testAPIKeyID,
		testMerchantID,
		testStoreID,
	} {
		if strings.Contains(encoded, internalID) {
			t.Fatalf("response exposed internal ID %q", internalID)
		}
	}
}

func TestHTTPHandlerMarksResourceReplay(t *testing.T) {
	body := validHTTPBody("USD", "129.99")
	service := &creatorStub{result: validHTTPServiceResult(
		DispositionReplayed,
	)}
	handler := newHTTPTestHandler(t, service, body)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, newPaymentIntentHTTPRequest(body))

	if recorder.Code != http.StatusOK ||
		recorder.Header().Get(IdempotentReplayHeaderName) != "true" {
		t.Fatalf(
			"status=%d replay=%q body=%s",
			recorder.Code,
			recorder.Header().Get(IdempotentReplayHeaderName),
			recorder.Body.String(),
		)
	}
}

func TestHTTPHandlerRejectsUnsignedBodySubstitution(t *testing.T) {
	signedBody := validHTTPBody("USD", "100")
	actualBody := validHTTPBody("USD", "101")
	service := &creatorStub{result: validHTTPServiceResult(
		DispositionCreated,
	)}
	handler := newHTTPTestHandler(t, service, signedBody)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(
		recorder,
		newPaymentIntentHTTPRequest(actualBody),
	)

	if recorder.Code != http.StatusServiceUnavailable ||
		service.calls != 0 ||
		!strings.Contains(
			recorder.Body.String(),
			`"code":"SERVICE_UNAVAILABLE"`,
		) {
		t.Fatalf(
			"status=%d calls=%d body=%s",
			recorder.Code,
			service.calls,
			recorder.Body.String(),
		)
	}
}

func TestHTTPHandlerStrictlyRejectsAmbiguousOrLegacyPayloads(t *testing.T) {
	valid := validHTTPBody("USD", "129.99")
	tests := map[string]string{
		"legacy fiat-only top level": `{
			"order_id":"ORDER-10001",
			"amount":"129.99",
			"currency":"USD",
			"network":"TRON",
			"asset":"USDT"
		}`,
		"callback URL is not accepted": strings.Replace(
			valid,
			`"return_url":`,
			`"callback_url":"https://attacker.example/callback","return_url":`,
			1,
		),
		"duplicate pricing field": strings.Replace(
			valid,
			`"currency":"USD"`,
			`"currency":"USD","currency":"USDT"`,
			1,
		),
		"amount must be string": strings.Replace(
			valid,
			`"amount":"129.99"`,
			`"amount":129.99`,
			1,
		),
		"nested duplicate metadata": strings.Replace(
			valid,
			`"metadata":{"customer_id":"10028"}`,
			`"metadata":{"nested":{"x":1,"x":2}}`,
			1,
		),
		"fractional expiry": strings.Replace(
			valid,
			`"expires_in":900`,
			`"expires_in":900.0`,
			1,
		),
		"trailing JSON": valid + `{}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			service := &creatorStub{
				result: validHTTPServiceResult(
					DispositionCreated,
				),
			}
			handler := newHTTPTestHandler(t, service, body)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newPaymentIntentHTTPRequest(body),
			)
			if recorder.Code != http.StatusBadRequest ||
				service.calls != 0 ||
				!strings.Contains(
					recorder.Body.String(),
					`"code":"INVALID_REQUEST"`,
				) {
				t.Fatalf(
					"status=%d calls=%d body=%s",
					recorder.Code,
					service.calls,
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestHTTPHandlerMapsStableErrorsWithoutDetails(t *testing.T) {
	body := validHTTPBody("USD", "129.99")
	tests := []struct {
		err        error
		status     int
		code       string
		retryAfter string
	}{
		{
			err:    ErrIdempotencyConflict,
			status: http.StatusConflict,
			code:   "IDEMPOTENCY_CONFLICT",
		},
		{
			err:        ErrRequestInProgress,
			status:     http.StatusConflict,
			code:       "REQUEST_IN_PROGRESS",
			retryAfter: "1",
		},
		{
			err:    ErrReturnURLNotAllowed,
			status: http.StatusUnprocessableEntity,
			code:   "RETURN_URL_NOT_ALLOWED",
		},
		{
			err:    errors.New("postgres password=secret"),
			status: http.StatusServiceUnavailable,
			code:   "SERVICE_UNAVAILABLE",
		},
	}
	for _, test := range tests {
		t.Run(test.code, func(t *testing.T) {
			service := &creatorStub{err: test.err}
			handler := newHTTPTestHandler(t, service, body)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newPaymentIntentHTTPRequest(body),
			)
			if recorder.Code != test.status ||
				recorder.Header().Get("Retry-After") !=
					test.retryAfter ||
				!strings.Contains(
					recorder.Body.String(),
					`"code":"`+test.code+`"`,
				) ||
				strings.Contains(
					recorder.Body.String(),
					"password",
				) {
				t.Fatalf(
					"status=%d headers=%v body=%s",
					recorder.Code,
					recorder.Header(),
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestNewHTTPHandlerRejectsTypedNilDependencies(t *testing.T) {
	var typedNil *creatorStub
	handler, err := NewHTTPHandler(
		typedNil,
		authenticatedResolverStub{ok: true},
		DefaultHTTPOptions(),
	)
	if handler != nil ||
		!errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("NewHTTPHandler()=%#v, %v", handler, err)
	}
}

func validHTTPBody(currency, amount string) string {
	return `{
		"order_id":"ORDER-10001",
		"pricing":{"currency":"` + currency + `","amount":"` + amount + `"},
		"payment_method":{"network":"TRON","asset":"USDT"},
		"description":"Order ORDER-10001",
		"webhook_endpoint_id":"whep_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
		"return_url":"https://shop.example.com/order/success",
		"expires_in":900,
		"metadata":{"customer_id":"10028"}
	}`
}

func newHTTPTestHandler(
	t *testing.T,
	service Creator,
	signedBody string,
) *HTTPHandler {
	t.Helper()
	hash := sha256.Sum256([]byte(signedBody))
	handler, err := NewHTTPHandler(
		service,
		authenticatedResolverStub{
			ok: true,
			value: merchantauth.AuthenticatedRequest{
				Principal: merchantauth.Principal{
					APIKeyID:        testAPIKeyID,
					MerchantID:      testMerchantID,
					StoreID:         testStoreID,
					APIKeyVersion:   1,
					MerchantVersion: 2,
					StoreVersion:    3,
				},
				IdempotencyKeyHash: sha256.Sum256(
					[]byte("idempotency-key-0001"),
				),
				BodySHA256: hash,
				ClientIP:   netip.MustParseAddr("203.0.113.10"),
			},
		},
		HTTPOptions{
			MaxBodyBytes:   DefaultMaxBodyBytes,
			RequestTimeout: time.Second,
			RequestIDEntropy: bytes.NewReader(
				bytes.Repeat([]byte{0x51}, 16),
			),
		},
	)
	if err != nil {
		t.Fatalf("NewHTTPHandler(): %v", err)
	}
	return handler
}

func newPaymentIntentHTTPRequest(body string) *http.Request {
	request := httptest.NewRequest(
		http.MethodPost,
		CreatePath,
		strings.NewReader(body),
	)
	request.Header.Set(
		"Content-Type",
		"application/json; charset=utf-8",
	)
	return request
}

func validHTTPServiceResult(
	disposition string,
) CreatedPaymentIntent {
	now := time.Now().UTC()
	return CreatedPaymentIntent{
		Disposition: disposition,
		Data: CreateResponseData{
			PaymentID:      "pi_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
			InvoiceNo:      "inv_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
			AttemptNo:      1,
			OrderID:        "ORDER-10001",
			Status:         "PENDING",
			InvoiceVersion: 1,
			Pricing: PricingResponse{
				Currency: "USDT",
				Amount:   "100",
			},
			Payment: PaymentResponse{
				Network:         "TRON",
				Standard:        "TRC20",
				Asset:           "USDT",
				Contract:        OfficialTRC20USDT,
				Address:         testTRONAddress,
				BaseAmount:      "100",
				ExpectedAmount:  "100.0001",
				ReceivedAmount:  "0",
				ConfirmedAmount: "0",
			},
			Quote: QuoteResponse{
				Rate:          "1",
				RateDirection: RateDirection,
				Source:        "TEST",
				ExpiresAt:     now.Add(time.Minute),
				LockedAt:      now,
				AmountLocked:  true,
			},
			ExpiresAt:   now.Add(15 * time.Minute),
			CheckoutURL: "https://pay.example.com/checkout/token",
		},
	}
}
