package webhookverify

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

type goldenVector struct {
	SecretBase64URL string            `json:"secret_base64url"`
	Timestamp       string            `json:"timestamp"`
	EventID         string            `json:"event_id"`
	DeliveryID      string            `json:"delivery_id"`
	RawBody         string            `json:"raw_body_utf8"`
	Signature       string            `json:"signature"`
	Headers         map[string]string `json:"headers"`
}

func TestGoldenVector(t *testing.T) {
	encoded, err := os.ReadFile("../../docs/examples/golden/webhook-signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector goldenVector
	if err := json.Unmarshal(encoded, &vector); err != nil {
		t.Fatal(err)
	}
	headers := make(http.Header)
	for name, value := range vector.Headers {
		headers.Add(name, value)
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(vector.SecretBase64URL)
	if err != nil || len(secret) != 32 || base64.RawURLEncoding.EncodeToString(secret) != vector.SecretBase64URL {
		t.Fatalf("invalid canonical Webhook Secret fixture")
	}
	result, err := (Verifier{Clock: func() time.Time {
		return time.Unix(1785232800, 0)
	}}).Verify(headers, []byte(vector.RawBody), secret)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if vector.Signature != headers.Get(SignatureHeader) || result.Event != "payment.paid" ||
		result.DeliveryID != vector.DeliveryID || result.SecretVersion != 3 ||
		result.Timestamp.Unix() != 1785232800 {
		t.Fatalf("unexpected authenticated result: %#v", result)
	}
}

func TestVerifyRejectsRawBodyMutation(t *testing.T) {
	verifier, headers, secret, body := fixture()
	body = append(body, '\n')
	_, err := verifier.Verify(headers, body, secret)
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("Verify() error = %v; want signature mismatch", err)
	}
}

func TestVerifyRejectsDuplicateAndCombinedHeaders(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(http.Header)
	}{
		{"duplicate signature", func(h http.Header) { h.Add(SignatureHeader, h.Get(SignatureHeader)) }},
		{"combined event", func(h http.Header) { h.Set(EventHeader, "payment.paid,payment.refunded") }},
		{"trimmed timestamp ambiguity", func(h http.Header) { h.Set(TimestampHeader, " 1785232800") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			verifier, headers, secret, body := fixture()
			test.mutate(headers)
			_, err := verifier.Verify(headers, body, secret)
			if !errors.Is(err, ErrMalformedHeaders) {
				t.Fatalf("Verify() error = %v; want malformed headers", err)
			}
		})
	}
}

func TestVerifyRejectsNonCanonicalSignature(t *testing.T) {
	for _, signature := range []string{
		"v1=EF30D552D74BDB8836370C11D314FA367ADF75CD705DF187D0BE68BB993E4692",
		"ef30d552d74bdb8836370c11d314fa367adf75cd705df187d0be68bb993e4692",
		"v1=xyz",
	} {
		verifier, headers, secret, body := fixture()
		headers.Set(SignatureHeader, signature)
		_, err := verifier.Verify(headers, body, secret)
		if !errors.Is(err, ErrSignatureMismatch) {
			t.Fatalf("signature %q error = %v; want mismatch", signature, err)
		}
	}
}

func TestVerifyTimestampWindow(t *testing.T) {
	for _, test := range []struct {
		name    string
		nowUnix int64
		wantErr bool
	}{
		{"lower boundary accepted", 1785232800 - 300, false},
		{"upper boundary accepted", 1785232800 + 300, false},
		{"too old", 1785232800 + 301, true},
		{"too far in future", 1785232800 - 301, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			verifier, headers, secret, body := fixture()
			verifier.Clock = func() time.Time { return time.Unix(test.nowUnix, 0) }
			_, err := verifier.Verify(headers, body, secret)
			if test.wantErr && !errors.Is(err, ErrTimestampOutsideWindow) {
				t.Fatalf("Verify() error = %v; want timestamp rejection", err)
			}
			if !test.wantErr && err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
		})
	}
}

func TestVerifyRequiresExactSecretSizeAndSupportedProtocol(t *testing.T) {
	verifier, headers, secret, body := fixture()
	if _, err := verifier.Verify(headers, body, secret[:31]); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("short secret error = %v", err)
	}
	headers.Set(WebhookVersionHeader, "2027-01-01")
	if _, err := verifier.Verify(headers, body, secret); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("protocol error = %v", err)
	}
}

func fixture() (Verifier, http.Header, []byte, []byte) {
	headers := make(http.Header)
	headers.Set(EventHeader, "payment.paid")
	headers.Set(DeliveryHeader, "whd_00000000000000000000000000000001")
	headers.Set(TimestampHeader, "1785232800")
	headers.Set(SignatureHeader, "v1=c4350acd195225baaf48f7183d3fece2c01e66a4f541de7956a2734276ac9162")
	headers.Set(WebhookVersionHeader, ProtocolVersion)
	headers.Set(SecretVersionHeader, "3")
	return Verifier{
			MaxSkew: 5 * time.Minute,
			Clock:   func() time.Time { return time.Unix(1785232800, 0) },
		}, headers, []byte("0123456789abcdef0123456789abcdef"),
		[]byte(`{"id":"evt_00000000000000000000000000000001","type":"payment.paid","created_at":"2026-07-28T15:20:00.000000Z","data":{"invoice_no":"inv_01ARZ3NDEKTSV4RRFFQ69G5FAV","invoice_version":4,"order_id":"ORDER-GOLDEN-1001","status":"PAID","funding_outcome":"EXACT","amount":"130.0007"}}`)
}
