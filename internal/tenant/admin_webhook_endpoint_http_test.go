package tenant

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpoint"
)

func TestDecodeAdminWebhookEndpointPayloadRejectsUnknownAndTrailingJSON(t *testing.T) {
	invalid := [][]byte{
		[]byte(`{"url":"https://hooks.example.com/pay","reason":"create endpoint","unknown":true}`),
		[]byte(`{"url":"https://hooks.example.com/pay","reason":"create endpoint"}{}`),
		[]byte(`{"expected_version":1,"reason":"rotate endpoint","grace_seconds":59}`),
	}
	for _, raw := range invalid {
		if _, ok := decodeAdminWebhookEndpointPayload(raw, "create"); ok {
			t.Fatalf("accepted invalid payload: %s", raw)
		}
	}
}

func TestDecodeAdminWebhookEndpointPayloadLifecycleShapes(t *testing.T) {
	tests := []struct{ action, body string }{
		{"create", `{"url":"https://hooks.example.com/pay","description":"orders","reason":"create endpoint"}`},
		{"verify", `{"expected_version":1,"reason":"verify endpoint"}`},
		{"activate", `{"expected_version":1,"verification_id":"019fab10-0000-7000-8000-000000000006","reason":"activate endpoint"}`},
		{"rotate", `{"expected_version":2,"grace_seconds":300,"reason":"rotate endpoint"}`},
		{"disable", `{"expected_version":3,"reason":"disable endpoint"}`},
	}
	for _, test := range tests {
		if _, ok := decodeAdminWebhookEndpointPayload([]byte(test.body), test.action); !ok {
			t.Fatalf("%s payload rejected", test.action)
		}
	}
}

func TestValidAdminWebhookEndpointNo(t *testing.T) {
	if !validAdminWebhookEndpointNo("whep_0123456789abcdef") {
		t.Fatal("valid public endpoint number rejected")
	}
	for _, value := range []string{"", "whep_short", "whep_0123456789abcde-", "inv_0123456789abcdef"} {
		if validAdminWebhookEndpointNo(value) {
			t.Fatalf("invalid endpoint number accepted: %q", value)
		}
	}
}

func TestAdminWebhookEndpointResponseDisclosesSecretOnceWithoutInternalIDs(t *testing.T) {
	secret := bytes.Repeat([]byte{0x7f}, 32)
	result := AdminWebhookEndpointResult{
		Endpoint: webhookendpoint.Endpoint{
			ID: "019fab10-0000-7000-8000-000000000006", MerchantID: "019fab10-0000-7000-8000-000000000007",
			StoreID: "019fab10-0000-7000-8000-000000000008", EndpointNo: "whep_0123456789abcdef",
			URL: "https://hooks.example.com/pay", Status: webhookendpoint.StatusPendingVerify, SecretVersion: 1, Version: 1,
		}, Secret: secret, SecretDisclosed: true,
	}
	w := httptest.NewRecorder()
	writeAdminWebhookEndpointResult(w, http.StatusCreated, result, "req_test")
	body := w.Body.String()
	if strings.Contains(body, result.Endpoint.ID) || strings.Contains(body, result.Endpoint.MerchantID) || strings.Contains(body, result.Endpoint.StoreID) {
		t.Fatal("response leaked an internal database identifier")
	}
	if !strings.Contains(body, `"webhook_secret":"f39_f39_f39_f39_f39_f39_f39_f39_f39_f39_f38"`) || !strings.Contains(body, `"secret_disclosed":true`) {
		t.Fatalf("one-time secret response = %s", body)
	}

	replayed := result
	replayed.Secret = nil
	replayed.SecretDisclosed = false
	replayed.Replayed = true
	replayed.RecoveryAction = "rotate_secret_then_update_consumer"
	w = httptest.NewRecorder()
	writeAdminWebhookEndpointResult(w, http.StatusOK, replayed, "req_test")
	if strings.Contains(w.Body.String(), "webhook_secret") || w.Header().Get("X-W2CPay-Idempotent-Replayed") != "true" {
		t.Fatalf("replay disclosed secret or omitted replay marker: %s", w.Body.String())
	}
}
