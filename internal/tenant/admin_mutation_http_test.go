package tenant

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func validAdminWriteUpdateMerchantBody() string {
	return `{"expected_version":1,"name":"Merchant Updated","timezone":"Asia/Shanghai","default_pricing_currency":"EUR","default_markup_bps":250,"reason":"Replace disabled Merchant configuration"}`
}

func validAdminWriteUpdateStoreBody() string {
	return `{"expected_version":1,"name":"Store Updated","domain":"updated.example.com","default_pricing_currency":"USDT","matching_mode":"EXCLUSIVE_ADDRESS","invoice_ttl_seconds":1200,"late_payment_window_seconds":172800,"markup_bps":75,"reason":"Replace disabled Store configuration"}`
}

func validAdminWriteActivationBody() string {
	return `{"expected_version":1,"reason":"Activate reviewed resource"}`
}

func TestAdminWriteHTTPUpdateMerchantUsesPUTAndReturns200(t *testing.T) {
	fixture := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0x31}, 64)),
	)
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test",
		validAdminWriteUpdateMerchantBody(),
	)
	request.Method = http.MethodPut
	request.SetPathValue("merchant_no", "m_test")
	recorder := httptest.NewRecorder()

	fixture.handler.UpdateMerchant(recorder, request)

	if recorder.Code != http.StatusOK ||
		fixture.service.updateMerchantCalls != 1 ||
		fixture.service.updateMerchantInput.ExpectedVersion != 1 ||
		fixture.service.updateMerchantInput.PricingCurrency != "EUR" ||
		fixture.service.updateMerchantInput.MerchantNo != "m_test" {
		t.Fatalf(
			"status=%d body=%s calls=%d command=%+v",
			recorder.Code,
			recorder.Body.String(),
			fixture.service.updateMerchantCalls,
			fixture.service.updateMerchantInput,
		)
	}
	if !strings.Contains(recorder.Body.String(), `"version":2`) {
		t.Fatalf("version missing from response: %s", recorder.Body.String())
	}
}

func TestAdminWriteHTTPUpdateStoreUsesCompoundPublicPath(t *testing.T) {
	fixture := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0x32}, 64)),
	)
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores/s_test",
		validAdminWriteUpdateStoreBody(),
	)
	request.Method = http.MethodPut
	request.SetPathValue("merchant_no", "m_test")
	request.SetPathValue("store_no", "s_test")
	recorder := httptest.NewRecorder()

	fixture.handler.UpdateStore(recorder, request)

	command := fixture.service.updateStoreInput
	if recorder.Code != http.StatusOK ||
		fixture.service.updateStoreCalls != 1 ||
		command.MerchantNo != "m_test" ||
		command.StoreNo != "s_test" ||
		command.ExpectedVersion != 1 ||
		command.PricingCurrency != "USDT" ||
		command.MatchingMode != "EXCLUSIVE_ADDRESS" {
		t.Fatalf(
			"status=%d body=%s calls=%d command=%+v",
			recorder.Code,
			recorder.Body.String(),
			fixture.service.updateStoreCalls,
			command,
		)
	}
}

func TestAdminWriteHTTPActivationIsExplicitPOSTAndReplaysAs200(t *testing.T) {
	fixture := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0x33}, 64)),
	)
	fixture.service.activateStoreResult.Replayed = true
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores/s_test/actions/activate",
		validAdminWriteActivationBody(),
	)
	request.SetPathValue("merchant_no", "m_test")
	request.SetPathValue("store_no", "s_test")
	recorder := httptest.NewRecorder()

	fixture.handler.ActivateStore(recorder, request)

	if recorder.Code != http.StatusOK ||
		recorder.Header().Get("X-W2CPay-Idempotent-Replayed") != "true" ||
		fixture.service.activateStoreCalls != 1 ||
		fixture.service.activateStoreInput.ExpectedVersion != 1 {
		t.Fatalf(
			"status=%d headers=%v body=%s calls=%d command=%+v",
			recorder.Code,
			recorder.Header(),
			recorder.Body.String(),
			fixture.service.activateStoreCalls,
			fixture.service.activateStoreInput,
		)
	}
}

func TestAdminWriteHTTPMutationRejectsWrongMethodBeforeService(t *testing.T) {
	fixture := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0x34}, 64)),
	)
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test",
		validAdminWriteUpdateMerchantBody(),
	)
	request.SetPathValue("merchant_no", "m_test")
	recorder := httptest.NewRecorder()

	fixture.handler.UpdateMerchant(recorder, request)

	if recorder.Code != http.StatusForbidden ||
		fixture.service.updateMerchantCalls != 0 {
		t.Fatalf(
			"status=%d body=%s calls=%d",
			recorder.Code,
			recorder.Body.String(),
			fixture.service.updateMerchantCalls,
		)
	}
}

func TestAdminWriteHTTPMutationStrictJSONExcludesOtherSecurityDomains(
	t *testing.T,
) {
	merchantCases := []string{
		strings.Replace(
			validAdminWriteUpdateMerchantBody(),
			`"expected_version":1`,
			`"expected_version":1.0`,
			1,
		),
		strings.Replace(
			validAdminWriteUpdateMerchantBody(),
			`"expected_version":1`,
			`"expected_version":1,"expected_version":1`,
			1,
		),
		strings.TrimSuffix(validAdminWriteUpdateMerchantBody(), "}") +
			`,"status":"ACTIVE"}`,
		strings.TrimSuffix(validAdminWriteUpdateMerchantBody(), "}") +
			`,"network":"TRON"}`,
		strings.TrimSuffix(validAdminWriteUpdateMerchantBody(), "}") +
			`,"settlement_asset":"USDT"}`,
	}
	for index, raw := range merchantCases {
		if payload, ok := decodeUpdateMerchantPayload([]byte(raw)); ok {
			t.Fatalf("merchant case %d accepted: %+v", index, payload)
		}
	}

	storeCases := []string{
		strings.TrimSuffix(validAdminWriteUpdateStoreBody(), "}") +
			`,"status":"ACTIVE"}`,
		strings.TrimSuffix(validAdminWriteUpdateStoreBody(), "}") +
			`,"success_url":"https://updated.example.com/success"}`,
		strings.TrimSuffix(validAdminWriteUpdateStoreBody(), "}") +
			`,"logo_url":"https://cdn.example.com/logo.png"}`,
		strings.TrimSuffix(validAdminWriteUpdateStoreBody(), "}") +
			`,"allowed_origins":["https://updated.example.com"]}`,
		strings.TrimSuffix(validAdminWriteUpdateStoreBody(), "}") +
			`,"allowed_ips":["203.0.113.0/24"]}`,
		strings.TrimSuffix(validAdminWriteUpdateStoreBody(), "}") +
			`,"checkout_settings":{}}`,
		strings.TrimSuffix(validAdminWriteUpdateStoreBody(), "}") +
			`,"asset":"USDT","network":"TRON"}`,
	}
	for index, raw := range storeCases {
		if payload, ok := decodeUpdateStorePayload([]byte(raw)); ok {
			t.Fatalf("Store case %d accepted: %+v", index, payload)
		}
	}

	activationCases := []string{
		`{"expected_version":0,"reason":"Activate reviewed resource"}`,
		`{"expected_version":1.5,"reason":"Activate reviewed resource"}`,
		`{"expected_version":1,"reason":"Activate reviewed resource","status":"ACTIVE"}`,
		`{"expected_version":1,"reason":"Activate reviewed resource"}{}`,
	}
	for index, raw := range activationCases {
		if payload, ok := decodeAdminActivationPayload([]byte(raw)); ok {
			t.Fatalf("activation case %d accepted: %+v", index, payload)
		}
	}
}

func TestAdminWriteHTTPMutationAcceptsFiatAndCryptoPricingSyntax(t *testing.T) {
	for _, code := range []string{"USD", "EUR", "USDT", "BTC", "USDC2"} {
		raw := strings.Replace(
			validAdminWriteUpdateMerchantBody(),
			`"EUR"`,
			`"`+code+`"`,
			1,
		)
		payload, ok := decodeUpdateMerchantPayload([]byte(raw))
		if !ok || payload.pricingCurrency != code {
			t.Fatalf("code=%s payload=%+v valid=%v", code, payload, ok)
		}
	}
}

func TestAdminWriteHTTPMapsGranularMutationConflicts(t *testing.T) {
	for _, test := range []struct {
		err      error
		wantCode string
	}{
		{ErrAdminWriteIdempotencyConflict, "IDEMPOTENCY_CONFLICT"},
		{ErrAdminWriteVersionConflict, "VERSION_CONFLICT"},
		{ErrAdminWriteInvalidStateTransition, "INVALID_STATE_TRANSITION"},
		{ErrAdminWriteActivationNotReady, "ACTIVATION_NOT_READY"},
		{ErrAdminWritePricingCurrencyUnavailable, "PRICING_CURRENCY_UNAVAILABLE"},
	} {
		recorder := httptest.NewRecorder()
		writeAdminWriteServiceError(recorder, test.err)
		if recorder.Code != http.StatusConflict ||
			!strings.Contains(recorder.Body.String(), `"`+test.wantCode+`"`) {
			t.Fatalf(
				"error=%v status=%d body=%s",
				test.err,
				recorder.Code,
				recorder.Body.String(),
			)
		}
	}

	recorder := httptest.NewRecorder()
	writeAdminWriteServiceError(recorder, errors.New("database detail"))
	if recorder.Code != http.StatusServiceUnavailable ||
		strings.Contains(recorder.Body.String(), "database detail") {
		t.Fatalf("unavailable status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}
