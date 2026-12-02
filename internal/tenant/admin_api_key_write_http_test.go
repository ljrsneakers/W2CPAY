package tenant

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

type adminAPIKeyWriteOperationsHTTPStub struct {
	create func(
		context.Context,
		*auth.Authorization,
		CreateAdminAPIKeyCommand,
	) (CreateAdminAPIKeyResult, error)
	revoke func(
		context.Context,
		*auth.Authorization,
		RevokeAdminAPIKeyCommand,
	) (RevokeAdminAPIKeyResult, error)
	createCalls int
	revokeCalls int
	createInput CreateAdminAPIKeyCommand
	revokeInput RevokeAdminAPIKeyCommand
}

func (stub *adminAPIKeyWriteOperationsHTTPStub) CreateAPIKey(
	ctx context.Context,
	authorization *auth.Authorization,
	command CreateAdminAPIKeyCommand,
) (CreateAdminAPIKeyResult, error) {
	stub.createCalls++
	stub.createInput = command
	if stub.create == nil {
		return CreateAdminAPIKeyResult{}, errors.New("unexpected create")
	}
	return stub.create(ctx, authorization, command)
}

func (stub *adminAPIKeyWriteOperationsHTTPStub) RevokeAPIKey(
	ctx context.Context,
	authorization *auth.Authorization,
	command RevokeAdminAPIKeyCommand,
) (RevokeAdminAPIKeyResult, error) {
	stub.revokeCalls++
	stub.revokeInput = command
	if stub.revoke == nil {
		return RevokeAdminAPIKeyResult{}, errors.New("unexpected revoke")
	}
	return stub.revoke(ctx, authorization, command)
}

func TestAdminAPIKeyWriteHTTPFirstResponseUsesOnlyAPISecretAndNoStore(
	t *testing.T,
) {
	boundary := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0xa1}, 64)),
	).handler
	issued := validAdminAPIKeyIssuedSecret()
	secretStorage := issued.Secret
	firstMetadata := validAdminAPIKeyTestMetadata(
		adminAPIKeyTestKeyID,
		"ACTIVE",
		1,
	)
	firstMetadata.SecretFingerprint = issued.SecretFingerprint
	service := &adminAPIKeyWriteOperationsHTTPStub{
		create: func(
			context.Context,
			*auth.Authorization,
			CreateAdminAPIKeyCommand,
		) (CreateAdminAPIKeyResult, error) {
			return CreateAdminAPIKeyResult{
				APIKey:          firstMetadata,
				Secret:          secretStorage,
				SecretDisclosed: true,
			}, nil
		},
	}
	handler, err := NewAdminAPIKeyWriteHTTPHandler(service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores/s_test/api-keys",
		validAdminAPIKeyCreateHTTPBody(),
	)
	request.SetPathValue("merchant_no", "m_test")
	request.SetPathValue("store_no", "s_test")
	recorder := httptest.NewRecorder()

	handler.CreateAPIKey(recorder, request)

	body := recorder.Body.String()
	if recorder.Code != http.StatusCreated ||
		!strings.Contains(body, `"api_secret":"`+string(validAdminAPIKeyIssuedSecret().Secret)+`"`) ||
		!strings.Contains(body, `"secret_disclosed":true`) {
		t.Fatalf("status=%d body=%s", recorder.Code, body)
	}
	assertAdminAPIKeyHTTPSecretFieldSafety(t, body, true)
	if recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("Pragma") != "no-cache" ||
		recorder.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unsafe response headers: %#v", recorder.Header())
	}
	assertAdminAPIKeyZeroed(t, "HTTP response Secret", secretStorage)
}

func TestAdminAPIKeyWriteHTTPReplayNeverContainsAnySecretField(t *testing.T) {
	boundary := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0xa2}, 64)),
	).handler
	service := &adminAPIKeyWriteOperationsHTTPStub{
		create: func(
			context.Context,
			*auth.Authorization,
			CreateAdminAPIKeyCommand,
		) (CreateAdminAPIKeyResult, error) {
			return CreateAdminAPIKeyResult{
				APIKey: validAdminAPIKeyTestMetadata(
					adminAPIKeyTestKeyID,
					"ACTIVE",
					1,
				),
				SecretDisclosed: false,
				RecoveryAction:  adminAPIKeyRecoveryAction,
				Replayed:        true,
			}, nil
		},
	}
	handler, err := NewAdminAPIKeyWriteHTTPHandler(service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores/s_test/api-keys",
		validAdminAPIKeyCreateHTTPBody(),
	)
	request.SetPathValue("merchant_no", "m_test")
	request.SetPathValue("store_no", "s_test")
	recorder := httptest.NewRecorder()

	handler.CreateAPIKey(recorder, request)

	body := recorder.Body.String()
	if recorder.Code != http.StatusOK ||
		recorder.Header().Get("X-W2CPay-Idempotent-Replayed") != "true" ||
		!strings.Contains(body, `"secret_disclosed":false`) ||
		!strings.Contains(
			body,
			`"recovery_action":"create_new_key_then_revoke_old"`,
		) {
		t.Fatalf("status=%d headers=%v body=%s", recorder.Code, recorder.Header(), body)
	}
	assertAdminAPIKeyHTTPSecretFieldSafety(t, body, false)
}

func TestAdminAPIKeyWriteHTTPRejectsStrictCreateJSON(t *testing.T) {
	valid := validAdminAPIKeyCreateHTTPBody()
	tests := []struct {
		name string
		body string
	}{
		{name: "unknown", body: strings.TrimSuffix(valid, "}") + `,"extra":true}`},
		{name: "duplicate", body: strings.Replace(valid, `"reason":`, `"reason":"first","reason":`, 1)},
		{name: "missing permissions", body: `{"allowed_ips":[],"reason":"Create key"}`},
		{name: "null permissions", body: `{"permissions":null,"allowed_ips":[],"reason":"Create key"}`},
		{name: "wrong permission", body: strings.Replace(valid, adminAPIKeyPermission, "invoice.read", 1)},
		{name: "multiple permissions", body: strings.Replace(valid, `["`+adminAPIKeyPermission+`"]`, `["`+adminAPIKeyPermission+`","invoice.read"]`, 1)},
		{name: "duplicate canonical CIDR", body: strings.Replace(valid, `["192.0.2.10/24"]`, `["192.0.2.10/24","192.0.2.20/24"]`, 1)},
		{name: "IPv4-compatible dotted IPv6", body: strings.Replace(valid, `"192.0.2.10/24"`, `"::192.0.2.1/128"`, 1)},
		{name: "IPv4-compatible hexadecimal IPv6", body: strings.Replace(valid, `"192.0.2.10/24"`, `"::c000:201/128"`, 1)},
		{name: "non UTC expiry", body: strings.TrimSuffix(valid, "}") + `,"expires_at":"2026-07-31T13:00:00+01:00"}`},
		{name: "seven fractional digits", body: strings.TrimSuffix(valid, "}") + `,"expires_at":"2026-07-31T12:00:00.1234567Z"}`},
		{name: "nine fractional digits", body: strings.TrimSuffix(valid, "}") + `,"expires_at":"2026-07-31T12:00:00.123456789Z"}`},
		{name: "null expiry", body: strings.TrimSuffix(valid, "}") + `,"expires_at":null}`},
		{name: "reason whitespace", body: strings.Replace(valid, `"Create API key"`, `"Create API key "`, 1)},
		{name: "reason API secret", body: strings.Replace(valid, `"Create API key"`, `"Leaked w2c_sk_live_abcdef"`, 1)},
		{name: "reason compact JWT", body: strings.Replace(valid, `"Create API key"`, `"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.0123456789abcdef"`, 1)},
		{name: "trailing JSON", body: valid + `{}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			boundary := newAdminWriteHTTPFixture(
				t,
				bytes.NewReader(bytes.Repeat([]byte{0xa3}, 64)),
			).handler
			service := &adminAPIKeyWriteOperationsHTTPStub{}
			handler, err := NewAdminAPIKeyWriteHTTPHandler(service, boundary)
			if err != nil {
				t.Fatal(err)
			}
			request, _ := newValidAdminWriteHTTPRequest(
				t,
				"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores/s_test/api-keys",
				test.body,
			)
			request.SetPathValue("merchant_no", "m_test")
			request.SetPathValue("store_no", "s_test")
			recorder := httptest.NewRecorder()
			handler.CreateAPIKey(recorder, request)
			if recorder.Code != http.StatusBadRequest ||
				service.createCalls != 0 {
				t.Fatalf(
					"status=%d calls=%d body=%s",
					recorder.Code,
					service.createCalls,
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestAdminAPIKeyWriteHTTPAcceptsCanonicalMicrosecondExpiry(t *testing.T) {
	boundary := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0xa6}, 64)),
	).handler
	service := &adminAPIKeyWriteOperationsHTTPStub{
		create: func(
			_ context.Context,
			_ *auth.Authorization,
			command CreateAdminAPIKeyCommand,
		) (CreateAdminAPIKeyResult, error) {
			item := validAdminAPIKeyTestMetadata(
				adminAPIKeyTestKeyID,
				"ACTIVE",
				1,
			)
			item.ExpiresAt = cloneAdminAPIKeyTime(command.ExpiresAt)
			return CreateAdminAPIKeyResult{
				APIKey:         item,
				RecoveryAction: adminAPIKeyRecoveryAction,
				Replayed:       true,
			}, nil
		},
	}
	handler, err := NewAdminAPIKeyWriteHTTPHandler(service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSuffix(validAdminAPIKeyCreateHTTPBody(), "}") +
		`,"expires_at":"2026-07-31T12:00:00.123456Z"}`
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores/s_test/api-keys",
		body,
	)
	request.SetPathValue("merchant_no", "m_test")
	request.SetPathValue("store_no", "s_test")
	recorder := httptest.NewRecorder()

	handler.CreateAPIKey(recorder, request)

	if recorder.Code != http.StatusOK ||
		service.createCalls != 1 ||
		service.createInput.ExpiresAt == nil ||
		service.createInput.ExpiresAt.Nanosecond() != 123456000 ||
		service.createInput.ExpiresAt.Location() != time.UTC {
		t.Fatalf(
			"status=%d calls=%d expiry=%#v body=%s",
			recorder.Code,
			service.createCalls,
			service.createInput.ExpiresAt,
			recorder.Body.String(),
		)
	}
}

func TestAdminAPIKeyWriteHTTPRevokeCASAndErrorMapping(t *testing.T) {
	boundary := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0xa4}, 64)),
	).handler
	service := &adminAPIKeyWriteOperationsHTTPStub{
		revoke: func(
			context.Context,
			*auth.Authorization,
			RevokeAdminAPIKeyCommand,
		) (RevokeAdminAPIKeyResult, error) {
			return RevokeAdminAPIKeyResult{
				APIKey: validAdminAPIKeyTestMetadata(
					adminAPIKeyTestKeyID,
					"REVOKED",
					2,
				),
				Replayed: true,
			}, nil
		},
	}
	handler, err := NewAdminAPIKeyWriteHTTPHandler(service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores/s_test/api-keys/"+
			adminAPIKeyTestKeyID+"/actions/revoke",
		`{"expected_version":1,"reason":"Rotate compromised key"}`,
	)
	request.SetPathValue("merchant_no", "m_test")
	request.SetPathValue("store_no", "s_test")
	request.SetPathValue("key_id", adminAPIKeyTestKeyID)
	recorder := httptest.NewRecorder()

	handler.RevokeAPIKey(recorder, request)

	if recorder.Code != http.StatusOK ||
		service.revokeInput.ExpectedVersion != 1 ||
		service.revokeInput.KeyID != adminAPIKeyTestKeyID ||
		recorder.Header().Get("X-W2CPay-Idempotent-Replayed") != "true" {
		t.Fatalf(
			"status=%d command=%+v body=%s",
			recorder.Code,
			service.revokeInput,
			recorder.Body.String(),
		)
	}

	service.revoke = func(
		context.Context,
		*auth.Authorization,
		RevokeAdminAPIKeyCommand,
	) (RevokeAdminAPIKeyResult, error) {
		return RevokeAdminAPIKeyResult{
			APIKey: validAdminAPIKeyTestMetadata(
				adminAPIKeyTestKeyID,
				"REVOKED",
				3,
			),
		}, nil
	}
	request, _ = newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/revoke",
		`{"expected_version":1,"reason":"Reject impossible lifecycle response"}`,
	)
	request.SetPathValue("merchant_no", "m_test")
	request.SetPathValue("store_no", "s_test")
	request.SetPathValue("key_id", adminAPIKeyTestKeyID)
	recorder = httptest.NewRecorder()
	handler.RevokeAPIKey(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable ||
		strings.Contains(recorder.Body.String(), `"data"`) {
		t.Fatalf(
			"version=3 response status=%d body=%s",
			recorder.Code,
			recorder.Body.String(),
		)
	}

	service.revoke = func(
		context.Context,
		*auth.Authorization,
		RevokeAdminAPIKeyCommand,
	) (RevokeAdminAPIKeyResult, error) {
		return RevokeAdminAPIKeyResult{}, ErrAdminWriteVersionConflict
	}
	request, _ = newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/revoke",
		`{"expected_version":1,"reason":"Rotate compromised key"}`,
	)
	request.SetPathValue("merchant_no", "m_test")
	request.SetPathValue("store_no", "s_test")
	request.SetPathValue("key_id", adminAPIKeyTestKeyID)
	recorder = httptest.NewRecorder()
	handler.RevokeAPIKey(recorder, request)
	if recorder.Code != http.StatusConflict ||
		!strings.Contains(recorder.Body.String(), `"VERSION_CONFLICT"`) {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAdminAPIKeyWriteHTTPNeverDisclosesResultOnErrorOrCancel(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		cancel bool
	}{
		{name: "service error", err: errors.New("database detail")},
		{name: "request cancelled", cancel: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			boundary := newAdminWriteHTTPFixture(
				t,
				bytes.NewReader(bytes.Repeat([]byte{0xa5}, 64)),
			).handler
			issued := validAdminAPIKeyIssuedSecret()
			secretStorage := issued.Secret
			firstMetadata := validAdminAPIKeyTestMetadata(
				adminAPIKeyTestKeyID,
				"ACTIVE",
				1,
			)
			firstMetadata.SecretFingerprint = issued.SecretFingerprint
			requestContext, cancel := context.WithCancel(context.Background())
			service := &adminAPIKeyWriteOperationsHTTPStub{
				create: func(
					context.Context,
					*auth.Authorization,
					CreateAdminAPIKeyCommand,
				) (CreateAdminAPIKeyResult, error) {
					if test.cancel {
						cancel()
					}
					return CreateAdminAPIKeyResult{
						APIKey:          firstMetadata,
						Secret:          secretStorage,
						SecretDisclosed: true,
					}, test.err
				},
			}
			handler, err := NewAdminAPIKeyWriteHTTPHandler(service, boundary)
			if err != nil {
				t.Fatal(err)
			}
			request, _ := newValidAdminWriteHTTPRequest(
				t,
				"https://api-pay.example.com/api-keys",
				validAdminAPIKeyCreateHTTPBody(),
			)
			request = request.WithContext(requestContext)
			request.SetPathValue("merchant_no", "m_test")
			request.SetPathValue("store_no", "s_test")
			recorder := httptest.NewRecorder()
			handler.CreateAPIKey(recorder, request)
			body := recorder.Body.String()
			if recorder.Code != http.StatusServiceUnavailable ||
				strings.Contains(body, string(validAdminAPIKeyIssuedSecret().Secret)) ||
				strings.Contains(body, `"api_secret"`) {
				t.Fatalf("status=%d body=%s", recorder.Code, body)
			}
			assertAdminAPIKeyZeroed(t, "error result Secret", secretStorage)
		})
	}
}

func TestAdminAPIKeyWriteHTTPMapsDedicatedConflicts(t *testing.T) {
	tests := []struct {
		err  error
		code string
	}{
		{
			err:  ErrAdminAPIKeyParentInactive,
			code: "API_KEY_PARENT_INACTIVE",
		},
		{
			err:  ErrAdminAPIKeyMaterialConflict,
			code: "API_KEY_MATERIAL_CONFLICT",
		},
	}
	for _, test := range tests {
		recorder := httptest.NewRecorder()
		writeAdminAPIKeyServiceError(recorder, test.err)
		if recorder.Code != http.StatusConflict ||
			!strings.Contains(recorder.Body.String(), `"`+test.code+`"`) {
			t.Fatalf(
				"error=%v status=%d body=%s",
				test.err,
				recorder.Code,
				recorder.Body.String(),
			)
		}
	}
}

func validAdminAPIKeyCreateHTTPBody() string {
	return `{"permissions":["payment_intent.create"],"allowed_ips":["192.0.2.10/24"],"reason":"Create API key"}`
}

func assertAdminAPIKeyHTTPSecretFieldSafety(
	t *testing.T,
	body string,
	wantAPISecret bool,
) {
	t.Helper()
	if strings.Contains(body, `"secret":`) ||
		strings.Contains(body, `"secret_ciphertext":`) ||
		strings.Contains(body, `"secret_nonce":`) ||
		strings.Contains(body, `"secret_hash":`) ||
		strings.Contains(body, `"ciphertext":`) ||
		strings.Contains(body, `"nonce":`) ||
		strings.Contains(body, `"hash":`) ||
		strings.Contains(body, `"envelope_version":`) ||
		strings.Contains(body, `"secret_key_version":`) ||
		strings.Contains(body, `"key_version":`) ||
		strings.Contains(body, `"issuance_id":`) {
		t.Fatalf("response leaked forbidden API key material: %s", body)
	}
	if got := strings.Contains(body, `"api_secret":`); got != wantAPISecret {
		t.Fatalf("api_secret presence=%t want=%t body=%s", got, wantAPISecret, body)
	}
}
