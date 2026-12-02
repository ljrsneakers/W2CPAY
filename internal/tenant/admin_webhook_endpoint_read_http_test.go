package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpoint"
)

const adminWebhookEndpointReadTestNo = "whep_0123456789abcdef"

type adminWebhookEndpointReaderFake struct {
	endpoint      webhookendpoint.Endpoint
	err           error
	calls         int
	gotAuth       *auth.Authorization
	gotMerchantNo string
	gotStoreNo    string
	gotEndpointNo string
}

func (f *adminWebhookEndpointReaderFake) Resolve(_ context.Context, a *auth.Authorization, merchantNo, storeNo, endpointNo string) (webhookendpoint.Endpoint, error) {
	f.calls++
	f.gotAuth = a
	f.gotMerchantNo, f.gotStoreNo, f.gotEndpointNo = merchantNo, storeNo, endpointNo
	return f.endpoint, f.err
}

func newAdminWebhookEndpointReadTestHandler(t *testing.T, reader AdminWebhookEndpointReader, principals auth.AdminRequestPrincipalProvider) *AdminWebhookEndpointReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminWebhookEndpointReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct read handler: %v", err)
	}
	return handler
}

func adminWebhookEndpointReadTestRequest(endpointNo string) *http.Request {
	request := httptest.NewRequest(http.MethodGet,
		"/api/admin/v1/merchants/"+adminReadTestMerchantNo+"/stores/"+adminReadTestStoreNo+"/webhook-endpoints/"+endpointNo, nil)
	request.SetPathValue("merchant_no", adminReadTestMerchantNo)
	request.SetPathValue("store_no", adminReadTestStoreNo)
	request.SetPathValue("endpoint_no", endpointNo)
	return request
}

// 成功路径必须只输出公共非密字段白名单，绝不泄露内部 UUID 或密钥。
func TestAdminWebhookEndpointReadHTTPSuccessOmitsSecretsAndInternalIDs(t *testing.T) {
	authorization := adminReadTestAuthorization(t)
	reader := &adminWebhookEndpointReaderFake{endpoint: webhookendpoint.Endpoint{
		ID:            "11111111-1111-1111-1111-111111111111",
		EndpointNo:    adminWebhookEndpointReadTestNo,
		MerchantID:    "22222222-2222-2222-2222-222222222222",
		StoreID:       "33333333-3333-3333-3333-333333333333",
		URL:           "https://example.com/webhook",
		Description:   "primary",
		Status:        webhookendpoint.StatusActive,
		IsDefault:     true,
		SecretVersion: 2,
		Version:       7,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWebhookEndpointReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.GetWebhookEndpoint(recorder, adminWebhookEndpointReadTestRequest(adminWebhookEndpointReadTestNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotAuth != authorization ||
		reader.gotMerchantNo != adminReadTestMerchantNo ||
		reader.gotStoreNo != adminReadTestStoreNo ||
		reader.gotEndpointNo != adminWebhookEndpointReadTestNo {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	body := recorder.Body.String()
	for _, leak := range []string{
		reader.endpoint.ID, reader.endpoint.MerchantID, reader.endpoint.StoreID,
		"\"id\"", "merchant_id", "store_id", "webhook_secret", "created_at", "updated_at",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			EndpointNo    string `json:"endpoint_no"`
			URL           string `json:"url"`
			Status        string `json:"status"`
			IsDefault     bool   `json:"is_default"`
			SecretVersion int32  `json:"secret_version"`
			Version       int64  `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || envelope.Data.EndpointNo != adminWebhookEndpointReadTestNo ||
		envelope.Data.URL != "https://example.com/webhook" || envelope.Data.Status != webhookendpoint.StatusActive ||
		!envelope.Data.IsDefault || envelope.Data.SecretVersion != 2 || envelope.Data.Version != 7 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminWebhookEndpointReadHTTPServiceErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"forbidden", ErrForbidden, http.StatusForbidden},
		{"not found", ErrNotFound, http.StatusNotFound},
		{"invalid", ErrInvalidRequest, http.StatusBadRequest},
		{"unavailable", ErrUnavailable, http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminWebhookEndpointReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminReadTestAuthorization(t)}}
			handler := newAdminWebhookEndpointReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.GetWebhookEndpoint(recorder, adminWebhookEndpointReadTestRequest(adminWebhookEndpointReadTestNo))

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输/路径参数非法时必须先于主体解析和服务层被拒绝。
func TestAdminWebhookEndpointReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		endpointNo string
		want       int
	}{
		{"wrong method", http.MethodPost, adminWebhookEndpointReadTestNo, http.StatusMethodNotAllowed},
		{"invalid endpoint_no", http.MethodGet, "not-an-endpoint", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminWebhookEndpointReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminReadTestAuthorization(t)}}
			handler := newAdminWebhookEndpointReadTestHandler(t, reader, principals)

			request := adminWebhookEndpointReadTestRequest(c.endpointNo)
			request.Method = c.method
			recorder := httptest.NewRecorder()
			handler.GetWebhookEndpoint(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
