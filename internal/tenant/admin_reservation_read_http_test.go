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
)

const adminReservationReadTestInvoiceNo = "inv_0123456789abcdef"

type adminReservationReaderFake struct {
	reservation  InvoiceReservation
	err          error
	calls        int
	gotAuth      *auth.Authorization
	gotInvoiceNo string
}

func (f *adminReservationReaderFake) Resolve(_ context.Context, a *auth.Authorization, invoiceNo string) (InvoiceReservation, error) {
	f.calls++
	f.gotAuth = a
	f.gotInvoiceNo = invoiceNo
	return f.reservation, f.err
}

func newAdminReservationReadTestHandler(t *testing.T, reader AdminReservationReader, principals auth.AdminRequestPrincipalProvider) *AdminReservationReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminReservationReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct reservation read handler: %v", err)
	}
	return handler
}

// adminReservationReadTestAuthorization 授予平台范围的 invoice.read（金额预留复用
// 发票读权限，无独立权限）。
func adminReservationReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionInvoiceRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionInvoiceRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

func adminReservationReadDetailRequest(invoiceNo string) *http.Request {
	// 真实处理器仅通过 r.PathValue 读取 invoice_no，故请求行固定为合法字符串，
	// 再以 SetPathValue 显式注入（可能非法的）invoice_no，避免非法路径参数直接
	// 拼进请求行时 httptest.NewRequest 自身 panic。
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/invoices/"+adminReservationReadTestInvoiceNo+"/reservation",
		nil,
	)
	request.SetPathValue("invoice_no", invoiceNo)
	return request
}

// adminReservationReadSample 是尚未释放态的样例（released_at 留 nil、
// release_reason 留空），用于验证缺失态字段被 omitempty 省略。
func adminReservationReadSample() InvoiceReservation {
	return InvoiceReservation{
		InvoiceNo:            adminReservationReadTestInvoiceNo,
		BaseAmountAtomic:     "100000000",
		ExpectedAmountAtomic: "100120000",
		SuffixConfigVersion:  3,
		SuffixUnits:          120000,
		SuffixScale:          6,
		ReservedAt:           time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		ExpiresAt:            time.Date(2026, 1, 2, 3, 30, 0, 0, time.UTC),
		ReuseAfter:           time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID。刻意不检索 "amount_atomic"
// （会与暴露的 "base_amount_atomic" / "expected_amount_atomic" 冲突），改为检索
// 具体内部列名；"id"（含引号）不会误匹配 invoice_no 等暴露字段。
func assertReservationResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "invoice_id", "store_id", "wallet_id",
		"chain_asset_id", "base_bucket_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminReservationReadHTTPDetailOmitsInternalIdentifiers(t *testing.T) {
	authorization := adminReservationReadTestAuthorization(t)
	reader := &adminReservationReaderFake{reservation: adminReservationReadSample()}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminReservationReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.GetReservation(recorder, adminReservationReadDetailRequest(adminReservationReadTestInvoiceNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization ||
		reader.gotInvoiceNo != adminReservationReadTestInvoiceNo {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertReservationResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			InvoiceNo            string `json:"invoice_no"`
			BaseAmountAtomic     string `json:"base_amount_atomic"`
			ExpectedAmountAtomic string `json:"expected_amount_atomic"`
			SuffixConfigVersion  int64  `json:"suffix_config_version"`
			SuffixUnits          int    `json:"suffix_units"`
			SuffixScale          int    `json:"suffix_scale"`
			ReleasedAt           string `json:"released_at"`
			ReleaseReason        string `json:"release_reason"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success ||
		envelope.Data.InvoiceNo != adminReservationReadTestInvoiceNo ||
		envelope.Data.BaseAmountAtomic != "100000000" ||
		envelope.Data.ExpectedAmountAtomic != "100120000" ||
		envelope.Data.SuffixConfigVersion != 3 ||
		envelope.Data.SuffixUnits != 120000 ||
		envelope.Data.SuffixScale != 6 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
	// 未释放态：released_at / release_reason 应被 omitempty 省略。
	if envelope.Data.ReleasedAt != "" || envelope.Data.ReleaseReason != "" {
		t.Fatalf("unreleased reservation leaked release fields: %#v", envelope)
	}
}

// 已释放态：released_at 非 nil + release_reason 非空须原样投影。
func TestAdminReservationReadHTTPDetailReleasedState(t *testing.T) {
	authorization := adminReservationReadTestAuthorization(t)
	releasedAt := time.Date(2026, 1, 2, 3, 45, 0, 0, time.UTC)
	sample := adminReservationReadSample()
	sample.ReleasedAt = &releasedAt
	sample.ReleaseReason = "EXPIRED"
	reader := &adminReservationReaderFake{reservation: sample}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminReservationReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.GetReservation(recorder, adminReservationReadDetailRequest(adminReservationReadTestInvoiceNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	assertReservationResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			ReleasedAt    time.Time `json:"released_at"`
			ReleaseReason string    `json:"release_reason"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success ||
		!envelope.Data.ReleasedAt.Equal(releasedAt) ||
		envelope.Data.ReleaseReason != "EXPIRED" {
		t.Fatalf("unexpected released data: %#v", envelope)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。未知/越权 invoice_no 在
// 仓储层判为 ErrNotFound → 404。
func TestAdminReservationReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminReservationReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminReservationReadTestAuthorization(t)}}
			handler := newAdminReservationReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.GetReservation(recorder, adminReservationReadDetailRequest(adminReservationReadTestInvoiceNo))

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
func TestAdminReservationReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name      string
		method    string
		invoiceNo string
		want      int
	}{
		{"wrong method", http.MethodPost, adminReservationReadTestInvoiceNo, http.StatusMethodNotAllowed},
		{"invalid invoice_no", http.MethodGet, "not-an-invoice", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminReservationReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminReservationReadTestAuthorization(t)}}
			handler := newAdminReservationReadTestHandler(t, reader, principals)

			request := adminReservationReadDetailRequest(c.invoiceNo)
			request.Method = c.method
			recorder := httptest.NewRecorder()
			handler.GetReservation(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
