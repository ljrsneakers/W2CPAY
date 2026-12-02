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

type adminManualReviewReaderFake struct {
	page      Page[ManualReviewCase]
	single    ManualReviewCase
	err       error
	calls     int
	gotAuth   *auth.Authorization
	gotCaseNo string
	gotList   ListOptions
	gotFilter ManualReviewCaseListFilter
}

func (f *adminManualReviewReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions, filter ManualReviewCaseListFilter) (Page[ManualReviewCase], error) {
	f.calls++
	f.gotAuth = a
	f.gotList = options
	f.gotFilter = filter
	return f.page, f.err
}

func (f *adminManualReviewReaderFake) Get(_ context.Context, a *auth.Authorization, caseNo string) (ManualReviewCase, error) {
	f.calls++
	f.gotAuth = a
	f.gotCaseNo = caseNo
	return f.single, f.err
}

func newAdminManualReviewReadTestHandler(t *testing.T, reader AdminManualReviewCaseReader, principals auth.AdminRequestPrincipalProvider) *AdminManualReviewCaseReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminManualReviewCaseReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct manual review read handler: %v", err)
	}
	return handler
}

func adminManualReviewDetailRequest(caseNo string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/manual-review-cases/"+caseNo, nil)
	request.SetPathValue("case_no", caseNo)
	return request
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID 或 risk_snapshot。注意 "id"（含
// 引号）不会误匹配 "case_no" / "invoice_no" 等（其前一个字符不是引号）。
func assertManualReviewResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "merchant_id", "store_id", "invoice_id", "transaction_id",
		"assigned_user_id", "risk_snapshot", "fingerprint",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminManualReviewReadHTTPDetailOmitsInternalIdentifiers(t *testing.T) {
	authorization := manualReviewReadTestAuthorization(t)
	reader := &adminManualReviewReaderFake{single: manualReviewReadSample()}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminManualReviewReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.Get(recorder, adminManualReviewDetailRequest(manualReviewReadTestCaseNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotCaseNo != manualReviewReadTestCaseNo {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertManualReviewResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			CaseNo           string `json:"case_no"`
			MerchantNo       string `json:"merchant_no"`
			InvoiceNo        string `json:"invoice_no"`
			ReasonCode       string `json:"reason_code"`
			Status           string `json:"status"`
			OpenedFromStatus string `json:"opened_from_status"`
			PendingChainWork bool   `json:"pending_chain_work"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || envelope.Data.CaseNo != manualReviewReadTestCaseNo ||
		envelope.Data.MerchantNo != "m_merchant0001" || envelope.Data.InvoiceNo != "inv_0123456789abcdef" ||
		envelope.Data.ReasonCode != "overpaid_review" || envelope.Data.Status != "OPEN" ||
		envelope.Data.OpenedFromStatus != "OVERPAID" || !envelope.Data.PendingChainWork {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

func TestAdminManualReviewReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := manualReviewReadTestAuthorization(t)
	reader := &adminManualReviewReaderFake{page: Page[ManualReviewCase]{
		Items:      []ManualReviewCase{manualReviewReadSample()},
		NextCursor: manualReviewReadTestCaseNo,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminManualReviewReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/manual-review-cases?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.List(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotList.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertManualReviewResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items      []map[string]any `json:"items"`
			NextCursor string           `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 || envelope.Data.NextCursor != manualReviewReadTestCaseNo {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

// 审查案未关联发票、未解决时，可空字段（invoice_no / opened_from_status /
// watcher_safe_at / resolution_* / resolved_at）经 omitempty 从 JSON 中剔除。
func TestAdminManualReviewReadHTTPListOmitsAbsentNullableFields(t *testing.T) {
	authorization := manualReviewReadTestAuthorization(t)
	sample := manualReviewReadSample()
	sample.InvoiceNo = ""
	sample.OpenedFromStatus = ""
	sample.WatcherSafeAt = nil
	reader := &adminManualReviewReaderFake{page: Page[ManualReviewCase]{Items: []ManualReviewCase{sample}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminManualReviewReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/manual-review-cases", nil)
	recorder := httptest.NewRecorder()
	handler.List(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, absent := range []string{
		"invoice_no", "opened_from_status", "watcher_safe_at",
		"resolution_type", "resolution_code", "resolution_reason", "resolved_at",
	} {
		if strings.Contains(body, absent) {
			t.Fatalf("omitempty field %q present when empty: %s", absent, body)
		}
	}
}

// 单条未命中（不存在或不在范围内）须返回 404。
func TestAdminManualReviewReadHTTPDetailNotFound(t *testing.T) {
	reader := &adminManualReviewReaderFake{err: ErrNotFound}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: manualReviewReadTestAuthorization(t)}}
	handler := newAdminManualReviewReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.Get(recorder, adminManualReviewDetailRequest(manualReviewReadTestCaseNo))

	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status=%d want 404 body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls=%d want 1", reader.calls)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminManualReviewReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminManualReviewReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: manualReviewReadTestAuthorization(t)}}
			handler := newAdminManualReviewReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.Get(recorder, adminManualReviewDetailRequest(manualReviewReadTestCaseNo))

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输/路径参数非法时必须先于主体解析和服务层被拒绝。查询参数绝不参与范围
// 计算——详情端点带任何查询串即 400（在触达主体解析与服务层之前）。
func TestAdminManualReviewReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		caseNo  string
		rawpath string
		want    int
	}{
		{"wrong method", http.MethodPost, manualReviewReadTestCaseNo, "/api/admin/v1/manual-review-cases/" + manualReviewReadTestCaseNo, http.StatusMethodNotAllowed},
		{"invalid case_no", http.MethodGet, "not-a-case", "/api/admin/v1/manual-review-cases/not-a-case", http.StatusBadRequest},
		{"query string on detail", http.MethodGet, manualReviewReadTestCaseNo, "/api/admin/v1/manual-review-cases/" + manualReviewReadTestCaseNo + "?merchant=other", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminManualReviewReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: manualReviewReadTestAuthorization(t)}}
			handler := newAdminManualReviewReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(c.method, c.rawpath, nil)
			request.SetPathValue("case_no", c.caseNo)
			recorder := httptest.NewRecorder()
			handler.Get(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if c.want == http.StatusMethodNotAllowed && recorder.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("Allow=%q want GET", recorder.Header().Get("Allow"))
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 构造 fail-closed：nil service / nil principals / 越界超时一律拒绝构造。
func TestNewAdminManualReviewCaseReadHTTPHandlerFailClosed(t *testing.T) {
	principals := &adminReadPrincipalProviderFake{}
	reader := &adminManualReviewReaderFake{}
	cases := []struct {
		name       string
		reader     AdminManualReviewCaseReader
		principals auth.AdminRequestPrincipalProvider
		timeout    time.Duration
	}{
		{"nil reader", nil, principals, time.Second},
		{"nil principals", reader, nil, time.Second},
		{"zero timeout", reader, principals, 0},
		{"below min timeout", reader, principals, time.Millisecond},
		{"above max timeout", reader, principals, time.Hour},
		{"sub-millisecond timeout", reader, principals, time.Second + time.Nanosecond},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			handler, err := NewAdminManualReviewCaseReadHTTPHandler(c.reader, c.principals, AdminReadHTTPOptions{OperationTimeout: c.timeout})
			if err == nil || handler != nil {
				t.Fatalf("expected fail-closed construction, got handler=%v err=%v", handler, err)
			}
		})
	}
}

// TestAdminManualReviewReadHTTPListForwardsFilters 验证列表端点把 URL 查询里的过滤
// 条件精确解析并原样转发给服务层——过滤参数确实作为服务端过滤生效，而非被静默忽略。
func TestAdminManualReviewReadHTTPListForwardsFilters(t *testing.T) {
	authorization := manualReviewReadTestAuthorization(t)
	reader := &adminManualReviewReaderFake{page: Page[ManualReviewCase]{Items: []ManualReviewCase{manualReviewReadSample()}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminManualReviewReadTestHandler(t, reader, principals)

	target := "/api/admin/v1/manual-review-cases?limit=10" +
		"&status=OPEN" +
		"&reason_code=overpaid_review" +
		"&created_from=2026-01-01T00:00:00Z" +
		"&created_to=2026-02-01T00:00:00Z" +
		"&pending_chain_work=true"
	request := httptest.NewRequest(http.MethodGet, target, nil)
	recorder := httptest.NewRecorder()
	handler.List(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls=%d want 1", reader.calls)
	}
	got := reader.gotFilter
	if got.Status != "OPEN" || got.ReasonCode != "overpaid_review" {
		t.Fatalf("filter text fields not forwarded: %#v", got)
	}
	wantFrom := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if got.CreatedFrom == nil || !got.CreatedFrom.Equal(wantFrom) ||
		got.CreatedTo == nil || !got.CreatedTo.Equal(wantTo) {
		t.Fatalf("filter time window not forwarded: %#v", got)
	}
	if got.PendingChainWork == nil || *got.PendingChainWork != true {
		t.Fatalf("pending_chain_work not forwarded: %#v", got)
	}
	if reader.gotList.Limit != 10 {
		t.Fatalf("limit not forwarded: %d", reader.gotList.Limit)
	}
}

// TestAdminManualReviewReadHTTPListForwardsZeroFilterByDefault 验证不带任何过滤参数
// 时，服务层收到零值过滤器（行为与引入过滤前完全一致）。
func TestAdminManualReviewReadHTTPListForwardsZeroFilterByDefault(t *testing.T) {
	authorization := manualReviewReadTestAuthorization(t)
	reader := &adminManualReviewReaderFake{page: Page[ManualReviewCase]{}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminManualReviewReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/manual-review-cases?limit=5", nil)
	recorder := httptest.NewRecorder()
	handler.List(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || !reader.gotFilter.IsZero() {
		t.Fatalf("default request must forward zero filter: calls=%d filter=%#v", reader.calls, reader.gotFilter)
	}
}

// TestAdminManualReviewReadHTTPListRejectsInvalidFilters 验证非法过滤参数在传输层即
// 被拒为 400，且绝不触达主体解析或服务层（reader / principals 零调用）——过滤参数不会
// 被静默降级为"不过滤 + 全量返回"。
func TestAdminManualReviewReadHTTPListRejectsInvalidFilters(t *testing.T) {
	cases := []struct {
		name   string
		target string
	}{
		{"status blank", "/api/admin/v1/manual-review-cases?status="},
		{"status not enum", "/api/admin/v1/manual-review-cases?status=ARCHIVED"},
		{"status lowercase", "/api/admin/v1/manual-review-cases?status=open"},
		{"reason_code too long", "/api/admin/v1/manual-review-cases?reason_code=" + strings.Repeat("r", 65)},
		{"reason_code leading space", "/api/admin/v1/manual-review-cases?reason_code=%20abc"},
		{"reason_code blank", "/api/admin/v1/manual-review-cases?reason_code="},
		{"created_from not rfc3339", "/api/admin/v1/manual-review-cases?created_from=2026-01-01"},
		{
			name:   "reversed interval",
			target: "/api/admin/v1/manual-review-cases?created_from=2026-02-01T00:00:00Z&created_to=2026-01-01T00:00:00Z",
		},
		{"pending_chain_work not canonical bool", "/api/admin/v1/manual-review-cases?pending_chain_work=yes"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			reader := &adminManualReviewReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: manualReviewReadTestAuthorization(t)}}
			handler := newAdminManualReviewReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.List(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("invalid filter reached downstream: reader=%d principal=%d", reader.calls, principals.calls)
			}
		})
	}
}

// TestAdminManualReviewReadHTTPListRejectsUnknownParams 验证未知查询参数与重复参数
// 一律 400，且绝不触达主体解析或服务层——白名单化杜绝把拼写错误的过滤条件静默当作
// "不过滤"执行。
func TestAdminManualReviewReadHTTPListRejectsUnknownParams(t *testing.T) {
	cases := []struct {
		name   string
		target string
	}{
		{"unknown param", "/api/admin/v1/manual-review-cases?foo=bar"},
		{"duplicate status", "/api/admin/v1/manual-review-cases?status=OPEN&status=RESOLVED"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			reader := &adminManualReviewReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: manualReviewReadTestAuthorization(t)}}
			handler := newAdminManualReviewReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.List(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("unknown/duplicate param reached downstream: reader=%d principal=%d", reader.calls, principals.calls)
			}
		})
	}
}
