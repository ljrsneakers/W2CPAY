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

const adminManualReviewExportPath = "/api/admin/v1/manual-review-cases/export"

// adminManualReviewExporterFake 是流式导出处理器的边界替身：按序对每个配置项调用 emit，
// 然后返回配置的 err。三种模式合一：
//   - items 空 + err!=nil：产出第一行前失败（映射为 HTTP 错误码）；
//   - items 非空 + err==nil：正常流式；
//   - items 非空 + err!=nil：流式中途失败（处理器应中断连接）。
type adminManualReviewExporterFake struct {
	items     []ManualReviewCase
	err       error
	calls     int
	gotAuth   *auth.Authorization
	gotFilter ManualReviewCaseListFilter
}

func (fake *adminManualReviewExporterFake) Export(
	_ context.Context,
	authorization *auth.Authorization,
	filter ManualReviewCaseListFilter,
	emit func(ManualReviewCase) error,
) error {
	fake.calls++
	fake.gotAuth = authorization
	fake.gotFilter = filter
	for index := range fake.items {
		if err := emit(fake.items[index]); err != nil {
			return err
		}
	}
	return fake.err
}

func newAdminManualReviewExportTestHandler(
	t *testing.T,
	exporter AdminManualReviewExporter,
	principals auth.AdminRequestPrincipalProvider,
) *AdminManualReviewExportHTTPHandler {
	t.Helper()
	handler, err := NewAdminManualReviewExportHTTPHandler(
		exporter,
		principals,
		AdminReadHTTPOptions{OperationTimeout: time.Second},
	)
	if err != nil {
		t.Fatalf("construct manual review export handler: %v", err)
	}
	return handler
}

func TestAdminManualReviewExportHTTPStreamsNDJSON(t *testing.T) {
	authorization := manualReviewReadTestAuthorization(t)
	first := manualReviewReadSample()
	first.CaseNo = "case_0000000000000000000000000000000a"
	first.Status = "OPEN"
	second := manualReviewReadSample()
	second.CaseNo = "case_0000000000000000000000000000000b"
	second.Status = "IN_PROGRESS"
	third := manualReviewReadSample()
	third.CaseNo = "case_0000000000000000000000000000000c"
	third.Status = "OPEN"
	exporter := &adminManualReviewExporterFake{
		items: []ManualReviewCase{first, second, third},
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminManualReviewExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportManualReviewCases(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("Content-Type=%q want application/x-ndjson; charset=utf-8", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	if exporter.calls != 1 || exporter.gotAuth != authorization {
		t.Fatalf("exporter call mismatch: %#v", exporter)
	}

	body := recorder.Body.String()
	// 泄漏断言：导出的 NDJSON 绝不含任何内部标识或敏感材料。
	assertManualReviewResponseHasNoInternalLeak(t, body)
	lines := splitNDJSONLines(body)
	if len(lines) != 3 {
		t.Fatalf("want 3 NDJSON lines, got %d: %q", len(lines), body)
	}
	wantCaseNos := []string{first.CaseNo, second.CaseNo, third.CaseNo}
	for index, line := range lines {
		var entry struct {
			CaseNo     string `json:"case_no"`
			MerchantNo string `json:"merchant_no"`
			Status     string `json:"status"`
			ReasonCode string `json:"reason_code"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d not valid JSON: %v (%q)", index, err, line)
		}
		if entry.CaseNo != wantCaseNos[index] ||
			entry.MerchantNo != "m_merchant0001" ||
			entry.ReasonCode != "overpaid_review" {
			t.Fatalf("line %d unexpected: %#v", index, entry)
		}
	}
}

func TestAdminManualReviewExportHTTPServiceErrorMapping(t *testing.T) {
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
			exporter := &adminManualReviewExporterFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: manualReviewReadTestAuthorization(t),
				},
			}
			handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(http.MethodGet, adminManualReviewExportPath, nil)
			recorder := httptest.NewRecorder()
			handler.ExportManualReviewCases(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if exporter.calls != 1 {
				t.Fatalf("exporter calls=%d want 1", exporter.calls)
			}
		})
	}
}

func TestAdminManualReviewExportHTTPDependencyUnavailable(t *testing.T) {
	exporter := &adminManualReviewExporterFake{}
	principals := &adminReadPrincipalProviderFake{err: ErrUnavailable}
	handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminManualReviewExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportManualReviewCases(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want 503 body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 0 {
		t.Fatalf("exporter unexpectedly invoked: calls=%d", exporter.calls)
	}
}

func TestAdminManualReviewExportHTTPRejectsBadTransport(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		body   string
		want   int
	}{
		{"wrong method", http.MethodPost, adminManualReviewExportPath, "", http.StatusMethodNotAllowed},
		{"non-empty body", http.MethodGet, adminManualReviewExportPath, "x", http.StatusBadRequest},
		{"pagination param rejected on export", http.MethodGet, adminManualReviewExportPath + "?limit=10", "", http.StatusBadRequest},
		{"cursor param rejected on export", http.MethodGet, adminManualReviewExportPath + "?cursor=abc", "", http.StatusBadRequest},
		{"unknown query param rejected", http.MethodGet, adminManualReviewExportPath + "?foo=bar", "", http.StatusBadRequest},
		{"repeated filter param rejected", http.MethodGet, adminManualReviewExportPath + "?status=OPEN&status=RESOLVED", "", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exporter := &adminManualReviewExporterFake{}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: manualReviewReadTestAuthorization(t),
				},
			}
			handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

			var request *http.Request
			if c.body == "" {
				request = httptest.NewRequest(c.method, c.target, nil)
			} else {
				request = httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
			}
			recorder := httptest.NewRecorder()
			handler.ExportManualReviewCases(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if c.want == http.StatusMethodNotAllowed {
				if allow := recorder.Header().Get("Allow"); allow != http.MethodGet {
					t.Fatalf("Allow=%q want GET", allow)
				}
			}
			if exporter.calls != 0 || principals.calls != 0 {
				t.Fatalf("bad transport reached service: exporter=%d principals=%d", exporter.calls, principals.calls)
			}
		})
	}
}

// 导出端点须把合法过滤参数解析后原样透传给导出器（与列表端点同款五维过滤），导出器据此
// 在 invoice.read 范围内收窄归档子集。此处以导出器替身捕获透传的 filter，断言解析口径。
func TestAdminManualReviewExportHTTPForwardsFilters(t *testing.T) {
	exporter := &adminManualReviewExporterFake{items: []ManualReviewCase{manualReviewReadSample()}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: manualReviewReadTestAuthorization(t)},
	}
	handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

	target := adminManualReviewExportPath +
		"?status=OPEN" +
		"&reason_code=overpaid_review" +
		"&created_from=2026-01-01T00:00:00Z" +
		"&created_to=2026-02-01T00:00:00Z" +
		"&pending_chain_work=true"
	request := httptest.NewRequest(http.MethodGet, target, nil)
	recorder := httptest.NewRecorder()
	handler.ExportManualReviewCases(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 1 {
		t.Fatalf("exporter calls=%d want 1", exporter.calls)
	}
	got := exporter.gotFilter
	if got.Status != "OPEN" || got.ReasonCode != "overpaid_review" {
		t.Fatalf("forwarded text filter mismatch: %#v", got)
	}
	if got.CreatedFrom == nil ||
		!got.CreatedFrom.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("forwarded created_from mismatch: %#v", got.CreatedFrom)
	}
	if got.CreatedTo == nil ||
		!got.CreatedTo.Equal(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("forwarded created_to mismatch: %#v", got.CreatedTo)
	}
	if got.PendingChainWork == nil || *got.PendingChainWork != true {
		t.Fatalf("forwarded pending_chain_work mismatch: %#v", got.PendingChainWork)
	}
}

// 无任何查询参数时导出器须收到零值过滤器（导出全量，行为与引入过滤前逐字一致）。
func TestAdminManualReviewExportHTTPForwardsZeroFilterByDefault(t *testing.T) {
	exporter := &adminManualReviewExporterFake{items: []ManualReviewCase{manualReviewReadSample()}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: manualReviewReadTestAuthorization(t)},
	}
	handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminManualReviewExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportManualReviewCases(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 1 {
		t.Fatalf("exporter calls=%d want 1", exporter.calls)
	}
	if !exporter.gotFilter.IsZero() {
		t.Fatalf("want zero filter, got %#v", exporter.gotFilter)
	}
}

// 非法过滤参数必须先于导出器与主体解析被拒为 400（绝不进入流式路径，principals.calls==0）。
func TestAdminManualReviewExportHTTPRejectsInvalidFilters(t *testing.T) {
	cases := []struct {
		name   string
		target string
	}{
		{"blank status", adminManualReviewExportPath + "?status="},
		{"status too long", adminManualReviewExportPath + "?status=" + strings.Repeat("A", 97)},
		{"status leading space", adminManualReviewExportPath + "?status=%20OPEN"},
		{"status not enum", adminManualReviewExportPath + "?status=ARCHIVED"},
		{"status lowercase", adminManualReviewExportPath + "?status=open"},
		{"blank reason_code", adminManualReviewExportPath + "?reason_code="},
		{"reason_code too long", adminManualReviewExportPath + "?reason_code=" + strings.Repeat("r", 65)},
		{"reason_code leading space", adminManualReviewExportPath + "?reason_code=%20abc"},
		{"malformed created_from", adminManualReviewExportPath + "?created_from=2026-01-01"},
		{"reversed interval", adminManualReviewExportPath + "?created_from=2026-02-01T00:00:00Z&created_to=2026-01-01T00:00:00Z"},
		{"equal interval", adminManualReviewExportPath + "?created_from=2026-01-01T00:00:00Z&created_to=2026-01-01T00:00:00Z"},
		{"pending_chain_work not canonical bool", adminManualReviewExportPath + "?pending_chain_work=yes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exporter := &adminManualReviewExporterFake{}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{Authorization: manualReviewReadTestAuthorization(t)},
			}
			handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(http.MethodGet, c.target, nil)
			recorder := httptest.NewRecorder()
			handler.ExportManualReviewCases(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if exporter.calls != 0 || principals.calls != 0 {
				t.Fatalf("invalid filter reached service: exporter=%d principals=%d", exporter.calls, principals.calls)
			}
		})
	}
}

func TestAdminManualReviewExportHTTPMidStreamErrorAborts(t *testing.T) {
	entry := manualReviewReadSample()
	exporter := &adminManualReviewExporterFake{
		items: []ManualReviewCase{entry},
		err:   ErrUnavailable, // 首行已发出后才失败
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: manualReviewReadTestAuthorization(t),
		},
	}
	handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminManualReviewExportPath, nil)
	recorder := httptest.NewRecorder()

	defer func() {
		if got := recover(); got != http.ErrAbortHandler {
			t.Fatalf("want panic http.ErrAbortHandler, got %v", got)
		}
	}()
	handler.ExportManualReviewCases(recorder, request)
	t.Fatal("handler returned without panicking on mid-stream error")
}

func TestAdminManualReviewExportHTTPZeroRowsIsEmpty200(t *testing.T) {
	exporter := &adminManualReviewExporterFake{} // 零行、无错误
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: manualReviewReadTestAuthorization(t),
		},
	}
	handler := newAdminManualReviewExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminManualReviewExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportManualReviewCases(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d want 200 body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("Content-Type=%q want application/x-ndjson; charset=utf-8", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if lines := splitNDJSONLines(recorder.Body.String()); len(lines) != 0 {
		t.Fatalf("want empty body, got %d lines: %q", len(lines), recorder.Body.String())
	}
}

func TestNewAdminManualReviewExportHTTPHandlerFailClosed(t *testing.T) {
	principals := &adminReadPrincipalProviderFake{}
	exporter := &adminManualReviewExporterFake{}
	cases := []struct {
		name     string
		exporter AdminManualReviewExporter
		provider auth.AdminRequestPrincipalProvider
		timeout  time.Duration
	}{
		{"nil exporter", nil, principals, time.Second},
		{"nil principals", exporter, nil, time.Second},
		{"zero timeout", exporter, principals, 0},
		{"below min timeout", exporter, principals, time.Millisecond},
		{"above max timeout", exporter, principals, time.Hour},
		{"sub-millisecond timeout", exporter, principals, time.Second + time.Nanosecond},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			handler, err := NewAdminManualReviewExportHTTPHandler(
				c.exporter,
				c.provider,
				AdminReadHTTPOptions{OperationTimeout: c.timeout},
			)
			if err == nil || handler != nil {
				t.Fatalf("expected fail-closed construction, got handler=%v err=%v", handler, err)
			}
		})
	}
}
