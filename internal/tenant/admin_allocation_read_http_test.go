package tenant

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	adminAllocationReadTestInvoiceNo = "inv_0123456789abcdef"
	// adminAllocationReadTestCursorUUID 是 payment_allocations 内部主键的规范小写
	// UUID 样例，仅用于游标 round-trip / 拒绝畸形的单元测试；它绝不出现在任何响应
	// 投影中（游标以不透明 base64url 令牌形式内嵌）。
	adminAllocationReadTestCursorUUID = "018f5a3c-1b2d-7e4f-8a90-0123456789ab"
)

type adminAllocationReaderFake struct {
	page         Page[Allocation]
	err          error
	calls        int
	gotAuth      *auth.Authorization
	gotInvoiceNo string
	gotListOpts  ListOptions
}

func (f *adminAllocationReaderFake) ListAllocations(_ context.Context, a *auth.Authorization, invoiceNo string, options ListOptions) (Page[Allocation], error) {
	f.calls++
	f.gotAuth = a
	f.gotInvoiceNo = invoiceNo
	f.gotListOpts = options
	return f.page, f.err
}

func newAdminAllocationReadTestHandler(t *testing.T, reader AdminAllocationReader, principals auth.AdminRequestPrincipalProvider) *AdminAllocationReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminAllocationReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct allocation read handler: %v", err)
	}
	return handler
}

// adminAllocationReadTestAuthorization 授予平台范围的 invoice.read（分配复用发票
// 读权限，无独立权限）。
func adminAllocationReadTestAuthorization(t *testing.T) *auth.Authorization {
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

func adminAllocationReadListRequest(invoiceNo string) *http.Request {
	// 真实处理器仅通过 r.PathValue 读取 invoice_no，故请求行固定为合法字符串，
	// 再以 SetPathValue 显式注入（可能非法的）invoice_no，避免非法路径参数直接
	// 拼进请求行时 httptest.NewRequest 自身 panic。
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/invoices/"+adminAllocationReadTestInvoiceNo+"/allocations?limit=25",
		nil,
	)
	request.SetPathValue("invoice_no", invoiceNo)
	return request
}

func adminAllocationReadSample() Allocation {
	blockNumber := int64(58_000_000)
	blockTimestamp := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	confirmedAt := time.Date(2026, 1, 2, 3, 4, 30, 0, time.UTC)
	return Allocation{
		InvoiceNo:             adminAllocationReadTestInvoiceNo,
		MatchMethod:           "EXACT_AMOUNT",
		Status:                "CONFIRMED",
		AllocatedAmountAtomic: "100120000",
		Network:               "TRON",
		Txid:                  strings.Repeat("ab", 32),
		ConfirmationStatus:    "CONFIRMED",
		FinalityStatus:        "SATISFIED",
		Amount:                "100.120000000000000000",
		BlockNumber:           &blockNumber,
		BlockTimestamp:        &blockTimestamp,
		ConfirmedAt:           &confirmedAt,
		CreatedAt:             time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:             time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID、原始链上载荷或规范化地址派生。
// 刻意不检索 "amount_atomic"（会与暴露的 "allocated_amount_atomic" 冲突），改为
// 检索具体内部列名；"id"（含引号）不会误匹配 "txid"（前一字符是 x 而非引号）。
func assertAllocationResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "invoice_id", "blockchain_transaction_id", "chain_asset_id",
		"raw_payload", "address_canonical", "from_address", "to_address",
		"block_hash", "token_contract", "event_index", "match_status",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminAllocationReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminAllocationReadTestAuthorization(t)
	nextCursor := encodeAllocationCursor(adminAllocationReadTestCursorUUID)
	reader := &adminAllocationReaderFake{page: Page[Allocation]{
		Items:      []Allocation{adminAllocationReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminAllocationReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListAllocations(recorder, adminAllocationReadListRequest(adminAllocationReadTestInvoiceNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization ||
		reader.gotInvoiceNo != adminAllocationReadTestInvoiceNo ||
		reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertAllocationResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				InvoiceNo          string `json:"invoice_no"`
				MatchMethod        string `json:"match_method"`
				Status             string `json:"status"`
				Txid               string `json:"txid"`
				ConfirmationStatus string `json:"confirmation_status"`
				FinalityStatus     string `json:"finality_status"`
				Amount             string `json:"amount"`
				BlockNumber        int64  `json:"block_number"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
	item := envelope.Data.Items[0]
	if item.InvoiceNo != adminAllocationReadTestInvoiceNo ||
		item.MatchMethod != "EXACT_AMOUNT" || item.Status != "CONFIRMED" ||
		item.Txid != strings.Repeat("ab", 32) ||
		item.ConfirmationStatus != "CONFIRMED" || item.FinalityStatus != "SATISFIED" ||
		item.Amount != "100.120000000000000000" || item.BlockNumber != 58_000_000 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 发票存在但零分配 → 空列表 200（HTTP 契约层：fake 返回空页无错误）。父存在但
// 零子项的真实判别在 postgres 仓储层（LEFT JOIN foundParent），由需真库的集成
// 测试覆盖；此处断言处理器对空页的 200 契约。
func TestAdminAllocationReadHTTPListEmptyReturnsOK(t *testing.T) {
	authorization := adminAllocationReadTestAuthorization(t)
	reader := &adminAllocationReaderFake{page: Page[Allocation]{Items: []Allocation{}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminAllocationReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListAllocations(recorder, adminAllocationReadListRequest(adminAllocationReadTestInvoiceNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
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
	if !envelope.Success || len(envelope.Data.Items) != 0 || envelope.Data.NextCursor != "" {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

// TestAdminAllocationCursorRoundTrip 断言 allocation.id 经 encode→validAllocationCursor
// →decodeAllocationCursor 精确 round-trip。
func TestAdminAllocationCursorRoundTrip(t *testing.T) {
	token := encodeAllocationCursor(adminAllocationReadTestCursorUUID)
	if !validAllocationCursor(token) {
		t.Fatalf("valid cursor rejected: %q", token)
	}
	cursor, err := decodeAllocationCursor(token)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cursor.present || cursor.id != adminAllocationReadTestCursorUUID {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
}

// 恶意/畸形游标一律判为 ErrInvalidRequest（映射 400），绝不 panic。
func TestAdminAllocationCursorRejectsMalformed(t *testing.T) {
	base := func(raw string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(raw))
	}
	cases := []string{
		"",
		"not*base64*",
		base("noseparator"),                               // 非 UUID
		base("not-a-valid-uuid-value-here-00000000000"),   // 形似但非法 UUID
		base("018F5A3C-1B2D-7E4F-8A90-0123456789AB"),      // 非规范大写 UUID
		strings.Repeat("A", 97),                           // 超过 96 长度上限
	}
	for _, token := range cases {
		if validAllocationCursor(token) {
			t.Fatalf("malformed cursor accepted: %q", token)
		}
		if _, err := decodeAllocationCursor(token); err == nil {
			t.Fatalf("malformed cursor decoded without error: %q", token)
		}
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。未知/越权 invoice_no 在
// 仓储层判为 ErrNotFound → 404（与"发票存在零分配→空列表 200"相区分）。
func TestAdminAllocationReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminAllocationReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAllocationReadTestAuthorization(t)}}
			handler := newAdminAllocationReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.ListAllocations(recorder, adminAllocationReadListRequest(adminAllocationReadTestInvoiceNo))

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
func TestAdminAllocationReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name      string
		method    string
		invoiceNo string
		want      int
	}{
		{"wrong method", http.MethodPost, adminAllocationReadTestInvoiceNo, http.StatusMethodNotAllowed},
		{"invalid invoice_no", http.MethodGet, "not-an-invoice", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminAllocationReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAllocationReadTestAuthorization(t)}}
			handler := newAdminAllocationReadTestHandler(t, reader, principals)

			request := adminAllocationReadListRequest(c.invoiceNo)
			request.Method = c.method
			recorder := httptest.NewRecorder()
			handler.ListAllocations(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
