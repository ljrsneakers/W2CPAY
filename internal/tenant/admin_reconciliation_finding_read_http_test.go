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

// adminReconciliationFindingTestMerchantID 是一个既通过 auth.isCanonicalRFCUUID
// (version 7 / variant 0x80)又通过 validCanonicalUUID(小写 hex + dash 定位)的规范
// RFC UUID,用于合成 merchant 范围授权与游标 id。
const adminReconciliationFindingTestMerchantID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminReconciliationFindingReaderFake struct {
	page        Page[ReconciliationFinding]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminReconciliationFindingReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[ReconciliationFinding], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// reconciliationFindingRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type reconciliationFindingRepositoryFake struct {
	rows      []reconciliationFindingRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor reconciliationFindingCursor
	gotLimit  int
}

func (f *reconciliationFindingRepositoryFake) ListReconciliationFindings(
	_ context.Context,
	scope AuthorizationScope,
	cursor reconciliationFindingCursor,
	fetchLimit int,
) ([]reconciliationFindingRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminReconciliationFindingReadTestHandler(t *testing.T, reader AdminReconciliationFindingReader, principals auth.AdminRequestPrincipalProvider) *AdminReconciliationFindingReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminReconciliationFindingReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct reconciliation finding read handler: %v", err)
	}
	return handler
}

// adminReconciliationFindingPlatformAuthorization 授予平台范围的 setting.read。
func adminReconciliationFindingPlatformAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct platform authorization: %v", err)
	}
	return authorization
}

// adminReconciliationFindingMerchantAuthorization 授予 merchant 范围的 setting.read——
// 对账发现是全局平台取证数据,服务层对 merchant-only 授予须 fail-closed 为 403。
func adminReconciliationFindingMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminReconciliationFindingTestMerchantID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

// adminReconciliationFindingReadSample 返回一条 PUBLISHED、ADDITIONAL_EXACT_TRANSFER 的
// 规范样例(所有公共业务标识刻意非 UUID 形态,以满足 bare-uuid 泄漏断言)。
func adminReconciliationFindingReadSample() ReconciliationFinding {
	publishedAt := time.Date(2026, 1, 2, 3, 0, 45, 0, time.UTC)
	return ReconciliationFinding{
		FindingNo:                       "RF-00000001",
		InvoiceNo:                       "INV-20260102-0001",
		CaseNo:                          "MRC-00000001",
		FindingType:                     "ADDITIONAL_EXACT_TRANSFER",
		ReasonCode:                      "V29_ADDITIONAL_EXACT_TRANSFER",
		PaidOutboxMayHaveEscaped:        true,
		PriorPaidOutboxState:            "PUBLISHED",
		PriorPaidOutboxAggregateVersion: 3,
		PriorPaidOutboxAttemptCount:     1,
		PriorPaidOutboxAvailableAt:      time.Date(2026, 1, 2, 3, 0, 30, 0, time.UTC),
		PriorPaidOutboxLastErrorCode:    nil,
		PriorPaidOutboxPublishedAt:      &publishedAt,
		PaidOutboxSupersededAt:          nil,
		PriorStatus:                     "MANUAL_REVIEW",
		PriorInvoiceVersion:             5,
		ReviewInvoiceVersion:            6,
		TerminalStatusAt:                time.Date(2026, 1, 2, 3, 2, 0, 0, time.UTC),
		PriorFundingOutcome:             "EXACT",
		PriorReceivedPaymentAmount:      "72.360000000000000000",
		PriorConfirmedPaymentAmount:     "72.360000000000000000",
		PriorReceivedAmountAtomic:       "72360000",
		PriorConfirmedAmountAtomic:      "72360000",
		PriorDetectedAt:                 time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		PriorPaidAt:                     time.Date(2026, 1, 2, 3, 1, 0, 0, time.UTC),
		FoundAt:                         time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
		CreatedAt:                       time.Date(2026, 1, 2, 3, 5, 1, 0, time.UTC),
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(发现 id / invoice_id / allocation_id /
// settlement_transaction_id / 四个 trigger_* / manual_review_case_id /
// prior_paid_outbox_id / prior_paid_outbox_locked_by)、原始证据 evidence 或指纹 sha256。
func assertReconciliationFindingResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "invoice_id", "allocation_id", "settlement_transaction_id",
		"trigger_transaction_id", "trigger_attestation_id",
		"trigger_discovery_batch_id", "trigger_conflict_witness_id",
		"manual_review_case_id", "prior_paid_outbox_id",
		"prior_paid_outbox_locked_by", "evidence", "sha256", "fingerprint",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminReconciliationFindingReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminReconciliationFindingPlatformAuthorization(t)
	nextCursor := encodeReconciliationFindingCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminReconciliationFindingReaderFake{page: Page[ReconciliationFinding]{
		Items:      []ReconciliationFinding{adminReconciliationFindingReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminReconciliationFindingReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/reconciliation-findings?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListReconciliationFindings(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertReconciliationFindingResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				FindingNo                  string `json:"finding_no"`
				InvoiceNo                  string `json:"invoice_no"`
				CaseNo                     string `json:"case_no"`
				FindingType                string `json:"finding_type"`
				ReasonCode                 string `json:"reason_code"`
				PaidOutboxMayHaveEscaped   bool   `json:"paid_outbox_may_have_escaped"`
				PriorPaidOutboxState       string `json:"prior_paid_outbox_state"`
				PriorStatus                string `json:"prior_status"`
				PriorInvoiceVersion        int64  `json:"prior_invoice_version"`
				ReviewInvoiceVersion       int64  `json:"review_invoice_version"`
				PriorFundingOutcome        string `json:"prior_funding_outcome"`
				PriorReceivedPaymentAmount string `json:"prior_received_payment_amount"`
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
	if item.FindingNo != "RF-00000001" || item.InvoiceNo != "INV-20260102-0001" ||
		item.CaseNo != "MRC-00000001" ||
		item.FindingType != "ADDITIONAL_EXACT_TRANSFER" ||
		item.ReasonCode != "V29_ADDITIONAL_EXACT_TRANSFER" ||
		!item.PaidOutboxMayHaveEscaped ||
		item.PriorPaidOutboxState != "PUBLISHED" ||
		item.PriorStatus != "MANUAL_REVIEW" ||
		item.PriorInvoiceVersion != 5 || item.ReviewInvoiceVersion != 6 ||
		item.PriorFundingOutcome != "EXACT" ||
		item.PriorReceivedPaymentAmount != "72.360000000000000000" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminReconciliationFindingReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminReconciliationFindingReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminReconciliationFindingPlatformAuthorization(t)}}
			handler := newAdminReconciliationFindingReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/reconciliation-findings", nil)
			recorder := httptest.NewRecorder()
			handler.ListReconciliationFindings(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输非法时必须先于主体解析和服务层被拒绝(无路径参数,仅方法一维)。
func TestAdminReconciliationFindingReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminReconciliationFindingReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminReconciliationFindingPlatformAuthorization(t)}}
	handler := newAdminReconciliationFindingReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/reconciliation-findings", nil)
	recorder := httptest.NewRecorder()
	handler.ListReconciliationFindings(recorder, request)

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusMethodNotAllowed, recorder.Body.String())
	}
	if recorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("Allow=%q want GET", recorder.Header().Get("Allow"))
	}
	if reader.calls != 0 || principals.calls != 0 {
		t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
	}
}

// 未知查询参数与非法游标须在服务层之前被拒为 400(对账发现台账只接受 limit / cursor)。
func TestAdminReconciliationFindingReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"invoice_no=INV-1",
		"finding_type=ADDITIONAL_EXACT_TRANSFER",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminReconciliationFindingReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminReconciliationFindingPlatformAuthorization(t)}}
			handler := newAdminReconciliationFindingReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/reconciliation-findings?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListReconciliationFindings(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 服务层从平台范围鉴权快照派生 PlatformAllowed 范围,把 limit+1 透传给仓储;
// 范围绝不来自查询参数。
func TestAdminReconciliationFindingServiceListPlatformScope(t *testing.T) {
	repository := &reconciliationFindingRepositoryFake{
		rows: []reconciliationFindingRow{{
			entry:  adminReconciliationFindingReadSample(),
			cursor: encodeReconciliationFindingCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminReconciliationFindingService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminReconciliationFindingPlatformAuthorization(t),
		ListOptions{Limit: 25},
	)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.calls != 1 {
		t.Fatalf("repository calls=%d want 1", repository.calls)
	}
	if !repository.gotScope.PlatformAllowed {
		t.Fatalf("platform scope not derived: %#v", repository.gotScope)
	}
	if repository.gotLimit != 26 {
		t.Fatalf("fetch limit=%d want limit+1=26", repository.gotLimit)
	}
	if len(page.Items) != 1 {
		t.Fatalf("page items=%d want 1", len(page.Items))
	}
}

// 仅持 merchant 范围 setting.read 时,对账发现是全局平台取证数据,服务层须 fail-closed
// 为 403,绝不查询仓储(与 store.read merchant-scoped 端点相反)。
func TestAdminReconciliationFindingServiceListForbidsMerchantScope(t *testing.T) {
	repository := &reconciliationFindingRepositoryFake{}
	service, err := NewAdminReconciliationFindingService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminReconciliationFindingMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminReconciliationFindingServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &reconciliationFindingRepositoryFake{}
	service, err := NewAdminReconciliationFindingService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	authorization, err := auth.NewAuthorization(nil, nil)
	if err != nil {
		t.Fatalf("construct empty authorization: %v", err)
	}
	if _, err := service.List(context.Background(), authorization, ListOptions{}); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on forbidden: calls=%d", repository.calls)
	}
}

// reconciliationFindingEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储
// 实际传给 Query 的 SQL 与参数,无需构造真实结果集。
type reconciliationFindingEmptyRows struct{}

func (reconciliationFindingEmptyRows) Next() bool          { return false }
func (reconciliationFindingEmptyRows) Scan(_ ...any) error { return nil }
func (reconciliationFindingEmptyRows) Err() error          { return nil }
func (reconciliationFindingEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样传给 definer
// 函数调用:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminReconciliationFindingRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return reconciliationFindingEmptyRows{}, nil
		},
	}
	repository, err := newPostgresReconciliationFindingRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListReconciliationFindings(context.Background(), scope, reconciliationFindingCursor{}, 10)
	if err != nil {
		t.Fatalf("ListReconciliationFindings: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listReconciliationFindingsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != reconciliationFindingCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样传给 definer 函数调用。
func TestAdminReconciliationFindingRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return reconciliationFindingEmptyRows{}, nil
		},
	}
	repository, err := newPostgresReconciliationFindingRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := reconciliationFindingCursor{present: true, id: adminReconciliationFindingTestMerchantID}
	if _, err := repository.ListReconciliationFindings(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListReconciliationFindings: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminReconciliationFindingTestMerchantID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// SQL 必经 SECURITY DEFINER 函数读取,绝不直读原始表、绝不 SELECT 通配符或原始证据 / 指纹。
func TestAdminReconciliationFindingReadSQLCallsDefinerNoRawTable(t *testing.T) {
	normalized := strings.Join(strings.Fields(listReconciliationFindingsSQL), " ")
	if !strings.Contains(
		normalized,
		"payments.admin_list_payment_reconciliation_findings_v1($1::boolean, $2::uuid, $3::integer)",
	) {
		t.Fatalf("SQL does not call the definer reader function:\n%s", listReconciliationFindingsSQL)
	}
	if !strings.Contains(normalized, "SELECT item, cursor_id") {
		t.Fatalf("SQL missing curated (item, cursor_id) projection:\n%s", listReconciliationFindingsSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"FROM payments.payment_reconciliation_findings",
		"evidence",
		"sha256",
		"fingerprint",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (definer boundary bypass / secret leak):\n%s", forbidden, listReconciliationFindingsSQL)
		}
	}
}

// validReconciliationFinding 接受规范 PUBLISHED / 非 PUBLISHED 样例,拒绝越界 / 非法枚举 /
// finding_type⇄reason_code 不配对 / version 不连贯 / published⇄superseded 不相干 /
// received≠confirmed / 时间序违背 / 可空时间戳零值。
func TestValidReconciliationFinding(t *testing.T) {
	if !validReconciliationFinding(adminReconciliationFindingReadSample()) {
		t.Fatalf("valid PUBLISHED sample rejected")
	}
	// 非 PUBLISHED 变体:published_at 空、superseded_at 非空。
	supersededAt := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	nonPublished := adminReconciliationFindingReadSample()
	nonPublished.PriorPaidOutboxState = "FAILED"
	nonPublished.PriorPaidOutboxPublishedAt = nil
	nonPublished.PaidOutboxSupersededAt = &supersededAt
	if !validReconciliationFinding(nonPublished) {
		t.Fatalf("valid non-PUBLISHED sample rejected")
	}

	mutate := func(f func(*ReconciliationFinding)) ReconciliationFinding {
		item := adminReconciliationFindingReadSample()
		f(&item)
		return item
	}
	zero := time.Time{}
	emptyCode := ""
	longCode := strings.Repeat("x", 65)
	someTS := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	invalid := map[string]ReconciliationFinding{
		"empty finding no":           mutate(func(p *ReconciliationFinding) { p.FindingNo = "" }),
		"finding no too long":        mutate(func(p *ReconciliationFinding) { p.FindingNo = strings.Repeat("x", 41) }),
		"empty invoice no":           mutate(func(p *ReconciliationFinding) { p.InvoiceNo = "" }),
		"empty case no":              mutate(func(p *ReconciliationFinding) { p.CaseNo = "" }),
		"unknown finding type":       mutate(func(p *ReconciliationFinding) { p.FindingType = "SOMETHING_ELSE" }),
		"mismatched reason code":     mutate(func(p *ReconciliationFinding) { p.ReasonCode = "V29_LATE_FINALITY_CONTRADICTION" }),
		"zero prior version":         mutate(func(p *ReconciliationFinding) { p.PriorInvoiceVersion = 0 }),
		"review not prior plus one":  mutate(func(p *ReconciliationFinding) { p.ReviewInvoiceVersion = p.PriorInvoiceVersion + 2 }),
		"bad prior status":           mutate(func(p *ReconciliationFinding) { p.PriorStatus = "DRAFT" }),
		"bad outbox state":           mutate(func(p *ReconciliationFinding) { p.PriorPaidOutboxState = "UNKNOWN" }),
		"zero aggregate version":     mutate(func(p *ReconciliationFinding) { p.PriorPaidOutboxAggregateVersion = 0 }),
		"negative attempt count":     mutate(func(p *ReconciliationFinding) { p.PriorPaidOutboxAttemptCount = -1 }),
		"published without ts":       mutate(func(p *ReconciliationFinding) { p.PriorPaidOutboxPublishedAt = nil }),
		"published with superseded":  mutate(func(p *ReconciliationFinding) { p.PaidOutboxSupersededAt = &someTS }),
		"non-published without superseded": mutate(func(p *ReconciliationFinding) {
			p.PriorPaidOutboxState = "DEAD"
			p.PriorPaidOutboxPublishedAt = nil
			p.PaidOutboxSupersededAt = nil
		}),
		"non-published with published": mutate(func(p *ReconciliationFinding) {
			p.PriorPaidOutboxState = "DEAD"
			p.PaidOutboxSupersededAt = &someTS
		}),
		"bad funding outcome": mutate(func(p *ReconciliationFinding) { p.PriorFundingOutcome = "PARTIAL" }),
		"bad received amount": mutate(func(p *ReconciliationFinding) { p.PriorReceivedPaymentAmount = "1.2.3" }),
		"received != confirmed": mutate(func(p *ReconciliationFinding) {
			p.PriorConfirmedPaymentAmount = "72.370000000000000000"
		}),
		"atomic mismatch":        mutate(func(p *ReconciliationFinding) { p.PriorConfirmedAmountAtomic = "72360001" }),
		"empty last error code":  mutate(func(p *ReconciliationFinding) { p.PriorPaidOutboxLastErrorCode = &emptyCode }),
		"long last error code":   mutate(func(p *ReconciliationFinding) { p.PriorPaidOutboxLastErrorCode = &longCode }),
		"zero available at":      mutate(func(p *ReconciliationFinding) { p.PriorPaidOutboxAvailableAt = zero }),
		"zero terminal at":       mutate(func(p *ReconciliationFinding) { p.TerminalStatusAt = zero }),
		"zero found at":          mutate(func(p *ReconciliationFinding) { p.FoundAt = zero }),
		"zero created at":        mutate(func(p *ReconciliationFinding) { p.CreatedAt = zero }),
		"zero detected at":       mutate(func(p *ReconciliationFinding) { p.PriorDetectedAt = zero }),
		"zero paid at":           mutate(func(p *ReconciliationFinding) { p.PriorPaidAt = zero }),
		"terminal after found":   mutate(func(p *ReconciliationFinding) { p.TerminalStatusAt = p.FoundAt.Add(time.Minute) }),
		"created before found":   mutate(func(p *ReconciliationFinding) { p.CreatedAt = p.FoundAt.Add(-time.Minute) }),
		"detected after paid":    mutate(func(p *ReconciliationFinding) { p.PriorDetectedAt = p.PriorPaidAt.Add(time.Minute) }),
		"published zero ts":      mutate(func(p *ReconciliationFinding) { p.PriorPaidOutboxPublishedAt = &zero }),
		"superseded zero ts": mutate(func(p *ReconciliationFinding) {
			p.PriorPaidOutboxState = "DEAD"
			p.PriorPaidOutboxPublishedAt = nil
			p.PaidOutboxSupersededAt = &zero
		}),
	}
	for name, item := range invalid {
		if validReconciliationFinding(item) {
			t.Fatalf("invalid reconciliation finding accepted (%s): %#v", name, item)
		}
	}
}
