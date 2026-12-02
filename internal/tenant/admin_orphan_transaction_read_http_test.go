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

// adminOrphanTransactionTestUUID 是一个既通过 auth.isCanonicalRFCUUID(version 7 /
// variant 0x80)又通过 validCanonicalUUID(小写 hex + dash 定位)的规范 RFC UUID,
// 用于合成 merchant 范围授权与游标 id。
const adminOrphanTransactionTestUUID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminOrphanTransactionReaderFake struct {
	page        Page[OrphanTransaction]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminOrphanTransactionReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[OrphanTransaction], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// orphanTransactionRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type orphanTransactionRepositoryFake struct {
	rows      []orphanTransactionRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor orphanTransactionCursor
	gotLimit  int
}

func (f *orphanTransactionRepositoryFake) ListOrphanTransactions(
	_ context.Context,
	scope AuthorizationScope,
	cursor orphanTransactionCursor,
	fetchLimit int,
) ([]orphanTransactionRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminOrphanTransactionReadTestHandler(t *testing.T, reader AdminOrphanTransactionReader, principals auth.AdminRequestPrincipalProvider) *AdminOrphanTransactionReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminOrphanTransactionReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct orphan transaction read handler: %v", err)
	}
	return handler
}

// adminOrphanTransactionPlatformAuthorization 授予平台范围的 setting.read。
func adminOrphanTransactionPlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminOrphanTransactionMerchantAuthorization 授予 merchant 范围的 setting.read——
// 孤儿链上交易是全局平台取证数据(无发票即无商户),服务层对 merchant-only 授予须
// fail-closed 为 403。
func adminOrphanTransactionMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminOrphanTransactionTestUUID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

// adminOrphanTransactionReadSample 返回一条 UNMATCHED、状态一致的规范样例(所有公共标识刻意
// 非 UUID 形态,以满足 bare-uuid 泄漏断言:txid 为无 dash 的 64-hex,地址为 TRON base58)。
func adminOrphanTransactionReadSample() OrphanTransaction {
	confirmedAt := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	return OrphanTransaction{
		Network:            "TRON",
		TxID:               "0a1b2c3d4e5f60718293a4b5c6d7e8f900112233445566778899aabbccddeeff",
		EventIndex:         0,
		BlockNumber:        64000123,
		BlockHash:          "000000000369a1c2b3d4e5f60718293a4b5c6d7e8f900112233445566778899a",
		TokenContract:      "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
		FromAddress:        "TN3W4H6rK2ce4vX9YnFQHwKENnHjoxb3m9",
		ToAddress:          "TWd4f8Q7bE3cVn2pR5sT6uY8wX1zA0bC9d",
		Amount:             "125.500000000000000000",
		AmountAtomic:       "125500000",
		TransactionStatus:  "SUCCESS",
		ConfirmationStatus: "CONFIRMED",
		FinalityStatus:     "SATISFIED",
		MatchStatus:        "UNMATCHED",
		BlockTimestamp:     time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		FirstSeenAt:        time.Date(2026, 1, 2, 3, 0, 30, 0, time.UTC),
		ConfirmedAt:        &confirmedAt,
		CreatedAt:          time.Date(2026, 1, 2, 3, 0, 30, 0, time.UTC),
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(id / chain_asset_id)、原始节点 RPC 载荷
// (raw_payload)或规范化地址 bytea(from_address_canonical / to_address_canonical)。
func assertOrphanTransactionResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "chain_asset_id", "raw_payload",
		"from_address_canonical", "to_address_canonical",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminOrphanTransactionReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminOrphanTransactionPlatformAuthorization(t)
	nextCursor := encodeOrphanTransactionCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminOrphanTransactionReaderFake{page: Page[OrphanTransaction]{
		Items:      []OrphanTransaction{adminOrphanTransactionReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminOrphanTransactionReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/orphan-transactions?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListOrphanTransactions(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertOrphanTransactionResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				Network            string `json:"network"`
				TxID               string `json:"txid"`
				EventIndex         int    `json:"event_index"`
				BlockNumber        int64  `json:"block_number"`
				TokenContract      string `json:"token_contract"`
				FromAddress        string `json:"from_address"`
				ToAddress          string `json:"to_address"`
				Amount             string `json:"amount"`
				AmountAtomic       string `json:"amount_atomic"`
				TransactionStatus  string `json:"transaction_status"`
				ConfirmationStatus string `json:"confirmation_status"`
				FinalityStatus     string `json:"finality_status"`
				MatchStatus        string `json:"match_status"`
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
	if item.Network != "TRON" ||
		item.TxID != "0a1b2c3d4e5f60718293a4b5c6d7e8f900112233445566778899aabbccddeeff" ||
		item.EventIndex != 0 || item.BlockNumber != 64000123 ||
		item.TokenContract != "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" ||
		item.FromAddress != "TN3W4H6rK2ce4vX9YnFQHwKENnHjoxb3m9" ||
		item.ToAddress != "TWd4f8Q7bE3cVn2pR5sT6uY8wX1zA0bC9d" ||
		item.Amount != "125.500000000000000000" ||
		item.AmountAtomic != "125500000" ||
		item.TransactionStatus != "SUCCESS" ||
		item.ConfirmationStatus != "CONFIRMED" ||
		item.FinalityStatus != "SATISFIED" ||
		item.MatchStatus != "UNMATCHED" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminOrphanTransactionReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminOrphanTransactionReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminOrphanTransactionPlatformAuthorization(t)}}
			handler := newAdminOrphanTransactionReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/orphan-transactions", nil)
			recorder := httptest.NewRecorder()
			handler.ListOrphanTransactions(recorder, request)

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
func TestAdminOrphanTransactionReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminOrphanTransactionReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminOrphanTransactionPlatformAuthorization(t)}}
	handler := newAdminOrphanTransactionReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/orphan-transactions", nil)
	recorder := httptest.NewRecorder()
	handler.ListOrphanTransactions(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400(孤儿交易台账只接受 limit / cursor)。
func TestAdminOrphanTransactionReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"txid=abc",
		"match_status=UNMATCHED",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminOrphanTransactionReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminOrphanTransactionPlatformAuthorization(t)}}
			handler := newAdminOrphanTransactionReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/orphan-transactions?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListOrphanTransactions(recorder, request)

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
func TestAdminOrphanTransactionServiceListPlatformScope(t *testing.T) {
	repository := &orphanTransactionRepositoryFake{
		rows: []orphanTransactionRow{{
			entry:  adminOrphanTransactionReadSample(),
			cursor: encodeOrphanTransactionCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminOrphanTransactionService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminOrphanTransactionPlatformAuthorization(t),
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

// 仅持 merchant 范围 setting.read 时,孤儿链上交易是全局平台取证数据(无发票即无商户),
// 服务层须 fail-closed 为 403,绝不查询仓储。
func TestAdminOrphanTransactionServiceListForbidsMerchantScope(t *testing.T) {
	repository := &orphanTransactionRepositoryFake{}
	service, err := NewAdminOrphanTransactionService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminOrphanTransactionMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminOrphanTransactionServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &orphanTransactionRepositoryFake{}
	service, err := NewAdminOrphanTransactionService(repository)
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

// orphanTransactionEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储实际传给
// Query 的 SQL 与参数,无需构造真实结果集。
type orphanTransactionEmptyRows struct{}

func (orphanTransactionEmptyRows) Next() bool          { return false }
func (orphanTransactionEmptyRows) Scan(_ ...any) error { return nil }
func (orphanTransactionEmptyRows) Err() error          { return nil }
func (orphanTransactionEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样传给 definer
// 函数调用:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminOrphanTransactionRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return orphanTransactionEmptyRows{}, nil
		},
	}
	repository, err := newPostgresOrphanTransactionRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListOrphanTransactions(context.Background(), scope, orphanTransactionCursor{}, 10)
	if err != nil {
		t.Fatalf("ListOrphanTransactions: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listOrphanTransactionsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != orphanTransactionCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样传给 definer 函数调用。
func TestAdminOrphanTransactionRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return orphanTransactionEmptyRows{}, nil
		},
	}
	repository, err := newPostgresOrphanTransactionRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := orphanTransactionCursor{present: true, id: adminOrphanTransactionTestUUID}
	if _, err := repository.ListOrphanTransactions(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListOrphanTransactions: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminOrphanTransactionTestUUID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// SQL 必经 SECURITY DEFINER 函数读取,绝不直读原始表、绝不 SELECT 通配符或原始载荷 /
// 规范化地址。
func TestAdminOrphanTransactionReadSQLCallsDefinerNoRawTable(t *testing.T) {
	normalized := strings.Join(strings.Fields(listOrphanTransactionsSQL), " ")
	if !strings.Contains(
		normalized,
		"chain.admin_list_orphan_transactions_v1($1::boolean, $2::uuid, $3::integer)",
	) {
		t.Fatalf("SQL does not call the definer reader function:\n%s", listOrphanTransactionsSQL)
	}
	if !strings.Contains(normalized, "SELECT item, cursor_id") {
		t.Fatalf("SQL missing curated (item, cursor_id) projection:\n%s", listOrphanTransactionsSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"FROM chain.blockchain_transactions",
		"raw_payload",
		"from_address_canonical",
		"to_address_canonical",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (definer boundary bypass / secret leak):\n%s", forbidden, listOrphanTransactionsSQL)
		}
	}
}

// validOrphanTransaction 接受规范 UNMATCHED 样例,拒绝非法 txid / 越界文本 / 非法枚举 /
// 非 UNMATCHED / 负 event_index / 负 block_number / 非法金额文本 / 强制时间戳零值 /
// 可空时间戳零值。
func TestValidOrphanTransaction(t *testing.T) {
	if !validOrphanTransaction(adminOrphanTransactionReadSample()) {
		t.Fatalf("valid UNMATCHED sample rejected")
	}
	// 未确认变体:confirmed_at 为 nil、confirmation_status=OBSERVED、finality_status=PENDING。
	pending := adminOrphanTransactionReadSample()
	pending.ConfirmationStatus = "OBSERVED"
	pending.FinalityStatus = "PENDING"
	pending.ConfirmedAt = nil
	if !validOrphanTransaction(pending) {
		t.Fatalf("valid unconfirmed sample rejected")
	}

	mutate := func(f func(*OrphanTransaction)) OrphanTransaction {
		item := adminOrphanTransactionReadSample()
		f(&item)
		return item
	}
	zero := time.Time{}
	invalid := map[string]OrphanTransaction{
		"txid too short":       mutate(func(p *OrphanTransaction) { p.TxID = "abc" }),
		"txid uppercase":       mutate(func(p *OrphanTransaction) { p.TxID = strings.ToUpper(p.TxID) }),
		"txid non-hex":         mutate(func(p *OrphanTransaction) { p.TxID = strings.Repeat("g", 64) }),
		"empty network":        mutate(func(p *OrphanTransaction) { p.Network = "" }),
		"network too long":     mutate(func(p *OrphanTransaction) { p.Network = strings.Repeat("x", 21) }),
		"empty block hash":     mutate(func(p *OrphanTransaction) { p.BlockHash = "" }),
		"block hash too long":  mutate(func(p *OrphanTransaction) { p.BlockHash = strings.Repeat("x", 129) }),
		"empty token contract": mutate(func(p *OrphanTransaction) { p.TokenContract = "" }),
		"empty from address":   mutate(func(p *OrphanTransaction) { p.FromAddress = "" }),
		"empty to address":     mutate(func(p *OrphanTransaction) { p.ToAddress = "" }),
		"bad amount":           mutate(func(p *OrphanTransaction) { p.Amount = "12.3.4" }),
		"empty amount":         mutate(func(p *OrphanTransaction) { p.Amount = "" }),
		"bad amount atomic":    mutate(func(p *OrphanTransaction) { p.AmountAtomic = "1e9" }),
		"negative event index": mutate(func(p *OrphanTransaction) { p.EventIndex = -1 }),
		"negative block num":   mutate(func(p *OrphanTransaction) { p.BlockNumber = -1 }),
		"bad tx status":        mutate(func(p *OrphanTransaction) { p.TransactionStatus = "PENDING" }),
		"bad confirm status":   mutate(func(p *OrphanTransaction) { p.ConfirmationStatus = "DONE" }),
		"bad finality status":  mutate(func(p *OrphanTransaction) { p.FinalityStatus = "FINAL" }),
		"not unmatched":        mutate(func(p *OrphanTransaction) { p.MatchStatus = "ALLOCATED" }),
		"zero block ts":        mutate(func(p *OrphanTransaction) { p.BlockTimestamp = zero }),
		"zero first seen":      mutate(func(p *OrphanTransaction) { p.FirstSeenAt = zero }),
		"zero created":         mutate(func(p *OrphanTransaction) { p.CreatedAt = zero }),
		"zero confirmed ptr":   mutate(func(p *OrphanTransaction) { p.ConfirmedAt = &zero }),
	}
	for name, item := range invalid {
		if validOrphanTransaction(item) {
			t.Fatalf("invalid orphan transaction accepted (%s): %#v", name, item)
		}
	}
}
