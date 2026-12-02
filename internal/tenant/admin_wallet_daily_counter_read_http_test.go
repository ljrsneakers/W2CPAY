package tenant

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	adminWalletDailyCounterReadTestMerchantNo = "m_merchant0001"
	adminWalletDailyCounterReadTestAddress    = "TJRabcdefghijklmnopqrstuvwxyz01234"
	// adminWalletDailyCounterReadTestDate 是 wallet.wallet_daily_counters.business_date
	// 的规范 ISO date-only 样例，用于游标 round-trip 与投影断言。
	adminWalletDailyCounterReadTestDate = "2026-01-05"
)

// walletDailyCounterUUIDPattern 用于泄漏断言：响应体中绝不应出现任何规范 UUID
// （内部 wallet_id 等标识）。
var walletDailyCounterUUIDPattern = regexp.MustCompile(
	`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`,
)

type adminWalletDailyCounterReaderFake struct {
	page          Page[WalletDailyCounter]
	err           error
	calls         int
	gotAuth       *auth.Authorization
	gotMerchantNo string
	gotAddress    string
	gotListOpts   ListOptions
}

func (f *adminWalletDailyCounterReaderFake) ListDailyCounters(_ context.Context, a *auth.Authorization, merchantNo string, address string, options ListOptions) (Page[WalletDailyCounter], error) {
	f.calls++
	f.gotAuth = a
	f.gotMerchantNo = merchantNo
	f.gotAddress = address
	f.gotListOpts = options
	return f.page, f.err
}

func newAdminWalletDailyCounterReadTestHandler(t *testing.T, reader AdminWalletDailyCounterReader, principals auth.AdminRequestPrincipalProvider) *AdminWalletDailyCounterReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminWalletDailyCounterReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct wallet daily counter read handler: %v", err)
	}
	return handler
}

// adminWalletDailyCounterReadTestAuthorization 授予平台范围的 wallet.read（每日计数器
// 复用钱包读权限，无独立权限）。
func adminWalletDailyCounterReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionWalletRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionWalletRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

func adminWalletDailyCounterReadListRequest(merchantNo string, address string) *http.Request {
	// 真实处理器仅通过 r.PathValue 读取路径参数，故请求行固定为合法字符串，再以
	// SetPathValue 显式注入（可能非法的）merchant_no / address；避免含空格或特殊
	// 字符的非法路径参数直接拼进请求行时 httptest.NewRequest 自身 panic。
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/merchants/"+adminWalletDailyCounterReadTestMerchantNo+"/wallets/"+adminWalletDailyCounterReadTestAddress+"/daily-counters?limit=25",
		nil,
	)
	request.SetPathValue("merchant_no", merchantNo)
	request.SetPathValue("address", address)
	return request
}

// adminWalletDailyCounterReadListRequestWithQuery 构造带自定义查询串（用于分页 /
// 未知参数测试）的列表请求，路径参数固定为合法样例并经 SetPathValue 注入。
func adminWalletDailyCounterReadListRequestWithQuery(query string) *http.Request {
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/merchants/"+adminWalletDailyCounterReadTestMerchantNo+"/wallets/"+adminWalletDailyCounterReadTestAddress+"/daily-counters?"+query,
		nil,
	)
	request.SetPathValue("merchant_no", adminWalletDailyCounterReadTestMerchantNo)
	request.SetPathValue("address", adminWalletDailyCounterReadTestAddress)
	return request
}

func adminWalletDailyCounterReadSample() WalletDailyCounter {
	return WalletDailyCounter{
		BusinessDate:                  adminWalletDailyCounterReadTestDate,
		TimezoneSnapshot:              "Asia/Shanghai",
		ReservedAmountAtomic:          "125000000",
		ConfirmedReceivedAmountAtomic: "98000000",
		InvoiceCount:                  7,
		Version:                       3,
		UpdatedAt:                     time.Date(2026, 1, 5, 8, 30, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID（wallet_id 等）或父级标识列名。
func assertWalletDailyCounterResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"wallet_id", "merchant_id", "store_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if walletDailyCounterUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminWalletDailyCounterReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminWalletDailyCounterReadTestAuthorization(t)
	nextCursor := encodeWalletDailyCounterCursor(adminWalletDailyCounterReadTestDate)
	reader := &adminWalletDailyCounterReaderFake{page: Page[WalletDailyCounter]{
		Items:      []WalletDailyCounter{adminWalletDailyCounterReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWalletDailyCounterReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListDailyCounters(recorder, adminWalletDailyCounterReadListRequest(adminWalletDailyCounterReadTestMerchantNo, adminWalletDailyCounterReadTestAddress))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization ||
		reader.gotMerchantNo != adminWalletDailyCounterReadTestMerchantNo ||
		reader.gotAddress != adminWalletDailyCounterReadTestAddress ||
		reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertWalletDailyCounterResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				BusinessDate                  string `json:"business_date"`
				TimezoneSnapshot              string `json:"timezone_snapshot"`
				ReservedAmountAtomic          string `json:"reserved_amount_atomic"`
				ConfirmedReceivedAmountAtomic string `json:"confirmed_received_amount_atomic"`
				InvoiceCount                  int64  `json:"invoice_count"`
				Version                       int64  `json:"version"`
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
	// 金额必须以字符串原样保留（numeric(78,0) 精度），绝不被解析为数字丢精度。
	if item.BusinessDate != adminWalletDailyCounterReadTestDate ||
		item.TimezoneSnapshot != "Asia/Shanghai" ||
		item.ReservedAmountAtomic != "125000000" ||
		item.ConfirmedReceivedAmountAtomic != "98000000" ||
		item.InvoiceCount != 7 || item.Version != 3 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 钱包存在但零计数器 → 空列表 200（HTTP 契约层：fake 返回空页无错误）。父存在但零
// 子项的真实判别在 postgres 仓储层（LEFT JOIN foundParent），由需真库的集成测试
// 覆盖；此处断言处理器对空页的 200 契约。
func TestAdminWalletDailyCounterReadHTTPListEmptyReturnsOK(t *testing.T) {
	authorization := adminWalletDailyCounterReadTestAuthorization(t)
	reader := &adminWalletDailyCounterReaderFake{page: Page[WalletDailyCounter]{Items: []WalletDailyCounter{}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminWalletDailyCounterReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListDailyCounters(recorder, adminWalletDailyCounterReadListRequest(adminWalletDailyCounterReadTestMerchantNo, adminWalletDailyCounterReadTestAddress))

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

// TestAdminWalletDailyCounterCursorRoundTrip 断言 business_date 经
// encodeWalletDailyCounterCursor→validWalletDailyCounterCursor→decode 精确 round-trip。
func TestAdminWalletDailyCounterCursorRoundTrip(t *testing.T) {
	token := encodeWalletDailyCounterCursor(adminWalletDailyCounterReadTestDate)
	if !validWalletDailyCounterCursor(token) {
		t.Fatalf("valid cursor rejected: %q", token)
	}
	cursor, err := decodeWalletDailyCounterCursor(token)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cursor.present || cursor.date != adminWalletDailyCounterReadTestDate {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
}

// 恶意/畸形游标一律判为 ErrInvalidRequest（映射 400），绝不 panic。
func TestAdminWalletDailyCounterCursorRejectsMalformed(t *testing.T) {
	base := func(raw string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(raw))
	}
	cases := []string{
		"",
		"not*base64*",
		base("2026-1-2"),        // 非零填充变体
		base("2026-13-40"),      // 越界日历日期
		base("not-a-date!"),     // 非日期
		base("2026-01-05T"),     // 含多余字符
		strings.Repeat("A", 65), // 超过 64 长度上限
	}
	for _, token := range cases {
		if validWalletDailyCounterCursor(token) {
			t.Fatalf("malformed cursor accepted: %q", token)
		}
		if _, err := decodeWalletDailyCounterCursor(token); err == nil {
			t.Fatalf("malformed cursor decoded without error: %q", token)
		}
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。未知/越权/歧义的
// merchant_no+address 在仓储层判为 ErrNotFound → 404（与“钱包存在零计数器→空列表
// 200”相区分）。
func TestAdminWalletDailyCounterReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminWalletDailyCounterReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWalletDailyCounterReadTestAuthorization(t)}}
			handler := newAdminWalletDailyCounterReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.ListDailyCounters(recorder, adminWalletDailyCounterReadListRequest(adminWalletDailyCounterReadTestMerchantNo, adminWalletDailyCounterReadTestAddress))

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
func TestAdminWalletDailyCounterReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		merchantNo string
		address    string
		want       int
	}{
		{"wrong method", http.MethodPost, adminWalletDailyCounterReadTestMerchantNo, adminWalletDailyCounterReadTestAddress, http.StatusMethodNotAllowed},
		{"invalid merchant_no", http.MethodGet, "not-a-merchant", adminWalletDailyCounterReadTestAddress, http.StatusBadRequest},
		{"invalid address", http.MethodGet, adminWalletDailyCounterReadTestMerchantNo, "bad address!", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminWalletDailyCounterReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminWalletDailyCounterReadTestAuthorization(t)}}
			handler := newAdminWalletDailyCounterReadTestHandler(t, reader, principals)

			request := adminWalletDailyCounterReadListRequest(c.merchantNo, c.address)
			request.Method = c.method
			recorder := httptest.NewRecorder()
			handler.ListDailyCounters(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// TestAdminWalletDailyCounterReadHTTPRejectsUnknownParams 验证未知查询参数与重复
// 参数一律先于主体解析和服务层被拒为 400——本端点仅接受 limit / cursor，杜绝拼写错误
// 的查询条件被静默忽略。
func TestAdminWalletDailyCounterReadHTTPRejectsUnknownParams(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"unknown param", "foo=bar"},
		{"foreign filter param", "result=CLEAR"},
		{"duplicate limit", "limit=10&limit=20"},
		{"duplicate cursor", "cursor=a&cursor=b"},
		{"limit out of range", "limit=0"},
		{"limit too large", "limit=101"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			reader := &adminWalletDailyCounterReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{
				Authorization: adminWalletDailyCounterReadTestAuthorization(t),
			}}
			handler := newAdminWalletDailyCounterReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.ListDailyCounters(recorder, adminWalletDailyCounterReadListRequestWithQuery(c.query))

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("unknown param reached downstream: reader=%d principal=%d", reader.calls, principals.calls)
			}
		})
	}
}

// walletDailyCounterRepositoryFake 是 WalletDailyCounterRepository 的替身，用于以真
// service 验证 404-vs-空 判别：它按注入的 rows / err 应答。
type walletDailyCounterRepositoryFake struct {
	rows  []walletDailyCounterRow
	err   error
	calls int
}

func (f *walletDailyCounterRepositoryFake) ListDailyCounters(_ context.Context, _ AuthorizationScope, _ string, _ string, _ walletDailyCounterCursor, _ int) ([]walletDailyCounterRow, error) {
	f.calls++
	return f.rows, f.err
}

// TestAdminWalletDailyCounterServicePreserves404VsEmpty 用真 service + 仓储替身验证：
// 父钱包存在但零计数器（仓储返回空 items + nil err）→ 空列表 200；未知 / 越权 / 歧义
// 钱包（仓储返回 ErrNotFound）→ 404，绝不被掩盖成空列表。
func TestAdminWalletDailyCounterServicePreserves404VsEmpty(t *testing.T) {
	authorization := adminWalletDailyCounterReadTestAuthorization(t)

	t.Run("parent exists no counters returns empty page", func(t *testing.T) {
		repo := &walletDailyCounterRepositoryFake{rows: []walletDailyCounterRow{}}
		service, err := NewAdminWalletDailyCounterService(repo)
		if err != nil {
			t.Fatalf("construct service: %v", err)
		}
		page, err := service.ListDailyCounters(
			context.Background(),
			authorization,
			adminWalletDailyCounterReadTestMerchantNo,
			adminWalletDailyCounterReadTestAddress,
			ListOptions{Limit: 25},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(page.Items) != 0 || page.NextCursor != "" {
			t.Fatalf("expected empty page, got %#v", page)
		}
		if repo.calls != 1 {
			t.Fatalf("repo calls=%d want 1", repo.calls)
		}
	})

	t.Run("unknown wallet stays 404", func(t *testing.T) {
		repo := &walletDailyCounterRepositoryFake{err: ErrNotFound}
		service, err := NewAdminWalletDailyCounterService(repo)
		if err != nil {
			t.Fatalf("construct service: %v", err)
		}
		_, err = service.ListDailyCounters(
			context.Background(),
			authorization,
			adminWalletDailyCounterReadTestMerchantNo,
			adminWalletDailyCounterReadTestAddress,
			ListOptions{Limit: 25},
		)
		if err != ErrNotFound {
			t.Fatalf("err=%v want ErrNotFound", err)
		}
		if repo.calls != 1 {
			t.Fatalf("repo calls=%d want 1", repo.calls)
		}
	})
}

// walletDailyCounterParentOnlyRows 是立即产出一行“父钱包存在但无计数器”LEFT JOIN
// 占位行、随后耗尽的 postgresRows 假实现：item 与 cursor_date 为 NULL（encoded /
// cursorDate 保持零值）。它让仓储走 foundParent=true 分支并返回空 items 且无错误，
// 从而在不构造真实连接池的前提下观测下推给 Query 的参数。
type walletDailyCounterParentOnlyRows struct {
	done bool
}

func (r *walletDailyCounterParentOnlyRows) Next() bool {
	if r.done {
		return false
	}
	r.done = true
	return true
}

func (r *walletDailyCounterParentOnlyRows) Scan(dest ...any) error { return nil }
func (r *walletDailyCounterParentOnlyRows) Err() error             { return nil }
func (r *walletDailyCounterParentOnlyRows) Close()                 {}

// walletDailyCounterNoRows 产出零行的 postgresRows 假实现：resolved 为空（钱包不存在
// / 越权 / 地址歧义）时外层无任何行 → foundParent=false → 404。
type walletDailyCounterNoRows struct{}

func (walletDailyCounterNoRows) Next() bool          { return false }
func (walletDailyCounterNoRows) Scan(_ ...any) error { return nil }
func (walletDailyCounterNoRows) Err() error          { return nil }
func (walletDailyCounterNoRows) Close()              {}

// TestPostgresListWalletDailyCountersBindsArgs 验证仓储把参数按约定的占位符位置下推给
// SQL，且 SQL 采用 DESC keyset（business_date < 游标、ORDER BY DESC）、LIMIT 绑 $7、
// 父解析 CTE（LIMIT 2 + count=1）+ 外层 LEFT JOIN 的 404-vs-空 机制，投影绝不含
// wallet_id。
func TestPostgresListWalletDailyCountersBindsArgs(t *testing.T) {
	t.Parallel()

	normalized := strings.Join(strings.Fields(listWalletDailyCountersSQL), " ")
	for _, fragment := range []string{
		"LIMIT 2",
		"(SELECT count(*) FROM authorized_wallet) = 1",
		"JOIN wallet.wallet_daily_counters AS counter ON counter.wallet_id = rw.id",
		"$5::boolean OR counter.business_date < $6::date",
		"ORDER BY counter.business_date DESC LIMIT $7",
		"LEFT JOIN bounded ON TRUE",
		"ORDER BY bounded.cursor_date DESC NULLS LAST",
	} {
		if !strings.Contains(normalized, fragment) {
			t.Fatalf("listWalletDailyCountersSQL missing %q:\n%s", fragment, normalized)
		}
	}
	// 投影绝不含内部标识 wallet_id。
	if strings.Contains(normalized, "wallet_id") && !strings.Contains(normalized, "counter.wallet_id = rw.id") {
		t.Fatalf("SQL projects wallet_id unexpectedly:\n%s", normalized)
	}

	scope, err := permissionScope(adminWalletDailyCounterReadTestAuthorization(t), permissionWalletRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}

	var gotArgs []any
	var gotSQL string
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = args
			return &walletDailyCounterParentOnlyRows{}, nil
		},
	}
	repository, err := newPostgresWalletDailyCounterRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	rows, err := repository.ListDailyCounters(
		context.Background(),
		scope,
		adminWalletDailyCounterReadTestMerchantNo,
		adminWalletDailyCounterReadTestAddress,
		walletDailyCounterCursor{},
		10,
	)
	if err != nil {
		t.Fatalf("ListDailyCounters: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected (parent exists, no counters), got %d", len(rows))
	}
	if gotSQL != listWalletDailyCountersSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 7 {
		t.Fatalf("arg count=%d want 7: %#v", len(gotArgs), gotArgs)
	}
	// $1 platform, $2 merchantIDs, $3 merchant_no, $4 address, $5 noCursor,
	// $6 afterDate（首页哨兵）, $7 fetchLimit。
	if gotArgs[0] != true {
		t.Fatalf("platform arg=%v want true", gotArgs[0])
	}
	if gotArgs[2] != adminWalletDailyCounterReadTestMerchantNo {
		t.Fatalf("merchant_no arg=%v", gotArgs[2])
	}
	if gotArgs[3] != adminWalletDailyCounterReadTestAddress {
		t.Fatalf("address arg=%v", gotArgs[3])
	}
	if gotArgs[4] != true {
		t.Fatalf("noCursor arg=%v want true (first page)", gotArgs[4])
	}
	if gotArgs[5] != walletDailyCounterCursorSentinelDate {
		t.Fatalf("afterDate arg=%v want sentinel %q", gotArgs[5], walletDailyCounterCursorSentinelDate)
	}
	if gotArgs[6] != 10 {
		t.Fatalf("fetchLimit arg=%v want 10", gotArgs[6])
	}
}

// TestPostgresListWalletDailyCountersForwardsCursor 验证游标存在时下推
// noCursor=false 且 afterDate=游标日期。
func TestPostgresListWalletDailyCountersForwardsCursor(t *testing.T) {
	t.Parallel()

	scope, err := permissionScope(adminWalletDailyCounterReadTestAuthorization(t), permissionWalletRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = args
			return &walletDailyCounterParentOnlyRows{}, nil
		},
	}
	repository, err := newPostgresWalletDailyCounterRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	if _, err := repository.ListDailyCounters(
		context.Background(),
		scope,
		adminWalletDailyCounterReadTestMerchantNo,
		adminWalletDailyCounterReadTestAddress,
		walletDailyCounterCursor{present: true, date: adminWalletDailyCounterReadTestDate},
		10,
	); err != nil {
		t.Fatalf("ListDailyCounters: %v", err)
	}
	if gotArgs[4] != false {
		t.Fatalf("noCursor arg=%v want false (cursor present)", gotArgs[4])
	}
	if gotArgs[5] != adminWalletDailyCounterReadTestDate {
		t.Fatalf("afterDate arg=%v want %q", gotArgs[5], adminWalletDailyCounterReadTestDate)
	}
}

// TestPostgresListWalletDailyCountersNotFoundWhenNoParent 验证 resolved 为空（无父行）
// 时仓储返回 ErrNotFound（→ 404），与“父存在零计数器→空列表”严格区分。
func TestPostgresListWalletDailyCountersNotFoundWhenNoParent(t *testing.T) {
	t.Parallel()

	scope, err := permissionScope(adminWalletDailyCounterReadTestAuthorization(t), permissionWalletRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	stub := &postgresQueryerStub{
		query: func(context.Context, string, ...any) (postgresRows, error) {
			return walletDailyCounterNoRows{}, nil
		},
	}
	repository, err := newPostgresWalletDailyCounterRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	_, err = repository.ListDailyCounters(
		context.Background(),
		scope,
		adminWalletDailyCounterReadTestMerchantNo,
		adminWalletDailyCounterReadTestAddress,
		walletDailyCounterCursor{},
		10,
	)
	if err != ErrNotFound {
		t.Fatalf("err=%v want ErrNotFound", err)
	}
}

// TestPostgresListWalletDailyCountersRejectsInvalidInputs 验证仓储层对非法路径参数做
// 纵深兜底：非法 merchant_no 一律 ErrInvalidRequest，绝不发起查询。
func TestPostgresListWalletDailyCountersRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	scope, err := permissionScope(adminWalletDailyCounterReadTestAuthorization(t), permissionWalletRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	stub := &postgresQueryerStub{
		query: func(context.Context, string, ...any) (postgresRows, error) {
			t.Fatalf("query must not run for invalid inputs")
			return nil, nil
		},
	}
	repository, err := newPostgresWalletDailyCounterRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	_, err = repository.ListDailyCounters(
		context.Background(),
		scope,
		"not-a-merchant",
		adminWalletDailyCounterReadTestAddress,
		walletDailyCounterCursor{},
		10,
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
}

// TestWalletDailyCounterValidation 覆盖 validWalletDailyCounter 与 validBusinessDate
// 的关键不变量：合法样例通过；越界 / 非规范值一律判非法。
func TestWalletDailyCounterValidation(t *testing.T) {
	t.Parallel()

	if !validWalletDailyCounter(adminWalletDailyCounterReadSample()) {
		t.Fatalf("valid sample rejected")
	}
	zeroAmounts := adminWalletDailyCounterReadSample()
	zeroAmounts.ReservedAmountAtomic = "0"
	zeroAmounts.ConfirmedReceivedAmountAtomic = "0"
	zeroAmounts.InvoiceCount = 0
	if !validWalletDailyCounter(zeroAmounts) {
		t.Fatalf("zero-amount counter rejected (CHECK allows >= 0)")
	}

	badCases := map[string]func(*WalletDailyCounter){
		"bad date":           func(c *WalletDailyCounter) { c.BusinessDate = "2026-13-40" },
		"empty timezone":     func(c *WalletDailyCounter) { c.TimezoneSnapshot = "" },
		"non-numeric amount": func(c *WalletDailyCounter) { c.ReservedAmountAtomic = "12x" },
		"negative count":     func(c *WalletDailyCounter) { c.InvoiceCount = -1 },
		"zero version":       func(c *WalletDailyCounter) { c.Version = 0 },
		"zero updated_at":    func(c *WalletDailyCounter) { c.UpdatedAt = time.Time{} },
	}
	for name, mutate := range badCases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			item := adminWalletDailyCounterReadSample()
			mutate(&item)
			if validWalletDailyCounter(item) {
				t.Fatalf("invalid counter accepted: %#v", item)
			}
		})
	}

	for _, bad := range []string{"", "2026-1-2", "2026-13-01", "2026-01-32", "26-01-02", "2026/01/02"} {
		if validBusinessDate(bad) {
			t.Fatalf("invalid business date accepted: %q", bad)
		}
	}
}
