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

// adminQuoteCandidateTestMerchantID 是一个既通过 auth.isCanonicalRFCUUID(version 7 /
// variant 0x80)又通过 validCanonicalUUID(小写 hex + dash 定位)的规范 RFC UUID,
// 用于合成 merchant 范围授权与游标 id。
const adminQuoteCandidateTestMerchantID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminQuoteCandidateReaderFake struct {
	page        Page[QuoteCandidate]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminQuoteCandidateReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[QuoteCandidate], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// quoteCandidateRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type quoteCandidateRepositoryFake struct {
	rows      []quoteCandidateRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor quoteCandidateCursor
	gotLimit  int
}

func (f *quoteCandidateRepositoryFake) ListQuoteCandidates(
	_ context.Context,
	scope AuthorizationScope,
	cursor quoteCandidateCursor,
	fetchLimit int,
) ([]quoteCandidateRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminQuoteCandidateReadTestHandler(t *testing.T, reader AdminQuoteCandidateReader, principals auth.AdminRequestPrincipalProvider) *AdminQuoteCandidateReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminQuoteCandidateReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct quote candidate read handler: %v", err)
	}
	return handler
}

// adminQuoteCandidatePlatformAuthorization 授予平台范围的 setting.read。
func adminQuoteCandidatePlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminQuoteCandidateMerchantAuthorization 授予 merchant 范围的 setting.read——定价快照
// 是全局平台取证数据,服务层对 merchant-only 授予须 fail-closed 为 403。
func adminQuoteCandidateMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminQuoteCandidateTestMerchantID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

func adminQuoteCandidateReadSample() QuoteCandidate {
	return QuoteCandidate{
		PricingCurrencyCode:      "USD",
		PaymentNetwork:           "TRON",
		PaymentAssetCode:         "USDT",
		MerchantVersion:          4,
		StoreVersion:             2,
		PairConfigVersion:        3,
		PricingAmount:            "10.000000000000000000",
		MinRateSnapshot:          "7.100000000000000000",
		MaxRateSnapshot:          "7.300000000000000000",
		MaxQuoteAgeSeconds:       300,
		MinSourceCount:           3,
		MaxSourceDeviationBps:    50,
		MaxTotalMarkupBps:        300,
		QuoteCommitMarginSeconds: 30,
		Rate:                     "7.200000000000000000",
		SourceName:               "coinbase",
		SourceObservedAt:         time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		SourceValidUntil:         time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
		QuoteExpiresAt:           time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
		PlatformMarkupBps:        100,
		MerchantMarkupBps:        80,
		StoreMarkupBps:           50,
		RoundingMode:             "HALF_UP",
		CalculatedPaymentAmount:  "72.360000000000000000",
		Status:                   "ACTIVE",
		ConsumeBefore:            time.Date(2026, 1, 2, 3, 3, 30, 0, time.UTC),
		ConsumedAt:               nil,
		CreatedAt:                time.Date(2026, 1, 2, 3, 0, 1, 0, time.UTC),
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(候选 id / merchant_id / store_id /
// pricing_currency_id / payment_chain_asset_id / rate_pair_id / consumed_quote_id)
// 或原始来源证据(source_rates)。
func assertQuoteCandidateResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "merchant_id", "store_id", "pricing_currency_id",
		"payment_chain_asset_id", "rate_pair_id", "consumed_quote_id",
		"source_rates", "evidence", "sha256", "fingerprint",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminQuoteCandidateReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminQuoteCandidatePlatformAuthorization(t)
	nextCursor := encodeQuoteCandidateCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminQuoteCandidateReaderFake{page: Page[QuoteCandidate]{
		Items:      []QuoteCandidate{adminQuoteCandidateReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminQuoteCandidateReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/quote-candidates?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListQuoteCandidates(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertQuoteCandidateResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				PricingCurrencyCode     string `json:"pricing_currency_code"`
				PaymentNetwork          string `json:"payment_network"`
				PaymentAssetCode        string `json:"payment_asset_code"`
				PairConfigVersion       int    `json:"pair_config_version"`
				Rate                    string `json:"rate"`
				PlatformMarkupBps       int    `json:"platform_markup_bps"`
				MerchantMarkupBps       int    `json:"merchant_markup_bps"`
				StoreMarkupBps          int    `json:"store_markup_bps"`
				RoundingMode            string `json:"rounding_mode"`
				CalculatedPaymentAmount string `json:"calculated_payment_amount"`
				Status                  string `json:"status"`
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
	if item.PricingCurrencyCode != "USD" || item.PaymentNetwork != "TRON" ||
		item.PaymentAssetCode != "USDT" || item.PairConfigVersion != 3 ||
		item.Rate != "7.200000000000000000" || item.PlatformMarkupBps != 100 ||
		item.MerchantMarkupBps != 80 || item.StoreMarkupBps != 50 ||
		item.RoundingMode != "HALF_UP" ||
		item.CalculatedPaymentAmount != "72.360000000000000000" ||
		item.Status != "ACTIVE" || envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminQuoteCandidateReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminQuoteCandidateReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminQuoteCandidatePlatformAuthorization(t)}}
			handler := newAdminQuoteCandidateReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/quote-candidates", nil)
			recorder := httptest.NewRecorder()
			handler.ListQuoteCandidates(recorder, request)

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
func TestAdminQuoteCandidateReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminQuoteCandidateReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminQuoteCandidatePlatformAuthorization(t)}}
	handler := newAdminQuoteCandidateReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/quote-candidates", nil)
	recorder := httptest.NewRecorder()
	handler.ListQuoteCandidates(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400(定价快照台账只接受 limit / cursor)。
func TestAdminQuoteCandidateReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"network=TRON",
		"source_name=coinbase",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminQuoteCandidateReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminQuoteCandidatePlatformAuthorization(t)}}
			handler := newAdminQuoteCandidateReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/quote-candidates?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListQuoteCandidates(recorder, request)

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
func TestAdminQuoteCandidateServiceListPlatformScope(t *testing.T) {
	repository := &quoteCandidateRepositoryFake{
		rows: []quoteCandidateRow{{
			entry:  adminQuoteCandidateReadSample(),
			cursor: encodeQuoteCandidateCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminQuoteCandidateService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminQuoteCandidatePlatformAuthorization(t),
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

// 仅持 merchant 范围 setting.read 时,定价快照是全局平台取证数据,服务层须 fail-closed
// 为 403,绝不查询仓储(与 store.read merchant-scoped 端点相反)。
func TestAdminQuoteCandidateServiceListForbidsMerchantScope(t *testing.T) {
	repository := &quoteCandidateRepositoryFake{}
	service, err := NewAdminQuoteCandidateService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminQuoteCandidateMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminQuoteCandidateServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &quoteCandidateRepositoryFake{}
	service, err := NewAdminQuoteCandidateService(repository)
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

// quoteCandidateEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储实际
// 传给 Query 的 SQL 与参数,无需构造真实结果集。
type quoteCandidateEmptyRows struct{}

func (quoteCandidateEmptyRows) Next() bool          { return false }
func (quoteCandidateEmptyRows) Scan(_ ...any) error { return nil }
func (quoteCandidateEmptyRows) Err() error          { return nil }
func (quoteCandidateEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样传给 definer
// 函数调用:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminQuoteCandidateRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return quoteCandidateEmptyRows{}, nil
		},
	}
	repository, err := newPostgresQuoteCandidateRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListQuoteCandidates(context.Background(), scope, quoteCandidateCursor{}, 10)
	if err != nil {
		t.Fatalf("ListQuoteCandidates: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listQuoteCandidatesSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != quoteCandidateCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样传给 definer 函数调用。
func TestAdminQuoteCandidateRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return quoteCandidateEmptyRows{}, nil
		},
	}
	repository, err := newPostgresQuoteCandidateRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := quoteCandidateCursor{present: true, id: adminQuoteCandidateTestMerchantID}
	if _, err := repository.ListQuoteCandidates(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListQuoteCandidates: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminQuoteCandidateTestMerchantID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// SQL 必经 SECURITY DEFINER 函数读取,绝不直读原始表、绝不 SELECT 通配符或原始证据。
func TestAdminQuoteCandidateReadSQLCallsDefinerNoRawTable(t *testing.T) {
	normalized := strings.Join(strings.Fields(listQuoteCandidatesSQL), " ")
	if !strings.Contains(
		normalized,
		"pricing.admin_list_payment_quote_candidates_v1($1::boolean, $2::uuid, $3::integer)",
	) {
		t.Fatalf("SQL does not call the definer reader function:\n%s", listQuoteCandidatesSQL)
	}
	if !strings.Contains(normalized, "SELECT item, cursor_id") {
		t.Fatalf("SQL missing curated (item, cursor_id) projection:\n%s", listQuoteCandidatesSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"FROM pricing.payment_intent_quote_candidates",
		"source_rates",
		"sha256",
		"fingerprint",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (definer boundary bypass / secret leak):\n%s", forbidden, listQuoteCandidatesSQL)
		}
	}
}

// validQuoteCandidate 接受规范 ACTIVE / CONSUMED 样例,拒绝越界 / 非法枚举 /
// markup 之和越界 / status⇄consumed_at 不相干 / 时间窗口序违背。
func TestValidQuoteCandidate(t *testing.T) {
	if !validQuoteCandidate(adminQuoteCandidateReadSample()) {
		t.Fatalf("valid ACTIVE sample rejected")
	}
	consumedAt := time.Date(2026, 1, 2, 3, 2, 0, 0, time.UTC)
	consumed := adminQuoteCandidateReadSample()
	consumed.Status = "CONSUMED"
	consumed.ConsumedAt = &consumedAt
	if !validQuoteCandidate(consumed) {
		t.Fatalf("valid CONSUMED sample rejected")
	}

	mutate := func(f func(*QuoteCandidate)) QuoteCandidate {
		item := adminQuoteCandidateReadSample()
		f(&item)
		return item
	}
	beforeCreated := time.Date(2026, 1, 2, 2, 59, 0, 0, time.UTC)
	zero := time.Time{}
	invalid := map[string]QuoteCandidate{
		"bad currency code":       mutate(func(p *QuoteCandidate) { p.PricingCurrencyCode = "us" }),
		"lowercase network":       mutate(func(p *QuoteCandidate) { p.PaymentNetwork = "tron" }),
		"lowercase asset":         mutate(func(p *QuoteCandidate) { p.PaymentAssetCode = "usdt" }),
		"zero merchant version":   mutate(func(p *QuoteCandidate) { p.MerchantVersion = 0 }),
		"zero store version":      mutate(func(p *QuoteCandidate) { p.StoreVersion = 0 }),
		"zero pair version":       mutate(func(p *QuoteCandidate) { p.PairConfigVersion = 0 }),
		"bad pricing amount":      mutate(func(p *QuoteCandidate) { p.PricingAmount = "1.2.3" }),
		"empty rate":              mutate(func(p *QuoteCandidate) { p.Rate = "" }),
		"bad min rate":            mutate(func(p *QuoteCandidate) { p.MinRateSnapshot = "x" }),
		"bad calculated amount":   mutate(func(p *QuoteCandidate) { p.CalculatedPaymentAmount = "-1" }),
		"age too large":           mutate(func(p *QuoteCandidate) { p.MaxQuoteAgeSeconds = 86401 }),
		"age too small":           mutate(func(p *QuoteCandidate) { p.MaxQuoteAgeSeconds = 0 }),
		"source count too large":  mutate(func(p *QuoteCandidate) { p.MinSourceCount = 17 }),
		"source count zero":       mutate(func(p *QuoteCandidate) { p.MinSourceCount = 0 }),
		"deviation bps too large": mutate(func(p *QuoteCandidate) { p.MaxSourceDeviationBps = 10001 }),
		"total markup too large":  mutate(func(p *QuoteCandidate) { p.MaxTotalMarkupBps = 10001 }),
		"commit margin over age":  mutate(func(p *QuoteCandidate) { p.QuoteCommitMarginSeconds = 301 }),
		"platform bps too large":  mutate(func(p *QuoteCandidate) { p.PlatformMarkupBps = 10001 }),
		"markup sum over total":   mutate(func(p *QuoteCandidate) { p.PlatformMarkupBps = 200; p.MerchantMarkupBps = 200; p.StoreMarkupBps = 200 }),
		"empty source name":       mutate(func(p *QuoteCandidate) { p.SourceName = "" }),
		"bad rounding":            mutate(func(p *QuoteCandidate) { p.RoundingMode = "FLOOR" }),
		"bad status":              mutate(func(p *QuoteCandidate) { p.Status = "PENDING" }),
		"valid before observed":   mutate(func(p *QuoteCandidate) { p.SourceValidUntil = p.SourceObservedAt.Add(-time.Minute) }),
		"expires after valid":     mutate(func(p *QuoteCandidate) { p.QuoteExpiresAt = p.SourceValidUntil.Add(time.Minute) }),
		"consume after expires":   mutate(func(p *QuoteCandidate) { p.ConsumeBefore = p.QuoteExpiresAt.Add(time.Minute) }),
		"consume not after created": mutate(func(p *QuoteCandidate) { p.ConsumeBefore = p.CreatedAt }),
		"zero observed":           mutate(func(p *QuoteCandidate) { p.SourceObservedAt = zero }),
		"zero created":            mutate(func(p *QuoteCandidate) { p.CreatedAt = zero }),
		"active with consumed":    mutate(func(p *QuoteCandidate) { p.ConsumedAt = &consumedAt }),
		"consumed without ts":     mutate(func(p *QuoteCandidate) { p.Status = "CONSUMED"; p.ConsumedAt = nil }),
		"consumed before created": mutate(func(p *QuoteCandidate) { p.Status = "CONSUMED"; p.ConsumedAt = &beforeCreated }),
		"consumed after consume":  mutate(func(p *QuoteCandidate) { p.Status = "CONSUMED"; p.ConsumedAt = &p.ConsumeBefore }),
		"consumed zero ts":        mutate(func(p *QuoteCandidate) { p.Status = "CONSUMED"; p.ConsumedAt = &zero }),
	}
	for name, item := range invalid {
		if validQuoteCandidate(item) {
			t.Fatalf("invalid quote candidate accepted (%s): %#v", name, item)
		}
	}
}
