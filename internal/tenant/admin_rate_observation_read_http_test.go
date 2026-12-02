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

// adminRateObservationTestMerchantID 是一个既通过 auth.isCanonicalRFCUUID（version 7 /
// variant 0x80）又通过 validCanonicalUUID（小写 hex + dash 定位）的规范 RFC UUID，
// 用于合成 merchant 范围授权与游标 id。
const adminRateObservationTestMerchantID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminRateObservationReaderFake struct {
	page        Page[RateObservation]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminRateObservationReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[RateObservation], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// rateObservationRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type rateObservationRepositoryFake struct {
	rows      []rateObservationRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor rateObservationCursor
	gotLimit  int
}

func (f *rateObservationRepositoryFake) ListRateObservations(
	_ context.Context,
	scope AuthorizationScope,
	cursor rateObservationCursor,
	fetchLimit int,
) ([]rateObservationRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminRateObservationReadTestHandler(t *testing.T, reader AdminRateObservationReader, principals auth.AdminRequestPrincipalProvider) *AdminRateObservationReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminRateObservationReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct rate observation read handler: %v", err)
	}
	return handler
}

// adminRateObservationPlatformAuthorization 授予平台范围的 setting.read。
func adminRateObservationPlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminRateObservationMerchantAuthorization 授予 merchant 范围的 setting.read——观测是
// 全局平台观测数据,服务层对 merchant-only 授予须 fail-closed 为 403。
func adminRateObservationMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminRateObservationTestMerchantID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

func adminRateObservationReadSample() RateObservation {
	received := time.Date(2026, 1, 2, 3, 0, 30, 0, time.UTC)
	return RateObservation{
		PricingCurrencyCode: "USD",
		PaymentNetwork:      "ETHEREUM",
		PaymentChainID:      "1",
		PaymentAssetCode:    "USDT",
		PairConfigVersion:   3,
		SourceName:          "coinbase",
		TrustDomain:         "market.coinbase.com",
		SourceKind:          "MARKET",
		Rate:                "0.999500000000000000",
		Status:              "ACTIVE",
		IngestionOrigin:     "REGISTERED_PROVIDER",
		ObservedAt:          time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		ValidUntil:          time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
		ReceivedAt:          &received,
		CreatedAt:           time.Date(2026, 1, 2, 3, 0, 1, 0, time.UTC),
		RevokedAt:           nil,
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(观测 id / rate_pair_id / provider*
// UUID)或机密载荷(原始证据 / 摘要 / 指纹 / 外部 id 摘要)。
func assertRateObservationResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "rate_pair_id", "provider_id", "provider_endpoint",
		"provider_pair_config", "evidence", "sha256", "fingerprint",
		"external_observation", "canonical",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminRateObservationReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminRateObservationPlatformAuthorization(t)
	nextCursor := encodeRateObservationCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminRateObservationReaderFake{page: Page[RateObservation]{
		Items:      []RateObservation{adminRateObservationReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRateObservationReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-observations?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateObservations(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertRateObservationResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				PricingCurrencyCode string `json:"pricing_currency_code"`
				PaymentNetwork      string `json:"payment_network"`
				PaymentChainID      string `json:"payment_chain_id"`
				PaymentAssetCode    string `json:"payment_asset_code"`
				PairConfigVersion   int    `json:"pair_config_version"`
				SourceName          string `json:"source_name"`
				TrustDomain         string `json:"trust_domain"`
				SourceKind          string `json:"source_kind"`
				Rate                string `json:"rate"`
				Status              string `json:"status"`
				IngestionOrigin     string `json:"ingestion_origin"`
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
	if item.PricingCurrencyCode != "USD" || item.PaymentNetwork != "ETHEREUM" ||
		item.PaymentChainID != "1" || item.PaymentAssetCode != "USDT" ||
		item.PairConfigVersion != 3 || item.SourceName != "coinbase" ||
		item.TrustDomain != "market.coinbase.com" || item.SourceKind != "MARKET" ||
		item.Rate != "0.999500000000000000" || item.Status != "ACTIVE" ||
		item.IngestionOrigin != "REGISTERED_PROVIDER" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminRateObservationReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminRateObservationReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminRateObservationPlatformAuthorization(t)}}
			handler := newAdminRateObservationReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-observations", nil)
			recorder := httptest.NewRecorder()
			handler.ListRateObservations(recorder, request)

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
func TestAdminRateObservationReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminRateObservationReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminRateObservationPlatformAuthorization(t)}}
	handler := newAdminRateObservationReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/rate-observations", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateObservations(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400(观测台账只接受 limit / cursor)。
func TestAdminRateObservationReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"network=ETHEREUM",
		"source_name=coinbase",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminRateObservationReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminRateObservationPlatformAuthorization(t)}}
			handler := newAdminRateObservationReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-observations?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListRateObservations(recorder, request)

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
func TestAdminRateObservationServiceListPlatformScope(t *testing.T) {
	repository := &rateObservationRepositoryFake{
		rows: []rateObservationRow{{
			entry:  adminRateObservationReadSample(),
			cursor: encodeRateObservationCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminRateObservationService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminRateObservationPlatformAuthorization(t),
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

// 仅持 merchant 范围 setting.read 时,观测是全局平台观测数据,服务层须 fail-closed
// 为 403,绝不查询仓储(与 store.read merchant-scoped 端点相反)。
func TestAdminRateObservationServiceListForbidsMerchantScope(t *testing.T) {
	repository := &rateObservationRepositoryFake{}
	service, err := NewAdminRateObservationService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminRateObservationMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminRateObservationServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &rateObservationRepositoryFake{}
	service, err := NewAdminRateObservationService(repository)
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

// rateObservationEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储实际
// 传给 Query 的 SQL 与参数,无需构造真实结果集。
type rateObservationEmptyRows struct{}

func (rateObservationEmptyRows) Next() bool          { return false }
func (rateObservationEmptyRows) Scan(_ ...any) error { return nil }
func (rateObservationEmptyRows) Err() error          { return nil }
func (rateObservationEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样传给 definer
// 函数调用:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminRateObservationRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return rateObservationEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRateObservationRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListRateObservations(context.Background(), scope, rateObservationCursor{}, 10)
	if err != nil {
		t.Fatalf("ListRateObservations: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listRateObservationsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != rateObservationCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样传给 definer 函数调用。
func TestAdminRateObservationRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return rateObservationEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRateObservationRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := rateObservationCursor{present: true, id: adminRateObservationTestMerchantID}
	if _, err := repository.ListRateObservations(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListRateObservations: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminRateObservationTestMerchantID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// SQL 必经 SECURITY DEFINER 函数读取,绝不直读原始表、绝不 SELECT 通配符或任何机密列。
func TestAdminRateObservationReadSQLCallsDefinerNoRawTable(t *testing.T) {
	normalized := strings.Join(strings.Fields(listRateObservationsSQL), " ")
	if !strings.Contains(
		normalized,
		"pricing.admin_list_exchange_rate_observations_v1($1::boolean, $2::uuid, $3::integer)",
	) {
		t.Fatalf("SQL does not call the definer reader function:\n%s", listRateObservationsSQL)
	}
	if !strings.Contains(normalized, "SELECT item, cursor_id") {
		t.Fatalf("SQL missing curated (item, cursor_id) projection:\n%s", listRateObservationsSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"FROM pricing.exchange_rate_observations",
		"evidence",
		"sha256",
		"fingerprint",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (definer boundary bypass / secret leak):\n%s", forbidden, listRateObservationsSQL)
		}
	}
}

// validRateObservation 接受规范样例,拒绝越界 / 非法枚举 / status⇄revoked_at 不相干。
func TestValidRateObservation(t *testing.T) {
	if !validRateObservation(adminRateObservationReadSample()) {
		t.Fatalf("valid sample rejected")
	}
	mutate := func(f func(*RateObservation)) RateObservation {
		item := adminRateObservationReadSample()
		f(&item)
		return item
	}
	revoked := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)
	zero := time.Time{}
	invalid := map[string]RateObservation{
		"bad currency code":     mutate(func(p *RateObservation) { p.PricingCurrencyCode = "us" }),
		"lowercase network":     mutate(func(p *RateObservation) { p.PaymentNetwork = "ethereum" }),
		"lowercase asset":       mutate(func(p *RateObservation) { p.PaymentAssetCode = "usdt" }),
		"zero pair version":     mutate(func(p *RateObservation) { p.PairConfigVersion = 0 }),
		"empty source name":     mutate(func(p *RateObservation) { p.SourceName = "" }),
		"empty trust domain":    mutate(func(p *RateObservation) { p.TrustDomain = "" }),
		"bad source kind":       mutate(func(p *RateObservation) { p.SourceKind = "GUESS" }),
		"bad rate":              mutate(func(p *RateObservation) { p.Rate = "1.2.3" }),
		"empty rate":            mutate(func(p *RateObservation) { p.Rate = "" }),
		"bad status":            mutate(func(p *RateObservation) { p.Status = "PENDING" }),
		"bad origin":            mutate(func(p *RateObservation) { p.IngestionOrigin = "SOMEWHERE" }),
		"zero observed":         mutate(func(p *RateObservation) { p.ObservedAt = zero }),
		"valid before observed": mutate(func(p *RateObservation) { p.ValidUntil = p.ObservedAt.Add(-time.Minute) }),
		"zero created":          mutate(func(p *RateObservation) { p.CreatedAt = zero }),
		"active with revoked":   mutate(func(p *RateObservation) { p.RevokedAt = &revoked }),
		"revoked without ts":    mutate(func(p *RateObservation) { p.Status = "REVOKED"; p.RevokedAt = nil }),
		"zero revoked ts":       mutate(func(p *RateObservation) { p.Status = "REVOKED"; p.RevokedAt = &zero }),
		"zero received ts":      mutate(func(p *RateObservation) { p.ReceivedAt = &zero }),
	}
	for name, item := range invalid {
		if validRateObservation(item) {
			t.Fatalf("invalid observation accepted (%s): %#v", name, item)
		}
	}
}
