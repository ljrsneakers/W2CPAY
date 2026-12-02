package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// adminAmountAllocationBucketTestMerchantID 是一个既通过 auth.isCanonicalRFCUUID
// （version 7 / variant 0x80）又通过 validCanonicalUUID（小写 hex + dash 定位）的
// 规范 RFC UUID，用于合成 merchant 范围授权。
const adminAmountAllocationBucketTestMerchantID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

// bucketBareUUIDPattern 匹配裸 UUID（8-4-4-4-12 hex），用于断言响应体绝不泄露任何
// 内部数据库标识（桶 id / store_id / wallet_id / chain_asset_id / merchant_id 均为
// UUID）。
var bucketBareUUIDPattern = regexp.MustCompile(
	`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`,
)

type adminAmountAllocationBucketReaderFake struct {
	page        Page[AmountAllocationBucket]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminAmountAllocationBucketReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[AmountAllocationBucket], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// amountAllocationBucketRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 store.read 范围（平台见全量 / merchant 收窄）如何流入仓储。
type amountAllocationBucketRepositoryFake struct {
	rows      []amountAllocationBucketRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor amountAllocationBucketCursor
	gotLimit  int
}

func (f *amountAllocationBucketRepositoryFake) ListAmountAllocationBuckets(
	_ context.Context,
	scope AuthorizationScope,
	cursor amountAllocationBucketCursor,
	fetchLimit int,
) ([]amountAllocationBucketRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminAmountAllocationBucketReadTestHandler(t *testing.T, reader AdminAmountAllocationBucketReader, principals auth.AdminRequestPrincipalProvider) *AdminAmountAllocationBucketReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminAmountAllocationBucketReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct amount allocation bucket read handler: %v", err)
	}
	return handler
}

// adminAmountAllocationBucketPlatformAuthorization 授予平台范围的 store.read。
func adminAmountAllocationBucketPlatformAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionStoreRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionStoreRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct platform authorization: %v", err)
	}
	return authorization
}

// adminAmountAllocationBucketMerchantAuthorization 授予 merchant 范围的 store.read。
func adminAmountAllocationBucketMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionStoreRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionStoreRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminAmountAllocationBucketTestMerchantID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

func adminAmountAllocationBucketReadSample() AmountAllocationBucket {
	return AmountAllocationBucket{
		StoreNo:                "s_store00000001",
		WalletAddress:          "0xabc123DEF4567890",
		Network:                "ETHEREUM",
		AssetCode:              "USDT",
		BaseAmountAtomic:       "1000000",
		SuffixConfigVersion:    3,
		SuffixMinAtomic:        "1",
		SuffixMaxAtomic:        "9999",
		SuffixStepAtomic:       "1",
		TheoreticalCapacity:    9999,
		SoftLimit:              100,
		HardLimit:              500,
		ActiveReservationCount: 42,
		NextCursor:             7,
		Version:                5,
		CreatedAt:              time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:              time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID（桶 id / store_id / wallet_id /
// chain_asset_id / merchant_id）或裸 UUID 形态。
func assertAmountAllocationBucketResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "store_id", "wallet_id", "chain_asset_id", "merchant_id",
		"bucket_id", "canonical", "metadata",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminAmountAllocationBucketReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminAmountAllocationBucketPlatformAuthorization(t)
	nextCursor := encodeAmountAllocationBucketCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminAmountAllocationBucketReaderFake{page: Page[AmountAllocationBucket]{
		Items:      []AmountAllocationBucket{adminAmountAllocationBucketReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminAmountAllocationBucketReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/amount-allocation-buckets?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListAmountAllocationBuckets(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertAmountAllocationBucketResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				StoreNo                string `json:"store_no"`
				WalletAddress          string `json:"wallet_address"`
				Network                string `json:"network"`
				AssetCode              string `json:"asset_code"`
				BaseAmountAtomic       string `json:"base_amount_atomic"`
				SuffixConfigVersion    int64  `json:"suffix_config_version"`
				SuffixMinAtomic        string `json:"suffix_min_atomic"`
				SuffixMaxAtomic        string `json:"suffix_max_atomic"`
				SuffixStepAtomic       string `json:"suffix_step_atomic"`
				TheoreticalCapacity    int32  `json:"theoretical_capacity"`
				SoftLimit              int32  `json:"soft_limit"`
				HardLimit              int32  `json:"hard_limit"`
				ActiveReservationCount int32  `json:"active_reservation_count"`
				NextCursor             int32  `json:"next_cursor"`
				Version                int64  `json:"version"`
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
	if item.StoreNo != "s_store00000001" || item.WalletAddress != "0xabc123DEF4567890" ||
		item.Network != "ETHEREUM" || item.AssetCode != "USDT" ||
		item.BaseAmountAtomic != "1000000" || item.SuffixConfigVersion != 3 ||
		item.SuffixMinAtomic != "1" || item.SuffixMaxAtomic != "9999" ||
		item.SuffixStepAtomic != "1" || item.TheoreticalCapacity != 9999 ||
		item.SoftLimit != 100 || item.HardLimit != 500 ||
		item.ActiveReservationCount != 42 || item.NextCursor != 7 ||
		item.Version != 5 || envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminAmountAllocationBucketReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminAmountAllocationBucketReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAmountAllocationBucketPlatformAuthorization(t)}}
			handler := newAdminAmountAllocationBucketReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/amount-allocation-buckets", nil)
			recorder := httptest.NewRecorder()
			handler.ListAmountAllocationBuckets(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输非法时必须先于主体解析和服务层被拒绝（无路径参数，仅方法一维）。
func TestAdminAmountAllocationBucketReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminAmountAllocationBucketReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAmountAllocationBucketPlatformAuthorization(t)}}
	handler := newAdminAmountAllocationBucketReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/amount-allocation-buckets", nil)
	recorder := httptest.NewRecorder()
	handler.ListAmountAllocationBuckets(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400（分配桶列表只接受 limit / cursor）。
func TestAdminAmountAllocationBucketReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"network=ETHEREUM",
		"store_no=s_store00000001",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminAmountAllocationBucketReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAmountAllocationBucketPlatformAuthorization(t)}}
			handler := newAdminAmountAllocationBucketReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/amount-allocation-buckets?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListAmountAllocationBuckets(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 服务层从平台范围鉴权快照派生 PlatformAllowed 范围，把 limit+1 透传给仓储；
// 范围绝不来自查询参数。
func TestAdminAmountAllocationBucketServiceListPlatformScope(t *testing.T) {
	repository := &amountAllocationBucketRepositoryFake{
		rows: []amountAllocationBucketRow{{
			entry:  adminAmountAllocationBucketReadSample(),
			cursor: encodeAmountAllocationBucketCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminAmountAllocationBucketService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminAmountAllocationBucketPlatformAuthorization(t),
		ListOptions{Limit: 25},
	)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.calls != 1 {
		t.Fatalf("repository calls=%d want 1", repository.calls)
	}
	if !repository.gotScope.PlatformAllowed || len(repository.gotScope.MerchantIDs) != 0 {
		t.Fatalf("platform scope not derived: %#v", repository.gotScope)
	}
	if repository.gotLimit != 26 {
		t.Fatalf("fetch limit=%d want limit+1=26", repository.gotLimit)
	}
	if len(page.Items) != 1 {
		t.Fatalf("page items=%d want 1", len(page.Items))
	}
}

// 仅持 merchant 范围 store.read 时，服务层派生的范围 PlatformAllowed=false 且携带
// 授权 merchant UUID 集合——由 SQL 内的 merchant 谓词收窄，绝不因缺平台范围而 403。
func TestAdminAmountAllocationBucketServiceListMerchantScopeFilters(t *testing.T) {
	repository := &amountAllocationBucketRepositoryFake{}
	service, err := NewAdminAmountAllocationBucketService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminAmountAllocationBucketMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.calls != 1 {
		t.Fatalf("repository calls=%d want 1", repository.calls)
	}
	if repository.gotScope.PlatformAllowed {
		t.Fatalf("merchant-scoped grant must not derive platform scope: %#v", repository.gotScope)
	}
	if !reflect.DeepEqual(repository.gotScope.MerchantIDs, []string{adminAmountAllocationBucketTestMerchantID}) {
		t.Fatalf("merchant ids not derived: %#v", repository.gotScope.MerchantIDs)
	}
}

// 无 store.read 授权时服务层 fail-closed 为 403，绝不查询仓储。
func TestAdminAmountAllocationBucketServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &amountAllocationBucketRepositoryFake{}
	service, err := NewAdminAmountAllocationBucketService(repository)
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

// amountAllocationBucketEmptyRows 是 postgresRows 的空替身：Next() 恒 false，用于观测
// 仓储实际传给 Query 的 SQL 与参数，无需构造真实结果集。
type amountAllocationBucketEmptyRows struct{}

func (amountAllocationBucketEmptyRows) Next() bool          { return false }
func (amountAllocationBucketEmptyRows) Scan(_ ...any) error { return nil }
func (amountAllocationBucketEmptyRows) Err() error          { return nil }
func (amountAllocationBucketEmptyRows) Close()              {}

// 仓储在首页（无游标）把平台范围与 keyset 哨兵原样传入 Query：$1 平台放行、
// $2 空 merchant 集合、$3 noCursor(true)、$4 哨兵 id、$5 fetchLimit。
func TestAdminAmountAllocationBucketRepositoryPlatformFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return amountAllocationBucketEmptyRows{}, nil
		},
	}
	repository, err := newPostgresAmountAllocationBucketRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListAmountAllocationBuckets(context.Background(), scope, amountAllocationBucketCursor{}, 10)
	if err != nil {
		t.Fatalf("ListAmountAllocationBuckets: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listAmountAllocationBucketsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 5 {
		t.Fatalf("arg count=%d want 5: %#v", len(gotArgs), gotArgs)
	}
	if platform, ok := gotArgs[0].(bool); !ok || !platform {
		t.Fatalf("arg $1=%v want true (platform allowed)", gotArgs[0])
	}
	if ids, ok := gotArgs[1].([]string); !ok || len(ids) != 0 {
		t.Fatalf("arg $2=%v want empty merchant ids", gotArgs[1])
	}
	if noCursor, ok := gotArgs[2].(bool); !ok || !noCursor {
		t.Fatalf("arg $3=%v want true (no cursor)", gotArgs[2])
	}
	if gotArgs[3] != amountAllocationBucketCursorSentinelID {
		t.Fatalf("arg $4=%v want sentinel id", gotArgs[3])
	}
	if gotArgs[4] != 10 {
		t.Fatalf("arg $5=%v want fetchLimit 10", gotArgs[4])
	}
}

// 仓储在 merchant 范围 + 有游标时把 PlatformAllowed=false、merchant UUID 集合、
// noCursor(false) 与游标 id 原样传入 Query。
func TestAdminAmountAllocationBucketRepositoryMerchantCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return amountAllocationBucketEmptyRows{}, nil
		},
	}
	repository, err := newPostgresAmountAllocationBucketRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{
		PlatformAllowed: false,
		MerchantIDs:     []string{adminAmountAllocationBucketTestMerchantID},
		trusted:         true,
	}
	cursor := amountAllocationBucketCursor{present: true, id: adminAmountAllocationBucketTestMerchantID}
	if _, err := repository.ListAmountAllocationBuckets(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListAmountAllocationBuckets: %v", err)
	}
	if len(gotArgs) != 5 {
		t.Fatalf("arg count=%d want 5: %#v", len(gotArgs), gotArgs)
	}
	if platform, ok := gotArgs[0].(bool); !ok || platform {
		t.Fatalf("arg $1=%v want false (not platform)", gotArgs[0])
	}
	if !reflect.DeepEqual(gotArgs[1], []string{adminAmountAllocationBucketTestMerchantID}) {
		t.Fatalf("arg $2=%v want merchant ids", gotArgs[1])
	}
	if noCursor, ok := gotArgs[2].(bool); !ok || noCursor {
		t.Fatalf("arg $3=%v want false (has cursor)", gotArgs[2])
	}
	if gotArgs[3] != adminAmountAllocationBucketTestMerchantID {
		t.Fatalf("arg $4=%v want cursor id", gotArgs[3])
	}
	if gotArgs[4] != 5 {
		t.Fatalf("arg $5=%v want fetchLimit 5", gotArgs[4])
	}
}

// SQL 必施加 merchant 范围授权谓词，且绝不 SELECT 任何内部标识列或通配符。
func TestAdminAmountAllocationBucketReadSQLAppliesScopeAndNoInternalColumns(t *testing.T) {
	normalized := strings.Join(strings.Fields(listAmountAllocationBucketsSQL), " ")
	if !strings.Contains(
		normalized,
		"($1::boolean OR store.merchant_id = ANY(($2::text[])::uuid[]))",
	) {
		t.Fatalf("SQL lacks merchant authorization predicate:\n%s", listAmountAllocationBucketsSQL)
	}
	if !strings.Contains(normalized, "ORDER BY bucket.id") ||
		!strings.Contains(normalized, "LIMIT $5") {
		t.Fatalf("SQL missing keyset ORDER BY / LIMIT:\n%s", listAmountAllocationBucketsSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"bucket.store_id,",
		"bucket.wallet_id,",
		"bucket.chain_asset_id,",
		"bucket.id,",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL exposes forbidden column %q:\n%s", forbidden, listAmountAllocationBucketsSQL)
		}
	}
}

// validAmountAllocationBucket 拒绝越界 / 非法金额文本 / 非法地址，接受规范样例。
func TestValidAmountAllocationBucket(t *testing.T) {
	if !validAmountAllocationBucket(adminAmountAllocationBucketReadSample()) {
		t.Fatalf("valid sample rejected")
	}
	mutate := func(f func(*AmountAllocationBucket)) AmountAllocationBucket {
		item := adminAmountAllocationBucketReadSample()
		f(&item)
		return item
	}
	invalid := map[string]AmountAllocationBucket{
		"bad store no":        mutate(func(p *AmountAllocationBucket) { p.StoreNo = "x_bad" }),
		"bad wallet address":  mutate(func(p *AmountAllocationBucket) { p.WalletAddress = "0x!!bad" }),
		"empty wallet":        mutate(func(p *AmountAllocationBucket) { p.WalletAddress = "" }),
		"lowercase network":   mutate(func(p *AmountAllocationBucket) { p.Network = "ethereum" }),
		"lowercase asset":     mutate(func(p *AmountAllocationBucket) { p.AssetCode = "usdt" }),
		"bad base amount":     mutate(func(p *AmountAllocationBucket) { p.BaseAmountAtomic = "1.2.3" }),
		"empty base amount":   mutate(func(p *AmountAllocationBucket) { p.BaseAmountAtomic = "" }),
		"zero suffix version": mutate(func(p *AmountAllocationBucket) { p.SuffixConfigVersion = 0 }),
		"bad suffix amount":   mutate(func(p *AmountAllocationBucket) { p.SuffixMinAtomic = "1.2.3" }),
		"empty suffix amount": mutate(func(p *AmountAllocationBucket) { p.SuffixStepAtomic = "" }),
		"negative capacity":   mutate(func(p *AmountAllocationBucket) { p.TheoreticalCapacity = -1 }),
		"negative soft":       mutate(func(p *AmountAllocationBucket) { p.SoftLimit = -1 }),
		"negative hard":       mutate(func(p *AmountAllocationBucket) { p.HardLimit = -1 }),
		"negative reserved":   mutate(func(p *AmountAllocationBucket) { p.ActiveReservationCount = -1 }),
		"negative cursor":     mutate(func(p *AmountAllocationBucket) { p.NextCursor = -1 }),
		"zero version":        mutate(func(p *AmountAllocationBucket) { p.Version = 0 }),
	}
	for name, item := range invalid {
		if validAmountAllocationBucket(item) {
			t.Fatalf("invalid bucket accepted (%s): %#v", name, item)
		}
	}
}
