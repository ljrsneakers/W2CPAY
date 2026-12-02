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

// adminAmountSuffixPolicyTestMerchantID 是一个既通过 auth.isCanonicalRFCUUID
// （version 7 / variant 0x80）又通过 validCanonicalUUID（小写 hex + dash 定位）的
// 规范 RFC UUID，用于合成 merchant 范围授权。
const adminAmountSuffixPolicyTestMerchantID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

// bareUUIDPattern 匹配裸 UUID（8-4-4-4-12 hex），用于断言响应体绝不泄露任何内部
// 数据库标识（策略 id / store_id / chain_asset_id / merchant_id 均为 UUID）。
var bareUUIDPattern = regexp.MustCompile(
	`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`,
)

type adminAmountSuffixPolicyReaderFake struct {
	page        Page[AmountSuffixPolicy]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminAmountSuffixPolicyReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[AmountSuffixPolicy], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// amountSuffixPolicyRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入，
// 用于验证 store.read 范围（平台见全量 / merchant 收窄）如何流入仓储。
type amountSuffixPolicyRepositoryFake struct {
	rows      []amountSuffixPolicyRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor amountSuffixPolicyCursor
	gotLimit  int
}

func (f *amountSuffixPolicyRepositoryFake) ListAmountSuffixPolicies(
	_ context.Context,
	scope AuthorizationScope,
	cursor amountSuffixPolicyCursor,
	fetchLimit int,
) ([]amountSuffixPolicyRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminAmountSuffixPolicyReadTestHandler(t *testing.T, reader AdminAmountSuffixPolicyReader, principals auth.AdminRequestPrincipalProvider) *AdminAmountSuffixPolicyReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminAmountSuffixPolicyReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct amount suffix policy read handler: %v", err)
	}
	return handler
}

// adminAmountSuffixPolicyPlatformAuthorization 授予平台范围的 store.read。
func adminAmountSuffixPolicyPlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminAmountSuffixPolicyMerchantAuthorization 授予 merchant 范围的 store.read。
func adminAmountSuffixPolicyMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionStoreRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionStoreRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminAmountSuffixPolicyTestMerchantID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

func adminAmountSuffixPolicyReadSample() AmountSuffixPolicy {
	return AmountSuffixPolicy{
		StoreNo:          "s_store00000001",
		Network:          "ETHEREUM",
		AssetCode:        "USDT",
		ConfigVersion:    3,
		SuffixMinAtomic:  "1",
		SuffixMaxAtomic:  "9999",
		SuffixStepAtomic: "1",
		SoftLimit:        100,
		HardLimit:        500,
		Status:           "ACTIVE",
		CreatedAt:        time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:        time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID（策略 id / store_id /
// chain_asset_id / merchant_id）或裸 UUID 形态。
func assertAmountSuffixPolicyResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "store_id", "chain_asset_id", "merchant_id",
		"policy_id", "canonical", "metadata",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminAmountSuffixPolicyReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminAmountSuffixPolicyPlatformAuthorization(t)
	nextCursor := encodeAmountSuffixPolicyCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminAmountSuffixPolicyReaderFake{page: Page[AmountSuffixPolicy]{
		Items:      []AmountSuffixPolicy{adminAmountSuffixPolicyReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminAmountSuffixPolicyReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/amount-suffix-policies?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListAmountSuffixPolicies(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertAmountSuffixPolicyResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				StoreNo          string `json:"store_no"`
				Network          string `json:"network"`
				AssetCode        string `json:"asset_code"`
				ConfigVersion    int64  `json:"config_version"`
				SuffixMinAtomic  string `json:"suffix_min_atomic"`
				SuffixMaxAtomic  string `json:"suffix_max_atomic"`
				SuffixStepAtomic string `json:"suffix_step_atomic"`
				SoftLimit        int    `json:"soft_limit"`
				HardLimit        int    `json:"hard_limit"`
				Status           string `json:"status"`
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
	if item.StoreNo != "s_store00000001" || item.Network != "ETHEREUM" ||
		item.AssetCode != "USDT" || item.ConfigVersion != 3 ||
		item.SuffixMinAtomic != "1" || item.SuffixMaxAtomic != "9999" ||
		item.SuffixStepAtomic != "1" || item.SoftLimit != 100 ||
		item.HardLimit != 500 || item.Status != "ACTIVE" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminAmountSuffixPolicyReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminAmountSuffixPolicyReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAmountSuffixPolicyPlatformAuthorization(t)}}
			handler := newAdminAmountSuffixPolicyReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/amount-suffix-policies", nil)
			recorder := httptest.NewRecorder()
			handler.ListAmountSuffixPolicies(recorder, request)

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
func TestAdminAmountSuffixPolicyReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminAmountSuffixPolicyReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAmountSuffixPolicyPlatformAuthorization(t)}}
	handler := newAdminAmountSuffixPolicyReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/amount-suffix-policies", nil)
	recorder := httptest.NewRecorder()
	handler.ListAmountSuffixPolicies(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400（后缀策略列表只接受 limit / cursor）。
func TestAdminAmountSuffixPolicyReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"network=ETHEREUM",
		"status=ACTIVE",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminAmountSuffixPolicyReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminAmountSuffixPolicyPlatformAuthorization(t)}}
			handler := newAdminAmountSuffixPolicyReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/amount-suffix-policies?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListAmountSuffixPolicies(recorder, request)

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
func TestAdminAmountSuffixPolicyServiceListPlatformScope(t *testing.T) {
	repository := &amountSuffixPolicyRepositoryFake{
		rows: []amountSuffixPolicyRow{{
			entry:  adminAmountSuffixPolicyReadSample(),
			cursor: encodeAmountSuffixPolicyCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminAmountSuffixPolicyService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminAmountSuffixPolicyPlatformAuthorization(t),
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
func TestAdminAmountSuffixPolicyServiceListMerchantScopeFilters(t *testing.T) {
	repository := &amountSuffixPolicyRepositoryFake{}
	service, err := NewAdminAmountSuffixPolicyService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminAmountSuffixPolicyMerchantAuthorization(t),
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
	if !reflect.DeepEqual(repository.gotScope.MerchantIDs, []string{adminAmountSuffixPolicyTestMerchantID}) {
		t.Fatalf("merchant ids not derived: %#v", repository.gotScope.MerchantIDs)
	}
}

// 无 store.read 授权时服务层 fail-closed 为 403，绝不查询仓储。
func TestAdminAmountSuffixPolicyServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &amountSuffixPolicyRepositoryFake{}
	service, err := NewAdminAmountSuffixPolicyService(repository)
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

// amountSuffixPolicyEmptyRows 是 postgresRows 的空替身：Next() 恒 false，用于观测
// 仓储实际传给 Query 的 SQL 与参数，无需构造真实结果集。
type amountSuffixPolicyEmptyRows struct{}

func (amountSuffixPolicyEmptyRows) Next() bool          { return false }
func (amountSuffixPolicyEmptyRows) Scan(_ ...any) error { return nil }
func (amountSuffixPolicyEmptyRows) Err() error          { return nil }
func (amountSuffixPolicyEmptyRows) Close()              {}

// 仓储在首页（无游标）把平台范围与 keyset 哨兵原样传入 Query：$1 平台放行、
// $2 空 merchant 集合、$3 noCursor(true)、$4 哨兵 id、$5 fetchLimit。
func TestAdminAmountSuffixPolicyRepositoryPlatformFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return amountSuffixPolicyEmptyRows{}, nil
		},
	}
	repository, err := newPostgresAmountSuffixPolicyRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListAmountSuffixPolicies(context.Background(), scope, amountSuffixPolicyCursor{}, 10)
	if err != nil {
		t.Fatalf("ListAmountSuffixPolicies: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listAmountSuffixPoliciesSQL {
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
	if gotArgs[3] != amountSuffixPolicyCursorSentinelID {
		t.Fatalf("arg $4=%v want sentinel id", gotArgs[3])
	}
	if gotArgs[4] != 10 {
		t.Fatalf("arg $5=%v want fetchLimit 10", gotArgs[4])
	}
}

// 仓储在 merchant 范围 + 有游标时把 PlatformAllowed=false、merchant UUID 集合、
// noCursor(false) 与游标 id 原样传入 Query。
func TestAdminAmountSuffixPolicyRepositoryMerchantCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return amountSuffixPolicyEmptyRows{}, nil
		},
	}
	repository, err := newPostgresAmountSuffixPolicyRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{
		PlatformAllowed: false,
		MerchantIDs:     []string{adminAmountSuffixPolicyTestMerchantID},
		trusted:         true,
	}
	cursor := amountSuffixPolicyCursor{present: true, id: adminAmountSuffixPolicyTestMerchantID}
	if _, err := repository.ListAmountSuffixPolicies(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListAmountSuffixPolicies: %v", err)
	}
	if len(gotArgs) != 5 {
		t.Fatalf("arg count=%d want 5: %#v", len(gotArgs), gotArgs)
	}
	if platform, ok := gotArgs[0].(bool); !ok || platform {
		t.Fatalf("arg $1=%v want false (not platform)", gotArgs[0])
	}
	if !reflect.DeepEqual(gotArgs[1], []string{adminAmountSuffixPolicyTestMerchantID}) {
		t.Fatalf("arg $2=%v want merchant ids", gotArgs[1])
	}
	if noCursor, ok := gotArgs[2].(bool); !ok || noCursor {
		t.Fatalf("arg $3=%v want false (has cursor)", gotArgs[2])
	}
	if gotArgs[3] != adminAmountSuffixPolicyTestMerchantID {
		t.Fatalf("arg $4=%v want cursor id", gotArgs[3])
	}
	if gotArgs[4] != 5 {
		t.Fatalf("arg $5=%v want fetchLimit 5", gotArgs[4])
	}
}

// SQL 必施加 merchant 范围授权谓词，且绝不 SELECT 任何内部标识列或通配符。
func TestAdminAmountSuffixPolicyReadSQLAppliesScopeAndNoInternalColumns(t *testing.T) {
	normalized := strings.Join(strings.Fields(listAmountSuffixPoliciesSQL), " ")
	if !strings.Contains(
		normalized,
		"($1::boolean OR store.merchant_id = ANY(($2::text[])::uuid[]))",
	) {
		t.Fatalf("SQL lacks merchant authorization predicate:\n%s", listAmountSuffixPoliciesSQL)
	}
	if !strings.Contains(normalized, "ORDER BY policy.id") ||
		!strings.Contains(normalized, "LIMIT $5") {
		t.Fatalf("SQL missing keyset ORDER BY / LIMIT:\n%s", listAmountSuffixPoliciesSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"policy.store_id,",
		"policy.chain_asset_id,",
		"policy.id,",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL exposes forbidden column %q:\n%s", forbidden, listAmountSuffixPoliciesSQL)
		}
	}
}

// validAmountSuffixPolicy 拒绝越界 / 非枚举 / 非法金额文本，接受规范样例。
func TestValidAmountSuffixPolicy(t *testing.T) {
	if !validAmountSuffixPolicy(adminAmountSuffixPolicyReadSample()) {
		t.Fatalf("valid sample rejected")
	}
	mutate := func(f func(*AmountSuffixPolicy)) AmountSuffixPolicy {
		item := adminAmountSuffixPolicyReadSample()
		f(&item)
		return item
	}
	invalid := map[string]AmountSuffixPolicy{
		"bad store no":      mutate(func(p *AmountSuffixPolicy) { p.StoreNo = "x_bad" }),
		"lowercase network": mutate(func(p *AmountSuffixPolicy) { p.Network = "ethereum" }),
		"lowercase asset":   mutate(func(p *AmountSuffixPolicy) { p.AssetCode = "usdt" }),
		"zero version":      mutate(func(p *AmountSuffixPolicy) { p.ConfigVersion = 0 }),
		"bad amount":        mutate(func(p *AmountSuffixPolicy) { p.SuffixMinAtomic = "1.2.3" }),
		"empty amount":      mutate(func(p *AmountSuffixPolicy) { p.SuffixStepAtomic = "" }),
		"negative soft":     mutate(func(p *AmountSuffixPolicy) { p.SoftLimit = -1 }),
		"negative hard":     mutate(func(p *AmountSuffixPolicy) { p.HardLimit = -1 }),
		"bad status":        mutate(func(p *AmountSuffixPolicy) { p.Status = "PENDING" }),
	}
	for name, item := range invalid {
		if validAmountSuffixPolicy(item) {
			t.Fatalf("invalid policy accepted (%s): %#v", name, item)
		}
	}
}
