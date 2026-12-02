package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// adminStoreIPRuleTestMerchantID 是一个既通过 auth.isCanonicalRFCUUID（version 7 /
// variant 0x80）又通过 validCanonicalUUID（小写 hex + dash 定位）的规范 RFC UUID，
// 用于合成 merchant 范围授权。
const adminStoreIPRuleTestMerchantID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminStoreIPRuleReaderFake struct {
	page        Page[StoreIPRule]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminStoreIPRuleReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[StoreIPRule], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// storeIPRuleRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入，用于
// 验证 store.read 范围（平台见全量 / merchant 收窄）如何流入仓储。
type storeIPRuleRepositoryFake struct {
	rows      []storeIPRuleRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor storeIPRuleCursor
	gotLimit  int
}

func (f *storeIPRuleRepositoryFake) ListStoreIPRules(
	_ context.Context,
	scope AuthorizationScope,
	cursor storeIPRuleCursor,
	fetchLimit int,
) ([]storeIPRuleRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminStoreIPRuleReadTestHandler(t *testing.T, reader AdminStoreIPRuleReader, principals auth.AdminRequestPrincipalProvider) *AdminStoreIPRuleReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminStoreIPRuleReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct store ip rule read handler: %v", err)
	}
	return handler
}

// adminStoreIPRulePlatformAuthorization 授予平台范围的 store.read。
func adminStoreIPRulePlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminStoreIPRuleMerchantAuthorization 授予 merchant 范围的 store.read。
func adminStoreIPRuleMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionStoreRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionStoreRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminStoreIPRuleTestMerchantID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

func adminStoreIPRuleReadSample() StoreIPRule {
	return StoreIPRule{
		StoreNo:     "s_store00000001",
		CIDR:        "203.0.113.0/24",
		Action:      "ALLOW",
		Description: "office network",
		CreatedAt:   time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID（规则 id / store_id / merchant_id）
// 或裸 UUID 形态。
func assertStoreIPRuleResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "store_id", "merchant_id",
		"rule_id", "canonical", "metadata",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminStoreIPRuleReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminStoreIPRulePlatformAuthorization(t)
	nextCursor := encodeStoreIPRuleCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminStoreIPRuleReaderFake{page: Page[StoreIPRule]{
		Items:      []StoreIPRule{adminStoreIPRuleReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminStoreIPRuleReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/store-ip-rules?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListStoreIPRules(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertStoreIPRuleResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				StoreNo     string `json:"store_no"`
				CIDR        string `json:"cidr"`
				Action      string `json:"action"`
				Description string `json:"description"`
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
	if item.StoreNo != "s_store00000001" || item.CIDR != "203.0.113.0/24" ||
		item.Action != "ALLOW" || item.Description != "office network" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminStoreIPRuleReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminStoreIPRuleReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreIPRulePlatformAuthorization(t)}}
			handler := newAdminStoreIPRuleReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/store-ip-rules", nil)
			recorder := httptest.NewRecorder()
			handler.ListStoreIPRules(recorder, request)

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
func TestAdminStoreIPRuleReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminStoreIPRuleReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreIPRulePlatformAuthorization(t)}}
	handler := newAdminStoreIPRuleReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/store-ip-rules", nil)
	recorder := httptest.NewRecorder()
	handler.ListStoreIPRules(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400（IP 规则列表只接受 limit / cursor）。
func TestAdminStoreIPRuleReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"cidr=203.0.113.0/24",
		"action=ALLOW",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminStoreIPRuleReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreIPRulePlatformAuthorization(t)}}
			handler := newAdminStoreIPRuleReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/store-ip-rules?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListStoreIPRules(recorder, request)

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
func TestAdminStoreIPRuleServiceListPlatformScope(t *testing.T) {
	repository := &storeIPRuleRepositoryFake{
		rows: []storeIPRuleRow{{
			entry:  adminStoreIPRuleReadSample(),
			cursor: encodeStoreIPRuleCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminStoreIPRuleService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminStoreIPRulePlatformAuthorization(t),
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
func TestAdminStoreIPRuleServiceListMerchantScopeFilters(t *testing.T) {
	repository := &storeIPRuleRepositoryFake{}
	service, err := NewAdminStoreIPRuleService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminStoreIPRuleMerchantAuthorization(t),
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
	if !reflect.DeepEqual(repository.gotScope.MerchantIDs, []string{adminStoreIPRuleTestMerchantID}) {
		t.Fatalf("merchant ids not derived: %#v", repository.gotScope.MerchantIDs)
	}
}

// 无 store.read 授权时服务层 fail-closed 为 403，绝不查询仓储。
func TestAdminStoreIPRuleServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &storeIPRuleRepositoryFake{}
	service, err := NewAdminStoreIPRuleService(repository)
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

// storeIPRuleEmptyRows 是 postgresRows 的空替身：Next() 恒 false，用于观测仓储实际
// 传给 Query 的 SQL 与参数，无需构造真实结果集。
type storeIPRuleEmptyRows struct{}

func (storeIPRuleEmptyRows) Next() bool          { return false }
func (storeIPRuleEmptyRows) Scan(_ ...any) error { return nil }
func (storeIPRuleEmptyRows) Err() error          { return nil }
func (storeIPRuleEmptyRows) Close()              {}

// 仓储在首页（无游标）把平台范围与 keyset 哨兵原样传入 Query：$1 平台放行、
// $2 空 merchant 集合、$3 noCursor(true)、$4 哨兵 id、$5 fetchLimit。
func TestAdminStoreIPRuleRepositoryPlatformFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return storeIPRuleEmptyRows{}, nil
		},
	}
	repository, err := newPostgresStoreIPRuleRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListStoreIPRules(context.Background(), scope, storeIPRuleCursor{}, 10)
	if err != nil {
		t.Fatalf("ListStoreIPRules: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listStoreIPRulesSQL {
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
	if gotArgs[3] != storeIPRuleCursorSentinelID {
		t.Fatalf("arg $4=%v want sentinel id", gotArgs[3])
	}
	if gotArgs[4] != 10 {
		t.Fatalf("arg $5=%v want fetchLimit 10", gotArgs[4])
	}
}

// 仓储在 merchant 范围 + 有游标时把 PlatformAllowed=false、merchant UUID 集合、
// noCursor(false) 与游标 id 原样传入 Query。
func TestAdminStoreIPRuleRepositoryMerchantCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return storeIPRuleEmptyRows{}, nil
		},
	}
	repository, err := newPostgresStoreIPRuleRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{
		PlatformAllowed: false,
		MerchantIDs:     []string{adminStoreIPRuleTestMerchantID},
		trusted:         true,
	}
	cursor := storeIPRuleCursor{present: true, id: adminStoreIPRuleTestMerchantID}
	if _, err := repository.ListStoreIPRules(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListStoreIPRules: %v", err)
	}
	if len(gotArgs) != 5 {
		t.Fatalf("arg count=%d want 5: %#v", len(gotArgs), gotArgs)
	}
	if platform, ok := gotArgs[0].(bool); !ok || platform {
		t.Fatalf("arg $1=%v want false (not platform)", gotArgs[0])
	}
	if !reflect.DeepEqual(gotArgs[1], []string{adminStoreIPRuleTestMerchantID}) {
		t.Fatalf("arg $2=%v want merchant ids", gotArgs[1])
	}
	if noCursor, ok := gotArgs[2].(bool); !ok || noCursor {
		t.Fatalf("arg $3=%v want false (has cursor)", gotArgs[2])
	}
	if gotArgs[3] != adminStoreIPRuleTestMerchantID {
		t.Fatalf("arg $4=%v want cursor id", gotArgs[3])
	}
	if gotArgs[4] != 5 {
		t.Fatalf("arg $5=%v want fetchLimit 5", gotArgs[4])
	}
}

// SQL 必施加 merchant 范围授权谓词，且绝不 SELECT 任何内部标识列或通配符。
func TestAdminStoreIPRuleReadSQLAppliesScopeAndNoInternalColumns(t *testing.T) {
	normalized := strings.Join(strings.Fields(listStoreIPRulesSQL), " ")
	if !strings.Contains(
		normalized,
		"($1::boolean OR store.merchant_id = ANY(($2::text[])::uuid[]))",
	) {
		t.Fatalf("SQL lacks merchant authorization predicate:\n%s", listStoreIPRulesSQL)
	}
	if !strings.Contains(normalized, "ORDER BY rule.id") ||
		!strings.Contains(normalized, "LIMIT $5") {
		t.Fatalf("SQL missing keyset ORDER BY / LIMIT:\n%s", listStoreIPRulesSQL)
	}
	if !strings.Contains(normalized, "rule.cidr::text") {
		t.Fatalf("SQL must output cidr as ::text:\n%s", listStoreIPRulesSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"rule.store_id,",
		"rule.id,",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL exposes forbidden column %q:\n%s", forbidden, listStoreIPRulesSQL)
		}
	}
}

// validStoreIPRule 拒绝越界 / 非枚举 / 非法文本，接受规范样例；空 description
// （varchar(255) NOT NULL，默认空串）必须被接受。
func TestValidStoreIPRule(t *testing.T) {
	if !validStoreIPRule(adminStoreIPRuleReadSample()) {
		t.Fatalf("valid sample rejected")
	}
	emptyDescription := adminStoreIPRuleReadSample()
	emptyDescription.Description = ""
	if !validStoreIPRule(emptyDescription) {
		t.Fatalf("empty description must be accepted (varchar NOT NULL default empty)")
	}
	mutate := func(f func(*StoreIPRule)) StoreIPRule {
		item := adminStoreIPRuleReadSample()
		f(&item)
		return item
	}
	invalid := map[string]StoreIPRule{
		"bad store no":     mutate(func(r *StoreIPRule) { r.StoreNo = "x_bad" }),
		"empty cidr":       mutate(func(r *StoreIPRule) { r.CIDR = "" }),
		"long cidr":        mutate(func(r *StoreIPRule) { r.CIDR = strings.Repeat("a", 65) }),
		"bad action":       mutate(func(r *StoreIPRule) { r.Action = "DENY" }),
		"long description": mutate(func(r *StoreIPRule) { r.Description = strings.Repeat("a", 256) }),
		"zero created":     mutate(func(r *StoreIPRule) { r.CreatedAt = time.Time{} }),
	}
	for name, item := range invalid {
		if validStoreIPRule(item) {
			t.Fatalf("invalid rule accepted (%s): %#v", name, item)
		}
	}
}
