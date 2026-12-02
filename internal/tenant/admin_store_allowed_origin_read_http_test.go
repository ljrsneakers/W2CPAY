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

// adminStoreAllowedOriginTestMerchantID 是一个既通过 auth.isCanonicalRFCUUID
// （version 7 / variant 0x80）又通过 validCanonicalUUID（小写 hex + dash 定位）的
// 规范 RFC UUID，用于合成 merchant 范围授权。
const adminStoreAllowedOriginTestMerchantID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminStoreAllowedOriginReaderFake struct {
	page        Page[StoreAllowedOrigin]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminStoreAllowedOriginReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[StoreAllowedOrigin], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// storeAllowedOriginRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入，
// 用于验证 store.read 范围（平台见全量 / merchant 收窄）如何流入仓储。
type storeAllowedOriginRepositoryFake struct {
	rows      []storeAllowedOriginRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor storeAllowedOriginCursor
	gotLimit  int
}

func (f *storeAllowedOriginRepositoryFake) ListStoreAllowedOrigins(
	_ context.Context,
	scope AuthorizationScope,
	cursor storeAllowedOriginCursor,
	fetchLimit int,
) ([]storeAllowedOriginRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminStoreAllowedOriginReadTestHandler(t *testing.T, reader AdminStoreAllowedOriginReader, principals auth.AdminRequestPrincipalProvider) *AdminStoreAllowedOriginReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminStoreAllowedOriginReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct store allowed origin read handler: %v", err)
	}
	return handler
}

// adminStoreAllowedOriginPlatformAuthorization 授予平台范围的 store.read。
func adminStoreAllowedOriginPlatformAuthorization(t *testing.T) *auth.Authorization {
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

// adminStoreAllowedOriginMerchantAuthorization 授予 merchant 范围的 store.read。
func adminStoreAllowedOriginMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionStoreRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionStoreRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminStoreAllowedOriginTestMerchantID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

func adminStoreAllowedOriginReadSample() StoreAllowedOrigin {
	verifiedAt := time.Date(2026, 1, 2, 3, 2, 0, 0, time.UTC)
	return StoreAllowedOrigin{
		StoreNo:    "s_store00000001",
		Scheme:     "https",
		Host:       "shop.example.com",
		Port:       443,
		Status:     "ACTIVE",
		VerifiedAt: &verifiedAt,
		CreatedAt:  time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID（origin id / store_id /
// merchant_id）或裸 UUID 形态。
func assertStoreAllowedOriginResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "store_id", "merchant_id",
		"origin_id", "canonical", "metadata",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminStoreAllowedOriginReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminStoreAllowedOriginPlatformAuthorization(t)
	nextCursor := encodeStoreAllowedOriginCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminStoreAllowedOriginReaderFake{page: Page[StoreAllowedOrigin]{
		Items:      []StoreAllowedOrigin{adminStoreAllowedOriginReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminStoreAllowedOriginReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/store-allowed-origins?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListStoreAllowedOrigins(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertStoreAllowedOriginResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				StoreNo    string `json:"store_no"`
				Scheme     string `json:"scheme"`
				Host       string `json:"host"`
				Port       int32  `json:"port"`
				Status     string `json:"status"`
				VerifiedAt string `json:"verified_at"`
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
	if item.StoreNo != "s_store00000001" || item.Scheme != "https" ||
		item.Host != "shop.example.com" || item.Port != 443 ||
		item.Status != "ACTIVE" || item.VerifiedAt == "" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// verified_at 为 NULL（nil 指针）时应被 omitempty 省略，其余白名单字段照常返回。
func TestAdminStoreAllowedOriginReadHTTPListOmitsNullVerifiedAt(t *testing.T) {
	sample := adminStoreAllowedOriginReadSample()
	sample.VerifiedAt = nil
	reader := &adminStoreAllowedOriginReaderFake{page: Page[StoreAllowedOrigin]{
		Items: []StoreAllowedOrigin{sample},
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreAllowedOriginPlatformAuthorization(t)}}
	handler := newAdminStoreAllowedOriginReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/store-allowed-origins", nil)
	recorder := httptest.NewRecorder()
	handler.ListStoreAllowedOrigins(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "verified_at") {
		t.Fatalf("null verified_at must be omitted: %s", recorder.Body.String())
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminStoreAllowedOriginReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminStoreAllowedOriginReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreAllowedOriginPlatformAuthorization(t)}}
			handler := newAdminStoreAllowedOriginReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/store-allowed-origins", nil)
			recorder := httptest.NewRecorder()
			handler.ListStoreAllowedOrigins(recorder, request)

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
func TestAdminStoreAllowedOriginReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminStoreAllowedOriginReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreAllowedOriginPlatformAuthorization(t)}}
	handler := newAdminStoreAllowedOriginReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/store-allowed-origins", nil)
	recorder := httptest.NewRecorder()
	handler.ListStoreAllowedOrigins(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400（来源白名单列表只接受 limit / cursor）。
func TestAdminStoreAllowedOriginReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"host=shop.example.com",
		"status=ACTIVE",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminStoreAllowedOriginReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminStoreAllowedOriginPlatformAuthorization(t)}}
			handler := newAdminStoreAllowedOriginReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/store-allowed-origins?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListStoreAllowedOrigins(recorder, request)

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
func TestAdminStoreAllowedOriginServiceListPlatformScope(t *testing.T) {
	repository := &storeAllowedOriginRepositoryFake{
		rows: []storeAllowedOriginRow{{
			entry:  adminStoreAllowedOriginReadSample(),
			cursor: encodeStoreAllowedOriginCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminStoreAllowedOriginService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminStoreAllowedOriginPlatformAuthorization(t),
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
func TestAdminStoreAllowedOriginServiceListMerchantScopeFilters(t *testing.T) {
	repository := &storeAllowedOriginRepositoryFake{}
	service, err := NewAdminStoreAllowedOriginService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminStoreAllowedOriginMerchantAuthorization(t),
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
	if !reflect.DeepEqual(repository.gotScope.MerchantIDs, []string{adminStoreAllowedOriginTestMerchantID}) {
		t.Fatalf("merchant ids not derived: %#v", repository.gotScope.MerchantIDs)
	}
}

// 无 store.read 授权时服务层 fail-closed 为 403，绝不查询仓储。
func TestAdminStoreAllowedOriginServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &storeAllowedOriginRepositoryFake{}
	service, err := NewAdminStoreAllowedOriginService(repository)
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

// storeAllowedOriginEmptyRows 是 postgresRows 的空替身：Next() 恒 false，用于观测
// 仓储实际传给 Query 的 SQL 与参数，无需构造真实结果集。
type storeAllowedOriginEmptyRows struct{}

func (storeAllowedOriginEmptyRows) Next() bool          { return false }
func (storeAllowedOriginEmptyRows) Scan(_ ...any) error { return nil }
func (storeAllowedOriginEmptyRows) Err() error          { return nil }
func (storeAllowedOriginEmptyRows) Close()              {}

// 仓储在首页（无游标）把平台范围与 keyset 哨兵原样传入 Query：$1 平台放行、
// $2 空 merchant 集合、$3 noCursor(true)、$4 哨兵 id、$5 fetchLimit。
func TestAdminStoreAllowedOriginRepositoryPlatformFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return storeAllowedOriginEmptyRows{}, nil
		},
	}
	repository, err := newPostgresStoreAllowedOriginRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListStoreAllowedOrigins(context.Background(), scope, storeAllowedOriginCursor{}, 10)
	if err != nil {
		t.Fatalf("ListStoreAllowedOrigins: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listStoreAllowedOriginsSQL {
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
	if gotArgs[3] != storeAllowedOriginCursorSentinelID {
		t.Fatalf("arg $4=%v want sentinel id", gotArgs[3])
	}
	if gotArgs[4] != 10 {
		t.Fatalf("arg $5=%v want fetchLimit 10", gotArgs[4])
	}
}

// 仓储在 merchant 范围 + 有游标时把 PlatformAllowed=false、merchant UUID 集合、
// noCursor(false) 与游标 id 原样传入 Query。
func TestAdminStoreAllowedOriginRepositoryMerchantCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return storeAllowedOriginEmptyRows{}, nil
		},
	}
	repository, err := newPostgresStoreAllowedOriginRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{
		PlatformAllowed: false,
		MerchantIDs:     []string{adminStoreAllowedOriginTestMerchantID},
		trusted:         true,
	}
	cursor := storeAllowedOriginCursor{present: true, id: adminStoreAllowedOriginTestMerchantID}
	if _, err := repository.ListStoreAllowedOrigins(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListStoreAllowedOrigins: %v", err)
	}
	if len(gotArgs) != 5 {
		t.Fatalf("arg count=%d want 5: %#v", len(gotArgs), gotArgs)
	}
	if platform, ok := gotArgs[0].(bool); !ok || platform {
		t.Fatalf("arg $1=%v want false (not platform)", gotArgs[0])
	}
	if !reflect.DeepEqual(gotArgs[1], []string{adminStoreAllowedOriginTestMerchantID}) {
		t.Fatalf("arg $2=%v want merchant ids", gotArgs[1])
	}
	if noCursor, ok := gotArgs[2].(bool); !ok || noCursor {
		t.Fatalf("arg $3=%v want false (has cursor)", gotArgs[2])
	}
	if gotArgs[3] != adminStoreAllowedOriginTestMerchantID {
		t.Fatalf("arg $4=%v want cursor id", gotArgs[3])
	}
	if gotArgs[4] != 5 {
		t.Fatalf("arg $5=%v want fetchLimit 5", gotArgs[4])
	}
}

// SQL 必施加 merchant 范围授权谓词，且绝不 SELECT 任何内部标识列或通配符。
func TestAdminStoreAllowedOriginReadSQLAppliesScopeAndNoInternalColumns(t *testing.T) {
	normalized := strings.Join(strings.Fields(listStoreAllowedOriginsSQL), " ")
	if !strings.Contains(
		normalized,
		"($1::boolean OR store.merchant_id = ANY(($2::text[])::uuid[]))",
	) {
		t.Fatalf("SQL lacks merchant authorization predicate:\n%s", listStoreAllowedOriginsSQL)
	}
	if !strings.Contains(normalized, "ORDER BY origin.id") ||
		!strings.Contains(normalized, "LIMIT $5") {
		t.Fatalf("SQL missing keyset ORDER BY / LIMIT:\n%s", listStoreAllowedOriginsSQL)
	}
	for _, forbidden := range []string{
		"SELECT *",
		"origin.store_id,",
		"origin.id,",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL exposes forbidden column %q:\n%s", forbidden, listStoreAllowedOriginsSQL)
		}
	}
}

// validStoreAllowedOrigin 拒绝越界 / 非枚举 / 非法 host，接受规范样例；verified_at
// nil 合法（尚未验证），非空零值时刻非法。
func TestValidStoreAllowedOrigin(t *testing.T) {
	if !validStoreAllowedOrigin(adminStoreAllowedOriginReadSample()) {
		t.Fatalf("valid sample rejected")
	}
	nilVerified := adminStoreAllowedOriginReadSample()
	nilVerified.VerifiedAt = nil
	if !validStoreAllowedOrigin(nilVerified) {
		t.Fatalf("nil verified_at must be valid")
	}
	mutate := func(f func(*StoreAllowedOrigin)) StoreAllowedOrigin {
		item := adminStoreAllowedOriginReadSample()
		f(&item)
		return item
	}
	zeroTime := time.Time{}
	invalid := map[string]StoreAllowedOrigin{
		"bad store no":      mutate(func(o *StoreAllowedOrigin) { o.StoreNo = "x_bad" }),
		"bad scheme":        mutate(func(o *StoreAllowedOrigin) { o.Scheme = "http" }),
		"uppercase host":    mutate(func(o *StoreAllowedOrigin) { o.Host = "Shop.example.com" }),
		"host with slash":   mutate(func(o *StoreAllowedOrigin) { o.Host = "shop.example.com/x" }),
		"host with colon":   mutate(func(o *StoreAllowedOrigin) { o.Host = "shop.example.com:8443" }),
		"empty host":        mutate(func(o *StoreAllowedOrigin) { o.Host = "" }),
		"zero port":         mutate(func(o *StoreAllowedOrigin) { o.Port = 0 }),
		"over max port":     mutate(func(o *StoreAllowedOrigin) { o.Port = 65536 }),
		"bad status":        mutate(func(o *StoreAllowedOrigin) { o.Status = "REVOKED" }),
		"zero created":      mutate(func(o *StoreAllowedOrigin) { o.CreatedAt = zeroTime }),
		"zero verified ptr": mutate(func(o *StoreAllowedOrigin) { o.VerifiedAt = &zeroTime }),
	}
	for name, item := range invalid {
		if validStoreAllowedOrigin(item) {
			t.Fatalf("invalid origin accepted (%s): %#v", name, item)
		}
	}
}
