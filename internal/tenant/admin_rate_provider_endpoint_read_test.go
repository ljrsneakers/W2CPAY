package tenant

import (
	"context"
	"strings"
	"testing"
	"time"
)

// rateProviderEndpointRepositoryFake 是 RateProviderEndpointRepository 的可观测替身：
// 记录服务层派生并传入的授权范围与已解码的游标，供断言"范围/游标只来自鉴权快照与
// 不透明令牌，与任意查询无关"。
type rateProviderEndpointRepositoryFake struct {
	rows      []rateProviderEndpointRow
	err       error
	listCalls int
	gotScope  AuthorizationScope
	gotCursor rateProviderEndpointCursor
	gotLimit  int
}

func (f *rateProviderEndpointRepositoryFake) ListRateProviderEndpoints(
	_ context.Context,
	scope AuthorizationScope,
	cursor rateProviderEndpointCursor,
	fetchLimit int,
) ([]rateProviderEndpointRow, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminRateProviderEndpointTestService(t *testing.T, repository RateProviderEndpointRepository) *AdminRateProviderEndpointService {
	t.Helper()
	service, err := NewAdminRateProviderEndpointService(repository)
	if err != nil {
		t.Fatalf("construct rate provider endpoint service: %v", err)
	}
	return service
}

// rateProviderEndpointEmptyRows 是一个立即耗尽的 postgresRows 假实现，用于在不构造真实
// 连接池的前提下驱动 ListRateProviderEndpoints 走完查询路径，从而观测下推给 Query 的
// 参数。
type rateProviderEndpointEmptyRows struct{}

func (rateProviderEndpointEmptyRows) Next() bool        { return false }
func (rateProviderEndpointEmptyRows) Scan(...any) error { return nil }
func (rateProviderEndpointEmptyRows) Err() error        { return nil }
func (rateProviderEndpointEmptyRows) Close()            {}

// 三个合法的规范 UUID（小写 hex），仅用于构造不透明游标令牌。
const (
	rateProviderEndpointTestID1 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"
	rateProviderEndpointTestID2 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a6c"
	rateProviderEndpointTestID3 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a7d"
)

func rateProviderEndpointTestRow(t *testing.T, id string) rateProviderEndpointRow {
	t.Helper()
	if !validCanonicalUUID(id) {
		t.Fatalf("test id is not a canonical UUID: %q", id)
	}
	return rateProviderEndpointRow{entry: adminRateProviderEndpointReadSample(), cursor: encodeRateProviderEndpointCursor(id)}
}

// 平台范围列表：服务层从鉴权快照派生 PlatformAllowed 范围、把解码后的游标与 limit+1
// 透传给仓储，并以内部 id 的不透明令牌生成下一页游标；范围与游标绝不来自查询参数
// 以外的任何东西。
func TestAdminRateProviderEndpointServiceListDerivesScopeAndPaginates(t *testing.T) {
	rows := []rateProviderEndpointRow{
		rateProviderEndpointTestRow(t, rateProviderEndpointTestID1),
		rateProviderEndpointTestRow(t, rateProviderEndpointTestID2),
		rateProviderEndpointTestRow(t, rateProviderEndpointTestID3),
	}
	repository := &rateProviderEndpointRepositoryFake{rows: rows}
	service := newAdminRateProviderEndpointTestService(t, repository)

	afterToken := encodeRateProviderEndpointCursor(rateProviderEndpointTestID1)
	page, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{Limit: 2, After: afterToken},
	)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.listCalls != 1 {
		t.Fatalf("list calls=%d want 1", repository.listCalls)
	}
	if !repository.gotScope.PlatformAllowed || len(repository.gotScope.MerchantIDs) != 0 {
		t.Fatalf("scope not derived from platform authorization: %#v", repository.gotScope)
	}
	if !repository.gotCursor.present || repository.gotCursor.id != rateProviderEndpointTestID1 {
		t.Fatalf("cursor not decoded from opaque token: %#v", repository.gotCursor)
	}
	if repository.gotLimit != 3 {
		t.Fatalf("fetch limit=%d want limit+1=3", repository.gotLimit)
	}
	if len(page.Items) != 2 {
		t.Fatalf("page items=%d want 2", len(page.Items))
	}
	if page.NextCursor != rows[1].cursor {
		t.Fatalf("next cursor=%q want %q", page.NextCursor, rows[1].cursor)
	}
}

// 无溢出页（返回条数 <= limit）时不产出 next_cursor。
func TestAdminRateProviderEndpointServiceListLastPageHasNoCursor(t *testing.T) {
	rows := []rateProviderEndpointRow{
		rateProviderEndpointTestRow(t, rateProviderEndpointTestID1),
		rateProviderEndpointTestRow(t, rateProviderEndpointTestID2),
	}
	repository := &rateProviderEndpointRepositoryFake{rows: rows}
	service := newAdminRateProviderEndpointTestService(t, repository)

	page, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{Limit: 2},
	)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("page items=%d want 2", len(page.Items))
	}
	if page.NextCursor != "" {
		t.Fatalf("next cursor=%q want empty on last page", page.NextCursor)
	}
	// 首页请求（无 After）→ 游标 present=false。
	if repository.gotCursor.present {
		t.Fatalf("first-page cursor should be absent: %#v", repository.gotCursor)
	}
}

// merchant 范围的 setting.read 须被服务层平台范围断言 fail-closed（ErrForbidden），
// 绝不因持有 merchant 范围权限而泄露全局端点配置，且绝不触达仓储。
func TestAdminRateProviderEndpointServiceListRejectsMerchantScopeFailClosed(t *testing.T) {
	repository := &rateProviderEndpointRepositoryFake{rows: []rateProviderEndpointRow{rateProviderEndpointTestRow(t, rateProviderEndpointTestID1)}}
	service := newAdminRateProviderEndpointTestService(t, repository)

	_, err := service.List(
		context.Background(),
		currencyMerchantScopedAuthorization(t),
		ListOptions{},
	)
	if err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on merchant-scoped authorization: calls=%d", repository.listCalls)
	}
}

// nil 授权（无有效主体）须拒绝为 ErrForbidden，绝不放行未鉴权读取。
func TestAdminRateProviderEndpointServiceListRejectsMissingAuthorization(t *testing.T) {
	repository := &rateProviderEndpointRepositoryFake{rows: []rateProviderEndpointRow{rateProviderEndpointTestRow(t, rateProviderEndpointTestID1)}}
	service := newAdminRateProviderEndpointTestService(t, repository)

	if _, err := service.List(context.Background(), nil, ListOptions{}); err != ErrForbidden {
		t.Fatalf("list err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched without authorization: calls=%d", repository.listCalls)
	}
}

// 形态非法的游标在进入仓储前即被拒（400），且不触达仓储。
func TestAdminRateProviderEndpointServiceListRejectsMalformedCursor(t *testing.T) {
	repository := &rateProviderEndpointRepositoryFake{rows: []rateProviderEndpointRow{rateProviderEndpointTestRow(t, rateProviderEndpointTestID1)}}
	service := newAdminRateProviderEndpointTestService(t, repository)

	// base64 合法但解码后不是规范 UUID → ErrInvalidRequest。
	badCursor := encodeRateProviderEndpointCursor("not-a-uuid")
	_, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{After: badCursor},
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on malformed cursor: calls=%d", repository.listCalls)
	}
}

// 不透明游标令牌须可无损往返（encode → decode 还原内部 id）。
func TestRateProviderEndpointCursorRoundTrip(t *testing.T) {
	token := encodeRateProviderEndpointCursor(rateProviderEndpointTestID1)
	if len(token) > 128 {
		t.Fatalf("cursor token exceeds 128-char transport cap: len=%d", len(token))
	}
	cursor, err := decodeRateProviderEndpointCursor(token)
	if err != nil {
		t.Fatalf("decode round-trip: %v", err)
	}
	if !cursor.present || cursor.id != rateProviderEndpointTestID1 {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
	// 空令牌 → present=false，无错误。
	optional, err := decodeRateProviderEndpointCursorOptional("")
	if err != nil || optional.present {
		t.Fatalf("empty token should decode to absent cursor: %#v err=%v", optional, err)
	}
}

func TestValidRateProviderEndpointCursor(t *testing.T) {
	if !validRateProviderEndpointCursor(encodeRateProviderEndpointCursor(rateProviderEndpointTestID1)) {
		t.Fatalf("valid opaque cursor rejected")
	}
	// 依次为：空令牌、非 base64、解码后非 UUID、解码后超长且非 UUID、超 128 上限。
	invalid := []string{
		"",
		"!!!not-base64!!!",
		encodeRateProviderEndpointCursor("not-a-uuid"),
		encodeRateProviderEndpointCursor(strings.Repeat("A", 200)),
		strings.Repeat("A", 200),
	}
	for _, value := range invalid {
		if validRateProviderEndpointCursor(value) {
			t.Fatalf("invalid cursor accepted: %q", value)
		}
	}
}

// validRateProviderEndpoint 只断言 DDL 约束背书或形态可确定的不变量；合法数据不得
// 误判。覆盖 HTTPS_JSON 与 INTERNAL_FIXED 两种 endpoint_kind 分支。
func TestValidRateProviderEndpoint(t *testing.T) {
	// HTTPS_JSON 合法样例。
	if !validRateProviderEndpoint(adminRateProviderEndpointReadSample()) {
		t.Fatalf("legitimate HTTPS_JSON endpoint rejected")
	}

	// INTERNAL_FIXED 合法样例：host / port / base_path 皆空、auth_scheme=NONE。
	internal := adminRateProviderEndpointReadSample()
	internal.EndpointKind = "INTERNAL_FIXED"
	internal.Host = ""
	internal.Port = 0
	internal.BasePath = ""
	internal.AuthScheme = "NONE"
	if !validRateProviderEndpoint(internal) {
		t.Fatalf("legitimate INTERNAL_FIXED endpoint rejected")
	}

	// 护栏上界边界合法。
	boundary := adminRateProviderEndpointReadSample()
	boundary.ConnectTimeoutMs = 10000
	boundary.RequestTimeoutMs = 30000
	boundary.MaxResponseBytes = 1048576
	if !validRateProviderEndpoint(boundary) {
		t.Fatalf("legitimate boundary endpoint rejected")
	}

	// DISABLED + 合法原因码 → true（status ⇔ reason 交叉不变量正向）。
	disabled := adminRateProviderEndpointReadSample()
	disabled.Status = "DISABLED"
	disabled.StatusReasonCode = "OPERATOR_DISABLED"
	if !validRateProviderEndpoint(disabled) {
		t.Fatalf("DISABLED endpoint with valid reason rejected")
	}

	// —— 以下为应判 false 的非法情形 ——
	type mutation struct {
		name  string
		apply func(*RateProviderEndpoint)
	}
	for _, c := range []mutation{
		{"unknown status", func(e *RateProviderEndpoint) { e.Status = "ARCHIVED" }},
		{"unknown kind", func(e *RateProviderEndpoint) { e.EndpointKind = "GRPC" }},
		{"unknown auth scheme", func(e *RateProviderEndpoint) { e.AuthScheme = "OAUTH2" }},
		{"connect below floor", func(e *RateProviderEndpoint) { e.ConnectTimeoutMs = 99 }},
		{"connect above ceiling", func(e *RateProviderEndpoint) { e.ConnectTimeoutMs = 10001 }},
		{"request below connect", func(e *RateProviderEndpoint) { e.ConnectTimeoutMs = 3000; e.RequestTimeoutMs = 2999 }},
		{"request above ceiling", func(e *RateProviderEndpoint) { e.RequestTimeoutMs = 30001 }},
		{"max bytes below floor", func(e *RateProviderEndpoint) { e.MaxResponseBytes = 1023 }},
		{"max bytes above ceiling", func(e *RateProviderEndpoint) { e.MaxResponseBytes = 1048577 }},
		{"nonzero redirects", func(e *RateProviderEndpoint) { e.MaxRedirects = 1 }},
		{"config version below one", func(e *RateProviderEndpoint) { e.ConfigVersion = 0 }},
		{"https port not 443", func(e *RateProviderEndpoint) { e.Port = 8443 }},
		{"https empty host", func(e *RateProviderEndpoint) { e.Host = "" }},
		{"https uppercase host", func(e *RateProviderEndpoint) { e.Host = "API.Coinbase.com" }},
		{"https base path missing slash", func(e *RateProviderEndpoint) { e.BasePath = "v2/prices" }},
		{"https empty base path", func(e *RateProviderEndpoint) { e.BasePath = "" }},
		{"internal with host", func(e *RateProviderEndpoint) {
			e.EndpointKind = "INTERNAL_FIXED"
			e.Port = 0
			e.BasePath = ""
			e.AuthScheme = "NONE"
			// host 保留非空 → 违反 INTERNAL_FIXED 布局。
		}},
		{"internal with port", func(e *RateProviderEndpoint) {
			e.EndpointKind = "INTERNAL_FIXED"
			e.Host = ""
			e.BasePath = ""
			e.AuthScheme = "NONE"
			// port 保留 443 → 违反 INTERNAL_FIXED 布局。
		}},
		{"lowercase endpoint code", func(e *RateProviderEndpoint) { e.EndpointCode = "spot_ticker" }},
		{"lowercase provider code", func(e *RateProviderEndpoint) { e.ProviderCode = "coinbase" }},
		{"active with reason", func(e *RateProviderEndpoint) { e.StatusReasonCode = "SHOULD_BE_EMPTY" }},
		{"disabled without reason", func(e *RateProviderEndpoint) { e.Status = "DISABLED"; e.StatusReasonCode = "" }},
		{"updated before created", func(e *RateProviderEndpoint) { e.UpdatedAt = e.CreatedAt.Add(-1) }},
		{"status changed before created", func(e *RateProviderEndpoint) { e.StatusChangedAt = e.CreatedAt.Add(-1) }},
		{"status changed zero", func(e *RateProviderEndpoint) { e.StatusChangedAt = time.Time{} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			item := adminRateProviderEndpointReadSample()
			c.apply(&item)
			if validRateProviderEndpoint(item) {
				t.Fatalf("invalid endpoint accepted: %s", c.name)
			}
		})
	}
}

// TestPostgresListRateProviderEndpointsBindsArgs 验证仓储把 keyset 分页参数按约定的
// 占位符位置（$1 noCursor / $2 游标 id / $3 fetchLimit）下推给 SQL，且投影严格白名单
// （含公共列、绝无内部标识/密列），ORDER BY endpoint.id LIMIT $3 不变。
func TestPostgresListRateProviderEndpointsBindsArgs(t *testing.T) {
	t.Parallel()

	normalized := strings.Join(strings.Fields(listRateProviderEndpointsSQL), " ")
	for _, fragment := range []string{
		"provider.provider_code",
		"endpoint.endpoint_code",
		"endpoint.endpoint_kind",
		"COALESCE(endpoint.host, '')",
		"COALESCE(endpoint.port, 0)",
		"COALESCE(endpoint.base_path, '')",
		"endpoint.auth_scheme",
		"endpoint.connect_timeout_ms",
		"endpoint.request_timeout_ms",
		"endpoint.max_response_bytes",
		"endpoint.max_redirects",
		"endpoint.status",
		"COALESCE(endpoint.status_reason_code, '')",
		"endpoint.config_version",
		"endpoint.created_at",
		"endpoint.updated_at",
		"endpoint.status_changed_at",
		"endpoint.id::text",
		"FROM pricing.rate_provider_endpoints AS endpoint",
		"JOIN pricing.rate_providers AS provider ON provider.id = endpoint.provider_id",
		"WHERE ($1::boolean OR endpoint.id > $2::uuid)",
		"ORDER BY endpoint.id LIMIT $3",
	} {
		if !strings.Contains(normalized, fragment) {
			t.Fatalf("listRateProviderEndpointsSQL missing %q:\n%s", fragment, normalized)
		}
	}

	// SELECT 投影（FROM 之前）绝不含内部标识或密列。provider_id 仅合法地出现在 JOIN
	// ON 子句（FROM 之后），故只在投影子串上断言其缺席。
	idx := strings.Index(normalized, " FROM ")
	if idx < 0 {
		t.Fatalf("SQL has no FROM clause:\n%s", normalized)
	}
	selectClause := normalized[:idx]
	for _, forbidden := range []string{
		"SELECT *",
		"provider_id",
		"credential_secret_ref",
		"credential_fingerprint_sha256",
		"tls_spki_sha256",
		"public_metadata",
	} {
		if strings.Contains(selectClause, forbidden) {
			t.Fatalf("projection exposes forbidden column %q:\n%s", forbidden, selectClause)
		}
	}

	scope, err := permissionScope(adminCurrencyReadTestAuthorization(t), permissionSettingRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = args
			return rateProviderEndpointEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRateProviderEndpointRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	rows, err := repository.ListRateProviderEndpoints(
		context.Background(),
		scope,
		rateProviderEndpointCursor{present: true, id: rateProviderEndpointTestID1},
		7,
	)
	if err != nil {
		t.Fatalf("ListRateProviderEndpoints: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	// cursor.present=true → noCursor 参数 $1 为 false；$2 为游标 id；$3 为 fetchLimit。
	if gotArgs[0] != false {
		t.Fatalf("noCursor arg=%#v want false (cursor present)", gotArgs[0])
	}
	if gotArgs[1] != rateProviderEndpointTestID1 {
		t.Fatalf("keyset id arg=%#v want %q", gotArgs[1], rateProviderEndpointTestID1)
	}
	if gotArgs[2] != 7 {
		t.Fatalf("fetchLimit arg=%#v want 7", gotArgs[2])
	}

	// 首页（无游标）→ $1 为 true、$2 绑哨兵 UUID。
	var firstPageArgs []any
	firstStub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			firstPageArgs = args
			return rateProviderEndpointEmptyRows{}, nil
		},
	}
	firstRepository, err := newPostgresRateProviderEndpointRepository(firstStub)
	if err != nil {
		t.Fatalf("construct first-page repository: %v", err)
	}
	if _, err := firstRepository.ListRateProviderEndpoints(
		context.Background(),
		scope,
		rateProviderEndpointCursor{},
		5,
	); err != nil {
		t.Fatalf("first-page list: %v", err)
	}
	if len(firstPageArgs) != 3 || firstPageArgs[0] != true || firstPageArgs[1] != rateProviderEndpointCursorSentinelID {
		t.Fatalf("first-page args=%#v want [true, sentinel, 5]", firstPageArgs)
	}
}
