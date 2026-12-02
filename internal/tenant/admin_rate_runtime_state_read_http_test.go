package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 三个合法的规范 UUID（小写 hex），仅用于构造不透明游标令牌 / 驱动仓储路径。
const (
	rateRuntimeStateTestID1 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f5a5b"
	rateRuntimeStateTestID2 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f5a6c"
)

// adminRateRuntimeStateReaderFake 是 AdminRateRuntimeStateReader 的可观测替身：记录
// 传入的授权与列表选项，供断言"授权来自主体快照、limit/cursor 来自查询"。
type adminRateRuntimeStateReaderFake struct {
	page        Page[RateRuntimeState]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminRateRuntimeStateReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[RateRuntimeState], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// rateRuntimeStateRepositoryFake 是 RateRuntimeStateRepository 的可观测替身：记录
// 服务层派生并传入的授权范围与已解码的游标，供端到端断言"范围/游标只来自鉴权快照与
// 不透明令牌，与任意查询无关"。
type rateRuntimeStateRepositoryFake struct {
	rows      []rateRuntimeStateRow
	err       error
	listCalls int
	gotScope  AuthorizationScope
	gotCursor rateRuntimeStateCursor
	gotLimit  int
}

func (f *rateRuntimeStateRepositoryFake) ListRateRuntimeStates(
	_ context.Context,
	scope AuthorizationScope,
	cursor rateRuntimeStateCursor,
	fetchLimit int,
) ([]rateRuntimeStateRow, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminRateRuntimeStateReadTestHandler(t *testing.T, reader AdminRateRuntimeStateReader, principals auth.AdminRequestPrincipalProvider) *AdminRateRuntimeStateReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminRateRuntimeStateReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct rate runtime state read handler: %v", err)
	}
	return handler
}

// adminRateRuntimeStateReadSample 返回一个通过 validRateRuntimeState 的样例运行时状态
// （HEALTHY，含遥测；last_failure_at 刻意留 nil 以验证 omitempty）。
func adminRateRuntimeStateReadSample() RateRuntimeState {
	claimed := time.Date(2026, 1, 2, 3, 8, 0, 0, time.UTC)
	success := time.Date(2026, 1, 2, 3, 8, 30, 0, time.UTC)
	observed := time.Date(2026, 1, 2, 3, 8, 30, 0, time.UTC)
	return RateRuntimeState{
		ProviderCode:              "COINBASE",
		DisplayName:               "Coinbase Exchange",
		SourceName:                "COINBASE_SPOT",
		SourceStatus:              "HEALTHY",
		ConsecutiveFailures:       0,
		ProviderPairConfigVersion: 1,
		NextPollAt:                time.Date(2026, 1, 2, 3, 9, 0, 0, time.UTC),
		LastClaimedAt:             &claimed,
		LastSuccessAt:             &success,
		LastFailureAt:             nil,
		LastObservationAt:         &observed,
		LastErrorCode:             "",
		LastHttpStatus:            200,
		LastLatencyMs:             125,
		UpdatedAt:                 time.Date(2026, 1, 2, 3, 8, 30, 0, time.UTC),
	}
}

func rateRuntimeStateTestRow(t *testing.T, id string) rateRuntimeStateRow {
	t.Helper()
	if !validCanonicalUUID(id) {
		t.Fatalf("test id is not a canonical UUID: %q", id)
	}
	return rateRuntimeStateRow{entry: adminRateRuntimeStateReadSample(), cursor: encodeRateRuntimeStateCursor(id)}
}

var rateRuntimeStateUUIDPattern = regexp.MustCompile(
	`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`,
)

// 只允许输出公共非敏感字段：绝不出现内部主键（provider_pair_config_id）、租约内部
// 状态（lease_owner / lease_generation / lease_expires_at）、任何 merchant 维度字段，
// 以及任何裸 UUID（内部主键仅活在 base64url 不透明游标内，绝不以规范 UUID 形态出现）。
func assertRateRuntimeStateResponseHasNoInternalLeak(t *testing.T, body string, nextCursor string) {
	t.Helper()
	for _, leak := range []string{
		"provider_pair_config_id",
		"lease_owner", "lease_generation", "lease_expires_at",
		"merchant_id", "merchant_no", "store_id",
		rateRuntimeStateTestID1, rateRuntimeStateTestID2,
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	// 从响应中移除不透明游标（base64url，非规范 UUID 形态）后，正文不得含任何裸 UUID。
	stripped := body
	if nextCursor != "" {
		stripped = strings.ReplaceAll(stripped, nextCursor, "")
	}
	if match := rateRuntimeStateUUIDPattern.FindString(stripped); match != "" {
		t.Fatalf("response leaked bare uuid %q: %s", match, body)
	}
}

func TestAdminRateRuntimeStateReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	nextCursor := encodeRateRuntimeStateCursor(rateRuntimeStateTestID2)
	reader := &adminRateRuntimeStateReaderFake{page: Page[RateRuntimeState]{
		Items:      []RateRuntimeState{adminRateRuntimeStateReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRateRuntimeStateReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-runtime-states?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateRuntimeStates(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertRateRuntimeStateResponseHasNoInternalLeak(t, recorder.Body.String(), nextCursor)

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				ProviderCode              string     `json:"provider_code"`
				DisplayName               string     `json:"display_name"`
				SourceName                string     `json:"source_name"`
				SourceStatus              string     `json:"source_status"`
				ConsecutiveFailures       int        `json:"consecutive_failures"`
				ProviderPairConfigVersion int        `json:"provider_pair_config_version"`
				NextPollAt                time.Time  `json:"next_poll_at"`
				LastClaimedAt             *time.Time `json:"last_claimed_at"`
				LastSuccessAt             *time.Time `json:"last_success_at"`
				LastFailureAt             *time.Time `json:"last_failure_at"`
				LastObservationAt         *time.Time `json:"last_observation_at"`
				LastErrorCode             string     `json:"last_error_code"`
				LastHttpStatus            int        `json:"last_http_status"`
				LastLatencyMs             int        `json:"last_latency_ms"`
				UpdatedAt                 time.Time  `json:"updated_at"`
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
	if item.ProviderCode != "COINBASE" || item.DisplayName != "Coinbase Exchange" ||
		item.SourceName != "COINBASE_SPOT" || item.SourceStatus != "HEALTHY" ||
		item.ConsecutiveFailures != 0 || item.ProviderPairConfigVersion != 1 ||
		item.LastHttpStatus != 200 || item.LastLatencyMs != 125 ||
		item.LastErrorCode != "" ||
		item.LastClaimedAt == nil || item.LastSuccessAt == nil ||
		item.LastObservationAt == nil || item.LastFailureAt != nil ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminRateRuntimeStateReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminRateRuntimeStateReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateRuntimeStateReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-runtime-states", nil)
			recorder := httptest.NewRecorder()
			handler.ListRateRuntimeStates(recorder, request)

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
func TestAdminRateRuntimeStateReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminRateRuntimeStateReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminRateRuntimeStateReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/rate-provider-runtime-states", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateRuntimeStates(recorder, request)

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

// 未知查询参数须在服务层之前被拒为 400（运行时状态列表只接受 limit / cursor）。
func TestAdminRateRuntimeStateReadHTTPListRejectsUnknownQueryParamBeforeService(t *testing.T) {
	for _, query := range []string{"source_status=HEALTHY", "provider_code=COINBASE", "foo=bar"} {
		t.Run(query, func(t *testing.T) {
			reader := &adminRateRuntimeStateReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateRuntimeStateReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-runtime-states?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListRateRuntimeStates(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 端到端：merchant 范围的 setting.read 授权经真实服务层平台范围断言 fail-closed，
// HTTP 层须映射为 403，且绝不触达仓储。
func TestAdminRateRuntimeStateReadHTTPMerchantScopeForbidden(t *testing.T) {
	repository := &rateRuntimeStateRepositoryFake{rows: []rateRuntimeStateRow{rateRuntimeStateTestRow(t, rateRuntimeStateTestID1)}}
	service, err := NewAdminRateRuntimeStateService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: currencyMerchantScopedAuthorization(t)}}
	handler := newAdminRateRuntimeStateReadTestHandler(t, service, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-runtime-states", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateRuntimeStates(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status=%d want=403 body=%q", recorder.Code, recorder.Body.String())
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on merchant-scoped authorization: calls=%d", repository.listCalls)
	}
}

// 端到端：平台范围 setting.read 经真实服务层派生范围、把解码后的游标与 limit+1 透传
// 给仓储，并以内部主键的不透明令牌生成下一页游标；范围/游标绝不来自查询参数以外。
func TestAdminRateRuntimeStateServiceListDerivesScopeAndPaginates(t *testing.T) {
	rows := []rateRuntimeStateRow{
		rateRuntimeStateTestRow(t, rateRuntimeStateTestID1),
		rateRuntimeStateTestRow(t, rateRuntimeStateTestID2),
	}
	repository := &rateRuntimeStateRepositoryFake{rows: rows}
	service, err := NewAdminRateRuntimeStateService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	afterToken := encodeRateRuntimeStateCursor(rateRuntimeStateTestID1)
	page, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{Limit: 1, After: afterToken},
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
	if !repository.gotCursor.present || repository.gotCursor.id != rateRuntimeStateTestID1 {
		t.Fatalf("cursor not decoded from opaque token: %#v", repository.gotCursor)
	}
	if repository.gotLimit != 2 {
		t.Fatalf("fetch limit=%d want limit+1=2", repository.gotLimit)
	}
	if len(page.Items) != 1 {
		t.Fatalf("page items=%d want 1", len(page.Items))
	}
	if page.NextCursor != rows[0].cursor {
		t.Fatalf("next cursor=%q want %q", page.NextCursor, rows[0].cursor)
	}
}

// 形态非法的游标在进入仓储前即被拒（400），且不触达仓储。
func TestAdminRateRuntimeStateServiceListRejectsMalformedCursor(t *testing.T) {
	repository := &rateRuntimeStateRepositoryFake{rows: []rateRuntimeStateRow{rateRuntimeStateTestRow(t, rateRuntimeStateTestID1)}}
	service, err := NewAdminRateRuntimeStateService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}

	badCursor := encodeRateRuntimeStateCursor("not-a-uuid")
	if _, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{After: badCursor},
	); err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on malformed cursor: calls=%d", repository.listCalls)
	}
}

// 不透明游标令牌须可无损往返（encode → decode 还原内部主键）。
func TestRateRuntimeStateCursorRoundTrip(t *testing.T) {
	token := encodeRateRuntimeStateCursor(rateRuntimeStateTestID1)
	if len(token) > 128 {
		t.Fatalf("cursor token exceeds 128-char transport cap: len=%d", len(token))
	}
	cursor, err := decodeRateRuntimeStateCursor(token)
	if err != nil {
		t.Fatalf("decode round-trip: %v", err)
	}
	if !cursor.present || cursor.id != rateRuntimeStateTestID1 {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
	optional, err := decodeRateRuntimeStateCursorOptional("")
	if err != nil || optional.present {
		t.Fatalf("empty token should decode to absent cursor: %#v err=%v", optional, err)
	}
}

// validRateRuntimeState 只断言 DDL 约束背书或形态可确定的不变量；合法数据不得误判，
// 非法情形必判 false。
func TestValidRateRuntimeState(t *testing.T) {
	if !validRateRuntimeState(adminRateRuntimeStateReadSample()) {
		t.Fatalf("legitimate runtime state rejected")
	}

	// 全部可空遥测缺席（COALESCE→零值 / nil）仍合法：CIRCUIT_OPEN、无遥测。
	empty := adminRateRuntimeStateReadSample()
	empty.SourceStatus = "CIRCUIT_OPEN"
	empty.LastClaimedAt = nil
	empty.LastSuccessAt = nil
	empty.LastFailureAt = nil
	empty.LastObservationAt = nil
	empty.LastErrorCode = ""
	empty.LastHttpStatus = 0
	empty.LastLatencyMs = 0
	if !validRateRuntimeState(empty) {
		t.Fatalf("legitimate runtime state with absent telemetry rejected")
	}

	// 非零 last_error_code + 边界遥测合法。
	withErr := adminRateRuntimeStateReadSample()
	withErr.SourceStatus = "DEGRADED"
	withErr.ConsecutiveFailures = 1000000
	withErr.LastErrorCode = "HTTP_502"
	withErr.LastHttpStatus = 599
	withErr.LastLatencyMs = 600000
	if !validRateRuntimeState(withErr) {
		t.Fatalf("legitimate DEGRADED runtime state with error telemetry rejected")
	}

	type mutation struct {
		name  string
		apply func(*RateRuntimeState)
	}
	for _, c := range []mutation{
		{"unknown status", func(e *RateRuntimeState) { e.SourceStatus = "PAUSED" }},
		{"lowercase provider code", func(e *RateRuntimeState) { e.ProviderCode = "coinbase" }},
		{"empty display name", func(e *RateRuntimeState) { e.DisplayName = "" }},
		{"untrimmed display name", func(e *RateRuntimeState) { e.DisplayName = " Coinbase " }},
		{"lowercase source name", func(e *RateRuntimeState) { e.SourceName = "coinbase_spot" }},
		{"config version below one", func(e *RateRuntimeState) { e.ProviderPairConfigVersion = 0 }},
		{"failures below floor", func(e *RateRuntimeState) { e.ConsecutiveFailures = -1 }},
		{"failures above ceiling", func(e *RateRuntimeState) { e.ConsecutiveFailures = 1000001 }},
		{"http status below range", func(e *RateRuntimeState) { e.LastHttpStatus = 99 }},
		{"http status above range", func(e *RateRuntimeState) { e.LastHttpStatus = 600 }},
		{"latency above ceiling", func(e *RateRuntimeState) { e.LastLatencyMs = 600001 }},
		{"latency below floor", func(e *RateRuntimeState) { e.LastLatencyMs = -1 }},
		{"bad error code", func(e *RateRuntimeState) { e.LastErrorCode = "bad code" }},
		{"zero next poll", func(e *RateRuntimeState) { e.NextPollAt = time.Time{} }},
		{"zero updated", func(e *RateRuntimeState) { e.UpdatedAt = time.Time{} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			item := adminRateRuntimeStateReadSample()
			c.apply(&item)
			if validRateRuntimeState(item) {
				t.Fatalf("invalid runtime state accepted: %s", c.name)
			}
		})
	}
}

// TestPostgresListRateRuntimeStatesBindsArgs 验证仓储把 keyset 分页参数按约定的占位符
// 位置（$1 noCursor / $2 游标 id / $3 fetchLimit）下推给 SQL，且投影严格白名单
// （含公共列、绝无内部主键 / 租约列），ORDER BY state.provider_pair_config_id LIMIT $3
// 不变。
func TestPostgresListRateRuntimeStatesBindsArgs(t *testing.T) {
	t.Parallel()

	normalized := strings.Join(strings.Fields(listRateRuntimeStatesSQL), " ")
	for _, fragment := range []string{
		"provider.provider_code",
		"provider.display_name",
		"config.source_name",
		"state.source_status",
		"state.consecutive_failures",
		"state.provider_pair_config_version",
		"state.next_poll_at",
		"state.last_claimed_at",
		"state.last_success_at",
		"state.last_failure_at",
		"state.last_observation_at",
		"state.updated_at",
		"state.provider_pair_config_id::text",
		"FROM pricing.rate_provider_runtime_states AS state",
		"JOIN pricing.rate_provider_pair_configs AS config ON config.id = state.provider_pair_config_id",
		"JOIN pricing.rate_providers AS provider ON provider.id = config.provider_id",
		"WHERE ($1::boolean OR state.provider_pair_config_id > $2::uuid)",
		"ORDER BY state.provider_pair_config_id LIMIT $3",
	} {
		if !strings.Contains(normalized, fragment) {
			t.Fatalf("listRateRuntimeStatesSQL missing %q:\n%s", fragment, normalized)
		}
	}

	// SELECT 投影（FROM 之前）绝不含内部主键或租约列。provider_pair_config_id 仅合法
	// 地出现在 ::text 游标列、JOIN ON 与 WHERE 子句，故只在投影子串上断言租约列缺席。
	idx := strings.Index(normalized, " FROM ")
	if idx < 0 {
		t.Fatalf("SQL has no FROM clause:\n%s", normalized)
	}
	selectClause := normalized[:idx]
	for _, forbidden := range []string{
		"SELECT *",
		"lease_owner",
		"lease_generation",
		"lease_expires_at",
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
			return rateRuntimeStateEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRateRuntimeStateRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	rows, err := repository.ListRateRuntimeStates(
		context.Background(),
		scope,
		rateRuntimeStateCursor{present: true, id: rateRuntimeStateTestID1},
		7,
	)
	if err != nil {
		t.Fatalf("ListRateRuntimeStates: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if gotArgs[0] != false {
		t.Fatalf("noCursor arg=%#v want false (cursor present)", gotArgs[0])
	}
	if gotArgs[1] != rateRuntimeStateTestID1 {
		t.Fatalf("keyset id arg=%#v want %q", gotArgs[1], rateRuntimeStateTestID1)
	}
	if gotArgs[2] != 7 {
		t.Fatalf("fetchLimit arg=%#v want 7", gotArgs[2])
	}

	// 首页（无游标）→ $1 为 true、$2 绑哨兵 UUID。
	var firstPageArgs []any
	firstStub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			firstPageArgs = args
			return rateRuntimeStateEmptyRows{}, nil
		},
	}
	firstRepository, err := newPostgresRateRuntimeStateRepository(firstStub)
	if err != nil {
		t.Fatalf("construct first-page repository: %v", err)
	}
	if _, err := firstRepository.ListRateRuntimeStates(
		context.Background(),
		scope,
		rateRuntimeStateCursor{},
		5,
	); err != nil {
		t.Fatalf("first-page list: %v", err)
	}
	if len(firstPageArgs) != 3 || firstPageArgs[0] != true || firstPageArgs[1] != rateRuntimeStateCursorSentinelID {
		t.Fatalf("first-page args=%#v want [true, sentinel, 5]", firstPageArgs)
	}
}

// rateRuntimeStateEmptyRows 是一个立即耗尽的 postgresRows 假实现，用于在不构造真实
// 连接池的前提下驱动 ListRateRuntimeStates 走完查询路径，从而观测下推给 Query 的参数。
type rateRuntimeStateEmptyRows struct{}

func (rateRuntimeStateEmptyRows) Next() bool        { return false }
func (rateRuntimeStateEmptyRows) Scan(...any) error { return nil }
func (rateRuntimeStateEmptyRows) Err() error        { return nil }
func (rateRuntimeStateEmptyRows) Close()            {}
