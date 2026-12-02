package tenant

import (
	"context"
	"strings"
	"testing"
	"time"
)

// rateProviderPairRepositoryFake 是 RateProviderPairConfigRepository 的可观测替身：
// 记录服务层派生并传入的授权范围与已解码的游标，供断言"范围/游标只来自鉴权快照与
// 不透明令牌，与任意查询无关"。
type rateProviderPairRepositoryFake struct {
	rows      []rateProviderPairRow
	err       error
	listCalls int
	gotScope  AuthorizationScope
	gotCursor rateProviderPairCursor
	gotLimit  int
}

func (f *rateProviderPairRepositoryFake) ListRateProviderPairConfigs(
	_ context.Context,
	scope AuthorizationScope,
	cursor rateProviderPairCursor,
	fetchLimit int,
) ([]rateProviderPairRow, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminRateProviderPairTestService(t *testing.T, repository RateProviderPairConfigRepository) *AdminRateProviderPairService {
	t.Helper()
	service, err := NewAdminRateProviderPairService(repository)
	if err != nil {
		t.Fatalf("construct rate provider pair service: %v", err)
	}
	return service
}

// 三个合法的规范 UUID（小写 hex），仅用于构造不透明游标令牌。
const (
	rateProviderPairTestID1 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"
	rateProviderPairTestID2 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a6c"
	rateProviderPairTestID3 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a7d"
)

func rateProviderPairTestRow(t *testing.T, id string) rateProviderPairRow {
	t.Helper()
	if !validCanonicalUUID(id) {
		t.Fatalf("test id is not a canonical UUID: %q", id)
	}
	return rateProviderPairRow{entry: adminRateProviderPairReadSample(), cursor: encodeRateProviderPairCursor(id)}
}

// rateProviderPairEmptyRows 是 postgresRows 的空替身：Next() 恒 false，用于观测
// 仓储实际传给 Query 的 SQL 与参数，无需构造真实结果集。
type rateProviderPairEmptyRows struct{}

func (rateProviderPairEmptyRows) Next() bool { return false }

func (rateProviderPairEmptyRows) Scan(_ ...any) error { return nil }

func (rateProviderPairEmptyRows) Err() error { return nil }

func (rateProviderPairEmptyRows) Close() {}

// 平台范围列表：服务层从鉴权快照派生 PlatformAllowed 范围、把解码后的游标与 limit+1
// 透传给仓储，并以内部 id 的不透明令牌生成下一页游标；范围与游标绝不来自查询参数
// 以外的任何东西。
func TestAdminRateProviderPairServiceListDerivesScopeAndPaginates(t *testing.T) {
	rows := []rateProviderPairRow{
		rateProviderPairTestRow(t, rateProviderPairTestID1),
		rateProviderPairTestRow(t, rateProviderPairTestID2),
		rateProviderPairTestRow(t, rateProviderPairTestID3),
	}
	repository := &rateProviderPairRepositoryFake{rows: rows}
	service := newAdminRateProviderPairTestService(t, repository)

	afterToken := encodeRateProviderPairCursor(rateProviderPairTestID1)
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
	if !repository.gotCursor.present || repository.gotCursor.id != rateProviderPairTestID1 {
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
func TestAdminRateProviderPairServiceListLastPageHasNoCursor(t *testing.T) {
	rows := []rateProviderPairRow{
		rateProviderPairTestRow(t, rateProviderPairTestID1),
		rateProviderPairTestRow(t, rateProviderPairTestID2),
	}
	repository := &rateProviderPairRepositoryFake{rows: rows}
	service := newAdminRateProviderPairTestService(t, repository)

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
// 绝不因持有 merchant 范围权限而泄露全局配置，且绝不触达仓储。
func TestAdminRateProviderPairServiceListRejectsMerchantScopeFailClosed(t *testing.T) {
	repository := &rateProviderPairRepositoryFake{rows: []rateProviderPairRow{rateProviderPairTestRow(t, rateProviderPairTestID1)}}
	service := newAdminRateProviderPairTestService(t, repository)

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
func TestAdminRateProviderPairServiceListRejectsMissingAuthorization(t *testing.T) {
	repository := &rateProviderPairRepositoryFake{rows: []rateProviderPairRow{rateProviderPairTestRow(t, rateProviderPairTestID1)}}
	service := newAdminRateProviderPairTestService(t, repository)

	if _, err := service.List(context.Background(), nil, ListOptions{}); err != ErrForbidden {
		t.Fatalf("list err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched without authorization: calls=%d", repository.listCalls)
	}
}

// 形态非法的游标在进入仓储前即被拒（400），且不触达仓储。
func TestAdminRateProviderPairServiceListRejectsMalformedCursor(t *testing.T) {
	repository := &rateProviderPairRepositoryFake{rows: []rateProviderPairRow{rateProviderPairTestRow(t, rateProviderPairTestID1)}}
	service := newAdminRateProviderPairTestService(t, repository)

	// base64 合法但解码后不是规范 UUID → ErrInvalidRequest。
	badCursor := encodeRateProviderPairCursor("not-a-uuid")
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
func TestRateProviderPairCursorRoundTrip(t *testing.T) {
	token := encodeRateProviderPairCursor(rateProviderPairTestID1)
	if len(token) > 128 {
		t.Fatalf("cursor token exceeds 128-char transport cap: len=%d", len(token))
	}
	cursor, err := decodeRateProviderPairCursor(token)
	if err != nil {
		t.Fatalf("decode round-trip: %v", err)
	}
	if !cursor.present || cursor.id != rateProviderPairTestID1 {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
	// 空令牌 → present=false，无错误。
	optional, err := decodeRateProviderPairCursorOptional("")
	if err != nil || optional.present {
		t.Fatalf("empty token should decode to absent cursor: %#v err=%v", optional, err)
	}
}

func TestValidRateProviderPairCursor(t *testing.T) {
	if !validRateProviderPairCursor(encodeRateProviderPairCursor(rateProviderPairTestID1)) {
		t.Fatalf("valid opaque cursor rejected")
	}
	// 依次为：空、非 base64、解码后非规范 UUID、解码后超长非 UUID、超 128 上限。
	invalid := []string{
		"",
		"!!!not-base64!!!",
		encodeRateProviderPairCursor("not-a-uuid"),
		encodeRateProviderPairCursor(strings.Repeat("A", 200)),
		strings.Repeat("A", 200),
	}
	for _, value := range invalid {
		if validRateProviderPairCursor(value) {
			t.Fatalf("invalid cursor accepted: %q", value)
		}
	}
}

func TestValidRateProviderPairSourceName(t *testing.T) {
	valid := []string{"AB", "COINBASE_SPOT", "KRAKEN.TICKER", "OKX:V2", "PROV-1", strings.Repeat("Z", 80)}
	for _, value := range valid {
		if !validRateProviderPairSourceName(value) {
			t.Fatalf("valid source name rejected: %q", value)
		}
	}
	// 依次为：空、过短、超长、小写、首字符非字母数字、含空格、含非法符号 x2。
	invalid := []string{
		"",
		"A",
		strings.Repeat("Z", 81),
		"coinbase_spot",
		"_ABC",
		"AB C",
		"AB$",
		"AB/C",
	}
	for _, value := range invalid {
		if validRateProviderPairSourceName(value) {
			t.Fatalf("invalid source name accepted: %q", value)
		}
	}
}

// validRateProviderPairConfig 只断言 DDL 约束背书或形态可确定的不变量；合法数据不得
// 误判。
func TestValidRateProviderPairConfig(t *testing.T) {
	if !validRateProviderPairConfig(adminRateProviderPairReadSample()) {
		t.Fatalf("legitimate config rejected")
	}

	// 边界合法：poll_interval == max_observation_age == 86400、future_skew 上界、
	// failure_threshold 上界、base_backoff 下界、max_backoff 上界、fixed_rate 非空、
	// DISABLED + 合法原因码。
	boundary := adminRateProviderPairReadSample()
	boundary.PollIntervalSeconds = 86400
	boundary.MaxObservationAgeSeconds = 86400
	boundary.MaxFutureSkewSeconds = 300
	boundary.MaxValiditySeconds = 86400
	boundary.FailureThreshold = 20
	boundary.BaseBackoffSeconds = 1
	boundary.MaxBackoffSeconds = 86400
	boundary.FixedRate = "1.000000000000000000"
	boundary.Status = "DISABLED"
	boundary.StatusReasonCode = "OPERATOR_DISABLED"
	if !validRateProviderPairConfig(boundary) {
		t.Fatalf("legitimate boundary config rejected")
	}

	// 未知 status → false。
	badStatus := adminRateProviderPairReadSample()
	badStatus.Status = "QUARANTINED"
	badStatus.StatusReasonCode = "X"
	if validRateProviderPairConfig(badStatus) {
		t.Fatalf("unknown status accepted")
	}

	// 非法 source_name（小写）→ false。
	badSource := adminRateProviderPairReadSample()
	badSource.SourceName = "coinbase_spot"
	if validRateProviderPairConfig(badSource) {
		t.Fatalf("lowercase source_name accepted")
	}

	// ACTIVE 却带原因码 → 违反交叉不变量，应判 false。
	activeWithReason := adminRateProviderPairReadSample()
	activeWithReason.StatusReasonCode = "SHOULD_NOT_BE_SET"
	if validRateProviderPairConfig(activeWithReason) {
		t.Fatalf("ACTIVE with reason code accepted")
	}

	// DISABLED 却无原因码 → 违反交叉不变量，应判 false。
	disabledNoReason := adminRateProviderPairReadSample()
	disabledNoReason.Status = "DISABLED"
	disabledNoReason.StatusReasonCode = ""
	if validRateProviderPairConfig(disabledNoReason) {
		t.Fatalf("DISABLED without reason code accepted")
	}

	// poll_interval_seconds < 5 → 违反 DDL CHECK，应判 false。
	badPoll := adminRateProviderPairReadSample()
	badPoll.PollIntervalSeconds = 4
	if validRateProviderPairConfig(badPoll) {
		t.Fatalf("poll_interval_seconds < 5 accepted")
	}

	// poll_interval_seconds > max_observation_age_seconds → 违反 DDL CHECK，应判 false。
	badPollVsAge := adminRateProviderPairReadSample()
	badPollVsAge.PollIntervalSeconds = 200
	badPollVsAge.MaxObservationAgeSeconds = 120
	if validRateProviderPairConfig(badPollVsAge) {
		t.Fatalf("poll_interval > max_observation_age accepted")
	}

	// max_future_skew_seconds > 300 → false。
	badSkew := adminRateProviderPairReadSample()
	badSkew.MaxFutureSkewSeconds = 301
	if validRateProviderPairConfig(badSkew) {
		t.Fatalf("max_future_skew_seconds > 300 accepted")
	}

	// failure_threshold > 20 → false。
	badThreshold := adminRateProviderPairReadSample()
	badThreshold.FailureThreshold = 21
	if validRateProviderPairConfig(badThreshold) {
		t.Fatalf("failure_threshold > 20 accepted")
	}

	// base_backoff_seconds < 1 → false。
	badBase := adminRateProviderPairReadSample()
	badBase.BaseBackoffSeconds = 0
	if validRateProviderPairConfig(badBase) {
		t.Fatalf("base_backoff_seconds < 1 accepted")
	}

	// max_backoff_seconds < base_backoff_seconds → 违反 DDL CHECK，应判 false。
	badBackoff := adminRateProviderPairReadSample()
	badBackoff.BaseBackoffSeconds = 300
	badBackoff.MaxBackoffSeconds = 299
	if validRateProviderPairConfig(badBackoff) {
		t.Fatalf("max_backoff < base_backoff accepted")
	}

	// 任一 *_version < 1 → 违反 DDL CHECK，应判 false。
	badProviderVersion := adminRateProviderPairReadSample()
	badProviderVersion.ProviderConfigVersion = 0
	if validRateProviderPairConfig(badProviderVersion) {
		t.Fatalf("provider_config_version < 1 accepted")
	}
	badConfigVersion := adminRateProviderPairReadSample()
	badConfigVersion.ConfigVersion = 0
	if validRateProviderPairConfig(badConfigVersion) {
		t.Fatalf("config_version < 1 accepted")
	}

	// fixed_rate 非十进制文本（科学计数法）→ false。
	badFixed := adminRateProviderPairReadSample()
	badFixed.FixedRate = "1.2e3"
	if validRateProviderPairConfig(badFixed) {
		t.Fatalf("scientific-notation fixed_rate accepted")
	}

	// payment_network 非大写 → 违反关联 chain_assets 的 DDL CHECK，应判 false。
	badNetwork := adminRateProviderPairReadSample()
	badNetwork.PaymentNetwork = "ethereum"
	if validRateProviderPairConfig(badNetwork) {
		t.Fatalf("lowercase payment_network accepted")
	}

	// pricing_currency_code 非法（小写）→ false。
	badCurrency := adminRateProviderPairReadSample()
	badCurrency.PricingCurrencyCode = "usd"
	if validRateProviderPairConfig(badCurrency) {
		t.Fatalf("lowercase pricing_currency_code accepted")
	}

	// provider_code 非法（小写）→ false。
	badProvider := adminRateProviderPairReadSample()
	badProvider.ProviderCode = "coinbase"
	if validRateProviderPairConfig(badProvider) {
		t.Fatalf("lowercase provider_code accepted")
	}

	// updated_at 早于 created_at → 违反 validRecordTimes，应判 false。
	badTimes := adminRateProviderPairReadSample()
	badTimes.UpdatedAt = badTimes.CreatedAt.Add(-time.Hour)
	if validRateProviderPairConfig(badTimes) {
		t.Fatalf("updated_at before created_at accepted")
	}

	// status_changed_at 早于 created_at → 应判 false。
	badChanged := adminRateProviderPairReadSample()
	badChanged.StatusChangedAt = badChanged.CreatedAt.Add(-time.Hour)
	if validRateProviderPairConfig(badChanged) {
		t.Fatalf("status_changed_at before created_at accepted")
	}
}

// 仓储把首页请求编码为 (noCursor=true, 哨兵 id, fetchLimit) 三参数，SQL 投影只含公共
// 白名单列、绝不含被排除的内部 UUID，且 keyset 排序/上限为 ORDER BY config.id LIMIT $3。
func TestPostgresListRateProviderPairConfigsBindsArgsAndProjection(t *testing.T) {
	// 投影白名单：只含公共列，绝不含内部 UUID 或自由 jsonb。
	for _, want := range []string{
		"provider.provider_code",
		"currency.code",
		"asset.network",
		"asset.chain_id",
		"asset.asset_code",
		"config.source_name",
		"config.status",
		"config.id::text",
	} {
		if !strings.Contains(rateProviderPairReadColumns, want) {
			t.Fatalf("projection missing public column %q", want)
		}
	}
	for _, leak := range []string{
		"provider_id",
		"provider_endpoint_id",
		"rate_pair_id",
		"public_metadata",
	} {
		if strings.Contains(rateProviderPairReadColumns, leak) {
			t.Fatalf("projection leaked internal column %q", leak)
		}
	}
	if !strings.Contains(listRateProviderPairConfigsSQL, "ORDER BY config.id") ||
		!strings.Contains(listRateProviderPairConfigsSQL, "LIMIT $3") {
		t.Fatalf("SQL missing keyset ORDER BY / LIMIT: %s", listRateProviderPairConfigsSQL)
	}

	scope, err := permissionScope(adminCurrencyReadTestAuthorization(t), permissionSettingRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}

	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = args
			return rateProviderPairEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRateProviderPairRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	rows, err := repository.ListRateProviderPairConfigs(
		context.Background(),
		scope,
		rateProviderPairCursor{},
		10,
	)
	if err != nil {
		t.Fatalf("ListRateProviderPairConfigs: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listRateProviderPairConfigsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	// 首页：$1 = noCursor(true) 短路 keyset 比较；$2 = 哨兵 id；$3 = fetchLimit。
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != rateProviderPairCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}
