package tenant

import (
	"context"
	"strings"
	"testing"
)

// ratePairRepositoryFake 是 RatePairRepository 的可观测替身：记录服务层派生并传入的
// 授权范围与已解码的游标，供断言"范围/游标只来自鉴权快照与不透明令牌，与任意查询
// 无关"。
type ratePairRepositoryFake struct {
	rows      []ratePairRow
	err       error
	listCalls int
	gotScope  AuthorizationScope
	gotCursor ratePairCursor
	gotLimit  int
}

func (f *ratePairRepositoryFake) ListRatePairs(
	_ context.Context,
	scope AuthorizationScope,
	cursor ratePairCursor,
	fetchLimit int,
) ([]ratePairRow, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminRatePairTestService(t *testing.T, repository RatePairRepository) *AdminRatePairService {
	t.Helper()
	service, err := NewAdminRatePairService(repository)
	if err != nil {
		t.Fatalf("construct rate pair service: %v", err)
	}
	return service
}

// 三个合法的规范 UUID（小写 hex），仅用于构造不透明游标令牌。
const (
	ratePairTestID1 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"
	ratePairTestID2 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a6c"
	ratePairTestID3 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a7d"
)

func ratePairTestRow(t *testing.T, id string) ratePairRow {
	t.Helper()
	if !validCanonicalUUID(id) {
		t.Fatalf("test id is not a canonical UUID: %q", id)
	}
	return ratePairRow{entry: adminRatePairReadSample(), cursor: encodeRatePairCursor(id)}
}

// 平台范围列表：服务层从鉴权快照派生 PlatformAllowed 范围、把解码后的游标与 limit+1
// 透传给仓储，并以内部 id 的不透明令牌生成下一页游标；范围与游标绝不来自查询参数
// 以外的任何东西。
func TestAdminRatePairServiceListDerivesScopeAndPaginates(t *testing.T) {
	rows := []ratePairRow{
		ratePairTestRow(t, ratePairTestID1),
		ratePairTestRow(t, ratePairTestID2),
		ratePairTestRow(t, ratePairTestID3),
	}
	repository := &ratePairRepositoryFake{rows: rows}
	service := newAdminRatePairTestService(t, repository)

	afterToken := encodeRatePairCursor(ratePairTestID1)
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
	if !repository.gotCursor.present || repository.gotCursor.id != ratePairTestID1 {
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
func TestAdminRatePairServiceListLastPageHasNoCursor(t *testing.T) {
	rows := []ratePairRow{
		ratePairTestRow(t, ratePairTestID1),
		ratePairTestRow(t, ratePairTestID2),
	}
	repository := &ratePairRepositoryFake{rows: rows}
	service := newAdminRatePairTestService(t, repository)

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
// 绝不因持有 merchant 范围权限而泄露全局汇率对配置，且绝不触达仓储。
func TestAdminRatePairServiceListRejectsMerchantScopeFailClosed(t *testing.T) {
	repository := &ratePairRepositoryFake{rows: []ratePairRow{ratePairTestRow(t, ratePairTestID1)}}
	service := newAdminRatePairTestService(t, repository)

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
func TestAdminRatePairServiceListRejectsMissingAuthorization(t *testing.T) {
	repository := &ratePairRepositoryFake{rows: []ratePairRow{ratePairTestRow(t, ratePairTestID1)}}
	service := newAdminRatePairTestService(t, repository)

	if _, err := service.List(context.Background(), nil, ListOptions{}); err != ErrForbidden {
		t.Fatalf("list err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched without authorization: calls=%d", repository.listCalls)
	}
}

// 形态非法的游标在进入仓储前即被拒（400），且不触达仓储。
func TestAdminRatePairServiceListRejectsMalformedCursor(t *testing.T) {
	repository := &ratePairRepositoryFake{rows: []ratePairRow{ratePairTestRow(t, ratePairTestID1)}}
	service := newAdminRatePairTestService(t, repository)

	// base64 合法但解码后不是规范 UUID → ErrInvalidRequest。
	badCursor := encodeRatePairCursor("not-a-uuid")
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
func TestRatePairCursorRoundTrip(t *testing.T) {
	token := encodeRatePairCursor(ratePairTestID1)
	if len(token) > 128 {
		t.Fatalf("cursor token exceeds 128-char transport cap: len=%d", len(token))
	}
	cursor, err := decodeRatePairCursor(token)
	if err != nil {
		t.Fatalf("decode round-trip: %v", err)
	}
	if !cursor.present || cursor.id != ratePairTestID1 {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
	// 空令牌 → present=false，无错误。
	optional, err := decodeRatePairCursorOptional("")
	if err != nil || optional.present {
		t.Fatalf("empty token should decode to absent cursor: %#v err=%v", optional, err)
	}
}

func TestValidRatePairCursor(t *testing.T) {
	if !validRatePairCursor(encodeRatePairCursor(ratePairTestID1)) {
		t.Fatalf("valid opaque cursor rejected")
	}
	invalid := []string{
		"",                                 // 空
		"!!!not-base64!!!",                 // 非 base64
		encodeRatePairCursor("not-a-uuid"), // 解码非 UUID
		encodeRatePairCursor(strings.Repeat("A", 200)), // 超长且非 UUID
		strings.Repeat("A", 200),                       // 超 128 上限
	}
	for _, value := range invalid {
		if validRatePairCursor(value) {
			t.Fatalf("invalid cursor accepted: %q", value)
		}
	}
}

// validRatePair 只断言 DDL 约束背书或形态可确定的不变量；合法数据不得误判。
func TestValidRatePair(t *testing.T) {
	if !validRatePair(adminRatePairReadSample()) {
		t.Fatalf("legitimate rate pair rejected")
	}

	// 边界合法：max_quote_age_seconds 上界、min_source_count 上界、commit_margin==age。
	boundary := adminRatePairReadSample()
	boundary.MaxQuoteAgeSeconds = 86400
	boundary.MinSourceCount = 16
	boundary.QuoteCommitMarginSeconds = 86400
	boundary.MaxSourceDeviationBps = 10000
	boundary.MaxTotalMarkupBps = 10000
	if !validRatePair(boundary) {
		t.Fatalf("legitimate boundary rate pair rejected")
	}

	// 未知 status → false。
	badStatus := adminRatePairReadSample()
	badStatus.Status = "ARCHIVED"
	if validRatePair(badStatus) {
		t.Fatalf("unknown status accepted")
	}

	// 未知 direction → false（DDL CHECK 恒为唯一值）。
	badDirection := adminRatePairReadSample()
	badDirection.Direction = "PAYMENT_UNITS_PER_PRICING_UNIT"
	if validRatePair(badDirection) {
		t.Fatalf("unknown direction accepted")
	}

	// min_rate 非十进制文本 → false。
	badRate := adminRatePairReadSample()
	badRate.MinRate = "1.2e3"
	if validRatePair(badRate) {
		t.Fatalf("scientific-notation rate accepted")
	}

	// max_quote_age_seconds 越界（>86400）→ 违反 DDL CHECK，应判 false。
	badAge := adminRatePairReadSample()
	badAge.MaxQuoteAgeSeconds = 86401
	if validRatePair(badAge) {
		t.Fatalf("max_quote_age_seconds > 86400 accepted")
	}

	// max_quote_age_seconds < 1 → false。
	zeroAge := adminRatePairReadSample()
	zeroAge.MaxQuoteAgeSeconds = 0
	if validRatePair(zeroAge) {
		t.Fatalf("max_quote_age_seconds < 1 accepted")
	}

	// quote_commit_margin_seconds > max_quote_age_seconds → 违反 DDL CHECK，应判 false。
	badMargin := adminRatePairReadSample()
	badMargin.MaxQuoteAgeSeconds = 60
	badMargin.QuoteCommitMarginSeconds = 61
	if validRatePair(badMargin) {
		t.Fatalf("commit margin > quote age accepted")
	}

	// min_source_count 越界（>16）→ false。
	badSource := adminRatePairReadSample()
	badSource.MinSourceCount = 17
	if validRatePair(badSource) {
		t.Fatalf("min_source_count > 16 accepted")
	}

	// max_total_markup_bps 越界（>10000）→ false。
	badMarkup := adminRatePairReadSample()
	badMarkup.MaxTotalMarkupBps = 10001
	if validRatePair(badMarkup) {
		t.Fatalf("max_total_markup_bps > 10000 accepted")
	}

	// config_version < 1 → 违反 DDL CHECK，应判 false。
	badVersion := adminRatePairReadSample()
	badVersion.ConfigVersion = 0
	if validRatePair(badVersion) {
		t.Fatalf("config_version < 1 accepted")
	}

	// payment_network 非大写 → 违反关联 chain_assets 的 DDL CHECK，应判 false。
	badNetwork := adminRatePairReadSample()
	badNetwork.PaymentNetwork = "ethereum"
	if validRatePair(badNetwork) {
		t.Fatalf("lowercase payment_network accepted")
	}

	// pricing_currency_code 非法（小写）→ false。
	badCurrency := adminRatePairReadSample()
	badCurrency.PricingCurrencyCode = "usd"
	if validRatePair(badCurrency) {
		t.Fatalf("lowercase pricing_currency_code accepted")
	}

	// updated_at 早于 created_at → 违反 validRecordTimes，应判 false。
	badTimes := adminRatePairReadSample()
	badTimes.UpdatedAt = badTimes.CreatedAt.Add(-1)
	if validRatePair(badTimes) {
		t.Fatalf("updated_at before created_at accepted")
	}
}
