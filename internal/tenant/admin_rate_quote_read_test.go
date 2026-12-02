package tenant

import (
	"context"
	"strings"
	"testing"
	"time"
)

// rateQuoteRepositoryFake 是 RateQuoteRepository 的可观测替身：记录服务层派生并传入
// 的授权范围与已解码的游标，供断言"范围/游标只来自鉴权快照与不透明令牌，与任意查询
// 无关"。
type rateQuoteRepositoryFake struct {
	rows      []rateQuoteRow
	err       error
	listCalls int
	gotScope  AuthorizationScope
	gotCursor rateQuoteCursor
	gotLimit  int
	gotFilter RateQuoteListFilter
}

func (f *rateQuoteRepositoryFake) ListRateQuotes(
	_ context.Context,
	scope AuthorizationScope,
	cursor rateQuoteCursor,
	fetchLimit int,
	filter RateQuoteListFilter,
) ([]rateQuoteRow, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	f.gotFilter = filter
	return f.rows, f.err
}

func newAdminRateQuoteTestService(t *testing.T, repository RateQuoteRepository) *AdminRateQuoteService {
	t.Helper()
	service, err := NewAdminRateQuoteService(repository)
	if err != nil {
		t.Fatalf("construct rate quote service: %v", err)
	}
	return service
}

// 三个合法的规范 UUID（小写 hex），仅用于构造不透明游标令牌。
const (
	rateQuoteTestID1 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"
	rateQuoteTestID2 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a6c"
	rateQuoteTestID3 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a7d"
)

// adminRateQuoteReadSample 返回一个通过 validRateQuote 的样例全局报价快照。
func adminRateQuoteReadSample() RateQuote {
	created := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	observed := time.Date(2026, 1, 2, 2, 59, 0, 0, time.UTC)
	validUntil := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	expires := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	return RateQuote{
		QuoteNo:                 "QT-2026-0001",
		PricingCurrencyCode:     "USD",
		PaymentNetwork:          "ETHEREUM",
		PaymentChainID:          "1",
		PaymentAssetCode:        "USDT",
		PairConfigVersion:       1,
		Rate:                    "0.999500000000000000",
		SourceName:              "Coinbase",
		MinRateSnapshot:         "0.990000000000000000",
		MaxRateSnapshot:         "1.010000000000000000",
		SourceObservedAt:        observed,
		SourceValidUntil:        validUntil,
		PlatformMarkupBps:       50,
		MerchantMarkupBps:       100,
		StoreMarkupBps:          0,
		RoundingMode:            "HALF_UP",
		QuotedPricingAmount:     "100.00",
		CalculatedPaymentAmount: "100.050000000000000000",
		ExpiresAt:               expires,
		ConsumedAt:              nil,
		CreatedAt:               created,
	}
}

func rateQuoteTestRow(t *testing.T, id string) rateQuoteRow {
	t.Helper()
	if !validCanonicalUUID(id) {
		t.Fatalf("test id is not a canonical UUID: %q", id)
	}
	return rateQuoteRow{entry: adminRateQuoteReadSample(), cursor: encodeRateQuoteCursor(id)}
}

// 平台范围列表：服务层从鉴权快照派生 PlatformAllowed 范围、把解码后的游标与 limit+1
// 透传给仓储，并以内部 id 的不透明令牌生成下一页游标；范围与游标绝不来自查询参数
// 以外的任何东西。
func TestAdminRateQuoteServiceListDerivesScopeAndPaginates(t *testing.T) {
	rows := []rateQuoteRow{
		rateQuoteTestRow(t, rateQuoteTestID1),
		rateQuoteTestRow(t, rateQuoteTestID2),
		rateQuoteTestRow(t, rateQuoteTestID3),
	}
	repository := &rateQuoteRepositoryFake{rows: rows}
	service := newAdminRateQuoteTestService(t, repository)

	afterToken := encodeRateQuoteCursor(rateQuoteTestID1)
	page, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{Limit: 2, After: afterToken},
		RateQuoteListFilter{},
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
	if !repository.gotCursor.present || repository.gotCursor.id != rateQuoteTestID1 {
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

// 无溢出页（返回条数 <= limit）时不产出 next_cursor；首页请求（无 After）游标缺席。
func TestAdminRateQuoteServiceListLastPageHasNoCursor(t *testing.T) {
	rows := []rateQuoteRow{
		rateQuoteTestRow(t, rateQuoteTestID1),
		rateQuoteTestRow(t, rateQuoteTestID2),
	}
	repository := &rateQuoteRepositoryFake{rows: rows}
	service := newAdminRateQuoteTestService(t, repository)

	page, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{Limit: 2},
		RateQuoteListFilter{},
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
	if repository.gotCursor.present {
		t.Fatalf("first-page cursor should be absent: %#v", repository.gotCursor)
	}
}

// merchant 范围的 setting.read 须被服务层平台范围断言 fail-closed（ErrForbidden），
// 绝不因持有 merchant 范围权限而泄露全局报价台账，且绝不触达仓储。
func TestAdminRateQuoteServiceListRejectsMerchantScopeFailClosed(t *testing.T) {
	repository := &rateQuoteRepositoryFake{rows: []rateQuoteRow{rateQuoteTestRow(t, rateQuoteTestID1)}}
	service := newAdminRateQuoteTestService(t, repository)

	_, err := service.List(
		context.Background(),
		currencyMerchantScopedAuthorization(t),
		ListOptions{},
		RateQuoteListFilter{},
	)
	if err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on merchant-scoped authorization: calls=%d", repository.listCalls)
	}
}

// nil 授权（无有效主体）须拒绝为 ErrForbidden，绝不放行未鉴权读取。
func TestAdminRateQuoteServiceListRejectsMissingAuthorization(t *testing.T) {
	repository := &rateQuoteRepositoryFake{rows: []rateQuoteRow{rateQuoteTestRow(t, rateQuoteTestID1)}}
	service := newAdminRateQuoteTestService(t, repository)

	if _, err := service.List(context.Background(), nil, ListOptions{}, RateQuoteListFilter{}); err != ErrForbidden {
		t.Fatalf("list err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched without authorization: calls=%d", repository.listCalls)
	}
}

// 形态非法的游标在进入仓储前即被拒（400），且不触达仓储。
func TestAdminRateQuoteServiceListRejectsMalformedCursor(t *testing.T) {
	repository := &rateQuoteRepositoryFake{rows: []rateQuoteRow{rateQuoteTestRow(t, rateQuoteTestID1)}}
	service := newAdminRateQuoteTestService(t, repository)

	badCursor := encodeRateQuoteCursor("not-a-uuid")
	_, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{After: badCursor},
		RateQuoteListFilter{},
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on malformed cursor: calls=%d", repository.listCalls)
	}
}

// 合法过滤器须原样透传给仓储（只收窄结果、不改范围/游标语义）。
func TestAdminRateQuoteServiceListForwardsFilter(t *testing.T) {
	repository := &rateQuoteRepositoryFake{rows: []rateQuoteRow{rateQuoteTestRow(t, rateQuoteTestID1)}}
	service := newAdminRateQuoteTestService(t, repository)

	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	consumed := true
	filter := RateQuoteListFilter{
		PricingCurrencyCode: "USD",
		PaymentNetwork:      "ETHEREUM",
		PaymentAssetCode:    "USDT",
		SourceName:          "Coinbase",
		CreatedFrom:         &from,
		CreatedTo:           &to,
		Consumed:            &consumed,
	}
	if _, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{},
		filter,
	); err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.listCalls != 1 {
		t.Fatalf("list calls=%d want 1", repository.listCalls)
	}
	if repository.gotFilter != filter {
		t.Fatalf("filter not forwarded verbatim: got=%#v want=%#v", repository.gotFilter, filter)
	}
}

// 非法过滤器（越界文本 / 逆序时间窗）须在进入仓储前即被拒为 400，且不触达仓储。
func TestAdminRateQuoteServiceListRejectsInvalidFilterFailClosed(t *testing.T) {
	from := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // 逆序
	cases := map[string]RateQuoteListFilter{
		"lowercase pricing_currency_code": {PricingCurrencyCode: "usd"},
		"oversize source_name":            {SourceName: strings.Repeat("x", 81)},
		"reversed created window":         {CreatedFrom: &from, CreatedTo: &to},
	}
	for name, filter := range cases {
		t.Run(name, func(t *testing.T) {
			repository := &rateQuoteRepositoryFake{rows: []rateQuoteRow{rateQuoteTestRow(t, rateQuoteTestID1)}}
			service := newAdminRateQuoteTestService(t, repository)

			_, err := service.List(
				context.Background(),
				adminCurrencyReadTestAuthorization(t),
				ListOptions{},
				filter,
			)
			if err != ErrInvalidRequest {
				t.Fatalf("err=%v want ErrInvalidRequest", err)
			}
			if repository.listCalls != 0 {
				t.Fatalf("repository touched on invalid filter: calls=%d", repository.listCalls)
			}
		})
	}
}

// 不透明游标令牌须可无损往返（encode → decode 还原内部 id）。
func TestRateQuoteCursorRoundTrip(t *testing.T) {
	token := encodeRateQuoteCursor(rateQuoteTestID1)
	if len(token) > 128 {
		t.Fatalf("cursor token exceeds 128-char transport cap: len=%d", len(token))
	}
	cursor, err := decodeRateQuoteCursor(token)
	if err != nil {
		t.Fatalf("decode round-trip: %v", err)
	}
	if !cursor.present || cursor.id != rateQuoteTestID1 {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
	optional, err := decodeRateQuoteCursorOptional("")
	if err != nil || optional.present {
		t.Fatalf("empty token should decode to absent cursor: %#v err=%v", optional, err)
	}
}

func TestValidRateQuoteCursor(t *testing.T) {
	if !validRateQuoteCursor(encodeRateQuoteCursor(rateQuoteTestID1)) {
		t.Fatalf("valid opaque cursor rejected")
	}
	invalid := []string{
		"",                                  // 空
		"!!!not-base64!!!",                  // 非 base64
		encodeRateQuoteCursor("not-a-uuid"), // 解码非 UUID
		encodeRateQuoteCursor(strings.Repeat("A", 200)), // 超长且非 UUID
		strings.Repeat("A", 200),                        // 超 128 上限
	}
	for _, value := range invalid {
		if validRateQuoteCursor(value) {
			t.Fatalf("invalid cursor accepted: %q", value)
		}
	}
}

// validRateQuote 只断言 DDL 约束背书或形态可确定的不变量；合法数据（含未消费
// consumed_at == nil、已消费 consumed_at 非零）不得误判。
func TestValidRateQuote(t *testing.T) {
	if !validRateQuote(adminRateQuoteReadSample()) {
		t.Fatalf("legitimate unconsumed quote rejected")
	}

	// 合法：已消费（consumed_at 非零）。
	consumed := adminRateQuoteReadSample()
	consumedAt := consumed.CreatedAt.Add(time.Minute)
	consumed.ConsumedAt = &consumedAt
	if !validRateQuote(consumed) {
		t.Fatalf("legitimate consumed quote rejected")
	}

	// 边界合法：三档 markup 上界、rounding_mode 其它枚举值。
	boundary := adminRateQuoteReadSample()
	boundary.PlatformMarkupBps = 10000
	boundary.MerchantMarkupBps = 10000
	boundary.StoreMarkupBps = 10000
	boundary.RoundingMode = "CEILING"
	if !validRateQuote(boundary) {
		t.Fatalf("legitimate boundary quote rejected")
	}

	// 空 quote_no → false。
	badQuoteNo := adminRateQuoteReadSample()
	badQuoteNo.QuoteNo = ""
	if validRateQuote(badQuoteNo) {
		t.Fatalf("empty quote_no accepted")
	}

	// 未知 rounding_mode → false。
	badRounding := adminRateQuoteReadSample()
	badRounding.RoundingMode = "FLOOR"
	if validRateQuote(badRounding) {
		t.Fatalf("unknown rounding_mode accepted")
	}

	// 小写 pricing_currency_code → false。
	badCurrency := adminRateQuoteReadSample()
	badCurrency.PricingCurrencyCode = "usd"
	if validRateQuote(badCurrency) {
		t.Fatalf("lowercase pricing_currency_code accepted")
	}

	// 小写 payment_network → 违反关联 chain_assets DDL CHECK，应判 false。
	badNetwork := adminRateQuoteReadSample()
	badNetwork.PaymentNetwork = "ethereum"
	if validRateQuote(badNetwork) {
		t.Fatalf("lowercase payment_network accepted")
	}

	// 小写 payment_asset_code → false。
	badAsset := adminRateQuoteReadSample()
	badAsset.PaymentAssetCode = "usdt"
	if validRateQuote(badAsset) {
		t.Fatalf("lowercase payment_asset_code accepted")
	}

	// rate 非十进制文本（科学计数）→ false。
	badRate := adminRateQuoteReadSample()
	badRate.Rate = "1.2e3"
	if validRateQuote(badRate) {
		t.Fatalf("scientific-notation rate accepted")
	}

	// markup 越界（>10000）→ false。
	badMarkup := adminRateQuoteReadSample()
	badMarkup.PlatformMarkupBps = 10001
	if validRateQuote(badMarkup) {
		t.Fatalf("platform_markup_bps > 10000 accepted")
	}

	// markup 负数 → false。
	negMarkup := adminRateQuoteReadSample()
	negMarkup.StoreMarkupBps = -1
	if validRateQuote(negMarkup) {
		t.Fatalf("negative store_markup_bps accepted")
	}

	// source_valid_until 早于 source_observed_at → false。
	badSourceWindow := adminRateQuoteReadSample()
	badSourceWindow.SourceValidUntil = badSourceWindow.SourceObservedAt.Add(-time.Second)
	if validRateQuote(badSourceWindow) {
		t.Fatalf("source_valid_until before source_observed_at accepted")
	}

	// expires_at 早于 created_at → false。
	badExpiry := adminRateQuoteReadSample()
	badExpiry.ExpiresAt = badExpiry.CreatedAt.Add(-time.Second)
	if validRateQuote(badExpiry) {
		t.Fatalf("expires_at before created_at accepted")
	}

	// created_at 零值 → false。
	zeroCreated := adminRateQuoteReadSample()
	zeroCreated.CreatedAt = time.Time{}
	if validRateQuote(zeroCreated) {
		t.Fatalf("zero created_at accepted")
	}

	// consumed_at 非 nil 但为零值 → false（存在即须有效）。
	zeroConsumed := adminRateQuoteReadSample()
	zero := time.Time{}
	zeroConsumed.ConsumedAt = &zero
	if validRateQuote(zeroConsumed) {
		t.Fatalf("present-but-zero consumed_at accepted")
	}
}
