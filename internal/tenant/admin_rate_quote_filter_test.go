package tenant

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestRateQuoteListFilterZeroAndValidation 覆盖 RateQuoteListFilter 的零值语义与防御性
// 后置校验：零值不过滤；合法各维度通过；越界文本 / 非规范币种码 / 逆序时间区间一律判非法。
func TestRateQuoteListFilterZeroAndValidation(t *testing.T) {
	t.Parallel()

	if !(RateQuoteListFilter{}).IsZero() {
		t.Fatalf("zero-value filter must report IsZero")
	}
	if (RateQuoteListFilter{PricingCurrencyCode: "USD"}).IsZero() {
		t.Fatalf("non-zero filter must not report IsZero")
	}
	if !validRateQuoteListFilter(RateQuoteListFilter{}) {
		t.Fatalf("zero-value filter must be valid")
	}

	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	consumed := true
	valid := RateQuoteListFilter{
		PricingCurrencyCode: "USD",
		PaymentNetwork:      "ETHEREUM",
		PaymentAssetCode:    "USDT",
		SourceName:          "Coinbase",
		CreatedFrom:         &from,
		CreatedTo:           &to,
		Consumed:            &consumed,
	}
	if !validRateQuoteListFilter(valid) {
		t.Fatalf("fully-populated valid filter rejected")
	}
	if valid.IsZero() {
		t.Fatalf("populated filter reported IsZero")
	}

	reversed := to
	before := from
	cases := map[string]RateQuoteListFilter{
		"pricing code lowercase": {PricingCurrencyCode: "usd"},
		"pricing code too long":  {PricingCurrencyCode: strings.Repeat("A", 21)},
		"network too long":       {PaymentNetwork: strings.Repeat("N", 21)},
		"network blank":          {PaymentNetwork: " "},
		"asset too long":         {PaymentAssetCode: strings.Repeat("A", 21)},
		"source too long":        {SourceName: strings.Repeat("s", 81)},
		"source blank":           {SourceName: " "},
		"reversed interval":      {CreatedFrom: &reversed, CreatedTo: &before},
		"equal interval ends":    {CreatedFrom: &from, CreatedTo: &from},
	}
	for name, filter := range cases {
		filter := filter
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if validRateQuoteListFilter(filter) {
				t.Fatalf("invalid filter accepted: %#v", filter)
			}
		})
	}
}

// rateQuoteFilterEmptyRows 是一个立即耗尽的 postgresRows 假实现，用于在不构造真实连接池
// 的前提下驱动 ListRateQuotes 走完查询路径，从而观测下推给 Query 的参数。
type rateQuoteFilterEmptyRows struct{}

func (rateQuoteFilterEmptyRows) Next() bool        { return false }
func (rateQuoteFilterEmptyRows) Scan(...any) error { return nil }
func (rateQuoteFilterEmptyRows) Err() error        { return nil }
func (rateQuoteFilterEmptyRows) Close()            {}

// TestPostgresListRateQuotesBindsFilterArgs 验证仓储把过滤条件按约定的占位符位置
// （$4..$10）下推给 SQL，且 LIMIT 仍绑 $3、ORDER BY / keyset 不变——即过滤只作为附加
// 谓词，绝不改变分页语义。同时断言 SQL 文本含全部七个过滤谓词。
func TestPostgresListRateQuotesBindsFilterArgs(t *testing.T) {
	t.Parallel()

	normalized := strings.Join(strings.Fields(listRateQuotesSQL), " ")
	for _, fragment := range []string{
		"($4::text = '' OR currency.code = $4::text)",
		"($5::text = '' OR asset.network = $5::text)",
		"($6::text = '' OR asset.asset_code = $6::text)",
		"($7::text = '' OR quote.source_name = $7::text)",
		"($8::timestamptz IS NULL OR quote.created_at >= $8::timestamptz)",
		"($9::timestamptz IS NULL OR quote.created_at < $9::timestamptz)",
		"($10::boolean IS NULL OR (quote.consumed_at IS NOT NULL) = $10::boolean)",
		"ORDER BY quote.id DESC LIMIT $3",
	} {
		if !strings.Contains(normalized, fragment) {
			t.Fatalf("listRateQuotesSQL missing %q:\n%s", fragment, normalized)
		}
	}

	scope, err := permissionScope(adminCurrencyReadTestAuthorization(t), permissionSettingRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	consumed := false
	filter := RateQuoteListFilter{
		PricingCurrencyCode: "USD",
		PaymentNetwork:      "ETHEREUM",
		PaymentAssetCode:    "USDT",
		SourceName:          "Coinbase",
		CreatedFrom:         &from,
		CreatedTo:           &to,
		Consumed:            &consumed,
	}

	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = args
			return rateQuoteFilterEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRateQuoteRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	rows, err := repository.ListRateQuotes(context.Background(), scope, rateQuoteCursor{}, 10, filter)
	if err != nil {
		t.Fatalf("ListRateQuotes: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if len(gotArgs) != 10 {
		t.Fatalf("arg count=%d want 10: %#v", len(gotArgs), gotArgs)
	}
	// args[2] = fetchLimit（LIMIT $3），keyset 分页参数不变；args[3..9] = 过滤参数（$4..$10）。
	if gotArgs[2] != 10 {
		t.Fatalf("fetchLimit arg=%v want 10", gotArgs[2])
	}
	if gotArgs[3] != "USD" {
		t.Fatalf("pricing_currency_code arg=%v", gotArgs[3])
	}
	if gotArgs[4] != "ETHEREUM" {
		t.Fatalf("payment_network arg=%v", gotArgs[4])
	}
	if gotArgs[5] != "USDT" {
		t.Fatalf("payment_asset_code arg=%v", gotArgs[5])
	}
	if gotArgs[6] != "Coinbase" {
		t.Fatalf("source_name arg=%v", gotArgs[6])
	}
	gotFrom, ok := gotArgs[7].(*time.Time)
	if !ok || gotFrom == nil || !gotFrom.Equal(from) {
		t.Fatalf("created_from arg=%v", gotArgs[7])
	}
	gotTo, ok := gotArgs[8].(*time.Time)
	if !ok || gotTo == nil || !gotTo.Equal(to) {
		t.Fatalf("created_to arg=%v", gotArgs[8])
	}
	gotConsumed, ok := gotArgs[9].(*bool)
	if !ok || gotConsumed == nil || *gotConsumed != false {
		t.Fatalf("consumed arg=%v", gotArgs[9])
	}
}

// TestPostgresListRateQuotesBindsZeroFilterArgs 验证零值过滤器下推为"空/NULL"参数
// （命中每个谓词的恒真分支），与引入过滤前逐字等价。
func TestPostgresListRateQuotesBindsZeroFilterArgs(t *testing.T) {
	t.Parallel()

	scope, err := permissionScope(adminCurrencyReadTestAuthorization(t), permissionSettingRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = args
			return rateQuoteFilterEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRateQuoteRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	if _, err := repository.ListRateQuotes(context.Background(), scope, rateQuoteCursor{}, 10, RateQuoteListFilter{}); err != nil {
		t.Fatalf("ListRateQuotes: %v", err)
	}
	if len(gotArgs) != 10 {
		t.Fatalf("arg count=%d want 10", len(gotArgs))
	}
	for _, idx := range []int{3, 4, 5, 6} {
		if gotArgs[idx] != "" {
			t.Fatalf("text filter arg[%d]=%v want empty string", idx, gotArgs[idx])
		}
	}
	if gotFrom, ok := gotArgs[7].(*time.Time); !ok || gotFrom != nil {
		t.Fatalf("created_from arg=%v want nil *time.Time", gotArgs[7])
	}
	if gotTo, ok := gotArgs[8].(*time.Time); !ok || gotTo != nil {
		t.Fatalf("created_to arg=%v want nil *time.Time", gotArgs[8])
	}
	if gotConsumed, ok := gotArgs[9].(*bool); !ok || gotConsumed != nil {
		t.Fatalf("consumed arg=%v want nil *bool", gotArgs[9])
	}
}

// TestPostgresListRateQuotesRejectsInvalidFilter 验证仓储层对非法过滤器做纵深兜底：
// 即便绕过 HTTP 校验，非法过滤器也会被 validateRepositoryCommand 判为 ErrInvalidRequest，
// 绝不发起查询。
func TestPostgresListRateQuotesRejectsInvalidFilter(t *testing.T) {
	t.Parallel()

	scope, err := permissionScope(adminCurrencyReadTestAuthorization(t), permissionSettingRead)
	if err != nil {
		t.Fatalf("permission scope: %v", err)
	}
	stub := &postgresQueryerStub{
		query: func(context.Context, string, ...any) (postgresRows, error) {
			t.Fatalf("query must not run for invalid filter")
			return nil, nil
		},
	}
	repository, err := newPostgresRateQuoteRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}

	_, err = repository.ListRateQuotes(
		context.Background(),
		scope,
		rateQuoteCursor{},
		10,
		RateQuoteListFilter{PricingCurrencyCode: "usd"},
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
}
