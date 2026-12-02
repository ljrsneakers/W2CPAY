package tenant

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// currencyRepositoryFake 是 CurrencyRepository 的可观测替身：记录服务层派生并
// 传入的授权范围与游标参数，供断言"范围只来自鉴权快照、与查询无关"。
type currencyRepositoryFake struct {
	items     []PricingCurrency
	err       error
	listCalls int
	gotScope  AuthorizationScope
	gotAfter  string
	gotLimit  int
}

func (f *currencyRepositoryFake) ListCurrencies(
	_ context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
) ([]PricingCurrency, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotAfter = after
	f.gotLimit = fetchLimit
	return f.items, f.err
}

func newAdminCurrencyTestService(t *testing.T, repository CurrencyRepository) *AdminCurrencyService {
	t.Helper()
	service, err := NewAdminCurrencyService(repository)
	if err != nil {
		t.Fatalf("construct currency service: %v", err)
	}
	return service
}

// currencyMerchantScopedAuthorization 构造一个 merchant 范围的 setting.read 授权。
// 这在生产中不会出现（RBAC 种子把 setting.% 排除出 MERCHANT_ADMIN），刻意合成
// 以验证服务层的平台范围断言 fail-closed。
func currencyMerchantScopedAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		// 合法规范 RFC UUID：版本位 7、变体位 0x80（auth.isCanonicalRFCUUID 除
		// dash 位与 hex 外，还校验 version∈[1,8] 与 variant &0xc0==0x80）。
		MerchantID: "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b",
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant-scoped authorization: %v", err)
	}
	return authorization
}

// 平台范围列表：服务层从鉴权快照派生 PlatformAllowed 范围、把游标与 limit+1
// 透传给仓储，并按 code 生成下一页游标；范围绝不来自查询参数。
func TestAdminCurrencyServiceListDerivesScopeAndPaginates(t *testing.T) {
	first := adminCurrencyReadSample()
	first.Code = "AAA"
	second := adminCurrencyReadSample()
	second.Code = "BBB"
	overflow := adminCurrencyReadSample()
	overflow.Code = "CCC"

	repository := &currencyRepositoryFake{items: []PricingCurrency{first, second, overflow}}
	service := newAdminCurrencyTestService(t, repository)

	page, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{Limit: 2, After: "AA0"},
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
	if repository.gotAfter != "AA0" {
		t.Fatalf("after cursor not forwarded verbatim: %q", repository.gotAfter)
	}
	if repository.gotLimit != 3 {
		t.Fatalf("fetch limit=%d want limit+1=3", repository.gotLimit)
	}
	if len(page.Items) != 2 {
		t.Fatalf("page items=%d want 2", len(page.Items))
	}
	if page.NextCursor != second.Code {
		t.Fatalf("next cursor=%q want %q", page.NextCursor, second.Code)
	}
}

// merchant 范围的 setting.read 须被服务层的平台范围断言 fail-closed（ErrForbidden），
// 绝不因持有 merchant 范围权限而泄露全局币种注册表，且绝不触达仓储。
func TestAdminCurrencyServiceListRejectsMerchantScopeFailClosed(t *testing.T) {
	repository := &currencyRepositoryFake{items: []PricingCurrency{adminCurrencyReadSample()}}
	service := newAdminCurrencyTestService(t, repository)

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
func TestAdminCurrencyServiceListRejectsMissingAuthorization(t *testing.T) {
	repository := &currencyRepositoryFake{items: []PricingCurrency{adminCurrencyReadSample()}}
	service := newAdminCurrencyTestService(t, repository)

	if _, err := service.List(context.Background(), nil, ListOptions{}); err != ErrForbidden {
		t.Fatalf("list err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched without authorization: calls=%d", repository.listCalls)
	}
}

// 形态非法的游标在进入仓储前即被拒（400），且不触达仓储。
func TestAdminCurrencyServiceListRejectsMalformedCursor(t *testing.T) {
	repository := &currencyRepositoryFake{items: []PricingCurrency{adminCurrencyReadSample()}}
	service := newAdminCurrencyTestService(t, repository)

	_, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{After: "usd"}, // 小写不在 code 字母表内
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on malformed cursor: calls=%d", repository.listCalls)
	}
}

func TestValidPricingCurrencyCode(t *testing.T) {
	valid := []string{"USD", "EUR", "USDT", "USDC", "A", strings.Repeat("Z", 20), "BTC2"}
	for _, value := range valid {
		if !validPricingCurrencyCode(value) {
			t.Fatalf("valid currency code rejected: %q", value)
		}
	}
	invalid := []string{
		"",                      // 空
		strings.Repeat("Z", 21), // 超长
		"usd",                   // 小写
		"US D",                  // 含空格
		"US-D",                  // 含连字符
		"US.D",                  // 含点
		"US$",                   // 含符号
	}
	for _, value := range invalid {
		if validPricingCurrencyCode(value) {
			t.Fatalf("invalid currency code accepted: %q", value)
		}
	}
}

// validPricingCurrency 只断言 DDL 约束背书或形态可确定的不变量；合法但少见的
// 数据（如空 symbol、FIAT 币种）不得误判。
func TestValidPricingCurrency(t *testing.T) {
	if !validPricingCurrency(adminCurrencyReadSample()) {
		t.Fatalf("legitimate crypto currency rejected")
	}

	fiat := PricingCurrency{
		Code:                "USD",
		Kind:                "FIAT",
		Name:                "US Dollar",
		Symbol:              "", // DDL DEFAULT ''，合法
		DisplayDecimals:     2,
		CalculationDecimals: 2, // calculation == display，边界合法
		Status:              "DISABLED",
		CreatedAt:           time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:           time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), // updated == created，合法
	}
	if !validPricingCurrency(fiat) {
		t.Fatalf("legitimate fiat currency rejected")
	}

	// 未知 kind → false。
	badKind := adminCurrencyReadSample()
	badKind.Kind = "COMMODITY"
	if validPricingCurrency(badKind) {
		t.Fatalf("unknown kind accepted")
	}

	// 未知 status → false。
	badStatus := adminCurrencyReadSample()
	badStatus.Status = "ARCHIVED"
	if validPricingCurrency(badStatus) {
		t.Fatalf("unknown status accepted")
	}

	// calculation_decimals < display_decimals → 违反 DDL CHECK，应判 false。
	badDecimals := adminCurrencyReadSample()
	badDecimals.DisplayDecimals = 6
	badDecimals.CalculationDecimals = 2
	if validPricingCurrency(badDecimals) {
		t.Fatalf("calculation_decimals < display_decimals accepted")
	}

	// display_decimals 越界（>18）→ false。
	badRange := adminCurrencyReadSample()
	badRange.DisplayDecimals = 19
	badRange.CalculationDecimals = 19
	if validPricingCurrency(badRange) {
		t.Fatalf("display_decimals > 18 accepted")
	}

	// updated_at 早于 created_at → 违反 validRecordTimes，应判 false。
	badTimes := adminCurrencyReadSample()
	badTimes.UpdatedAt = badTimes.CreatedAt.Add(-time.Hour)
	if validPricingCurrency(badTimes) {
		t.Fatalf("updated_at before created_at accepted")
	}
}
