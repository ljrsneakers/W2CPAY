package tenant

import (
	"context"
	"strings"
	"testing"
	"time"
)

// rateSourceRepositoryFake 是 RateSourceRepository 的可观测替身：记录服务层派生
// 并传入的授权范围与游标参数，供断言"范围只来自鉴权快照、与查询无关"。
type rateSourceRepositoryFake struct {
	items     []RateSource
	err       error
	listCalls int
	gotScope  AuthorizationScope
	gotAfter  string
	gotLimit  int
}

func (f *rateSourceRepositoryFake) ListRateSources(
	_ context.Context,
	scope AuthorizationScope,
	after string,
	fetchLimit int,
) ([]RateSource, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotAfter = after
	f.gotLimit = fetchLimit
	return f.items, f.err
}

func newAdminRateSourceTestService(t *testing.T, repository RateSourceRepository) *AdminRateSourceService {
	t.Helper()
	service, err := NewAdminRateSourceService(repository)
	if err != nil {
		t.Fatalf("construct rate source service: %v", err)
	}
	return service
}

// adminRateSourceReadSample 返回一个通过 validRateSource 的样例受信来源配置。
func adminRateSourceReadSample() RateSource {
	return RateSource{
		ProviderCode:     "COINBASE",
		DisplayName:      "Coinbase Exchange",
		TrustDomain:      "api.coinbase.com",
		ProviderType:     "MARKET_API",
		Status:           "ACTIVE",
		StatusReasonCode: "",
		ConfigVersion:    1,
		CreatedAt:        time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:        time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
		StatusChangedAt:  time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
	}
}

// 平台范围列表：服务层从鉴权快照派生 PlatformAllowed 范围、把游标与 limit+1
// 透传给仓储，并按 provider_code 生成下一页游标；范围绝不来自查询参数。
func TestAdminRateSourceServiceListDerivesScopeAndPaginates(t *testing.T) {
	first := adminRateSourceReadSample()
	first.ProviderCode = "AAA"
	second := adminRateSourceReadSample()
	second.ProviderCode = "BBB"
	overflow := adminRateSourceReadSample()
	overflow.ProviderCode = "CCC"

	repository := &rateSourceRepositoryFake{items: []RateSource{first, second, overflow}}
	service := newAdminRateSourceTestService(t, repository)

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
	if page.NextCursor != second.ProviderCode {
		t.Fatalf("next cursor=%q want %q", page.NextCursor, second.ProviderCode)
	}
}

// 末页（items <= limit）无下一页游标。
func TestAdminRateSourceServiceListLastPageHasNoCursor(t *testing.T) {
	repository := &rateSourceRepositoryFake{items: []RateSource{adminRateSourceReadSample()}}
	service := newAdminRateSourceTestService(t, repository)

	page, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{Limit: 25},
	)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Items) != 1 || page.NextCursor != "" {
		t.Fatalf("unexpected page: items=%d cursor=%q", len(page.Items), page.NextCursor)
	}
}

// merchant 范围的 setting.read 须被服务层的平台范围断言 fail-closed（ErrForbidden），
// 绝不因持有 merchant 范围权限而泄露全局受信来源注册表，且绝不触达仓储。
func TestAdminRateSourceServiceListRejectsMerchantScopeFailClosed(t *testing.T) {
	repository := &rateSourceRepositoryFake{items: []RateSource{adminRateSourceReadSample()}}
	service := newAdminRateSourceTestService(t, repository)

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
func TestAdminRateSourceServiceListRejectsMissingAuthorization(t *testing.T) {
	repository := &rateSourceRepositoryFake{items: []RateSource{adminRateSourceReadSample()}}
	service := newAdminRateSourceTestService(t, repository)

	if _, err := service.List(context.Background(), nil, ListOptions{}); err != ErrForbidden {
		t.Fatalf("list err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched without authorization: calls=%d", repository.listCalls)
	}
}

// 形态非法的游标在进入仓储前即被拒（400），且不触达仓储。
func TestAdminRateSourceServiceListRejectsMalformedCursor(t *testing.T) {
	repository := &rateSourceRepositoryFake{items: []RateSource{adminRateSourceReadSample()}}
	service := newAdminRateSourceTestService(t, repository)

	_, err := service.List(
		context.Background(),
		adminCurrencyReadTestAuthorization(t),
		ListOptions{After: "coinbase"}, // 小写不在 provider_code 字母表内
	)
	if err != ErrInvalidRequest {
		t.Fatalf("err=%v want ErrInvalidRequest", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on malformed cursor: calls=%d", repository.listCalls)
	}
}

func TestValidRateSourceCode(t *testing.T) {
	valid := []string{"AB", "COINBASE", "KRAKEN", "BINANCE.US", "OKX_V2", "PROV-1", "A.B:C-D_E", strings.Repeat("Z", 40)}
	for _, value := range valid {
		if !validRateSourceCode(value) {
			t.Fatalf("valid provider code rejected: %q", value)
		}
	}
	invalid := []string{
		"",                      // 空
		"A",                     // 过短（DDL 要求首字符 + {1,39}）
		strings.Repeat("Z", 41), // 超长
		"coinbase",              // 小写
		"_ABC",                  // 首字符非字母数字
		".ABC",                  // 首字符非字母数字
		"AB C",                  // 含空格
		"AB$",                   // 含非法符号
		"AB/C",                  // 含非法符号
	}
	for _, value := range invalid {
		if validRateSourceCode(value) {
			t.Fatalf("invalid provider code accepted: %q", value)
		}
	}
}

// validRateSource 只断言 DDL 约束背书或形态可确定的不变量；合法但少见的数据
// （如 QUARANTINED + 原因码、status_changed_at == created_at）不得误判。
func TestValidRateSource(t *testing.T) {
	if !validRateSource(adminRateSourceReadSample()) {
		t.Fatalf("legitimate active market provider rejected")
	}

	// 合法：QUARANTINED + 原因码，MANUAL_FIXED 类型。
	quarantined := adminRateSourceReadSample()
	quarantined.ProviderCode = "MANUALFIX"
	quarantined.ProviderType = "MANUAL_FIXED"
	quarantined.Status = "QUARANTINED"
	quarantined.StatusReasonCode = "SOURCE_DEVIATION_EXCEEDED"
	quarantined.StatusChangedAt = quarantined.UpdatedAt
	if !validRateSource(quarantined) {
		t.Fatalf("legitimate quarantined provider rejected")
	}

	// 未知 provider_type → false。
	badType := adminRateSourceReadSample()
	badType.ProviderType = "ONCHAIN_ORACLE"
	if validRateSource(badType) {
		t.Fatalf("unknown provider_type accepted")
	}

	// 未知 status → false。
	badStatus := adminRateSourceReadSample()
	badStatus.Status = "ARCHIVED"
	if validRateSource(badStatus) {
		t.Fatalf("unknown status accepted")
	}

	// ACTIVE 却带原因码 → 违反 ck_rate_providers_status 交叉不变量，应判 false。
	activeWithReason := adminRateSourceReadSample()
	activeWithReason.StatusReasonCode = "SHOULD_NOT_BE_SET"
	if validRateSource(activeWithReason) {
		t.Fatalf("ACTIVE with reason code accepted")
	}

	// 非 ACTIVE 却无原因码 → 违反交叉不变量，应判 false。
	disabledNoReason := adminRateSourceReadSample()
	disabledNoReason.Status = "DISABLED"
	disabledNoReason.StatusReasonCode = ""
	if validRateSource(disabledNoReason) {
		t.Fatalf("non-ACTIVE without reason code accepted")
	}

	// config_version < 1 → 违反 DDL CHECK，应判 false。
	badVersion := adminRateSourceReadSample()
	badVersion.ConfigVersion = 0
	if validRateSource(badVersion) {
		t.Fatalf("config_version < 1 accepted")
	}

	// 大写 trust_domain → 违反 DDL（须小写），应判 false。
	badDomain := adminRateSourceReadSample()
	badDomain.TrustDomain = "API.Coinbase.com"
	if validRateSource(badDomain) {
		t.Fatalf("uppercase trust_domain accepted")
	}

	// trust_domain 无点 → 违反 DDL（须含点），应判 false。
	noDotDomain := adminRateSourceReadSample()
	noDotDomain.TrustDomain = "localhost"
	if validRateSource(noDotDomain) {
		t.Fatalf("dotless trust_domain accepted")
	}

	// updated_at 早于 created_at → 违反 validRecordTimes，应判 false。
	badTimes := adminRateSourceReadSample()
	badTimes.UpdatedAt = badTimes.CreatedAt.Add(-time.Hour)
	if validRateSource(badTimes) {
		t.Fatalf("updated_at before created_at accepted")
	}

	// status_changed_at 早于 created_at → 应判 false。
	badChanged := adminRateSourceReadSample()
	badChanged.StatusChangedAt = badChanged.CreatedAt.Add(-time.Hour)
	if validRateSource(badChanged) {
		t.Fatalf("status_changed_at before created_at accepted")
	}
}

func TestValidTrustDomain(t *testing.T) {
	valid := []string{"api.coinbase.com", "a.io", "rates.kraken-api.com", "x.y.z.example.org"}
	for _, value := range valid {
		if !validTrustDomain(value) {
			t.Fatalf("valid trust domain rejected: %q", value)
		}
	}
	invalid := []string{
		"",                 // 空
		"abc",              // 过短且无点
		"nodot",            // 无点
		"API.COM",          // 大写
		".leading.com",     // 前导点
		"trailing.com.",    // 尾随点
		"double..dot.com",  // 连续点
		"-leadingdash.com", // 前导连字符
		"space domain.com", // 含空格
	}
	for _, value := range invalid {
		if validTrustDomain(value) {
			t.Fatalf("invalid trust domain accepted: %q", value)
		}
	}
}
