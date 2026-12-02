package tenant

import (
	"context"
	"strings"
	"testing"
)

// chainAssetRepositoryFake 是 ChainAssetRepository 的可观测替身：记录服务层派生并
// 传入的授权范围与已解码的游标，供断言"范围/游标只来自鉴权快照与不透明令牌，
// 与任意查询无关"。
type chainAssetRepositoryFake struct {
	rows      []chainAssetRow
	err       error
	listCalls int
	gotScope  AuthorizationScope
	gotCursor chainAssetCursor
	gotLimit  int
}

func (f *chainAssetRepositoryFake) ListChainAssets(
	_ context.Context,
	scope AuthorizationScope,
	cursor chainAssetCursor,
	fetchLimit int,
) ([]chainAssetRow, error) {
	f.listCalls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminChainAssetTestService(t *testing.T, repository ChainAssetRepository) *AdminChainAssetService {
	t.Helper()
	service, err := NewAdminChainAssetService(repository)
	if err != nil {
		t.Fatalf("construct chain asset service: %v", err)
	}
	return service
}

// 三个合法的规范 UUID（小写 hex），仅用于构造不透明游标令牌。
const (
	chainAssetTestID1 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"
	chainAssetTestID2 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a6c"
	chainAssetTestID3 = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a7d"
)

func chainAssetTestRow(t *testing.T, id string) chainAssetRow {
	t.Helper()
	if !validCanonicalUUID(id) {
		t.Fatalf("test id is not a canonical UUID: %q", id)
	}
	return chainAssetRow{entry: adminChainAssetReadSample(), cursor: encodeChainAssetCursor(id)}
}

// 平台范围列表：服务层从鉴权快照派生 PlatformAllowed 范围、把解码后的游标与
// limit+1 透传给仓储,并以内部 id 的不透明令牌生成下一页游标；范围与游标绝不来自
// 查询参数以外的任何东西。
func TestAdminChainAssetServiceListDerivesScopeAndPaginates(t *testing.T) {
	rows := []chainAssetRow{
		chainAssetTestRow(t, chainAssetTestID1),
		chainAssetTestRow(t, chainAssetTestID2),
		chainAssetTestRow(t, chainAssetTestID3),
	}
	repository := &chainAssetRepositoryFake{rows: rows}
	service := newAdminChainAssetTestService(t, repository)

	afterToken := encodeChainAssetCursor(chainAssetTestID1)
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
	if !repository.gotCursor.present || repository.gotCursor.id != chainAssetTestID1 {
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
func TestAdminChainAssetServiceListLastPageHasNoCursor(t *testing.T) {
	rows := []chainAssetRow{
		chainAssetTestRow(t, chainAssetTestID1),
		chainAssetTestRow(t, chainAssetTestID2),
	}
	repository := &chainAssetRepositoryFake{rows: rows}
	service := newAdminChainAssetTestService(t, repository)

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
// 绝不因持有 merchant 范围权限而泄露全局链上资产注册表，且绝不触达仓储。
func TestAdminChainAssetServiceListRejectsMerchantScopeFailClosed(t *testing.T) {
	repository := &chainAssetRepositoryFake{rows: []chainAssetRow{chainAssetTestRow(t, chainAssetTestID1)}}
	service := newAdminChainAssetTestService(t, repository)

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
func TestAdminChainAssetServiceListRejectsMissingAuthorization(t *testing.T) {
	repository := &chainAssetRepositoryFake{rows: []chainAssetRow{chainAssetTestRow(t, chainAssetTestID1)}}
	service := newAdminChainAssetTestService(t, repository)

	if _, err := service.List(context.Background(), nil, ListOptions{}); err != ErrForbidden {
		t.Fatalf("list err=%v want ErrForbidden", err)
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched without authorization: calls=%d", repository.listCalls)
	}
}

// 形态非法的游标在进入仓储前即被拒（400），且不触达仓储。
func TestAdminChainAssetServiceListRejectsMalformedCursor(t *testing.T) {
	repository := &chainAssetRepositoryFake{rows: []chainAssetRow{chainAssetTestRow(t, chainAssetTestID1)}}
	service := newAdminChainAssetTestService(t, repository)

	// base64 合法但解码后不是规范 UUID → ErrInvalidRequest。
	badCursor := encodeChainAssetCursor("not-a-uuid")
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
func TestChainAssetCursorRoundTrip(t *testing.T) {
	token := encodeChainAssetCursor(chainAssetTestID1)
	if len(token) > 128 {
		t.Fatalf("cursor token exceeds 128-char transport cap: len=%d", len(token))
	}
	cursor, err := decodeChainAssetCursor(token)
	if err != nil {
		t.Fatalf("decode round-trip: %v", err)
	}
	if !cursor.present || cursor.id != chainAssetTestID1 {
		t.Fatalf("round-trip mismatch: %#v", cursor)
	}
	// 空令牌 → present=false，无错误。
	optional, err := decodeChainAssetCursorOptional("")
	if err != nil || optional.present {
		t.Fatalf("empty token should decode to absent cursor: %#v err=%v", optional, err)
	}
}

func TestValidChainAssetCursor(t *testing.T) {
	if !validChainAssetCursor(encodeChainAssetCursor(chainAssetTestID1)) {
		t.Fatalf("valid opaque cursor rejected")
	}
	invalid := []string{
		"",                                   // 空
		"!!!not-base64!!!",                   // 非 base64
		encodeChainAssetCursor("not-a-uuid"), // 解码非 UUID
		encodeChainAssetCursor(strings.Repeat("A", 200)), // 超长且非 UUID
		strings.Repeat("A", 200),                         // 超 128 上限
	}
	for _, value := range invalid {
		if validChainAssetCursor(value) {
			t.Fatalf("invalid cursor accepted: %q", value)
		}
	}
}

// validChainAsset 只断言 DDL 约束背书或形态可确定的不变量；合法但少见的数据
// （native 资产空 contract_address）不得误判。
func TestValidChainAsset(t *testing.T) {
	if !validChainAsset(adminChainAssetReadSample()) {
		t.Fatalf("legitimate chain asset rejected")
	}

	// native 资产：空 contract_address 合法。
	native := adminChainAssetReadSample()
	native.ContractAddress = ""
	native.TokenStandard = "NATIVE"
	if !validChainAsset(native) {
		t.Fatalf("native asset with empty contract address rejected")
	}

	// 未知 status → false。
	badStatus := adminChainAssetReadSample()
	badStatus.Status = "ARCHIVED"
	if validChainAsset(badStatus) {
		t.Fatalf("unknown status accepted")
	}

	// decimals 越界（>36）→ false。
	badDecimals := adminChainAssetReadSample()
	badDecimals.Decimals = 37
	if validChainAsset(badDecimals) {
		t.Fatalf("decimals > 36 accepted")
	}

	// config_version < 1 → 违反 DDL CHECK，应判 false。
	badVersion := adminChainAssetReadSample()
	badVersion.ConfigVersion = 0
	if validChainAsset(badVersion) {
		t.Fatalf("config_version < 1 accepted")
	}

	// network 非大写 → 违反 DDL CHECK，应判 false。
	badNetwork := adminChainAssetReadSample()
	badNetwork.Network = "ethereum"
	if validChainAsset(badNetwork) {
		t.Fatalf("lowercase network accepted")
	}

	// asset_code 非大写 → false。
	badAsset := adminChainAssetReadSample()
	badAsset.AssetCode = "usdt"
	if validChainAsset(badAsset) {
		t.Fatalf("lowercase asset_code accepted")
	}

	// currency_code 非法（小写）→ false。
	badCurrency := adminChainAssetReadSample()
	badCurrency.CurrencyCode = "usdt"
	if validChainAsset(badCurrency) {
		t.Fatalf("lowercase currency_code accepted")
	}

	// updated_at 早于 created_at → 违反 validRecordTimes，应判 false。
	badTimes := adminChainAssetReadSample()
	badTimes.UpdatedAt = badTimes.CreatedAt.Add(-1)
	if validChainAsset(badTimes) {
		t.Fatalf("updated_at before created_at accepted")
	}
}
