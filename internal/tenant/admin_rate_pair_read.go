package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// RatePair 仅包含面向管理员的公共、非密汇率对配置字段。汇率对（pricing.exchange_
// rate_pairs）是**平台级全局定价/风控配置**——它把某个计价币种与某个支付链上资产
// 绑定，并携带该对的报价上下界与风控/加价策略（报价最大陈旧秒数、最小源数量、源
// 偏差上限、总加价上限、承诺保证金秒数）。这些是平台运营者配置"如何为该对计算汇率"
// 的设置项，故其读授权归属 setting.read（见 admin_currency_read.go 的
// permissionSettingRead），与币种 / 链上资产同属"平台引用/配置表"一类。
//
// 内部数据库标识与派生材料一律排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 取出用于构造不透明游标，绝不进入响应）、
//     pricing_currency_id（改以关联的公共 pricing_currency_code 暴露）、
//     payment_chain_asset_id（改以关联链上资产的 network / chain_id / asset_code
//     三个公共字段暴露）。
//   - updated_by（uuid，最后修改配置的内部管理员用户 id）：属内部审计归属，绝不回传。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何内部标识字段，仓储层
// 也从不 SELECT 这些列，双重保证不泄露。计价币种经 INNER JOIN pricing.currencies
// 暴露、支付链上资产经 INNER JOIN chain.chain_assets 暴露（两个 FK 均 NOT NULL、
// ON DELETE RESTRICT，故关联行必存在）。min_rate / max_rate 为 numeric(38,18)，以
// 数据库 ::text 原样返回，避免浮点精度损失。
type RatePair struct {
	PricingCurrencyCode      string    `json:"pricing_currency_code"`
	PaymentNetwork           string    `json:"payment_network"`
	PaymentChainID           string    `json:"payment_chain_id"`
	PaymentAssetCode         string    `json:"payment_asset_code"`
	Direction                string    `json:"direction"`
	MinRate                  string    `json:"min_rate"`
	MaxRate                  string    `json:"max_rate"`
	MaxQuoteAgeSeconds       int       `json:"max_quote_age_seconds"`
	MinSourceCount           int       `json:"min_source_count"`
	MaxSourceDeviationBps    int       `json:"max_source_deviation_bps"`
	MaxTotalMarkupBps        int       `json:"max_total_markup_bps"`
	QuoteCommitMarginSeconds int       `json:"quote_commit_margin_seconds"`
	Status                   string    `json:"status"`
	ConfigVersion            int       `json:"config_version"`
	CreatedAt                time.Time `json:"created_at"`
	UpdatedAt                time.Time `json:"updated_at"`
}

// ratePairCursor 是汇率对列表的稳定 keyset 游标位置，由内部 id（uuid_v7，时间单调、
// 唯一）构成。汇率对的唯一自然键是复合二元组 (pricing_currency_id,
// payment_chain_asset_id)——两者皆为内部 UUID，绝不应暴露；故本端点改用内部 id 作
// 为单列 keyset（照 chain_asset / audit 端点同一实践）：id 仅活在不透明游标内部，
// 绝不作为响应字段暴露。present 为 false 表示"从第一条开始"。
type ratePairCursor struct {
	present bool
	id      string
}

// ratePairRow 把一条只读汇率对投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 RatePair 保持纯白名单（不含任何内部 id 字段）。
type ratePairRow struct {
	entry  RatePair
	cursor string
}

// RatePairRepository 是只读汇率对配置的仓储边界。方法为只读 SELECT。汇率对是全局
// 引用/配置数据（无 merchant 维度），scope 仅用于承载可信标记与执行上下限校验，
// SQL 内不施加 merchant 过滤（授权由服务层的 setting.read + PlatformAllowed 断言
// 完成）。
type RatePairRepository interface {
	ListRatePairs(
		ctx context.Context,
		scope AuthorizationScope,
		cursor ratePairCursor,
		fetchLimit int,
	) ([]ratePairRow, error)
}

// AdminRatePairReader 是汇率对只读 HTTP 处理器所依赖的窄边界。
type AdminRatePairReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[RatePair], error)
}

// AdminRatePairService 从 Authorization 中精确提取一个 setting.read 权限范围，
// 断言其为平台范围后，只把已授权的只读请求委派给 RatePairRepository。调用方自行
// 拥有 context 截止时间；本服务从不新建或延长它。
type AdminRatePairService struct {
	repository RatePairRepository
}

func NewAdminRatePairService(
	repository RatePairRepository,
) (*AdminRatePairService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRatePairService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标（内部 id 升序）分页列出汇率对
// 配置。游标为不透明令牌（见 encodeRatePairCursor）。
func (service *AdminRatePairService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[RatePair], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[RatePair]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[RatePair]{}, err
	}
	limit, err := normalizeListOptions(options, validRatePairCursor)
	if err != nil {
		return Page[RatePair]{}, err
	}
	cursor, err := decodeRatePairCursorOptional(options.After)
	if err != nil {
		return Page[RatePair]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[RatePair]{}, err
	}
	// 全局平台配置数据只应由平台范围的 setting.read 读取：对任何仅 merchant 范围的
	// 授予 fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而
	// 泄露全站汇率对/风控加价配置。
	if !scope.PlatformAllowed {
		return Page[RatePair]{}, ErrForbidden
	}
	rows, err := service.repository.ListRatePairs(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[RatePair]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validRatePair(row.entry) {
			return Page[RatePair]{}, ErrUnavailable
		}
	}
	return ratePairPage(rows, limit), nil
}

func ratePairPage(rows []ratePairRow, limit int) Page[RatePair] {
	page := Page[RatePair]{Items: make([]RatePair, 0, min(len(rows), limit))}
	for index, row := range rows {
		if index == limit {
			break
		}
		page.Items = append(page.Items, row.entry)
	}
	if len(rows) > limit && len(page.Items) > 0 {
		page.NextCursor = rows[limit-1].cursor
	}
	return page
}

// encodeRatePairCursor 把最后一条返回行的 keyset 位置（内部 id）编码为 base64url
// 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密边界：base64url
// 可逆，客户端解码即可还原其中的内部 id，故客户端必须把它当作不透明串处理，不得据此
// 推断或复用任何资源身份。在游标中内嵌该 keyset id 属于标准 keyset 分页实践——本
// 端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为响应字段暴露，故编码此位置
// 不引入任何新的可寻址性或身份暴露面。
func encodeRatePairCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeRatePairCursorOptional 允许空游标（present=false，表示从第一条开始）。
func decodeRatePairCursorOptional(token string) (ratePairCursor, error) {
	if token == "" {
		return ratePairCursor{}, nil
	}
	return decodeRatePairCursor(token)
}

// decodeRatePairCursor 解析并严格校验不透明游标令牌，还原内部 id。任何形态非法
// 一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeRatePairCursor(token string) (ratePairCursor, error) {
	if token == "" || len(token) > 128 {
		return ratePairCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return ratePairCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return ratePairCursor{}, ErrInvalidRequest
	}
	return ratePairCursor{present: true, id: id}, nil
}

// validRatePairCursor 是 normalizeListOptions 使用的游标格式校验器。
func validRatePairCursor(value string) bool {
	_, err := decodeRatePairCursor(value)
	return err == nil
}

// validRatePair 只断言由数据库约束背书或形态可确定的不变量，避免对合法数据误判为
// 503。枚举（status / direction）、策略数值区间、config_version 下界、network /
// asset_code 的大写不变量均由 pricing.exchange_rate_pairs 与 chain.chain_assets 的
// DDL CHECK 背书（见 migrations/000002），故断言安全；min_rate / max_rate 为
// numeric::text，按十进制文本形态校验、刻意不做数值范围断言以免误判。
func validRatePair(item RatePair) bool {
	if !validPricingCurrencyCode(item.PricingCurrencyCode) ||
		!validBoundedText(item.PaymentNetwork, 1, 20) ||
		!validBoundedText(item.PaymentChainID, 1, 64) ||
		!validBoundedText(item.PaymentAssetCode, 1, 20) ||
		!validStatus(item.Direction, "PRICING_UNITS_PER_PAYMENT_UNIT") ||
		!validAmountText(item.MinRate) ||
		!validAmountText(item.MaxRate) ||
		!validStatus(item.Status, "ACTIVE", "DISABLED") ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	// DDL CHECK ck_exchange_rate_pairs_policy 背书的策略数值区间。
	if item.MaxQuoteAgeSeconds < 1 || item.MaxQuoteAgeSeconds > 86400 {
		return false
	}
	if item.MinSourceCount < 1 || item.MinSourceCount > 16 {
		return false
	}
	if item.MaxSourceDeviationBps < 0 || item.MaxSourceDeviationBps > 10000 {
		return false
	}
	if item.MaxTotalMarkupBps < 0 || item.MaxTotalMarkupBps > 10000 {
		return false
	}
	if item.QuoteCommitMarginSeconds < 0 ||
		item.QuoteCommitMarginSeconds > item.MaxQuoteAgeSeconds {
		return false
	}
	if item.ConfigVersion < 1 {
		return false
	}
	// DDL CHECK 背书关联链上资产的 network / asset_code 为大写。
	if item.PaymentNetwork != strings.ToUpper(item.PaymentNetwork) ||
		item.PaymentAssetCode != strings.ToUpper(item.PaymentAssetCode) {
		return false
	}
	return true
}

var _ AdminRatePairReader = (*AdminRatePairService)(nil)
