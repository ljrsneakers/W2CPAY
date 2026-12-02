package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// RateProviderPairConfig 仅包含面向管理员的公共、非密"受信来源 × 汇率对"绑定配置
// 字段。rate_provider_pair_configs（pricing.rate_provider_pair_configs）是**平台级
// 全局配置表**——它把某个受信来源（rate provider）在某个汇率对上的采集/风控策略
// 绑定起来，并携带轮询/时效/退避/失败阈值等策略参数，以及可选的固定汇率。它没有
// merchant_id 列（全站共享）。这些是平台运营者配置"如何为该对从该来源采集汇率"的
// 设置项，故其读授权归属 setting.read（见 admin_currency_read.go 的
// permissionSettingRead），与币种 / 链上资产 / 汇率对 / 受信来源同属"平台引用/配置
// 表"一类。
//
// 内部数据库标识与自由 jsonb 一律排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 取出用于构造不透明游标，绝不进入响应）、
//     provider_id（改以关联受信来源的公共 provider_code 暴露）、
//     provider_endpoint_id（内部端点标识，绝不回传）、
//     rate_pair_id（改以关联汇率对的 pricing_currency_code 与链上资产
//     network / chain_id / asset_code 暴露）。
//   - public_metadata（虽命名为 public 但仍为自由 jsonb）：为保持传输模型纯标量、
//     与既有只读端点（汇率对 / 受信来源）口径一致，刻意排除。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何内部标识字段，仓储层
// 也从不 SELECT 这些列，双重保证不泄露。受信来源经 INNER JOIN pricing.rate_providers
// 暴露 provider_code、计价币种经 INNER JOIN pricing.currencies 暴露、支付链上资产经
// INNER JOIN chain.chain_assets 暴露（三个 FK 均 NOT NULL、ON DELETE RESTRICT，故关
// 联行必存在）。fixed_rate 为可空 numeric(38,18)，以数据库 ::text 原样返回并在为
// NULL 时归一化为空串（omitempty），避免浮点精度损失。
type RateProviderPairConfig struct {
	ProviderCode             string    `json:"provider_code"`
	PricingCurrencyCode      string    `json:"pricing_currency_code"`
	PaymentNetwork           string    `json:"payment_network"`
	PaymentChainID           string    `json:"payment_chain_id"`
	PaymentAssetCode         string    `json:"payment_asset_code"`
	SourceName               string    `json:"source_name"`
	PollIntervalSeconds      int       `json:"poll_interval_seconds"`
	MaxObservationAgeSeconds int       `json:"max_observation_age_seconds"`
	MaxFutureSkewSeconds     int       `json:"max_future_skew_seconds"`
	MaxValiditySeconds       int       `json:"max_validity_seconds"`
	FailureThreshold         int       `json:"failure_threshold"`
	BaseBackoffSeconds       int       `json:"base_backoff_seconds"`
	MaxBackoffSeconds        int       `json:"max_backoff_seconds"`
	FixedRate                string    `json:"fixed_rate,omitempty"`
	Status                   string    `json:"status"`
	StatusReasonCode         string    `json:"status_reason_code,omitempty"`
	ConfigVersion            int       `json:"config_version"`
	ProviderConfigVersion    int       `json:"provider_config_version"`
	EndpointConfigVersion    int       `json:"endpoint_config_version"`
	RatePairConfigVersion    int       `json:"rate_pair_config_version"`
	CreatedAt                time.Time `json:"created_at"`
	UpdatedAt                time.Time `json:"updated_at"`
	StatusChangedAt          time.Time `json:"status_changed_at"`
}

// rateProviderPairCursor 是列表的稳定 keyset 游标位置，由内部 id（uuid_v7，时间单调、
// 唯一）构成。该配置的自然键是复合元组（如 (provider_id, rate_pair_id) 或
// (rate_pair_id, source_name)）——皆含内部 UUID，绝不应暴露；故本端点改用内部 id 作
// 为单列 keyset（照 chain_asset / rate_pair 端点同一实践）：id 仅活在不透明游标内部，
// 绝不作为响应字段暴露。present 为 false 表示"从第一条开始"。
type rateProviderPairCursor struct {
	present bool
	id      string
}

// rateProviderPairRow 把一条只读配置投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 RateProviderPairConfig 保持纯白名单（不含任何内部 id 字段）。
type rateProviderPairRow struct {
	entry  RateProviderPairConfig
	cursor string
}

// RateProviderPairConfigRepository 是只读"受信来源 × 汇率对"配置的仓储边界。方法为
// 只读 SELECT。该配置是全局引用/配置数据（无 merchant 维度），scope 仅用于承载可信
// 标记与执行上下限校验，SQL 内不施加 merchant 过滤（授权由服务层的 setting.read +
// PlatformAllowed 断言完成）。
type RateProviderPairConfigRepository interface {
	ListRateProviderPairConfigs(
		ctx context.Context,
		scope AuthorizationScope,
		cursor rateProviderPairCursor,
		fetchLimit int,
	) ([]rateProviderPairRow, error)
}

// AdminRateProviderPairReader 是配置只读 HTTP 处理器所依赖的窄边界。
type AdminRateProviderPairReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[RateProviderPairConfig], error)
}

// AdminRateProviderPairService 从 Authorization 中精确提取一个 setting.read 权限
// 范围，断言其为平台范围后，只把已授权的只读请求委派给
// RateProviderPairConfigRepository。调用方自行拥有 context 截止时间；本服务从不
// 新建或延长它。
type AdminRateProviderPairService struct {
	repository RateProviderPairConfigRepository
}

func NewAdminRateProviderPairService(
	repository RateProviderPairConfigRepository,
) (*AdminRateProviderPairService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRateProviderPairService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标（内部 id 升序）分页列出
// "受信来源 × 汇率对"配置。游标为不透明令牌（见 encodeRateProviderPairCursor）。
func (service *AdminRateProviderPairService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[RateProviderPairConfig], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[RateProviderPairConfig]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[RateProviderPairConfig]{}, err
	}
	limit, err := normalizeListOptions(options, validRateProviderPairCursor)
	if err != nil {
		return Page[RateProviderPairConfig]{}, err
	}
	cursor, err := decodeRateProviderPairCursorOptional(options.After)
	if err != nil {
		return Page[RateProviderPairConfig]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[RateProviderPairConfig]{}, err
	}
	// 全局平台配置数据只应由平台范围的 setting.read 读取：对任何仅 merchant 范围的
	// 授予 fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而
	// 泄露全站来源采集/风控策略配置。
	if !scope.PlatformAllowed {
		return Page[RateProviderPairConfig]{}, ErrForbidden
	}
	rows, err := service.repository.ListRateProviderPairConfigs(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[RateProviderPairConfig]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validRateProviderPairConfig(row.entry) {
			return Page[RateProviderPairConfig]{}, ErrUnavailable
		}
	}
	return rateProviderPairPage(rows, limit), nil
}

func rateProviderPairPage(rows []rateProviderPairRow, limit int) Page[RateProviderPairConfig] {
	page := Page[RateProviderPairConfig]{Items: make([]RateProviderPairConfig, 0, min(len(rows), limit))}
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

// encodeRateProviderPairCursor 把最后一条返回行的 keyset 位置（内部 id）编码为
// base64url 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密边界：
// base64url 可逆，客户端解码即可还原其中的内部 id，故客户端必须把它当作不透明串处理，
// 不得据此推断或复用任何资源身份。在游标中内嵌该 keyset id 属于标准 keyset 分页实践
// ——本端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为响应字段暴露，故编码此
// 位置不引入任何新的可寻址性或身份暴露面。
func encodeRateProviderPairCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeRateProviderPairCursorOptional 允许空游标（present=false，表示从第一条开始）。
func decodeRateProviderPairCursorOptional(token string) (rateProviderPairCursor, error) {
	if token == "" {
		return rateProviderPairCursor{}, nil
	}
	return decodeRateProviderPairCursor(token)
}

// decodeRateProviderPairCursor 解析并严格校验不透明游标令牌，还原内部 id。任何形态
// 非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeRateProviderPairCursor(token string) (rateProviderPairCursor, error) {
	if token == "" || len(token) > 128 {
		return rateProviderPairCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return rateProviderPairCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return rateProviderPairCursor{}, ErrInvalidRequest
	}
	return rateProviderPairCursor{present: true, id: id}, nil
}

// validRateProviderPairCursor 是 normalizeListOptions 使用的游标格式校验器。
func validRateProviderPairCursor(value string) bool {
	_, err := decodeRateProviderPairCursor(value)
	return err == nil
}

// validRateProviderPairSourceName 校验来源名：DDL 约束 ck_rate_provider_pair_source
// 要求 source_name = upper(btrim(...)) 且匹配 ^[A-Z0-9][A-Z0-9_.:-]{1,79}$
// （长度 2..80）。
func validRateProviderPairSourceName(value string) bool {
	if len(value) < 2 || len(value) > 80 {
		return false
	}
	for index, character := range []byte(value) {
		isAlnum := (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9')
		if index == 0 {
			if !isAlnum {
				return false
			}
			continue
		}
		if !isAlnum &&
			character != '_' &&
			character != '.' &&
			character != ':' &&
			character != '-' {
			return false
		}
	}
	return true
}

// validRateProviderPairConfig 只断言由数据库约束背书或形态可确定的不变量，避免对合法
// 数据误判为 503。provider_code（复用 validRateSourceCode，DDL ck_rate_providers_code）
// 、source_name（ck_rate_provider_pair_source）、状态枚举（ck_rate_provider_pair_status）
// 、策略数值区间（ck_rate_provider_pair_poll_policy）、各 *_version 下界
// （ck_rate_provider_pair_versions）、network / asset_code 的大写不变量（关联
// chain.chain_assets 的 DDL CHECK）均由 DDL 背书，故断言安全；fixed_rate 为可空
// numeric::text，按十进制文本形态校验、刻意不做数值范围断言以免误判。
func validRateProviderPairConfig(item RateProviderPairConfig) bool {
	if !validRateSourceCode(item.ProviderCode) ||
		!validPricingCurrencyCode(item.PricingCurrencyCode) ||
		!validBoundedText(item.PaymentNetwork, 1, 20) ||
		!validBoundedText(item.PaymentChainID, 1, 64) ||
		!validBoundedText(item.PaymentAssetCode, 1, 20) ||
		!validRateProviderPairSourceName(item.SourceName) ||
		!validStatus(item.Status, "ACTIVE", "DISABLED") ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	// fixed_rate 可空（NULL → 空串）；非空时须为 numeric::text 十进制文本形态。
	if item.FixedRate != "" && !validAmountText(item.FixedRate) {
		return false
	}
	// status ⇔ reason 交叉不变量（ck_rate_provider_pair_status）：ACTIVE 必无原因码；
	// DISABLED 必有合法原因码（^[A-Z0-9][A-Z0-9_.:-]{0,63}$，长度 1..64）。
	if item.Status == "ACTIVE" {
		if item.StatusReasonCode != "" {
			return false
		}
	} else if !validRateSourceReasonCode(item.StatusReasonCode) {
		return false
	}
	// DDL CHECK ck_rate_provider_pair_poll_policy 背书的策略数值区间。
	if item.PollIntervalSeconds < 5 || item.PollIntervalSeconds > 86400 {
		return false
	}
	if item.MaxObservationAgeSeconds < 1 || item.MaxObservationAgeSeconds > 86400 {
		return false
	}
	if item.PollIntervalSeconds > item.MaxObservationAgeSeconds {
		return false
	}
	if item.MaxFutureSkewSeconds < 0 || item.MaxFutureSkewSeconds > 300 {
		return false
	}
	if item.MaxValiditySeconds < 1 || item.MaxValiditySeconds > 86400 {
		return false
	}
	if item.FailureThreshold < 1 || item.FailureThreshold > 20 {
		return false
	}
	if item.BaseBackoffSeconds < 1 || item.BaseBackoffSeconds > 3600 {
		return false
	}
	if item.MaxBackoffSeconds < item.BaseBackoffSeconds || item.MaxBackoffSeconds > 86400 {
		return false
	}
	// 全部 *_version >= 1（ck_rate_provider_pair_versions）。
	if item.ConfigVersion < 1 ||
		item.ProviderConfigVersion < 1 ||
		item.EndpointConfigVersion < 1 ||
		item.RatePairConfigVersion < 1 {
		return false
	}
	// DDL CHECK 背书关联链上资产的 network / asset_code 为大写。
	if item.PaymentNetwork != strings.ToUpper(item.PaymentNetwork) ||
		item.PaymentAssetCode != strings.ToUpper(item.PaymentAssetCode) {
		return false
	}
	// status_changed_at 非零且不早于 created_at（更新时间上界由 validRecordTimes
	// 覆盖；此处只对状态变更时刻做下界与非零形态断言，避免创建时 clock_timestamp
	// 微秒序造成的假阴）。
	if item.StatusChangedAt.IsZero() || item.StatusChangedAt.Before(item.CreatedAt) {
		return false
	}
	return true
}

var _ AdminRateProviderPairReader = (*AdminRateProviderPairService)(nil)
