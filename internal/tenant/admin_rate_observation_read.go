package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// RateObservation 仅包含面向管理员的公共、非密**原始汇率观测**(rate observation)
// 调试字段。观测(pricing.exchange_rate_observations)是平台从受信来源采集的逐条汇率
// 证据快照:每条记录是某个计价币种↔支付链上资产在某一时刻、由某来源上报的原始汇率,
// 携带来源信任域、来源种类、有效期窗口、采集来源与生命周期状态。它无 merchant_id 列、
// 属平台级观测数据,读授权归属 setting.read(与币种 / 链上资产 / 汇率对 / rate provider /
// 报价台账同属"平台引用/配置/观测"一类),并在服务层断言平台范围。
//
// **机密边界(与报价台账的关键区别)**:migrations/000024 从所有运行时角色 REVOKE ALL
// 了 exchange_rate_observations,随后只把 8 个溯源列重授给 w2cpay_readonly——rate /
// status / observed_at 等调试列**不在任何 admin 运行时角色的直接 SELECT 授权内**
// (000024:2183-2184 明文:只读运营者可见配置与健康,不可见密钥引用 / 指纹 / 原始证据 /
// 外部 id 摘要)。故本端点**不走直接 SELECT**,而是经 app 池调用一个 SECURITY DEFINER
// 只读函数 pricing.admin_list_exchange_rate_observations_v1(migrations/000058),由该
// 函数以 curated 投影暴露合法调试列并 JOIN 出公共币种/资产身份,函数内部**排除**全部机密
// 载荷(evidence 原始 jsonb、evidence_sha256、external_observation_id_sha256、
// ingestion_fingerprint_sha256)与全部内部 UUID。这与 000023 的
// pricing.lock_payment_intent_quote_dependencies_v1 定的 pricing definer 边界一致:
// app 池只能 EXECUTE 函数,永远不能直读原始表。
//
// 内部数据库标识与未授权载荷一律排除在本传输模型之外:
//   - 内部 UUID:id(仅以 ::text 取出用于构造不透明游标,绝不进入响应)、rate_pair_id
//     (改以关联的公共 pricing_currency_code 与链上资产 network / chain_id / asset_code
//     暴露)、provider_id / provider_endpoint_id / provider_pair_config_id 等溯源 UUID。
//   - 机密载荷:evidence(原始来源证据 jsonb)、evidence_sha256、
//     external_observation_id_sha256、ingestion_fingerprint_sha256——函数从不投影。
//
// 汇率一律以数据库 numeric(38,18) 的十进制文本原样返回(函数内 ::text),避免浮点精度
// 损失。received_at(采集时刻)与 revoked_at(撤销时刻)可空:LEGACY 来源无 received_at、
// ACTIVE 观测无 revoked_at,均以指针 + omitempty 表达缺失,绝不误判为 503。
type RateObservation struct {
	PricingCurrencyCode string     `json:"pricing_currency_code"`
	PaymentNetwork      string     `json:"payment_network"`
	PaymentChainID      string     `json:"payment_chain_id"`
	PaymentAssetCode    string     `json:"payment_asset_code"`
	PairConfigVersion   int        `json:"pair_config_version"`
	SourceName          string     `json:"source_name"`
	TrustDomain         string     `json:"trust_domain"`
	SourceKind          string     `json:"source_kind"`
	Rate                string     `json:"rate"`
	Status              string     `json:"status"`
	IngestionOrigin     string     `json:"ingestion_origin"`
	ObservedAt          time.Time  `json:"observed_at"`
	ValidUntil          time.Time  `json:"valid_until"`
	ReceivedAt          *time.Time `json:"received_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
}

// rateObservationCursor 是观测台账列表的稳定 keyset 游标位置,由内部 id(uuid_v7,
// 时间单调、唯一)构成。观测天然按时间访问,故用 uuid_v7 内部 id 作单列 keyset 并
// **降序**(最新优先);id 仅活在不透明游标内部,绝不作为响应字段暴露。present 为
// false 表示"从最新一条开始"。
type rateObservationCursor struct {
	present bool
	id      string
}

// rateObservationRow 把一条只读观测投影与其不透明游标令牌配对,仅在包内流转。
// 借此使 RateObservation 保持纯白名单(不含任何内部 id 字段)。
type rateObservationRow struct {
	entry  RateObservation
	cursor string
}

// RateObservationRepository 是只读全局观测台账的仓储边界。方法为只读:它不直读原始表,
// 而是经 app 池调用 SECURITY DEFINER 函数(migrations/000058)。观测是全局观测数据
// (无 merchant 维度),scope 仅用于承载可信标记与执行上下限校验,SQL 内不施加 merchant
// 过滤(授权由服务层的 setting.read + PlatformAllowed 断言完成)。
type RateObservationRepository interface {
	ListRateObservations(
		ctx context.Context,
		scope AuthorizationScope,
		cursor rateObservationCursor,
		fetchLimit int,
	) ([]rateObservationRow, error)
}

// AdminRateObservationReader 是观测台账只读 HTTP 处理器所依赖的窄边界。
type AdminRateObservationReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[RateObservation], error)
}

// AdminRateObservationService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 RateObservationRepository。调用方
// 自行拥有 context 截止时间;本服务从不新建或延长它。
type AdminRateObservationService struct {
	repository RateObservationRepository
}

func NewAdminRateObservationService(
	repository RateObservationRepository,
) (*AdminRateObservationService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRateObservationService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)
// 分页列出全局原始汇率观测台账。游标为不透明令牌(见 encodeRateObservationCursor)。
func (service *AdminRateObservationService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[RateObservation], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[RateObservation]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[RateObservation]{}, err
	}
	limit, err := normalizeListOptions(options, validRateObservationCursor)
	if err != nil {
		return Page[RateObservation]{}, err
	}
	cursor, err := decodeRateObservationCursorOptional(options.After)
	if err != nil {
		return Page[RateObservation]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[RateObservation]{}, err
	}
	// 全局平台观测数据只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的
	// 授予 fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而
	// 泄露全站观测台账。
	if !scope.PlatformAllowed {
		return Page[RateObservation]{}, ErrForbidden
	}
	rows, err := service.repository.ListRateObservations(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[RateObservation]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validRateObservation(row.entry) {
			return Page[RateObservation]{}, ErrUnavailable
		}
	}
	return rateObservationPage(rows, limit), nil
}

func rateObservationPage(rows []rateObservationRow, limit int) Page[RateObservation] {
	page := Page[RateObservation]{Items: make([]RateObservation, 0, min(len(rows), limit))}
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

// encodeRateObservationCursor 把最后一条返回行的 keyset 位置(内部 id)编码为 base64url
// 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码即可还原
// 其中的内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源身份。
// 本端点刻意不提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeRateObservationCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeRateObservationCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeRateObservationCursorOptional(token string) (rateObservationCursor, error) {
	if token == "" {
		return rateObservationCursor{}, nil
	}
	return decodeRateObservationCursor(token)
}

// decodeRateObservationCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态非法
// 一律 ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeRateObservationCursor(token string) (rateObservationCursor, error) {
	if token == "" || len(token) > 128 {
		return rateObservationCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return rateObservationCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return rateObservationCursor{}, ErrInvalidRequest
	}
	return rateObservationCursor{present: true, id: id}, nil
}

// validRateObservationCursor 是 normalizeListOptions 使用的游标格式校验器。
func validRateObservationCursor(value string) bool {
	_, err := decodeRateObservationCursor(value)
	return err == nil
}

// validRateObservation 仅断言由数据库 CHECK 约束背书或形态可确定的不变量,避免对合法
// 但少见的数据误判为 503。pair_config_version >= 1、rate > 0、valid_until > observed_at、
// source_kind ∈ {MARKET, MANUAL_FIXED}、status ∈ {ACTIVE, REVOKED} 且与 revoked_at
// 相干(ACTIVE⇒revoked_at 空 / REVOKED⇒revoked_at 非空)均有 CHECK 背书(见
// migrations/000023:33-66)。ingestion_origin ∈ {LEGACY, REGISTERED_PROVIDER} 有 CHECK
// 背书(migrations/000024)。network / asset_code 大写不变量由 chain.chain_assets DDL
// CHECK 背书。rate 仅做 numeric::text 的格式校验(validAmountText),不做数值范围断言。
// received_at / revoked_at 可空,仅当存在(非 nil)时才施加非零校验。
func validRateObservation(item RateObservation) bool {
	if !validPricingCurrencyCode(item.PricingCurrencyCode) ||
		!validBoundedText(item.PaymentNetwork, 1, 20) ||
		!validBoundedText(item.PaymentChainID, 1, 64) ||
		!validBoundedText(item.PaymentAssetCode, 1, 20) ||
		item.PairConfigVersion < 1 ||
		!validBoundedText(item.SourceName, 1, 80) ||
		!validBoundedText(item.TrustDomain, 1, 120) ||
		!validStatus(item.SourceKind, "MARKET", "MANUAL_FIXED") ||
		!validAmountText(item.Rate) ||
		!validStatus(item.Status, "ACTIVE", "REVOKED") ||
		!validStatus(item.IngestionOrigin, "LEGACY", "REGISTERED_PROVIDER") ||
		item.ObservedAt.IsZero() || item.ValidUntil.IsZero() ||
		!item.ValidUntil.After(item.ObservedAt) ||
		item.CreatedAt.IsZero() {
		return false
	}
	// network / asset_code 大写不变量(chain_assets DDL CHECK 背书)。
	if item.PaymentNetwork != strings.ToUpper(item.PaymentNetwork) ||
		item.PaymentAssetCode != strings.ToUpper(item.PaymentAssetCode) {
		return false
	}
	// status 与 revoked_at 相干(ck_exchange_rate_observation_status 背书)。
	if item.Status == "ACTIVE" && item.RevokedAt != nil {
		return false
	}
	if item.Status == "REVOKED" && item.RevokedAt == nil {
		return false
	}
	if item.RevokedAt != nil && item.RevokedAt.IsZero() {
		return false
	}
	if item.ReceivedAt != nil && item.ReceivedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminRateObservationReader = (*AdminRateObservationService)(nil)
