package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// QuoteCandidate 仅包含面向管理员的公共、非密**定价快照取证**字段。定价快照
// (pricing.payment_intent_quote_candidates)是平台为每一笔被定价的支付意图落库的
// 一次性、短生命周期、以数据库为权威的报价候选:它记录被选定的汇率、min/max 汇率带
// 快照、三级 markup(platform/merchant/store bps)、来源、来源采集/有效期窗口、
// 报价过期与提交窗口、以及 ACTIVE→CONSUMED 生命周期。它用于定价争议取证("为什么这笔
// 报价用了这个汇率/这些加成")。它无面向租户的公共寻址维度、属平台级取证数据,读授权
// 归属 setting.read(与币种 / 链上资产 / 汇率对 / rate provider / 报价台账 / 原始观测
// 同属"平台引用/配置/取证"一类),并在服务层断言平台范围。
//
// **机密边界**:migrations/000023 从所有运行时角色 REVOKE ALL 了
// payment_intent_quote_candidates,并把 w2cpay_api 的列级 ACL 整体抹除
// (000023:212-216、241-262)——仅 w2cpay_state_owner(资金路径写者,SELECT/INSERT/
// UPDATE)与 w2cpay_backup(SELECT)保留权限。**没有任何 admin 运行时角色**(既非
// w2cpay_api、也非 w2cpay_readonly)能直读该表(表注释 000023:203-204 明文:"API
// 运行时无任何直接表权限")。故本端点**不走直接 SELECT**,而是经 app 池调用一个
// SECURITY DEFINER 只读函数 pricing.admin_list_payment_quote_candidates_v1
// (migrations/000060),由该函数以 curated 投影暴露合法取证列,函数内部**排除**原始
// 来源证据(source_rates jsonb)与全部内部 UUID。这与 000058 观测 reader 及 000023 的
// pricing.lock_payment_intent_quote_dependencies_v1 定的 pricing definer 边界一致:
// app 池只能 EXECUTE 函数,永远不能直读原始表。
//
// 内部数据库标识与未授权载荷一律排除在本传输模型之外:
//   - 内部 UUID:id(仅以 ::text 取出用于构造不透明游标,绝不进入响应)、merchant_id /
//     store_id、pricing_currency_id、payment_chain_asset_id、rate_pair_id,以及消费去向
//     consumed_quote_id(消费事实改以 status=CONSUMED + consumed_at 时刻表达)。
//   - 原始载荷:source_rates(逐来源原始汇率证据 jsonb)——函数从不投影。
//   - 公共支付/计价身份(pricing_currency_code / network / asset)已反规范化落在该表上,
//     故本函数无需 JOIN(区别于 000058 需 JOIN 币种/资产表)。
//
// 汇率与金额一律以数据库 numeric(38,18) 的十进制文本原样返回(函数内 ::text),避免浮点
// 精度损失。consumed_at(消费时刻)可空:ACTIVE 候选未被消费,以指针 + omitempty 表达
// 缺失,绝不误判为 503。
type QuoteCandidate struct {
	PricingCurrencyCode      string     `json:"pricing_currency_code"`
	PaymentNetwork           string     `json:"payment_network"`
	PaymentAssetCode         string     `json:"payment_asset_code"`
	MerchantVersion          int64      `json:"merchant_version"`
	StoreVersion             int64      `json:"store_version"`
	PairConfigVersion        int        `json:"pair_config_version"`
	PricingAmount            string     `json:"pricing_amount"`
	MinRateSnapshot          string     `json:"min_rate_snapshot"`
	MaxRateSnapshot          string     `json:"max_rate_snapshot"`
	MaxQuoteAgeSeconds       int        `json:"max_quote_age_seconds"`
	MinSourceCount           int        `json:"min_source_count"`
	MaxSourceDeviationBps    int        `json:"max_source_deviation_bps"`
	MaxTotalMarkupBps        int        `json:"max_total_markup_bps"`
	QuoteCommitMarginSeconds int        `json:"quote_commit_margin_seconds"`
	Rate                     string     `json:"rate"`
	SourceName               string     `json:"source_name"`
	SourceObservedAt         time.Time  `json:"source_observed_at"`
	SourceValidUntil         time.Time  `json:"source_valid_until"`
	QuoteExpiresAt           time.Time  `json:"quote_expires_at"`
	PlatformMarkupBps        int        `json:"platform_markup_bps"`
	MerchantMarkupBps        int        `json:"merchant_markup_bps"`
	StoreMarkupBps           int        `json:"store_markup_bps"`
	RoundingMode             string     `json:"rounding_mode"`
	CalculatedPaymentAmount  string     `json:"calculated_payment_amount"`
	Status                   string     `json:"status"`
	ConsumeBefore            time.Time  `json:"consume_before"`
	ConsumedAt               *time.Time `json:"consumed_at,omitempty"`
	CreatedAt                time.Time  `json:"created_at"`
}

// quoteCandidateCursor 是定价快照台账列表的稳定 keyset 游标位置,由内部 id(uuid,
// 主键)构成。候选天然按落库时间访问,故用主键 id 作单列 keyset 并**降序**(最新
// 优先);id 仅活在不透明游标内部,绝不作为响应字段暴露。present 为 false 表示
// "从最新一条开始"。
type quoteCandidateCursor struct {
	present bool
	id      string
}

// quoteCandidateRow 把一条只读定价快照投影与其不透明游标令牌配对,仅在包内流转。
// 借此使 QuoteCandidate 保持纯白名单(不含任何内部 id 字段)。
type quoteCandidateRow struct {
	entry  QuoteCandidate
	cursor string
}

// QuoteCandidateRepository 是只读全局定价快照台账的仓储边界。方法为只读:它不直读
// 原始表,而是经 app 池调用 SECURITY DEFINER 函数(migrations/000060)。快照是全局
// 取证数据(无面向租户的公共寻址维度),scope 仅用于承载可信标记与执行上下限校验,
// SQL 内不施加 merchant 过滤(授权由服务层的 setting.read + PlatformAllowed 断言完成)。
type QuoteCandidateRepository interface {
	ListQuoteCandidates(
		ctx context.Context,
		scope AuthorizationScope,
		cursor quoteCandidateCursor,
		fetchLimit int,
	) ([]quoteCandidateRow, error)
}

// AdminQuoteCandidateReader 是定价快照台账只读 HTTP 处理器所依赖的窄边界。
type AdminQuoteCandidateReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[QuoteCandidate], error)
}

// AdminQuoteCandidateService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 QuoteCandidateRepository。调用方
// 自行拥有 context 截止时间;本服务从不新建或延长它。
type AdminQuoteCandidateService struct {
	repository QuoteCandidateRepository
}

func NewAdminQuoteCandidateService(
	repository QuoteCandidateRepository,
) (*AdminQuoteCandidateService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminQuoteCandidateService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)
// 分页列出全局定价快照台账。游标为不透明令牌(见 encodeQuoteCandidateCursor)。
func (service *AdminQuoteCandidateService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[QuoteCandidate], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[QuoteCandidate]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[QuoteCandidate]{}, err
	}
	limit, err := normalizeListOptions(options, validQuoteCandidateCursor)
	if err != nil {
		return Page[QuoteCandidate]{}, err
	}
	cursor, err := decodeQuoteCandidateCursorOptional(options.After)
	if err != nil {
		return Page[QuoteCandidate]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[QuoteCandidate]{}, err
	}
	// 全局平台取证数据只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的
	// 授予 fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而
	// 泄露全站定价快照台账。
	if !scope.PlatformAllowed {
		return Page[QuoteCandidate]{}, ErrForbidden
	}
	rows, err := service.repository.ListQuoteCandidates(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[QuoteCandidate]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validQuoteCandidate(row.entry) {
			return Page[QuoteCandidate]{}, ErrUnavailable
		}
	}
	return quoteCandidatePage(rows, limit), nil
}

func quoteCandidatePage(rows []quoteCandidateRow, limit int) Page[QuoteCandidate] {
	page := Page[QuoteCandidate]{Items: make([]QuoteCandidate, 0, min(len(rows), limit))}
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

// encodeQuoteCandidateCursor 把最后一条返回行的 keyset 位置(内部 id)编码为 base64url
// 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码即可还原
// 其中的内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源身份。
// 本端点刻意不提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeQuoteCandidateCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeQuoteCandidateCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeQuoteCandidateCursorOptional(token string) (quoteCandidateCursor, error) {
	if token == "" {
		return quoteCandidateCursor{}, nil
	}
	return decodeQuoteCandidateCursor(token)
}

// decodeQuoteCandidateCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态非法
// 一律 ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeQuoteCandidateCursor(token string) (quoteCandidateCursor, error) {
	if token == "" || len(token) > 128 {
		return quoteCandidateCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return quoteCandidateCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return quoteCandidateCursor{}, ErrInvalidRequest
	}
	return quoteCandidateCursor{present: true, id: id}, nil
}

// validQuoteCandidateCursor 是 normalizeListOptions 使用的游标格式校验器。
func validQuoteCandidateCursor(value string) bool {
	_, err := decodeQuoteCandidateCursor(value)
	return err == nil
}

// validQuoteCandidate 仅断言由数据库 CHECK 约束背书或形态可确定的不变量,避免对合法
// 但少见的数据误判为 503。版本 >= 1、pricing_currency_code / network / asset 大写形态、
// 各 bps ∈ [0,10000] 且三级 markup 之和 <= max_total_markup_bps、
// max_quote_age_seconds ∈ [1,86400]、min_source_count ∈ [1,16]、
// quote_commit_margin_seconds ∈ [0, max_quote_age_seconds]、rounding_mode 枚举、
// status ∈ {ACTIVE, CONSUMED} 且与 consumed_at 相干、时间窗口序,均有
// migrations/000023:128-188 的 CHECK 背书。汇率 / 金额仅做 numeric::text 的格式校验
// (validAmountText),不做数值范围或大小序断言(照 000058 的取舍,避免对合法数据误判
// 为 503,数值区间由 DB CHECK 背书)。consumed_at 可空,仅当存在(非 nil)时才施加校验。
func validQuoteCandidate(item QuoteCandidate) bool {
	if !validPricingCurrencyCode(item.PricingCurrencyCode) ||
		!validBoundedText(item.PaymentNetwork, 1, 20) ||
		!validBoundedText(item.PaymentAssetCode, 1, 20) ||
		item.MerchantVersion < 1 ||
		item.StoreVersion < 1 ||
		item.PairConfigVersion < 1 ||
		!validAmountText(item.PricingAmount) ||
		!validAmountText(item.MinRateSnapshot) ||
		!validAmountText(item.MaxRateSnapshot) ||
		!validAmountText(item.Rate) ||
		!validAmountText(item.CalculatedPaymentAmount) ||
		item.MaxQuoteAgeSeconds < 1 || item.MaxQuoteAgeSeconds > 86400 ||
		item.MinSourceCount < 1 || item.MinSourceCount > 16 ||
		item.MaxSourceDeviationBps < 0 || item.MaxSourceDeviationBps > 10000 ||
		item.MaxTotalMarkupBps < 0 || item.MaxTotalMarkupBps > 10000 ||
		item.QuoteCommitMarginSeconds < 0 ||
		item.QuoteCommitMarginSeconds > item.MaxQuoteAgeSeconds ||
		item.PlatformMarkupBps < 0 || item.PlatformMarkupBps > 10000 ||
		item.MerchantMarkupBps < 0 || item.MerchantMarkupBps > 10000 ||
		item.StoreMarkupBps < 0 || item.StoreMarkupBps > 10000 ||
		item.PlatformMarkupBps+item.MerchantMarkupBps+item.StoreMarkupBps >
			item.MaxTotalMarkupBps ||
		!validBoundedText(item.SourceName, 1, 80) ||
		!validStatus(item.RoundingMode, "CEILING", "HALF_UP", "HALF_EVEN") ||
		!validStatus(item.Status, "ACTIVE", "CONSUMED") {
		return false
	}
	// network / asset 大写不变量(ck_quote_candidate_identifiers 背书)。
	if item.PaymentNetwork != strings.ToUpper(item.PaymentNetwork) ||
		item.PaymentAssetCode != strings.ToUpper(item.PaymentAssetCode) {
		return false
	}
	// 时间窗口序(ck_quote_candidate_validity 背书):source_valid_until >
	// source_observed_at,quote_expires_at <= source_valid_until,consume_before <=
	// quote_expires_at,consume_before > created_at。
	if item.SourceObservedAt.IsZero() || item.SourceValidUntil.IsZero() ||
		item.QuoteExpiresAt.IsZero() || item.ConsumeBefore.IsZero() ||
		item.CreatedAt.IsZero() {
		return false
	}
	if !item.SourceValidUntil.After(item.SourceObservedAt) ||
		item.QuoteExpiresAt.After(item.SourceValidUntil) ||
		item.ConsumeBefore.After(item.QuoteExpiresAt) ||
		!item.ConsumeBefore.After(item.CreatedAt) {
		return false
	}
	// status 与消费字段相干(ck_quote_candidate_status 背书):ACTIVE ⇒ consumed_at 空;
	// CONSUMED ⇒ consumed_at 非空且 created_at <= consumed_at < consume_before。
	if item.Status == "ACTIVE" && item.ConsumedAt != nil {
		return false
	}
	if item.Status == "CONSUMED" {
		if item.ConsumedAt == nil ||
			item.ConsumedAt.Before(item.CreatedAt) ||
			!item.ConsumedAt.Before(item.ConsumeBefore) {
			return false
		}
	}
	if item.ConsumedAt != nil && item.ConsumedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminQuoteCandidateReader = (*AdminQuoteCandidateService)(nil)
