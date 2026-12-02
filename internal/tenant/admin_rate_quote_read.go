package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// RateQuote 仅包含面向管理员的公共、非密全局汇率报价（快照）字段。报价
// （pricing.exchange_rate_quotes）是平台按受信来源计算出的**全局报价台账**——
// 每条记录是某个计价币种↔支付链上资产在某一时刻算得的报价快照，携带汇率与其
// 上下界、来源与来源时间窗、平台/商户/门店三档加成、取整模式，以及计价/支付金额
// 快照与生命周期时间。报价台账无 merchant_id 列、属平台级观测数据，其读授权归属
// setting.read（与币种 / 链上资产 / 汇率对 / rate provider 同属"平台引用/配置/
// 观测"一类），并在服务层断言平台范围。
//
// 本类型是**全局报价注册表**列表投影，刻意区别于既有 InvoiceExchangeRateQuote
// （admin_quote_read.go：以 invoice.read 授权、按 invoice_no 1:1 解析某发票锁定的
// 报价）——本行是全平台报价台账的分页列表。
//
// 内部数据库标识与未授权载荷一律排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 取出用于构造不透明游标，绝不进入响应）、
//     pricing_currency_id（改以关联的公共 pricing_currency_code 暴露）、
//     rate_pair_id、payment_chain_asset_id（改以关联链上资产的 network / chain_id /
//     asset_code 暴露）。
//   - source_rates（jsonb 原始来源汇率载荷）：未被授权给 w2cpay_readonly
//     （列级授权见 migrations/000004:136-143），绝不 SELECT / 投影。
//
// quote_no 是报价的公共业务键。金额与汇率一律以数据库 numeric 的十进制文本原样
// 返回（SQL 中 ::text），避免浮点精度损失。consumed_at 可空：报价在被发票消费
// （锁定）前为 NULL，以指针 + omitempty 表达缺失，绝不误判为 503。
type RateQuote struct {
	QuoteNo                 string     `json:"quote_no"`
	PricingCurrencyCode     string     `json:"pricing_currency_code"`
	PaymentNetwork          string     `json:"payment_network"`
	PaymentChainID          string     `json:"payment_chain_id"`
	PaymentAssetCode        string     `json:"payment_asset_code"`
	PairConfigVersion       int        `json:"pair_config_version"`
	Rate                    string     `json:"rate"`
	SourceName              string     `json:"source_name"`
	MinRateSnapshot         string     `json:"min_rate_snapshot"`
	MaxRateSnapshot         string     `json:"max_rate_snapshot"`
	SourceObservedAt        time.Time  `json:"source_observed_at"`
	SourceValidUntil        time.Time  `json:"source_valid_until"`
	PlatformMarkupBps       int        `json:"platform_markup_bps"`
	MerchantMarkupBps       int        `json:"merchant_markup_bps"`
	StoreMarkupBps          int        `json:"store_markup_bps"`
	RoundingMode            string     `json:"rounding_mode"`
	QuotedPricingAmount     string     `json:"quoted_pricing_amount"`
	CalculatedPaymentAmount string     `json:"calculated_payment_amount"`
	ExpiresAt               time.Time  `json:"expires_at"`
	ConsumedAt              *time.Time `json:"consumed_at,omitempty"`
	CreatedAt               time.Time  `json:"created_at"`
}

// rateQuoteCursor 是报价台账列表的稳定 keyset 游标位置，由内部 id（uuid_v7，
// 时间单调、唯一）构成。报价的公共业务键 quote_no 虽唯一，但台账天然按时间访问，
// 故用 uuid_v7 内部 id 作单列 keyset 并**降序**（最新优先）；id 仅活在不透明游标
// 内部，绝不作为响应字段暴露。present 为 false 表示"从最新一条开始"。
type rateQuoteCursor struct {
	present bool
	id      string
}

// rateQuoteRow 把一条只读报价投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 RateQuote 保持纯白名单（不含任何内部 id 字段）。
type rateQuoteRow struct {
	entry  RateQuote
	cursor string
}

// RateQuoteRepository 是只读全局报价台账的仓储边界。方法为只读 SELECT。报价台账是
// 全局观测数据（无 merchant 维度），scope 仅用于承载可信标记与执行上下限校验，
// SQL 内不施加 merchant 过滤（授权由服务层的 setting.read + PlatformAllowed 断言
// 完成）。
type RateQuoteRepository interface {
	ListRateQuotes(
		ctx context.Context,
		scope AuthorizationScope,
		cursor rateQuoteCursor,
		fetchLimit int,
		filter RateQuoteListFilter,
	) ([]rateQuoteRow, error)
}

// AdminRateQuoteReader 是报价台账只读 HTTP 处理器所依赖的窄边界。
type AdminRateQuoteReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
		filter RateQuoteListFilter,
	) (Page[RateQuote], error)
}

// AdminRateQuoteService 从 Authorization 中精确提取一个 setting.read 权限范围，
// 断言其为平台范围后，只把已授权的只读请求委派给 RateQuoteRepository。调用方自行
// 拥有 context 截止时间；本服务从不新建或延长它。
type AdminRateQuoteService struct {
	repository RateQuoteRepository
}

func NewAdminRateQuoteService(
	repository RateQuoteRepository,
) (*AdminRateQuoteService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRateQuoteService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标（内部 id 降序、最新优先）
// 分页列出全局报价台账。游标为不透明令牌（见 encodeRateQuoteCursor）。filter 是
// 可选的服务端过滤（零值不过滤）：它只作为附加 WHERE 谓词收窄结果，绝不参与授权
// 范围计算，也绝不改变 ORDER BY / 游标语义。
func (service *AdminRateQuoteService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
	filter RateQuoteListFilter,
) (Page[RateQuote], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[RateQuote]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[RateQuote]{}, err
	}
	limit, err := normalizeListOptions(options, validRateQuoteCursor)
	if err != nil {
		return Page[RateQuote]{}, err
	}
	cursor, err := decodeRateQuoteCursorOptional(options.After)
	if err != nil {
		return Page[RateQuote]{}, err
	}
	// 过滤在授权范围解析之前做纵深校验：非法过滤参数一律 ErrInvalidRequest（400），
	// 绝不因取值异常而静默放宽或降级为全量。
	if !validRateQuoteListFilter(filter) {
		return Page[RateQuote]{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[RateQuote]{}, err
	}
	// 全局平台观测数据只应由平台范围的 setting.read 读取：对任何仅 merchant 范围的
	// 授予 fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而
	// 泄露全站报价台账。
	if !scope.PlatformAllowed {
		return Page[RateQuote]{}, ErrForbidden
	}
	rows, err := service.repository.ListRateQuotes(ctx, scope, cursor, limit+1, filter)
	if err != nil {
		return Page[RateQuote]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validRateQuote(row.entry) {
			return Page[RateQuote]{}, ErrUnavailable
		}
	}
	return rateQuotePage(rows, limit), nil
}

func rateQuotePage(rows []rateQuoteRow, limit int) Page[RateQuote] {
	page := Page[RateQuote]{Items: make([]RateQuote, 0, min(len(rows), limit))}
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

// encodeRateQuoteCursor 把最后一条返回行的 keyset 位置（内部 id）编码为 base64url
// 不透明分页令牌。它是一个分页位置、而非保密边界：base64url 可逆，客户端解码即可
// 还原其中的内部 id，故客户端必须把它当作不透明串处理，不得据此推断或复用任何资源
// 身份。本端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为响应字段暴露。
func encodeRateQuoteCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeRateQuoteCursorOptional 允许空游标（present=false，表示从最新一条开始）。
func decodeRateQuoteCursorOptional(token string) (rateQuoteCursor, error) {
	if token == "" {
		return rateQuoteCursor{}, nil
	}
	return decodeRateQuoteCursor(token)
}

// decodeRateQuoteCursor 解析并严格校验不透明游标令牌，还原内部 id。任何形态非法
// 一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeRateQuoteCursor(token string) (rateQuoteCursor, error) {
	if token == "" || len(token) > 128 {
		return rateQuoteCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return rateQuoteCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return rateQuoteCursor{}, ErrInvalidRequest
	}
	return rateQuoteCursor{present: true, id: id}, nil
}

// validRateQuoteCursor 是 normalizeListOptions 使用的游标格式校验器。
func validRateQuoteCursor(value string) bool {
	_, err := decodeRateQuoteCursor(value)
	return err == nil
}

// validRateQuote 仅断言由数据库 CHECK 约束背书或形态可确定的不变量，避免对合法但
// 少见的数据误判为 503。rounding_mode 有 CHECK 枚举背书；三档 markup 有 CHECK
// (0..10000) 背书；rate>0 且 min<=rate<=max、金额>0、source_valid_until>=
// source_observed_at 且 expires_at>=created_at 均有 CHECK 背书（见
// migrations/000002:576-597）。network / asset_code 大写不变量由 chain.chain_assets
// DDL CHECK 背书。pair_config_version 无 CHECK 约束，仅做非负形态校验。金额 / 汇率
// 仅做 numeric::text 的格式校验（validAmountText），不做数值范围断言。consumed_at
// 可空，仅当存在（非 nil）时才施加非零校验。
func validRateQuote(item RateQuote) bool {
	if !validBoundedText(item.QuoteNo, 1, 40) ||
		!validPricingCurrencyCode(item.PricingCurrencyCode) ||
		!validBoundedText(item.PaymentNetwork, 1, 20) ||
		!validBoundedText(item.PaymentChainID, 1, 64) ||
		!validBoundedText(item.PaymentAssetCode, 1, 20) ||
		item.PairConfigVersion < 0 ||
		!validAmountText(item.Rate) ||
		!validBoundedText(item.SourceName, 1, 80) ||
		!validAmountText(item.MinRateSnapshot) ||
		!validAmountText(item.MaxRateSnapshot) ||
		!validAmountText(item.QuotedPricingAmount) ||
		!validAmountText(item.CalculatedPaymentAmount) ||
		item.PlatformMarkupBps < 0 || item.PlatformMarkupBps > 10000 ||
		item.MerchantMarkupBps < 0 || item.MerchantMarkupBps > 10000 ||
		item.StoreMarkupBps < 0 || item.StoreMarkupBps > 10000 ||
		!validStatus(item.RoundingMode, "CEILING", "HALF_UP", "HALF_EVEN") ||
		item.SourceObservedAt.IsZero() || item.SourceValidUntil.IsZero() ||
		item.SourceValidUntil.Before(item.SourceObservedAt) ||
		item.ExpiresAt.IsZero() || item.CreatedAt.IsZero() ||
		item.ExpiresAt.Before(item.CreatedAt) {
		return false
	}
	// network / asset_code 大写不变量（chain_assets DDL CHECK 背书）。
	if item.PaymentNetwork != strings.ToUpper(item.PaymentNetwork) ||
		item.PaymentAssetCode != strings.ToUpper(item.PaymentAssetCode) {
		return false
	}
	if item.ConsumedAt != nil && item.ConsumedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminRateQuoteReader = (*AdminRateQuoteService)(nil)
