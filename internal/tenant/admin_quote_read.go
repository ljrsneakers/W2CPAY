package tenant

import (
	"context"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读发票汇率报价（快照）观测复用 invoice.read 权限：报价是发票的子资源，能读
// 发票即能读其汇率报价，无需新增任何权限或迁移（见 migrations/000005_rbac_seed
// 中的 'invoice.read'）。报价与发票 1:1 关联——payments.invoices.exchange_rate_quote_id
// 为 NOT NULL UNIQUE（见 migrations/000002），故每张发票恰好对应一条
// pricing.exchange_rate_quotes 报价，本端点为单对象解析。

// InvoiceExchangeRateQuote 仅包含面向管理员的公共、非密汇率报价快照字段：报价编号、
// 汇率与其上下界快照、来源与来源时间窗、平台/商户/门店三档加成、取整模式，以及
// 计价/支付金额快照与生命周期时间。所有内部数据库标识
// （id / pricing_currency_id / rate_pair_id / payment_chain_asset_id）以及未被授权的
// 原始来源汇率载荷（source_rates jsonb）一律被排除在本传输模型之外。
//
// 与 Invoice / Wallet / Allocation 一致：类型定义本身即白名单——结构体根本不含任何
// 敏感字段，仓储层也从不 SELECT 这些列，双重保证不泄露。invoice_no 是父发票的公共
// 引用（非内部 UUID），quote_no 是报价的公共业务键。金额与汇率一律以数据库 numeric
// 的十进制文本原样返回（SQL 中 ::text 转换），避免浮点精度损失。
//
// consumed_at 可空：报价在被发票消费（锁定）前为 NULL，此时以指针 + omitempty 表达
// 缺失，绝不误判为 503。
type InvoiceExchangeRateQuote struct {
	InvoiceNo               string     `json:"invoice_no"`
	QuoteNo                 string     `json:"quote_no"`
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

// QuoteRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，绝不先加载
// 未受范围约束的资源再在应用层过滤。方法为只读 SELECT，且报价按其父发票的归属
// merchant 作用域过滤。
type QuoteRepository interface {
	GetQuote(
		ctx context.Context,
		scope AuthorizationScope,
		invoiceNo string,
	) (InvoiceExchangeRateQuote, error)
}

// AdminQuoteReader 是报价只读 HTTP 处理器所依赖的窄边界。
type AdminQuoteReader interface {
	Resolve(
		ctx context.Context,
		authorization *auth.Authorization,
		invoiceNo string,
	) (InvoiceExchangeRateQuote, error)
}

// AdminQuoteService 从 Authorization 中精确提取一个 invoice.read 权限范围，只把
// 已授权的只读请求委派给 QuoteRepository。调用方自行拥有 context 截止时间；本服务
// 从不新建或延长它。
type AdminQuoteService struct {
	repository QuoteRepository
}

func NewAdminQuoteService(
	repository QuoteRepository,
) (*AdminQuoteService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminQuoteService{repository: repository}, nil
}

// Resolve 在 invoice.read 授权范围内解析指定发票的汇率报价（单对象，与发票 1:1）。
// 仓储层在同一条 SQL 内施加范围约束；无匹配行（发票不存在 / 不在范围内）统一返回
// ErrNotFound（404），避免跨租户枚举。
func (service *AdminQuoteService) Resolve(
	ctx context.Context,
	authorization *auth.Authorization,
	invoiceNo string,
) (InvoiceExchangeRateQuote, error) {
	if service == nil || isNilDependency(service.repository) {
		return InvoiceExchangeRateQuote{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return InvoiceExchangeRateQuote{}, err
	}
	if !validateInvoiceNo(invoiceNo) {
		return InvoiceExchangeRateQuote{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return InvoiceExchangeRateQuote{}, err
	}
	item, err := service.repository.GetQuote(ctx, scope, invoiceNo)
	if err != nil {
		return InvoiceExchangeRateQuote{}, normalizeRepositoryError(ctx, err)
	}
	if !validInvoiceExchangeRateQuote(item) || item.InvoiceNo != invoiceNo {
		return InvoiceExchangeRateQuote{}, ErrUnavailable
	}
	return item, nil
}

// validInvoiceExchangeRateQuote 仅断言由数据库 CHECK 约束背书或形态可确定的不变量，
// 避免对合法但少见的数据误判为 503。rounding_mode 有 CHECK 枚举背书；三档 markup 有
// CHECK (0..10000) 背书；rate>0 且 min<=rate<=max、金额>0、source_valid_until>=
// source_observed_at 且 expires_at>=created_at 均有 CHECK 背书（见
// migrations/000002:553-597）。pair_config_version 无 CHECK 约束，故仅做非负形态校验，
// 不做范围断言。金额 / 汇率仅做 numeric::text 的格式校验（validAmountText），不做数值
// 范围断言。consumed_at 可空，仅当存在（非 nil）时才施加非零校验。
func validInvoiceExchangeRateQuote(item InvoiceExchangeRateQuote) bool {
	if !validateInvoiceNo(item.InvoiceNo) ||
		!validBoundedText(item.QuoteNo, 1, 40) ||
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
	if item.ConsumedAt != nil && item.ConsumedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminQuoteReader = (*AdminQuoteService)(nil)
