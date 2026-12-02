package tenant

import (
	"context"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读支付意图（订单）观测复用 invoice.read 权限：支付意图是发票的父资源，
// 能读发票即能读其订单外壳，无需新增任何权限或迁移（见
// migrations/000005_rbac_seed 中的 'invoice.read'）。

// PaymentIntent 仅包含面向管理员的公共、非密支付意图（订单）字段。所有内部
// 数据库标识（id / merchant_id / store_id / current_invoice_id /
// pricing_currency_id）、请求指纹（request_fingerprint）、回跳地址（return_url）
// 与 metadata 一律被排除在本传输模型之外。
//
// 与 Invoice / Wallet 一致：类型定义本身即白名单——结构体根本不含任何敏感字段，
// 仓储层也从不 SELECT 这些列，双重保证不泄露。payment_id 是支付意图的公共引用
// （非内部 UUID）。金额一律以数据库 numeric 的十进制文本原样返回（SQL 中 ::text
// 转换），避免浮点精度损失。
//
// payments.payment_intents 自身无 status 列——支付状态活在其当前发票上。为使
// 订单查询/导出真正可用（可按状态与金额观测，与 Invoice 只读端点口径对齐），
// current_* 字段经 LEFT JOIN payments.invoices ON invoices.id =
// intent.current_invoice_id 暴露当前发票的公共引用与状态/金额；这些列均在
// w2cpay_readonly 的列级授权白名单内（migrations/000004_runtime_grants
// :120-131）。当支付意图尚无发票（current_invoice_id 为 NULL）时，current_* 均以
// 空串归一并 omitempty。
type PaymentIntent struct {
	PaymentID              string    `json:"payment_id"`
	MerchantNo             string    `json:"merchant_no"`
	ExternalOrderID        string    `json:"external_order_id"`
	PricingCurrencyCode    string    `json:"pricing_currency_code"`
	PricingAmount          string    `json:"pricing_amount"`
	Description            string    `json:"description,omitempty"`
	InvoiceAttemptCount    int       `json:"invoice_attempt_count"`
	CurrentInvoiceNo       string    `json:"current_invoice_no,omitempty"`
	CurrentStatus          string    `json:"current_status,omitempty"`
	CurrentFundingOutcome  string    `json:"current_funding_outcome,omitempty"`
	ExpectedPaymentAmount  string    `json:"expected_payment_amount,omitempty"`
	ReceivedPaymentAmount  string    `json:"received_payment_amount,omitempty"`
	ConfirmedPaymentAmount string    `json:"confirmed_payment_amount,omitempty"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// PaymentIntentRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。方法为只读 SELECT。
type PaymentIntentRepository interface {
	ListPaymentIntents(
		ctx context.Context,
		scope AuthorizationScope,
		after string,
		fetchLimit int,
		filter OrderListFilter,
	) ([]PaymentIntent, error)
}

// AdminPaymentIntentReader 是支付意图只读 HTTP 处理器所依赖的窄边界。
type AdminPaymentIntentReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
		filter OrderListFilter,
	) (Page[PaymentIntent], error)
}

// AdminPaymentIntentService 从 Authorization 中精确提取一个 invoice.read 权限
// 范围，只把已授权的只读请求委派给 PaymentIntentRepository。调用方自行拥有
// context 截止时间；本服务从不新建或延长它。
type AdminPaymentIntentService struct {
	repository PaymentIntentRepository
}

func NewAdminPaymentIntentService(
	repository PaymentIntentRepository,
) (*AdminPaymentIntentService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminPaymentIntentService{repository: repository}, nil
}

// List 在 invoice.read 授权范围内按游标分页列出支付意图（订单）。游标为
// payment_id（唯一、可作稳定的排他游标），与 merchant_no / invoice_no 的游标
// 约定完全一致。
func (service *AdminPaymentIntentService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
	filter OrderListFilter,
) (Page[PaymentIntent], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[PaymentIntent]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[PaymentIntent]{}, err
	}
	limit, err := normalizeListOptions(options, validatePaymentID)
	if err != nil {
		return Page[PaymentIntent]{}, err
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return Page[PaymentIntent]{}, err
	}
	if !validOrderListFilter(filter) {
		return Page[PaymentIntent]{}, ErrInvalidRequest
	}
	items, err := service.repository.ListPaymentIntents(
		ctx,
		scope,
		options.After,
		limit+1,
		filter,
	)
	if err != nil {
		return Page[PaymentIntent]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validPaymentIntent(item) {
			return Page[PaymentIntent]{}, ErrUnavailable
		}
	}
	return paymentIntentPage(items, limit), nil
}

func paymentIntentPage(items []PaymentIntent, limit int) Page[PaymentIntent] {
	page := Page[PaymentIntent]{
		Items: make([]PaymentIntent, 0, min(len(items), limit)),
	}
	for index, item := range items {
		if index == limit {
			break
		}
		page.Items = append(page.Items, item)
	}
	if len(items) > limit && len(page.Items) > 0 {
		page.NextCursor = page.Items[len(page.Items)-1].PaymentID
	}
	return page
}

// validatePaymentID 与 internal/paymentintent 的公共资源 ID 约定保持一致：
// 前缀 pi_ 加 26 个 Crockford base32 字符（不含 I/L/O/U），共 29 字符。
// 它既作为分页游标（after）的格式校验，也作为返回项 payment_id 的形态断言。
func validatePaymentID(value string) bool {
	const prefix = "pi_"
	if len(value) != len(prefix)+26 || !strings.HasPrefix(value, prefix) {
		return false
	}
	for _, character := range []byte(value[len(prefix):]) {
		if !strings.ContainsRune(
			"0123456789ABCDEFGHJKMNPQRSTVWXYZ",
			rune(character),
		) {
			return false
		}
	}
	return true
}

// validPaymentIntent 仅断言由数据库约束背书或形态可确定的不变量，避免对合法但
// 少见的数据误判为 503。current_* 字段来自可空的当前发票关联：仅当存在（非空）
// 时才施加对应枚举/格式校验，缺失（空串）合法放行。金额仅做 numeric::text 的
// 格式校验，不做数值范围断言。
func validPaymentIntent(item PaymentIntent) bool {
	if !validatePaymentID(item.PaymentID) ||
		!validateMerchantNo(item.MerchantNo) ||
		item.ExternalOrderID == "" ||
		!validFreeText(item.ExternalOrderID, 128) ||
		!validBoundedText(item.PricingCurrencyCode, 1, 20) ||
		!validAmountText(item.PricingAmount) ||
		item.InvoiceAttemptCount < 0 ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	if item.Description != "" && !validFreeText(item.Description, 500) {
		return false
	}
	if item.CurrentInvoiceNo != "" && !validateInvoiceNo(item.CurrentInvoiceNo) {
		return false
	}
	if item.CurrentStatus != "" &&
		!validStatus(item.CurrentStatus, invoiceStatusValues...) {
		return false
	}
	if item.CurrentFundingOutcome != "" &&
		!validStatus(item.CurrentFundingOutcome, fundingOutcomeValues...) {
		return false
	}
	if item.ExpectedPaymentAmount != "" && !validAmountText(item.ExpectedPaymentAmount) {
		return false
	}
	if item.ReceivedPaymentAmount != "" && !validAmountText(item.ReceivedPaymentAmount) {
		return false
	}
	if item.ConfirmedPaymentAmount != "" && !validAmountText(item.ConfirmedPaymentAmount) {
		return false
	}
	return true
}

var _ AdminPaymentIntentReader = (*AdminPaymentIntentService)(nil)
