package tenant

import (
	"context"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// permissionInvoiceRead 是只读发票（列表 / 详情 / 状态历史）所需的权限。
// 它已在 RBAC 种子中播种（见 migrations/000005_rbac_seed 中的
// 'invoice.read'），因此本能力无需新增任何权限或迁移。
const permissionInvoiceRead = "invoice.read"

// Invoice 仅包含面向管理员的公共、非密发票字段。所有内部数据库标识
// （id / merchant_id / store_id / wallet_id / chain_asset_id /
// payment_intent_id / exchange_rate_quote_id / supersedes_invoice_id）、
// 结账令牌材料（checkout_token_*）、payment_address_canonical、client_ip
// 以及 metadata_snapshot 一律被排除在本传输模型之外。
//
// 与 Merchant / Store / APIKeyMetadata 一致：类型定义本身即白名单——
// 结构体根本不含任何敏感字段，仓储层也从不 SELECT 这些列，双重保证不泄露。
// 金额一律以数据库 numeric 的十进制文本原样返回（SQL 中 ::text 转换），
// 避免浮点精度损失。
type Invoice struct {
	InvoiceNo              string     `json:"invoice_no"`
	PaymentID              string     `json:"payment_id"`
	AttemptNo              int        `json:"attempt_no"`
	Network                string     `json:"network"`
	Asset                  string     `json:"asset"`
	TokenContract          string     `json:"token_contract"`
	AssetDecimals          int        `json:"asset_decimals"`
	PaymentAddress         string     `json:"payment_address"`
	BasePaymentAmount      string     `json:"base_payment_amount"`
	ExpectedPaymentAmount  string     `json:"expected_payment_amount"`
	ReceivedPaymentAmount  string     `json:"received_payment_amount"`
	ConfirmedPaymentAmount string     `json:"confirmed_payment_amount"`
	ExchangeRate           string     `json:"exchange_rate"`
	RateSource             string     `json:"rate_source"`
	Status                 string     `json:"status"`
	FundingOutcome         string     `json:"funding_outcome"`
	ReviewRequired         bool       `json:"review_required"`
	Version                int64      `json:"version"`
	CreatedAt              time.Time  `json:"created_at"`
	DetectedAt             *time.Time `json:"detected_at,omitempty"`
	PaidAt                 *time.Time `json:"paid_at,omitempty"`
	ExpiresAt              time.Time  `json:"expires_at"`
	ExpiredAt              *time.Time `json:"expired_at,omitempty"`
	CancelledAt            *time.Time `json:"cancelled_at,omitempty"`
	MatchingUntil          time.Time  `json:"matching_until"`
	ReuseAfter             time.Time  `json:"reuse_after"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

// InvoiceStatusHistoryEntry 是单条发票状态迁移的公共只读投影。
// 刻意排除内部标识与自由数据：cause_id（内部 UUID）、
// actor_user_id（内部用户 UUID）与 snapshot（可能含内部快照）均不返回。
type InvoiceStatusHistoryEntry struct {
	FromStatus     string    `json:"from_status,omitempty"`
	ToStatus       string    `json:"to_status"`
	InvoiceVersion int64     `json:"invoice_version"`
	CauseType      string    `json:"cause_type"`
	ActorType      string    `json:"actor_type"`
	ReasonCode     string    `json:"reason_code"`
	Reason         string    `json:"reason,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// InvoiceRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。所有方法均为只读 SELECT。
type InvoiceRepository interface {
	ListInvoices(
		ctx context.Context,
		scope AuthorizationScope,
		after string,
		fetchLimit int,
		filter OrderListFilter,
	) ([]Invoice, error)
	GetInvoice(
		ctx context.Context,
		scope AuthorizationScope,
		invoiceNo string,
	) (Invoice, error)
	ListInvoiceStatusHistory(
		ctx context.Context,
		scope AuthorizationScope,
		invoiceNo string,
		afterVersion int64,
		fetchLimit int,
	) ([]InvoiceStatusHistoryEntry, error)
}

// AdminInvoiceReader 是发票只读 HTTP 处理器所依赖的窄边界。
type AdminInvoiceReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
		filter OrderListFilter,
	) (Page[Invoice], error)
	Resolve(
		ctx context.Context,
		authorization *auth.Authorization,
		invoiceNo string,
	) (Invoice, error)
	ListStatusHistory(
		ctx context.Context,
		authorization *auth.Authorization,
		invoiceNo string,
		options ListOptions,
	) (Page[InvoiceStatusHistoryEntry], error)
}

// AdminInvoiceService 从 Authorization 中精确提取一个 invoice.read 权限范围，
// 只把已授权的只读请求委派给 InvoiceRepository。调用方自行拥有 context 截止
// 时间；本服务从不新建或延长它。
type AdminInvoiceService struct {
	repository InvoiceRepository
}

func NewAdminInvoiceService(
	repository InvoiceRepository,
) (*AdminInvoiceService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminInvoiceService{repository: repository}, nil
}

// List 在 invoice.read 授权范围内按游标分页列出发票。
// 游标为 invoice_no（唯一、可作稳定的排他游标），与 merchant_no /
// store_no / key_id 的游标约定完全一致。
func (service *AdminInvoiceService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
	filter OrderListFilter,
) (Page[Invoice], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[Invoice]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[Invoice]{}, err
	}
	limit, err := normalizeListOptions(options, validateInvoiceNo)
	if err != nil {
		return Page[Invoice]{}, err
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return Page[Invoice]{}, err
	}
	// 防御性后置校验：非法过滤器（状态越界 / 时间区间倒置）在进入仓储前即拒，
	// 与 HTTP 层解析校验互为纵深。
	if !validOrderListFilter(filter) {
		return Page[Invoice]{}, ErrInvalidRequest
	}
	items, err := service.repository.ListInvoices(
		ctx,
		scope,
		options.After,
		limit+1,
		filter,
	)
	if err != nil {
		return Page[Invoice]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validInvoice(item) {
			return Page[Invoice]{}, ErrUnavailable
		}
	}
	return invoicePage(items, limit), nil
}

// Resolve 在 invoice.read 授权范围内解析单张发票详情。
// 仓储层在同一条 SQL 内施加范围约束；无匹配行（不存在或不在范围内）
// 统一返回 ErrNotFound（404），避免跨租户枚举泄露。
func (service *AdminInvoiceService) Resolve(
	ctx context.Context,
	authorization *auth.Authorization,
	invoiceNo string,
) (Invoice, error) {
	if service == nil || isNilDependency(service.repository) {
		return Invoice{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Invoice{}, err
	}
	if !validateInvoiceNo(invoiceNo) {
		return Invoice{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return Invoice{}, err
	}
	item, err := service.repository.GetInvoice(ctx, scope, invoiceNo)
	if err != nil {
		return Invoice{}, normalizeRepositoryError(ctx, err)
	}
	if !validInvoice(item) || item.InvoiceNo != invoiceNo {
		return Invoice{}, ErrUnavailable
	}
	return item, nil
}

// ListStatusHistory 在 invoice.read 授权范围内按 invoice_version 游标分页
// 列出某张发票的状态迁移历史。历史表本身不含 merchant_id，故仓储层通过
// JOIN payments.invoices 在同一条 SQL 内施加范围约束；发票不存在或不在
// 范围内时返回 ErrNotFound（404）。
func (service *AdminInvoiceService) ListStatusHistory(
	ctx context.Context,
	authorization *auth.Authorization,
	invoiceNo string,
	options ListOptions,
) (Page[InvoiceStatusHistoryEntry], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[InvoiceStatusHistoryEntry]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[InvoiceStatusHistoryEntry]{}, err
	}
	if !validateInvoiceNo(invoiceNo) {
		return Page[InvoiceStatusHistoryEntry]{}, ErrInvalidRequest
	}
	limit, err := normalizeListOptions(
		options,
		validInvoiceStatusHistoryCursor,
	)
	if err != nil {
		return Page[InvoiceStatusHistoryEntry]{}, err
	}
	// 游标为上一页最后一条的 invoice_version（正整数），0 表示从头开始。
	var afterVersion int64
	if options.After != "" {
		parsed, parseErr := strconv.ParseInt(options.After, 10, 64)
		if parseErr != nil || parsed < 1 {
			return Page[InvoiceStatusHistoryEntry]{}, ErrInvalidRequest
		}
		afterVersion = parsed
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return Page[InvoiceStatusHistoryEntry]{}, err
	}
	items, err := service.repository.ListInvoiceStatusHistory(
		ctx,
		scope,
		invoiceNo,
		afterVersion,
		limit+1,
	)
	if err != nil {
		return Page[InvoiceStatusHistoryEntry]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validInvoiceStatusHistoryEntry(item) {
			return Page[InvoiceStatusHistoryEntry]{}, ErrUnavailable
		}
	}
	return invoiceStatusHistoryPage(items, limit), nil
}

func invoicePage(items []Invoice, limit int) Page[Invoice] {
	page := Page[Invoice]{Items: make([]Invoice, 0, min(len(items), limit))}
	for index, item := range items {
		if index == limit {
			break
		}
		page.Items = append(page.Items, item)
	}
	if len(items) > limit && len(page.Items) > 0 {
		page.NextCursor = page.Items[len(page.Items)-1].InvoiceNo
	}
	return page
}

func invoiceStatusHistoryPage(
	items []InvoiceStatusHistoryEntry,
	limit int,
) Page[InvoiceStatusHistoryEntry] {
	page := Page[InvoiceStatusHistoryEntry]{
		Items: make([]InvoiceStatusHistoryEntry, 0, min(len(items), limit)),
	}
	for index, item := range items {
		if index == limit {
			break
		}
		page.Items = append(page.Items, item)
	}
	if len(items) > limit && len(page.Items) > 0 {
		page.NextCursor = strconv.FormatInt(
			page.Items[len(page.Items)-1].InvoiceVersion,
			10,
		)
	}
	return page
}

// validateInvoiceNo 与 cmd/api 中 step-up 路径的 invoice 引用校验保持一致：
// 前缀 inv_，长度 8..40，字符集 [a-zA-Z0-9_-]，无首尾空白。
func validateInvoiceNo(value string) bool {
	if len(value) < 8 ||
		len(value) > 40 ||
		len(value) <= len("inv_") ||
		value[:len("inv_")] != "inv_" {
		return false
	}
	for _, character := range []byte(value) {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '_', character == '-':
		default:
			return false
		}
	}
	return true
}

// validInvoiceStatusHistoryCursor 校验状态历史游标为规范正十进制整数
// （invoice_version），拒绝前导零与超长输入。
func validInvoiceStatusHistoryCursor(value string) bool {
	if value == "" || len(value) > 19 {
		return false
	}
	if value[0] == '0' {
		return false
	}
	for _, character := range []byte(value) {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

var invoiceStatusValues = []string{
	"PENDING", "DETECTED", "PARTIAL", "CONFIRMING", "PAID",
	"OVERPAID", "EXPIRED", "CANCELLED", "MANUAL_REVIEW", "REFUNDED",
}

// fundingOutcomeValues 是发票结算结果的规范枚举，恰由迁移 000002 的
// ck_invoices_funding_outcome CHECK (funding_outcome IN ('NONE','PARTIAL','EXACT',
// 'OVERPAID')) 背书。单一事实来源：既作返回项后置校验，也作 OrderListFilter 的
// funding_outcome 过滤白名单。'NONE' = 尚未结算/无结果。
var fundingOutcomeValues = []string{"NONE", "PARTIAL", "EXACT", "OVERPAID"}

func validInvoice(item Invoice) bool {
	return validateInvoiceNo(item.InvoiceNo) &&
		validBoundedText(item.PaymentID, 1, 40) &&
		item.AttemptNo >= 1 &&
		validBoundedText(item.Network, 1, 20) &&
		validBoundedText(item.Asset, 1, 20) &&
		validBoundedText(item.TokenContract, 1, 96) &&
		item.AssetDecimals >= 0 &&
		item.AssetDecimals <= 36 &&
		validBoundedText(item.PaymentAddress, 1, 96) &&
		validAmountText(item.BasePaymentAmount) &&
		validAmountText(item.ExpectedPaymentAmount) &&
		validAmountText(item.ReceivedPaymentAmount) &&
		validAmountText(item.ConfirmedPaymentAmount) &&
		validAmountText(item.ExchangeRate) &&
		validBoundedText(item.RateSource, 1, 80) &&
		validStatus(item.Status, invoiceStatusValues...) &&
		validStatus(item.FundingOutcome, fundingOutcomeValues...) &&
		item.Version >= 1 &&
		!item.CreatedAt.IsZero() &&
		!item.ExpiresAt.IsZero() &&
		!item.MatchingUntil.IsZero() &&
		!item.ReuseAfter.IsZero() &&
		!item.UpdatedAt.IsZero() &&
		!item.UpdatedAt.Before(item.CreatedAt)
}

func validInvoiceStatusHistoryEntry(item InvoiceStatusHistoryEntry) bool {
	if item.FromStatus != "" &&
		!validStatus(item.FromStatus, invoiceStatusValues...) {
		return false
	}
	return validStatus(item.ToStatus, invoiceStatusValues...) &&
		item.InvoiceVersion >= 1 &&
		validStatus(item.CauseType, "CHAIN_EVENT", "EXPIRY", "ADMIN", "REORG", "SYSTEM") &&
		validStatus(item.ActorType, "SYSTEM", "USER") &&
		validBoundedText(item.ReasonCode, 1, 64) &&
		validFreeText(item.Reason, 1000) &&
		!item.CreatedAt.IsZero()
}

// validAmountText 校验来自 numeric::text 的金额字符串：仅允许十进制数字与
// 至多一个小数点（numeric 的文本输出不会使用科学计数法），长度受限。
// 刻意不做数值范围断言，以免对合法数据误判为 503。
func validAmountText(value string) bool {
	if value == "" || len(value) > 80 {
		return false
	}
	dotSeen := false
	for _, character := range []byte(value) {
		switch {
		case character >= '0' && character <= '9':
		case character == '.' && !dotSeen:
			dotSeen = true
		default:
			return false
		}
	}
	return true
}

// validFreeText 用于可能含空白的自由文本（如 reason）：仅校验 UTF-8 合法性
// 与最大 rune 长度，不强制 TrimSpace。
func validFreeText(value string, maximum int) bool {
	return utf8.ValidString(value) &&
		utf8.RuneCountInString(value) <= maximum
}

var _ AdminInvoiceReader = (*AdminInvoiceService)(nil)
