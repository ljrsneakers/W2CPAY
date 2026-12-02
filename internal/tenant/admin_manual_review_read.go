package tenant

import (
	"context"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读人工审查案（manual review case）观测复用 invoice.read 权限：人工审查案挂在
// 发票 / 支付意图这条资金链上，能读发票即能读其关联的审查案外壳，无需新增任何
// 权限或迁移（见 migrations/000005_rbac_seed 中的 'invoice.read'，本包常量
// permissionInvoiceRead）。

// ManualReviewCase 仅包含面向管理员的公共、非密人工审查案字段。所有内部数据库
// 标识（id / merchant_id / store_id / invoice_id / transaction_id /
// assigned_user_id）与敏感材料（risk_snapshot）一律被排除在本传输模型之外。
//
// 与 Invoice / PaymentIntent 一致：类型定义本身即白名单——结构体根本不含任何
// 内部标识或敏感字段，仓储层也从不 SELECT 这些列，双重保证不泄露。merchant_no /
// invoice_no 来自关联的公共引用（而非内部 UUID）。可空时间列（watcher_safe_at /
// resolved_at）以 *time.Time + omitempty 表达，缺失时不出现在 JSON 中，口径与
// Invoice 的可空时间列（detected_at / paid_at / expired_at / cancelled_at）完全
// 一致。可空的文本 / 状态列经 SQL COALESCE 归一化为空串并 omitempty。
type ManualReviewCase struct {
	CaseNo                    string     `json:"case_no"`
	MerchantNo                string     `json:"merchant_no"`
	InvoiceNo                 string     `json:"invoice_no,omitempty"`
	ReasonCode                string     `json:"reason_code"`
	Status                    string     `json:"status"`
	OpenedFromStatus          string     `json:"opened_from_status,omitempty"`
	OriginalCancellationValid bool       `json:"original_cancellation_valid"`
	PendingChainWork          bool       `json:"pending_chain_work"`
	WatcherSafeAt             *time.Time `json:"watcher_safe_at,omitempty"`
	ResolutionType            string     `json:"resolution_type,omitempty"`
	ResolutionCode            string     `json:"resolution_code,omitempty"`
	ResolutionReason          string     `json:"resolution_reason,omitempty"`
	CreatedAt                 time.Time  `json:"created_at"`
	ResolvedAt                *time.Time `json:"resolved_at,omitempty"`
}

// ManualReviewCaseRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。方法均为只读 SELECT。
type ManualReviewCaseRepository interface {
	ListManualReviewCases(
		ctx context.Context,
		scope AuthorizationScope,
		after string,
		fetchLimit int,
		filter ManualReviewCaseListFilter,
	) ([]ManualReviewCase, error)
	GetManualReviewCase(
		ctx context.Context,
		scope AuthorizationScope,
		caseNo string,
	) (ManualReviewCase, error)
}

// AdminManualReviewCaseReader 是人工审查案只读 HTTP 处理器所依赖的窄边界。
type AdminManualReviewCaseReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
		filter ManualReviewCaseListFilter,
	) (Page[ManualReviewCase], error)
	Get(
		ctx context.Context,
		authorization *auth.Authorization,
		caseNo string,
	) (ManualReviewCase, error)
}

// AdminManualReviewCaseService 从 Authorization 中精确提取一个 invoice.read 权限
// 范围，只把已授权的只读请求委派给 ManualReviewCaseRepository。调用方自行拥有
// context 截止时间；本服务从不新建或延长它。授权范围只从已鉴权的 Authorization
// 快照推导——查询参数 / 路径参数（游标、case_no）绝不参与范围计算。
type AdminManualReviewCaseService struct {
	repository ManualReviewCaseRepository
}

func NewAdminManualReviewCaseService(
	repository ManualReviewCaseRepository,
) (*AdminManualReviewCaseService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminManualReviewCaseService{repository: repository}, nil
}

// List 在 invoice.read 授权范围内按游标分页列出人工审查案。游标为 case_no
// （唯一、字典序稳定，可作稳定的排他游标），与 merchant_no / invoice_no /
// payment_id 的游标约定完全一致。可选的服务端过滤器（filter）只作为附加 WHERE
// 谓词收窄结果，绝不参与授权范围计算（scope-not-from-query），也绝不改变游标语义。
func (service *AdminManualReviewCaseService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
	filter ManualReviewCaseListFilter,
) (Page[ManualReviewCase], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[ManualReviewCase]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[ManualReviewCase]{}, err
	}
	limit, err := normalizeListOptions(options, validateCaseNo)
	if err != nil {
		return Page[ManualReviewCase]{}, err
	}
	// 防御性后置断言：过滤器须合法后才进入授权与仓储。过滤条件绝不参与授权范围
	// 计算（scope-not-from-query），故此断言刻意置于 permissionScope 之前。
	if !validManualReviewCaseListFilter(filter) {
		return Page[ManualReviewCase]{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return Page[ManualReviewCase]{}, err
	}
	items, err := service.repository.ListManualReviewCases(
		ctx,
		scope,
		options.After,
		limit+1,
		filter,
	)
	if err != nil {
		return Page[ManualReviewCase]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validManualReviewCase(item) {
			return Page[ManualReviewCase]{}, ErrUnavailable
		}
	}
	return manualReviewCasePage(items, limit), nil
}

// Get 在 invoice.read 授权范围内解析单条人工审查案详情。仓储层在同一条 SQL 内
// 施加范围约束；无匹配行（不存在或不在范围内）统一返回 ErrNotFound（404），
// 避免跨租户枚举泄露。
func (service *AdminManualReviewCaseService) Get(
	ctx context.Context,
	authorization *auth.Authorization,
	caseNo string,
) (ManualReviewCase, error) {
	if service == nil || isNilDependency(service.repository) {
		return ManualReviewCase{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return ManualReviewCase{}, err
	}
	if !validateCaseNo(caseNo) {
		return ManualReviewCase{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return ManualReviewCase{}, err
	}
	item, err := service.repository.GetManualReviewCase(ctx, scope, caseNo)
	if err != nil {
		return ManualReviewCase{}, normalizeRepositoryError(ctx, err)
	}
	if !validManualReviewCase(item) || item.CaseNo != caseNo {
		return ManualReviewCase{}, ErrUnavailable
	}
	return item, nil
}

func manualReviewCasePage(
	items []ManualReviewCase,
	limit int,
) Page[ManualReviewCase] {
	page := Page[ManualReviewCase]{
		Items: make([]ManualReviewCase, 0, min(len(items), limit)),
	}
	for index, item := range items {
		if index == limit {
			break
		}
		page.Items = append(page.Items, item)
	}
	if len(items) > limit && len(page.Items) > 0 {
		page.NextCursor = page.Items[len(page.Items)-1].CaseNo
	}
	return page
}

// validateCaseNo 复刻 DB 生成的 case_no 形态：
// 'case_' || replace(id::text, '-', '') = 前缀 case_ 加 32 位小写十六进制。
// 它既作为分页游标（after）与路径参数的形态校验，也作为返回项 case_no 的形态
// 断言。写法对齐 internal/schema56projection 的 validPublicID/isLowerHex，但在
// 本包内自建，不引入跨包依赖。
func validateCaseNo(value string) bool {
	const prefix = "case_"
	if len(value) != len(prefix)+32 || !strings.HasPrefix(value, prefix) {
		return false
	}
	for _, character := range []byte(value[len(prefix):]) {
		switch {
		case character >= '0' && character <= '9':
		case character >= 'a' && character <= 'f':
		default:
			return false
		}
	}
	return true
}

var manualReviewCaseStatusValues = []string{
	"OPEN", "IN_PROGRESS", "RESOLVED", "CANCELLED",
}

// validManualReviewCase 仅断言由数据库约束背书或形态可确定的不变量，避免对合法
// 但少见的数据误判为 503。可空字段（invoice_no / opened_from_status /
// resolution_* / watcher_safe_at / resolved_at）仅在存在时施加对应校验，缺失
// 合法放行。终态（RESOLVED/CANCELLED）与 resolved_at 的绑定由 DB CHECK
// ck_manual_review_cases_resolution 背书，故此断言不会误判合法数据。
func validManualReviewCase(item ManualReviewCase) bool {
	if !validateCaseNo(item.CaseNo) ||
		!validateMerchantNo(item.MerchantNo) ||
		!validStatus(item.Status, manualReviewCaseStatusValues...) ||
		!validBoundedText(item.ReasonCode, 1, 64) ||
		item.CreatedAt.IsZero() {
		return false
	}
	if item.InvoiceNo != "" && !validateInvoiceNo(item.InvoiceNo) {
		return false
	}
	if item.OpenedFromStatus != "" &&
		!validBoundedText(item.OpenedFromStatus, 1, 24) {
		return false
	}
	if item.ResolutionType != "" &&
		!validBoundedText(item.ResolutionType, 1, 64) {
		return false
	}
	if item.ResolutionCode != "" &&
		!validBoundedText(item.ResolutionCode, 1, 64) {
		return false
	}
	if item.ResolutionReason != "" &&
		!validFreeText(item.ResolutionReason, 10000) {
		return false
	}
	if item.WatcherSafeAt != nil && item.WatcherSafeAt.IsZero() {
		return false
	}
	// 终态必有 resolved_at、非终态必无——DB CHECK 背书的资金链完整性信号。
	resolvedState := item.Status == "RESOLVED" || item.Status == "CANCELLED"
	if resolvedState != (item.ResolvedAt != nil) {
		return false
	}
	if item.ResolvedAt != nil &&
		(item.ResolvedAt.IsZero() || item.ResolvedAt.Before(item.CreatedAt)) {
		return false
	}
	return true
}

var _ AdminManualReviewCaseReader = (*AdminManualReviewCaseService)(nil)
