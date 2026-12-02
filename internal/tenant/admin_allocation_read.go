package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读支付分配（matcher 结果 + 链上确认）观测复用 invoice.read 权限：分配是发票
// 的子资源，能读发票即能读其分配明细，无需新增任何权限或迁移（见
// migrations/000005_rbac_seed 中的 'invoice.read'）。

// Allocation 仅包含面向管理员的公共、非密支付分配字段：matcher 的匹配方式与状态、
// 分配的原子金额，以及所关联链上交易的公开确认信息。所有内部数据库标识
// （id / invoice_id / blockchain_transaction_id / chain_asset_id）、原始链上载荷
// （raw_payload）与地址的规范化派生字节（from/to_address_canonical）一律被排除在
// 本传输模型之外。
//
// 与 Invoice / Wallet 一致：类型定义本身即白名单——结构体根本不含任何敏感字段，
// 仓储层也从不 SELECT 这些列，双重保证不泄露。invoice_no 是父发票的公共引用
// （非内部 UUID），txid 是链上公开交易标识。金额一律以数据库 numeric 的十进制
// 文本原样返回（SQL 中 ::text 转换），避免浮点精度损失。
//
// 链上字段可空：PROVISIONAL 分配可能建立在一笔尚在内存池、未入块的
// OBSERVED 交易上，此时 block_number / block_timestamp / confirmed_at 均为
// NULL；这些字段以指针 + omitempty 表达缺失，绝不误判为 503。
type Allocation struct {
	InvoiceNo             string     `json:"invoice_no"`
	MatchMethod           string     `json:"match_method"`
	Status                string     `json:"status"`
	AllocatedAmountAtomic string     `json:"allocated_amount_atomic"`
	Network               string     `json:"network"`
	Txid                  string     `json:"txid"`
	ConfirmationStatus    string     `json:"confirmation_status"`
	FinalityStatus        string     `json:"finality_status"`
	Amount                string     `json:"amount"`
	BlockNumber           *int64     `json:"block_number,omitempty"`
	BlockTimestamp        *time.Time `json:"block_timestamp,omitempty"`
	ConfirmedAt           *time.Time `json:"confirmed_at,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

// allocationCursor 是分配列表的稳定 keyset 游标位置。payment_allocations.id
// （uuid_v7，全局唯一主键）本身即构成确定性全序，故单列即足以稳定分页。
// present 为 false 表示“从最前一条开始”（首页）。
type allocationCursor struct {
	present bool
	id      string
}

// allocationRow 把一条只读分配投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 Allocation 保持纯白名单（不含任何内部 id 字段）。
type allocationRow struct {
	entry  Allocation
	cursor string
}

// AllocationRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。方法为只读 SELECT，且分配按其
// 父发票的归属 merchant 作用域过滤。
type AllocationRepository interface {
	ListAllocations(
		ctx context.Context,
		scope AuthorizationScope,
		invoiceNo string,
		cursor allocationCursor,
		fetchLimit int,
	) ([]allocationRow, error)
}

// AdminAllocationReader 是分配只读 HTTP 处理器所依赖的窄边界。
type AdminAllocationReader interface {
	ListAllocations(
		ctx context.Context,
		authorization *auth.Authorization,
		invoiceNo string,
		options ListOptions,
	) (Page[Allocation], error)
}

// AdminAllocationService 从 Authorization 中精确提取一个 invoice.read 权限范围，
// 只把已授权的只读请求委派给 AllocationRepository。调用方自行拥有 context 截止
// 时间；本服务从不新建或延长它。
type AdminAllocationService struct {
	repository AllocationRepository
}

func NewAdminAllocationService(
	repository AllocationRepository,
) (*AdminAllocationService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminAllocationService{repository: repository}, nil
}

// ListAllocations 在 invoice.read 授权范围内、指定父发票之下按 keyset 游标分页
// 列出支付分配，按 allocation.id 升序。发票存在但零分配 → 空列表 200；发票不
// 存在 / 越权 → 404（由仓储层 LEFT JOIN 父存在判别，杜绝跨租户枚举）。
func (service *AdminAllocationService) ListAllocations(
	ctx context.Context,
	authorization *auth.Authorization,
	invoiceNo string,
	options ListOptions,
) (Page[Allocation], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[Allocation]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[Allocation]{}, err
	}
	if !validateInvoiceNo(invoiceNo) {
		return Page[Allocation]{}, ErrInvalidRequest
	}
	limit, err := normalizeListOptions(options, validAllocationCursor)
	if err != nil {
		return Page[Allocation]{}, err
	}
	cursor, err := decodeAllocationCursorOptional(options.After)
	if err != nil {
		return Page[Allocation]{}, err
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return Page[Allocation]{}, err
	}
	rows, err := service.repository.ListAllocations(
		ctx,
		scope,
		invoiceNo,
		cursor,
		limit+1,
	)
	if err != nil {
		return Page[Allocation]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validAllocation(row.entry) {
			return Page[Allocation]{}, ErrUnavailable
		}
	}
	return allocationPage(rows, limit), nil
}

func allocationPage(rows []allocationRow, limit int) Page[Allocation] {
	page := Page[Allocation]{Items: make([]Allocation, 0, min(len(rows), limit))}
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

// encodeAllocationCursor 把最后一条返回行的 keyset 位置（allocation.id）编码为
// base64url 不透明分页令牌。它是分页位置而非保密边界：base64url 可逆，客户端
// 必须把它当作不透明串处理，不得据此推断或复用任何资源身份。allocation.id 本
// 是内部主键、绝不作为响应字段暴露；把它内嵌于游标属标准 keyset 分页实践，且
// 本端点刻意不提供任何按 allocation id 寻址的接口，故不引入新的可寻址面。
func encodeAllocationCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeAllocationCursorOptional 允许空游标（present=false，表示从最前一条开始）。
func decodeAllocationCursorOptional(token string) (allocationCursor, error) {
	if token == "" {
		return allocationCursor{}, nil
	}
	return decodeAllocationCursor(token)
}

// decodeAllocationCursor 解析并严格校验不透明游标令牌，还原 allocation.id。
// 任何形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeAllocationCursor(token string) (allocationCursor, error) {
	if token == "" || len(token) > 96 {
		return allocationCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return allocationCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return allocationCursor{}, ErrInvalidRequest
	}
	return allocationCursor{present: true, id: id}, nil
}

// validAllocationCursor 是 normalizeListOptions 使用的游标格式校验器。
func validAllocationCursor(value string) bool {
	_, err := decodeAllocationCursor(value)
	return err == nil
}

// validTxid 校验链上交易标识的公开形态：64 个小写十六进制字符，对齐
// chain.blockchain_transactions.txid char(64) 上的 CHECK (^[0-9a-f]{64}$)。
func validTxid(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range []byte(value) {
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

// validAllocation 仅断言由数据库 CHECK 约束背书或形态可确定的不变量，避免对
// 合法但少见的数据误判为 503。match_method / status / confirmation_status /
// finality_status 有 CHECK 枚举背书；金额仅做 numeric::text 的格式校验，不做
// 数值范围断言。可空链上字段仅当存在（非 nil）时才施加对应校验。
func validAllocation(item Allocation) bool {
	if !validateInvoiceNo(item.InvoiceNo) ||
		!validStatus(item.MatchMethod, "EXACT_AMOUNT", "EXCLUSIVE_ADDRESS", "MANUAL_VERIFIED") ||
		!validStatus(item.Status, "PROVISIONAL", "CONFIRMED", "REJECTED", "REVOKED") ||
		!validAmountText(item.AllocatedAmountAtomic) ||
		!validBoundedText(item.Network, 1, 20) ||
		!validTxid(item.Txid) ||
		!validStatus(item.ConfirmationStatus, "OBSERVED", "CONFIRMING", "CONFIRMED", "REORGED") ||
		!validStatus(item.FinalityStatus, "PENDING", "SATISFIED", "CONFLICT", "REVOKED") ||
		!validAmountText(item.Amount) ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	if item.BlockNumber != nil && *item.BlockNumber < 0 {
		return false
	}
	if item.BlockTimestamp != nil && item.BlockTimestamp.IsZero() {
		return false
	}
	if item.ConfirmedAt != nil && item.ConfirmedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminAllocationReader = (*AdminAllocationService)(nil)
