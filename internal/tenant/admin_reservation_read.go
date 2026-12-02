package tenant

import (
	"context"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读发票金额预留（收款金额+后缀反混淆参数的预留快照）观测复用 invoice.read
// 权限：金额预留是发票的子资源，能读发票即能读其金额预留，无需新增任何权限或
// 迁移（见 migrations/000005_rbac_seed 中的 'invoice.read'）。

// InvoiceReservation 仅包含面向管理员的公共、非密金额预留观测字段：预留的原子
// 金额、后缀反混淆参数与生命周期时间戳。所有内部数据库标识
// （id / invoice_id / store_id / wallet_id / chain_asset_id / base_bucket_id）
// 一律被排除在本传输模型之外。
//
// 与 Invoice / Wallet / Allocation 一致：类型定义本身即白名单——结构体根本不含
// 任何内部标识字段，仓储层也从不 SELECT 这些列，双重保证不泄露。invoice_no 是父
// 发票的公共引用（非内部 UUID）。金额一律以数据库 numeric 的十进制文本原样返回
// （SQL 中 ::text 转换），避免浮点精度损失。
//
// invoice_amount_reservations 表无 created_at / updated_at 列，以 reserved_at 作为
// 主时间戳；expires_at / reuse_after 为必填生命周期时间戳。释放态字段
// released_at / release_reason 由数据库 CHECK 约束保证“同为 NULL 或同为非 NULL”，
// 故以 *time.Time + omitempty 与 string + omitempty 表达“尚未释放”缺失态。
type InvoiceReservation struct {
	InvoiceNo            string     `json:"invoice_no"`
	BaseAmountAtomic     string     `json:"base_amount_atomic"`
	ExpectedAmountAtomic string     `json:"expected_amount_atomic"`
	SuffixConfigVersion  int64      `json:"suffix_config_version"`
	SuffixUnits          int        `json:"suffix_units"`
	SuffixScale          int        `json:"suffix_scale"`
	ReservedAt           time.Time  `json:"reserved_at"`
	ExpiresAt            time.Time  `json:"expires_at"`
	ReuseAfter           time.Time  `json:"reuse_after"`
	ReleasedAt           *time.Time `json:"released_at,omitempty"`
	ReleaseReason        string     `json:"release_reason,omitempty"`
}

// ReservationRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，绝不
// 先加载未受范围约束的资源再在应用层过滤。方法为只读 SELECT，且金额预留按其父
// 发票的归属 merchant 作用域过滤。金额预留对发票为 1:1
// （invoice_amount_reservations.invoice_id NOT NULL UNIQUE），故为单对象解析。
type ReservationRepository interface {
	GetReservation(
		ctx context.Context,
		scope AuthorizationScope,
		invoiceNo string,
	) (InvoiceReservation, error)
}

// AdminReservationReader 是金额预留只读 HTTP 处理器所依赖的窄边界。
type AdminReservationReader interface {
	Resolve(
		ctx context.Context,
		authorization *auth.Authorization,
		invoiceNo string,
	) (InvoiceReservation, error)
}

// AdminReservationService 从 Authorization 中精确提取一个 invoice.read 权限范围，
// 只把已授权的只读请求委派给 ReservationRepository。调用方自行拥有 context 截止
// 时间；本服务从不新建或延长它。
type AdminReservationService struct {
	repository ReservationRepository
}

func NewAdminReservationService(
	repository ReservationRepository,
) (*AdminReservationService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminReservationService{repository: repository}, nil
}

// Resolve 在 invoice.read 授权范围内解析指定父发票之下的单条金额预留，以 invoice_no
// 作为公开引用。仓储层在同一条 SQL 内施加范围约束；无匹配行（发票不存在 / 不在
// 范围 / 无预留）统一返回 ErrNotFound（404），避免跨租户枚举。
func (service *AdminReservationService) Resolve(
	ctx context.Context,
	authorization *auth.Authorization,
	invoiceNo string,
) (InvoiceReservation, error) {
	if service == nil || isNilDependency(service.repository) {
		return InvoiceReservation{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return InvoiceReservation{}, err
	}
	if !validateInvoiceNo(invoiceNo) {
		return InvoiceReservation{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionInvoiceRead)
	if err != nil {
		return InvoiceReservation{}, err
	}
	item, err := service.repository.GetReservation(ctx, scope, invoiceNo)
	if err != nil {
		return InvoiceReservation{}, normalizeRepositoryError(ctx, err)
	}
	if !validInvoiceReservation(item) || item.InvoiceNo != invoiceNo {
		return InvoiceReservation{}, ErrUnavailable
	}
	return item, nil
}

// validInvoiceReservation 仅断言由数据库 CHECK 约束背书或形态可确定的不变量，
// 避免对合法但少见的数据误判为 503。金额仅做 numeric::text 的格式校验；后缀参数
// 有 CHECK 背书（suffix_config_version>=1、suffix_units>=0、suffix_scale 0..18）；
// 生命周期时间戳非零且满足 reserved_at<=expires_at<=reuse_after（CHECK 背书）。
func validInvoiceReservation(item InvoiceReservation) bool {
	if !validateInvoiceNo(item.InvoiceNo) ||
		!validAmountText(item.BaseAmountAtomic) ||
		!validAmountText(item.ExpectedAmountAtomic) ||
		item.SuffixConfigVersion < 1 ||
		item.SuffixUnits < 0 ||
		item.SuffixScale < 0 || item.SuffixScale > 18 ||
		item.ReservedAt.IsZero() || item.ExpiresAt.IsZero() || item.ReuseAfter.IsZero() ||
		item.ExpiresAt.Before(item.ReservedAt) ||
		item.ReuseAfter.Before(item.ExpiresAt) {
		return false
	}
	// released_at 与 release_reason 同为空或同非空(DB CHECK 背书)
	if item.ReleasedAt != nil {
		if item.ReleasedAt.IsZero() || item.ReleaseReason == "" || !validBoundedText(item.ReleaseReason, 1, 64) {
			return false
		}
	} else if item.ReleaseReason != "" {
		return false
	}
	return true
}

var _ AdminReservationReader = (*AdminReservationService)(nil)
