package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// permissionWalletRead 是只读钱包（收款地址列表 / 详情）所需的权限。
// 它已在 RBAC 种子中播种（见 migrations/000005_rbac_seed 中的 'wallet.read'：
// “View public wallet addresses, assignments, and health”），因此本能力无需
// 新增任何权限或迁移。
const permissionWalletRead = "wallet.read"

// Wallet 仅包含面向管理员的公共、非密收款地址观测字段。所有内部数据库标识
// （id / merchant_id / chain_asset_id）、地址的规范化派生字节
// （address_canonical）以及可能含内部运维备注的自由文本（quarantine_reason）
// 一律被排除在本传输模型之外。
//
// 与 Merchant / Store / Invoice 一致：类型定义本身即白名单——结构体根本不含
// 任何敏感字段，仓储层也从不 SELECT 这些列，双重保证不泄露。收款地址
// （address）本身是链上公开性质，可安全投影。金额列（daily_limit /
// minimum_amount / maximum_amount）一律以数据库 numeric 的十进制文本原样返回
// （SQL 中 ::text 转换，NULL 归一化为空串并 omitempty），避免浮点精度损失。
//
// 说明：wallet.wallets 表没有任何公开单列业务键（不存在 wallet_no，也没有
// 类似 api_keys.key_id 的公开引用），其唯一约束为
// (chain_asset_id, address_canonical)（含内部 UUID）。因此钱包在 merchant
// 作用域内以链上 address 作为公开引用；同一 merchant 理论上可在不同 chain_asset
// 下持有同一 address，故 address 单列不唯一，分页游标改用 (address, id) keyset 的
// 不透明令牌（id 为 wallet.wallets 内部主键 uuid_v7，仅活在游标内部、绝不作为响应
// 字段暴露），见 encodeWalletCursor。merchant_no 作为父级公开引用随附返回
// （与 Store 一致）。
type Wallet struct {
	MerchantNo           string     `json:"merchant_no"`
	Network              string     `json:"network"`
	Asset                string     `json:"asset"`
	Address              string     `json:"address"`
	Label                string     `json:"label,omitempty"`
	Priority             int        `json:"priority"`
	Status               string     `json:"status"`
	HealthStatus         string     `json:"health_status"`
	OwnershipStatus      string     `json:"ownership_status"`
	OwnershipMethod      string     `json:"ownership_method,omitempty"`
	ComplianceStatus     string     `json:"compliance_status"`
	DailyLimit           string     `json:"daily_limit,omitempty"`
	MinimumAmount        string     `json:"minimum_amount,omitempty"`
	MaximumAmount        string     `json:"maximum_amount,omitempty"`
	MaxPendingCount      int        `json:"max_pending_count"`
	CurrentPendingCount  int        `json:"current_pending_count"`
	AssignmentSequence   int64      `json:"assignment_sequence"`
	Version              int64      `json:"version"`
	OwnershipVerifiedAt  *time.Time `json:"ownership_verified_at,omitempty"`
	ComplianceCheckedAt  *time.Time `json:"compliance_checked_at,omitempty"`
	ComplianceValidUntil *time.Time `json:"compliance_valid_until,omitempty"`
	QuarantinedAt        *time.Time `json:"quarantined_at,omitempty"`
	LastAssignedAt       *time.Time `json:"last_assigned_at,omitempty"`
	HealthCheckedAt      *time.Time `json:"health_checked_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// walletCursor 是钱包列表的稳定 keyset 游标位置，由 (address, id) 组成。
// wallet.wallets 无任何非 UUID 的公开单列唯一键（唯一约束为
// (chain_asset_id, address_canonical)，含内部 UUID），同一 merchant 理论上可在
// 不同 chain_asset 下持有同一 address，故仅用 address 单列不唯一（无法稳定分页、
// 会漏项）。以内部主键 id（uuid_v7，全局唯一）作为 tiebreak 构成确定性全序，
// 但 id 仅作为游标的内部字段存在，绝不作为响应字段暴露。present 为 false 表示
// “从最前一条开始”（首页）。
type walletCursor struct {
	present bool
	address string
	id      string
}

// walletRow 把一条只读钱包投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 Wallet 保持纯白名单（不含任何内部 id 字段）。
type walletRow struct {
	entry  Wallet
	cursor string
}

// WalletRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，绝不先
// 加载未受范围约束的资源再在应用层过滤。所有方法均为只读 SELECT，且钱包按其
// 归属 merchant 作用域（wallet.wallets.merchant_id）过滤。
type WalletRepository interface {
	ListWallets(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		cursor walletCursor,
		fetchLimit int,
	) ([]walletRow, error)
	GetWallet(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		address string,
	) (Wallet, error)
}

// AdminWalletReader 是钱包只读 HTTP 处理器所依赖的窄边界。
type AdminWalletReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		merchantNo string,
		options ListOptions,
	) (Page[Wallet], error)
	Resolve(
		ctx context.Context,
		authorization *auth.Authorization,
		merchantNo string,
		address string,
	) (Wallet, error)
}

// AdminWalletService 从 Authorization 中精确提取一个 wallet.read 权限范围，只把
// 已授权的只读请求委派给 WalletRepository。调用方自行拥有 context 截止时间；
// 本服务从不新建或延长它。
type AdminWalletService struct {
	repository WalletRepository
}

func NewAdminWalletService(
	repository WalletRepository,
) (*AdminWalletService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminWalletService{repository: repository}, nil
}

// List 在 wallet.read 授权范围内、指定 merchant 之下按 keyset 游标分页列出钱包，
// 按 (address, id) 升序（ORDER BY address, id）。游标为 (address, id) 组合编码而成
// 的不透明令牌：wallet.wallets 无非 UUID 公开单列唯一键，用 address 单列不唯一
// （无法稳定分页、会漏项），故以内部主键 id 作为 tiebreak，但 id 仅活在游标内部、
// 绝不作为响应字段暴露。
func (service *AdminWalletService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	options ListOptions,
) (Page[Wallet], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[Wallet]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[Wallet]{}, err
	}
	if !validateMerchantNo(merchantNo) {
		return Page[Wallet]{}, ErrInvalidRequest
	}
	limit, err := normalizeListOptions(options, validWalletCursor)
	if err != nil {
		return Page[Wallet]{}, err
	}
	cursor, err := decodeWalletCursorOptional(options.After)
	if err != nil {
		return Page[Wallet]{}, err
	}
	scope, err := permissionScope(authorization, permissionWalletRead)
	if err != nil {
		return Page[Wallet]{}, err
	}
	rows, err := service.repository.ListWallets(
		ctx,
		scope,
		merchantNo,
		cursor,
		limit+1,
	)
	if err != nil {
		return Page[Wallet]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validWallet(row.entry) {
			return Page[Wallet]{}, ErrUnavailable
		}
	}
	return walletPage(rows, limit), nil
}

// Resolve 在 wallet.read 授权范围内解析指定 merchant 之下单个钱包的详情，
// 以链上 address 作为公开引用。仓储层在同一条 SQL 内施加范围约束；无匹配行
// （不存在 / 不在范围内）统一返回 ErrNotFound（404），避免跨租户枚举。
func (service *AdminWalletService) Resolve(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	address string,
) (Wallet, error) {
	if service == nil || isNilDependency(service.repository) {
		return Wallet{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Wallet{}, err
	}
	if !validateMerchantNo(merchantNo) || !validateWalletAddress(address) {
		return Wallet{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionWalletRead)
	if err != nil {
		return Wallet{}, err
	}
	item, err := service.repository.GetWallet(ctx, scope, merchantNo, address)
	if err != nil {
		return Wallet{}, normalizeRepositoryError(ctx, err)
	}
	if !validWallet(item) || item.Address != address {
		return Wallet{}, ErrUnavailable
	}
	return item, nil
}

func walletPage(rows []walletRow, limit int) Page[Wallet] {
	page := Page[Wallet]{Items: make([]Wallet, 0, min(len(rows), limit))}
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

// encodeWalletCursor 把最后一条返回行的 keyset 位置 (address, id) 编码为 base64url
// 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密边界：base64url
// 可逆，客户端解码即可还原其中的 (address, id)，故客户端必须把它当作不透明串处理，
// 不得据此推断或复用任何资源身份。在游标中内嵌该 keyset id 属于标准 keyset 分页实践
// ——本端点刻意不提供任何按 id 寻址的接口；且 address 本已作为公开字段返回，故编码此
// (address, id) 位置不引入任何新的可寻址性或身份暴露面。address 经 validateWalletAddress
// 保证为 ASCII 字母数字（不含 "."），id 为规范 UUID（不含 "."），故以第一个 "." 分隔
// 无歧义，round-trip 精确。
func encodeWalletCursor(address string, id string) string {
	raw := address + "." + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// decodeWalletCursorOptional 允许空游标（present=false，表示从最前一条开始）。
func decodeWalletCursorOptional(token string) (walletCursor, error) {
	if token == "" {
		return walletCursor{}, nil
	}
	return decodeWalletCursor(token)
}

// decodeWalletCursor 解析并严格校验不透明游标令牌，还原 (address, id)。
// 任何形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeWalletCursor(token string) (walletCursor, error) {
	if token == "" || len(token) > 192 {
		return walletCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return walletCursor{}, ErrInvalidRequest
	}
	raw := string(decoded)
	dot := strings.IndexByte(raw, '.')
	if dot <= 0 || dot >= len(raw)-1 {
		return walletCursor{}, ErrInvalidRequest
	}
	addressPart, idPart := raw[:dot], raw[dot+1:]
	if !validateWalletAddress(addressPart) {
		return walletCursor{}, ErrInvalidRequest
	}
	if !validCanonicalUUID(idPart) {
		return walletCursor{}, ErrInvalidRequest
	}
	return walletCursor{
		present: true,
		address: addressPart,
		id:      idPart,
	}, nil
}

// validWalletCursor 是 normalizeListOptions 使用的游标格式校验器。
func validWalletCursor(value string) bool {
	_, err := decodeWalletCursor(value)
	return err == nil
}

// validateWalletAddress 校验收款地址的公开引用形态：非空、长度 1..96
// （对齐 wallet.wallets.address varchar(96)），字符集限定为 ASCII 字母与数字。
// 这既覆盖 TRON base58 与 EVM 十六进制地址，又保证可安全用作 URL 路径段与
// 稳定游标。
func validateWalletAddress(value string) bool {
	if len(value) < 1 || len(value) > 96 {
		return false
	}
	for _, character := range []byte(value) {
		if !isASCIILetterOrDigit(character) {
			return false
		}
	}
	return true
}

// validWallet 仅断言由数据库 CHECK 约束背书的不变量，避免对合法但少见的数据
// 误判为 503。status / health_status / ownership_status / compliance_status 有
// CHECK 枚举背书；pending 计数与 version 有 CHECK 背书。ownership_method 在
// wallet.wallets 上没有 CHECK（仅长度受 varchar(32) 限制），故仅做有界文本
// 校验，不做枚举断言；priority 与 assignment_sequence 无符号约束，不做断言。
// 金额仅做 numeric::text 的格式校验，不做数值范围断言。
func validWallet(item Wallet) bool {
	if !validateMerchantNo(item.MerchantNo) ||
		!validBoundedText(item.Network, 1, 20) ||
		!validBoundedText(item.Asset, 1, 20) ||
		!validateWalletAddress(item.Address) ||
		!validStatus(item.Status, "ACTIVE", "PAUSED", "QUARANTINED", "DISABLED") ||
		!validStatus(item.HealthStatus, "UNKNOWN", "HEALTHY", "DEGRADED", "UNHEALTHY") ||
		!validStatus(item.OwnershipStatus, "PENDING", "VERIFIED", "EXEMPTED", "FAILED") ||
		!validStatus(item.ComplianceStatus, "CLEAR", "BLACKLISTED", "UNKNOWN") ||
		item.MaxPendingCount < 0 ||
		item.CurrentPendingCount < 0 ||
		item.CurrentPendingCount > item.MaxPendingCount ||
		item.Version < 1 ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	if item.Label != "" && !validFreeText(item.Label, 120) {
		return false
	}
	if item.OwnershipMethod != "" && !validBoundedText(item.OwnershipMethod, 1, 32) {
		return false
	}
	if item.DailyLimit != "" && !validAmountText(item.DailyLimit) {
		return false
	}
	if item.MinimumAmount != "" && !validAmountText(item.MinimumAmount) {
		return false
	}
	if item.MaximumAmount != "" && !validAmountText(item.MaximumAmount) {
		return false
	}
	return true
}

var _ AdminWalletReader = (*AdminWalletService)(nil)
