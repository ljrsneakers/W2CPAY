package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读钱包合规检查历史（USDT 黑名单等链上/服务方核验结果）观测复用 wallet.read
// 权限：合规检查是钱包的子资源，能读钱包即能读其合规检查历史，无需新增任何权限
// 或迁移（见 migrations/000005_rbac_seed 中的 'wallet.read'）。

// WalletComplianceCheck 仅包含面向管理员的公共、非密合规检查字段：核验类型与
// 结果、执行核验的服务方与信任域、所依据的链上区块坐标，以及各时间戳与可选的
// 错误码。所有内部数据库标识（id / wallet_id）、地址的规范化派生字节
// （address_canonical）与原始证据摘要字节（evidence_hash bytea）一律被排除在
// 本传输模型之外。
//
// 与 Wallet / Allocation 一致：类型定义本身即白名单——结构体根本不含任何敏感
// 字段，仓储层也从不 SELECT 这些列，双重保证不泄露。address 为链上公开性质，
// 随父钱包一并回显以便校验一致性。
//
// 链上字段可空：链下服务方核验（非基于具体区块）可能没有 block_number /
// block_hash，此时以指针 + omitempty（block_number）/ 空串 + omitempty
// （block_hash）表达缺失，绝不误判为 503。error_code 仅在核验失败时存在，
// 同样以空串 + omitempty 表达缺失。
type WalletComplianceCheck struct {
	Address     string    `json:"address"`
	CheckType   string    `json:"check_type"`
	Result      string    `json:"result"`
	Provider    string    `json:"provider"`
	TrustDomain string    `json:"trust_domain"`
	BlockNumber *int64    `json:"block_number,omitempty"`
	BlockHash   string    `json:"block_hash,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
	ValidUntil  time.Time `json:"valid_until"`
	ErrorCode   string    `json:"error_code,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// complianceCursor 是合规检查历史列表的稳定 keyset 游标位置。
// wallet.wallet_compliance_checks.id（uuid_v7，全局唯一主键）本身即构成确定性
// 全序，故单列即足以稳定分页。present 为 false 表示“从最前一条开始”（首页）。
type complianceCursor struct {
	present bool
	id      string
}

// complianceRow 把一条只读合规检查投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 WalletComplianceCheck 保持纯白名单（不含任何内部 id 字段）。
type complianceRow struct {
	entry  WalletComplianceCheck
	cursor string
}

// WalletComplianceRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。方法为只读 SELECT，且合规检查按其
// 父钱包所归属 merchant 作用域过滤。
type WalletComplianceRepository interface {
	ListComplianceChecks(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		address string,
		cursor complianceCursor,
		fetchLimit int,
		filter WalletComplianceListFilter,
	) ([]complianceRow, error)
}

// AdminWalletComplianceReader 是合规检查历史只读 HTTP 处理器所依赖的窄边界。
type AdminWalletComplianceReader interface {
	ListComplianceChecks(
		ctx context.Context,
		authorization *auth.Authorization,
		merchantNo string,
		address string,
		options ListOptions,
		filter WalletComplianceListFilter,
	) (Page[WalletComplianceCheck], error)
}

// AdminWalletComplianceService 从 Authorization 中精确提取一个 wallet.read 权限
// 范围，只把已授权的只读请求委派给 WalletComplianceRepository。调用方自行拥有
// context 截止时间；本服务从不新建或延长它。
type AdminWalletComplianceService struct {
	repository WalletComplianceRepository
}

func NewAdminWalletComplianceService(
	repository WalletComplianceRepository,
) (*AdminWalletComplianceService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminWalletComplianceService{repository: repository}, nil
}

// ListComplianceChecks 在 wallet.read 授权范围内、指定父钱包（merchant_no +
// address）之下按 keyset 游标分页列出合规检查历史，按 check.id 升序。可选的
// filter（result / check_type / checked_at 半开区间）仅作为附加 WHERE 谓词收窄结果，
// 绝不参与授权范围、绝不改变分页与 404-vs-空判别。钱包存在但零合规检查（含被过滤后
// 零结果）→ 空列表 200；钱包不存在 / 越权 / 地址歧义 → 404（由仓储层 resolved CTE +
// LEFT JOIN 父存在判别，杜绝跨租户枚举）。
func (service *AdminWalletComplianceService) ListComplianceChecks(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	address string,
	options ListOptions,
	filter WalletComplianceListFilter,
) (Page[WalletComplianceCheck], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[WalletComplianceCheck]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[WalletComplianceCheck]{}, err
	}
	if !validateMerchantNo(merchantNo) || !validateWalletAddress(address) {
		return Page[WalletComplianceCheck]{}, ErrInvalidRequest
	}
	limit, err := normalizeListOptions(options, validComplianceCursor)
	if err != nil {
		return Page[WalletComplianceCheck]{}, err
	}
	cursor, err := decodeComplianceCursorOptional(options.After)
	if err != nil {
		return Page[WalletComplianceCheck]{}, err
	}
	// 防御性后置断言：过滤器须通过枚举 / 区间校验后才进入仓储，与 HTTP 层解析校验互为
	// 纵深。刻意置于 permissionScope 之前，凸显过滤绝不参与授权范围计算。
	if !validWalletComplianceListFilter(filter) {
		return Page[WalletComplianceCheck]{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionWalletRead)
	if err != nil {
		return Page[WalletComplianceCheck]{}, err
	}
	rows, err := service.repository.ListComplianceChecks(
		ctx,
		scope,
		merchantNo,
		address,
		cursor,
		limit+1,
		filter,
	)
	if err != nil {
		return Page[WalletComplianceCheck]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validWalletComplianceCheck(row.entry) {
			return Page[WalletComplianceCheck]{}, ErrUnavailable
		}
	}
	return compliancePage(rows, limit), nil
}

func compliancePage(rows []complianceRow, limit int) Page[WalletComplianceCheck] {
	page := Page[WalletComplianceCheck]{Items: make([]WalletComplianceCheck, 0, min(len(rows), limit))}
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

// encodeComplianceCursor 把最后一条返回行的 keyset 位置（check.id）编码为
// base64url 不透明分页令牌。它是分页位置而非保密边界：base64url 可逆，客户端
// 必须把它当作不透明串处理，不得据此推断或复用任何资源身份。check.id 本是内部
// 主键、绝不作为响应字段暴露；把它内嵌于游标属标准 keyset 分页实践，且本端点
// 刻意不提供任何按 check id 寻址的接口，故不引入新的可寻址面。
func encodeComplianceCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeComplianceCursorOptional 允许空游标（present=false，表示从最前一条开始）。
func decodeComplianceCursorOptional(token string) (complianceCursor, error) {
	if token == "" {
		return complianceCursor{}, nil
	}
	return decodeComplianceCursor(token)
}

// decodeComplianceCursor 解析并严格校验不透明游标令牌，还原 check.id。
// 任何形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeComplianceCursor(token string) (complianceCursor, error) {
	if token == "" || len(token) > 96 {
		return complianceCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return complianceCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return complianceCursor{}, ErrInvalidRequest
	}
	return complianceCursor{present: true, id: id}, nil
}

// validComplianceCursor 是 normalizeListOptions 使用的游标格式校验器。
func validComplianceCursor(value string) bool {
	_, err := decodeComplianceCursor(value)
	return err == nil
}

// validWalletComplianceCheck 仅断言由数据库 CHECK 约束背书或形态可确定的不变量，
// 避免对合法但少见的数据误判为 503。check_type / result 有 CHECK 枚举背书；
// provider / trust_domain 仅做有界文本校验。时间戳要求非零且 valid_until 不早于
// checked_at。可空链上字段（block_number / block_hash）与可选 error_code 仅当
// 存在时才施加对应校验。
func validWalletComplianceCheck(item WalletComplianceCheck) bool {
	if !validateWalletAddress(item.Address) ||
		!validStatus(item.CheckType, "TETHER_BLACKLIST") ||
		!validStatus(item.Result, "CLEAR", "BLACKLISTED", "UNKNOWN") ||
		!validBoundedText(item.Provider, 1, 80) ||
		!validBoundedText(item.TrustDomain, 1, 120) ||
		item.CheckedAt.IsZero() || item.ValidUntil.IsZero() ||
		item.ValidUntil.Before(item.CheckedAt) ||
		item.CreatedAt.IsZero() {
		return false
	}
	if item.BlockNumber != nil && *item.BlockNumber < 0 {
		return false
	}
	if item.BlockHash != "" && !validBoundedText(item.BlockHash, 1, 128) {
		return false
	}
	if item.ErrorCode != "" && !validBoundedText(item.ErrorCode, 1, 64) {
		return false
	}
	return true
}

var _ AdminWalletComplianceReader = (*AdminWalletComplianceService)(nil)
