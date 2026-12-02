package tenant

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// permissionAuditRead 是只读审计日志所需的权限。它已在 RBAC 种子中播种
// （见 migrations/000005_rbac_seed 中的 'audit.read'），因此本能力无需新增
// 任何权限或迁移。
const permissionAuditRead = "audit.read"

// AuditLog 仅包含面向管理员的公共、非密审计观测字段。审计表
// （audit.audit_logs）中所有内部标识与敏感材料一律被排除在本传输模型之外：
//   - 内部 UUID：id / user_id / merchant_id / store_id / resource_id /
//     mfa_step_up_id / admin_step_up_grant_id（作用域仅用于 SQL 内约束，
//     绝不回传）。
//   - 前后镜像快照：old_data / new_data（可能含任意资源内部字段）。
//   - 客户端指纹与 PII：ip_address / user_agent。
//   - 请求关联与防篡改材料：request_id / prev_hash / entry_hash。
//
// 与 Invoice / Merchant 一致：类型定义本身即白名单——结构体根本不含任何敏感
// 字段，仓储层也从不 SELECT 这些列，双重保证不泄露。actor_type 由 user_id
// 是否存在派生（USER / SYSTEM），只暴露"是否由某个用户发起"这一粒度，绝不
// 回传用户身份。分页游标为不透明令牌，见 encodeAuditCursor。
type AuditLog struct {
	Action       string    `json:"action"`
	ResourceType string    `json:"resource_type"`
	ActorType    string    `json:"actor_type"`
	Reason       string    `json:"reason,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// auditCursor 是审计列表的稳定 keyset 游标位置，由 (created_at, id) 组成。
// 审计表无任何非 UUID 的公开引用列，故 id 仅作为游标的内部 tiebreak 存在，
// 绝不作为响应字段暴露。present 为 false 表示"从最新一条开始"。
type auditCursor struct {
	present   bool
	createdAt time.Time
	id        string
}

// auditLogRow 把一条只读审计投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 AuditLog 保持纯白名单（不含任何内部 id 字段）。
type auditLogRow struct {
	entry  AuditLog
	cursor string
}

// AuditRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。所有方法均为只读 SELECT。
type AuditRepository interface {
	ListAuditLogs(
		ctx context.Context,
		scope AuthorizationScope,
		cursor auditCursor,
		fetchLimit int,
		filter AuditListFilter,
	) ([]auditLogRow, error)
}

// AdminAuditReader 是审计只读 HTTP 处理器所依赖的窄边界。
type AdminAuditReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
		filter AuditListFilter,
	) (Page[AuditLog], error)
}

// AdminAuditService 从 Authorization 中精确提取一个 audit.read 权限范围，
// 只把已授权的只读请求委派给 AuditRepository。调用方自行拥有 context 截止
// 时间；本服务从不新建或延长它。
type AdminAuditService struct {
	repository AuditRepository
}

func NewAdminAuditService(
	repository AuditRepository,
) (*AdminAuditService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminAuditService{repository: repository}, nil
}

// List 在 audit.read 授权范围内按 keyset 游标分页列出审计日志，最新在前
// （ORDER BY created_at DESC, id DESC）。游标为 (created_at, id) 组合编码而成
// 的不透明令牌：审计表无非 UUID 公开引用列，用 created_at 单列不唯一（无法
// 稳定分页），故以内部 id 作为 tiebreak，但 id 仅活在游标内部、绝不作为响应
// 字段暴露。filter 是可选的服务端过滤（零值不过滤）：它只作为附加 WHERE 谓词
// 收窄结果，绝不参与授权范围计算，也绝不改变 ORDER BY / 游标语义。
func (service *AdminAuditService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
	filter AuditListFilter,
) (Page[AuditLog], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[AuditLog]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[AuditLog]{}, err
	}
	limit, err := normalizeListOptions(options, validAuditCursor)
	if err != nil {
		return Page[AuditLog]{}, err
	}
	cursor, err := decodeAuditCursorOptional(options.After)
	if err != nil {
		return Page[AuditLog]{}, err
	}
	// 过滤在授权范围解析之前做纵深校验：非法过滤参数一律 ErrInvalidRequest（400），
	// 绝不因取值异常而静默放宽或降级为全量。
	if !validAuditListFilter(filter) {
		return Page[AuditLog]{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionAuditRead)
	if err != nil {
		return Page[AuditLog]{}, err
	}
	rows, err := service.repository.ListAuditLogs(ctx, scope, cursor, limit+1, filter)
	if err != nil {
		return Page[AuditLog]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validAuditLog(row.entry) {
			return Page[AuditLog]{}, ErrUnavailable
		}
	}
	return auditLogPage(rows, limit), nil
}

func auditLogPage(rows []auditLogRow, limit int) Page[AuditLog] {
	page := Page[AuditLog]{Items: make([]AuditLog, 0, min(len(rows), limit))}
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

// encodeAuditCursor 把最后一条返回行的 keyset 位置 (created_at, id) 编码为
// base64url 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密
// 边界：base64url 可逆，客户端解码即可还原其中的 (created_at, id)，故客户端必须
// 把它当作不透明串处理，不得据此推断或复用任何资源身份。在游标中内嵌该 keyset
// id 属于标准 keyset 分页实践——本端点刻意不提供任何按 id 寻址的接口，且
// created_at 本已作为公开字段返回，故编码此 (created_at, id) 位置不引入任何新的
// 可寻址性或身份暴露面。created_at 以微秒（timestamptz 的精度）编码，round-trip
// 精确。
func encodeAuditCursor(createdAt time.Time, id string) string {
	raw := strconv.FormatInt(createdAt.UnixMicro(), 10) + "." + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// decodeAuditCursorOptional 允许空游标（present=false，表示从最新一条开始）。
func decodeAuditCursorOptional(token string) (auditCursor, error) {
	if token == "" {
		return auditCursor{}, nil
	}
	return decodeAuditCursor(token)
}

// decodeAuditCursor 解析并严格校验不透明游标令牌，还原 (created_at, id)。
// 任何形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeAuditCursor(token string) (auditCursor, error) {
	if token == "" || len(token) > 128 {
		return auditCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return auditCursor{}, ErrInvalidRequest
	}
	raw := string(decoded)
	dot := strings.IndexByte(raw, '.')
	if dot <= 0 || dot >= len(raw)-1 {
		return auditCursor{}, ErrInvalidRequest
	}
	microsPart, idPart := raw[:dot], raw[dot+1:]
	if !validAuditCursorMicros(microsPart) {
		return auditCursor{}, ErrInvalidRequest
	}
	micros, parseErr := strconv.ParseInt(microsPart, 10, 64)
	if parseErr != nil || micros <= 0 {
		return auditCursor{}, ErrInvalidRequest
	}
	if !validCanonicalUUID(idPart) {
		return auditCursor{}, ErrInvalidRequest
	}
	return auditCursor{
		present:   true,
		createdAt: time.UnixMicro(micros).UTC(),
		id:        idPart,
	}, nil
}

// validAuditCursor 是 normalizeListOptions 使用的游标格式校验器。
func validAuditCursor(value string) bool {
	_, err := decodeAuditCursor(value)
	return err == nil
}

// validAuditCursorMicros 校验游标中的微秒时间戳为规范正十进制整数：
// 非空、无前导零、仅十进制数字、长度受限（int64 微秒最多 19 位）。
func validAuditCursorMicros(value string) bool {
	if value == "" || len(value) > 19 || value[0] == '0' {
		return false
	}
	for _, character := range []byte(value) {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

// validAuditLog 是防御性投影校验：任何越出白名单预期的取值都判为数据异常
// （503），而非静默返回可疑数据。刻意不对 action / resource_type 做枚举白名单
// （审计动作与资源类型随功能演进而增长），只做形态与边界校验。
func validAuditLog(item AuditLog) bool {
	return validBoundedText(item.Action, 1, 96) &&
		validBoundedText(item.ResourceType, 1, 64) &&
		validStatus(item.ActorType, "SYSTEM", "USER") &&
		validFreeText(item.Reason, 8192) &&
		!item.CreatedAt.IsZero()
}

var _ AdminAuditReader = (*AdminAuditService)(nil)
