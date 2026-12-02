package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// RbacRolePermissionGrant 是一个角色所授予的单条权限的公共只读投影:仅权限的稳定公共标识
// (permission_code)与其人类可读描述(permission_description)。它绝不携带任何内部 UUID
// (auth.permissions.id / auth.role_permissions 的 (role_id, permission_id) 链接)。
type RbacRolePermissionGrant struct {
	PermissionCode        string `json:"permission_code"`
	PermissionDescription string `json:"permission_description"`
}

// RbacRolePermission 仅包含面向管理员的 RBAC **定义模型**公共字段:平台的角色 -> 权限授予
// 矩阵(auth.roles / auth.permissions / auth.role_permissions,migrations/000002:129-152,
// 由 000005 种子与对账)。它给运营一个"哪个角色授予哪些权限、在什么范围"的只读审计视图,
// 与币种 / 链上资产 / 汇率对 / 报价台账 / 对账发现 / webhook 投递同属"平台引用 / 配置"一类
// setting.read 读物,并在服务层断言平台范围。
//
// **范围边界(刻意收紧、无 PII)**:本传输模型只暴露定义模型——角色的 code / name /
// scope_type / is_system,以及每个角色被授予的权限(code + description)数组。它**绝不**触及
// auth.user_role_bindings / auth.users / 任何管理员用户标识:用户 -> 角色绑定是另一张更敏感
// 的面(指名真实管理主体、且带每绑定范围),不属本 reader;如需绑定审计视图须另建受审 reader,
// 绝不经此端点夹带。
//
// **机密 / 内部标识边界**:内部 UUID 一律排除在本传输模型之外——roles.id 仅以 ::text 取出
// 用于构造不透明游标(绝不进入响应),permissions.id 与 role_permissions 的 (role_id,
// permission_id) 链接均不投影。角色与权限一律只以稳定公共 code 暴露。
//
// **范围维度**:role_permissions 本身无 per-grant 范围列(仅 created_at),schema 建模的范围
// 维度落在角色级 scope_type(PLATFORM | MERCHANT),故以 role.scope_type 暴露之。
//
// Permissions 数组可能为空(一个尚无任何授予的角色):函数以 COALESCE('[]') 保证空数组而非
// NULL,PermissionCount 随之为 0;二者恒一致,校验层据此断言。
type RbacRolePermission struct {
	RoleCode        string                    `json:"role_code"`
	RoleName        string                    `json:"role_name"`
	ScopeType       string                    `json:"scope_type"`
	IsSystem        bool                      `json:"is_system"`
	PermissionCount int                       `json:"permission_count"`
	Permissions     []RbacRolePermissionGrant `json:"permissions"`
	CreatedAt       time.Time                 `json:"created_at"`
	UpdatedAt       time.Time                 `json:"updated_at"`
}

// rbacRolePermissionCursor 是 RBAC 角色 -> 权限列表的稳定 keyset 游标位置,由内部 id(uuid,
// auth.roles 主键)构成。role_permissions 主键为复合 (role_id, permission_id) 无单列稳定 id,
// 故 reader 采用角色级 grain 并以 roles.id 作单列 keyset 并**降序**(最新优先);id 仅活在
// 不透明游标内部,绝不作为响应字段暴露。present 为 false 表示"从最新一条开始"。
type rbacRolePermissionCursor struct {
	present bool
	id      string
}

// rbacRolePermissionRow 把一条只读角色 -> 权限投影与其不透明游标令牌配对,仅在包内流转。
// 借此使 RbacRolePermission 保持纯白名单(不含任何内部 id 字段)。
type rbacRolePermissionRow struct {
	entry  RbacRolePermission
	cursor string
}

// RbacRolePermissionRepository 是只读全局 RBAC 定义模型的仓储边界。方法为只读:它经 app 池
// (w2cpay_api)直读 auth.roles / auth.permissions / auth.role_permissions 三表(净态坐实
// w2cpay_api 对这三表持有直接 SELECT——000004:33 GRANT 净 000005:410 REVOKE + 438 重新
// GRANT,此后无迁移再撤),并在 Go 层做白名单投影(v54-live,零迁移零新授权;不经 definer)。
// migrations/000065 定义了等价投影的 SECURITY DEFINER 函数作为可选的 post-cutover DB 边界
// 收口,但本仓储不调用它(详见 postgres_admin_rbac_role_permission.go)。
// RBAC 定义模型是全局平台数据(无面向租户的公共寻址维度),scope 仅用于承载可信标记与执行
// 上下限校验,SQL 内不施加 merchant 过滤(授权由服务层的 setting.read + PlatformAllowed
// 断言完成)。
type RbacRolePermissionRepository interface {
	ListRbacRolePermissions(
		ctx context.Context,
		scope AuthorizationScope,
		cursor rbacRolePermissionCursor,
		fetchLimit int,
	) ([]rbacRolePermissionRow, error)
}

// AdminRbacRolePermissionReader 是 RBAC 角色 -> 权限只读 HTTP 处理器所依赖的窄边界。
type AdminRbacRolePermissionReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[RbacRolePermission], error)
}

// AdminRbacRolePermissionService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 RbacRolePermissionRepository。调用方自行
// 拥有 context 截止时间;本服务从不新建或延长它。
type AdminRbacRolePermissionService struct {
	repository RbacRolePermissionRepository
}

func NewAdminRbacRolePermissionService(
	repository RbacRolePermissionRepository,
) (*AdminRbacRolePermissionService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRbacRolePermissionService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)分页列出全局
// RBAC 角色 -> 权限定义模型。游标为不透明令牌(见 encodeRbacRolePermissionCursor)。
func (service *AdminRbacRolePermissionService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[RbacRolePermission], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[RbacRolePermission]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[RbacRolePermission]{}, err
	}
	limit, err := normalizeListOptions(options, validRbacRolePermissionCursor)
	if err != nil {
		return Page[RbacRolePermission]{}, err
	}
	cursor, err := decodeRbacRolePermissionCursorOptional(options.After)
	if err != nil {
		return Page[RbacRolePermission]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[RbacRolePermission]{}, err
	}
	// 全局平台定义模型只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的授予
	// fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而泄露全站 RBAC
	// 角色 -> 权限矩阵。
	if !scope.PlatformAllowed {
		return Page[RbacRolePermission]{}, ErrForbidden
	}
	rows, err := service.repository.ListRbacRolePermissions(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[RbacRolePermission]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validRbacRolePermission(row.entry) {
			return Page[RbacRolePermission]{}, ErrUnavailable
		}
	}
	return rbacRolePermissionPage(rows, limit), nil
}

func rbacRolePermissionPage(
	rows []rbacRolePermissionRow,
	limit int,
) Page[RbacRolePermission] {
	page := Page[RbacRolePermission]{
		Items: make([]RbacRolePermission, 0, min(len(rows), limit)),
	}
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

// encodeRbacRolePermissionCursor 把最后一条返回行的 keyset 位置(内部 id)编码为 base64url
// 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码即可还原其中的
// 内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源身份。本端点刻意不
// 提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeRbacRolePermissionCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeRbacRolePermissionCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeRbacRolePermissionCursorOptional(
	token string,
) (rbacRolePermissionCursor, error) {
	if token == "" {
		return rbacRolePermissionCursor{}, nil
	}
	return decodeRbacRolePermissionCursor(token)
}

// decodeRbacRolePermissionCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态非法
// 一律 ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeRbacRolePermissionCursor(
	token string,
) (rbacRolePermissionCursor, error) {
	if token == "" || len(token) > 128 {
		return rbacRolePermissionCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return rbacRolePermissionCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return rbacRolePermissionCursor{}, ErrInvalidRequest
	}
	return rbacRolePermissionCursor{present: true, id: id}, nil
}

// validRbacRolePermissionCursor 是 normalizeListOptions 使用的游标格式校验器。
func validRbacRolePermissionCursor(value string) bool {
	_, err := decodeRbacRolePermissionCursor(value)
	return err == nil
}

// validRbacRolePermission 仅断言由数据库 CHECK / 列约束背书或形态可确定的不变量,避免对合法
// 但少见的数据误判为 503。所有断言均有 migrations/000002 的列约束背书,且**只使用被投影的
// 列**:
//   - role_code:varchar(64) NOT NULL UNIQUE → 1..64 有界文本。
//   - role_name:varchar(100) NOT NULL → 1..100 有界文本。
//   - scope_type:ck_roles_scope_type CHECK IN ('PLATFORM','MERCHANT')。
//   - permission_count 与 Permissions 长度恒一致(函数同源计算),且非负。
//   - 每条权限的 code:varchar(96) NOT NULL UNIQUE → 1..96 有界文本;description:
//     varchar(255) NOT NULL DEFAULT '' → 0..255 有界文本(**允许空串**,绝不因合法的空
//     描述误判为 503)。
//   - created_at / updated_at:NOT NULL 时间戳,非零(不断言二者顺序:roles 无 CHECK 背书
//     该顺序,断言之会对合法数据误判)。
func validRbacRolePermission(item RbacRolePermission) bool {
	if !validBoundedText(item.RoleCode, 1, 64) ||
		!validBoundedText(item.RoleName, 1, 100) {
		return false
	}
	if !validStatus(item.ScopeType, "PLATFORM", "MERCHANT") {
		return false
	}
	// permission_count 由函数与权限数组同源计算,二者必须一致且非负。
	if item.PermissionCount < 0 || item.PermissionCount != len(item.Permissions) {
		return false
	}
	for _, grant := range item.Permissions {
		if !validBoundedText(grant.PermissionCode, 1, 96) {
			return false
		}
		// 描述允许为空串(varchar(255) DEFAULT ''),下界 0。
		if !validBoundedText(grant.PermissionDescription, 0, 255) {
			return false
		}
	}
	if item.CreatedAt.IsZero() || item.UpdatedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminRbacRolePermissionReader = (*AdminRbacRolePermissionService)(nil)
