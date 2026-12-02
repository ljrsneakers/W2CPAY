package tenant

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 只读全局 RBAC 角色 -> 权限定义模型 SQL(v54-live 直读变体)。
//
// **池范式:app 池(w2cpay_api)直读原始表**——不经 SECURITY DEFINER 函数。这与
// 000058/000059/000061/000062/000063 取证 reader(其台账表任何 admin 运行时角色都无法直读、
// 故必走 app-pool-calls-definer)刻意不同:w2cpay_api 对 auth.roles / auth.permissions /
// auth.role_permissions 三表**持有直接 SELECT**且持 schema auth USAGE,净态经三步坐实——
// 000004:33 broad GRANT → 000005:404-410 REVOKE ALL FROM api(硬化陷阱)→ 000005:438-443
// 重新 GRANT SELECT 回 api;此后**无任何迁移(含 000055-057 cutover)再撤**,schema auth
// USAGE 由 000004:16 授予且从未撤。故本 reader 在**发布 schema(v54)上即可直接工作,无需
// cutover、无需新迁移、无需新授权**——与 currencies / chain-assets / rate-pairs 等 v54-live
// 只读端点同池同范式。
//
// **投影在 Go 层 curated(白名单)**:SQL 只 SELECT 出白名单 jsonb_build_object(role 的
// code / name / scope_type / is_system + 每角色被授予权限的 code + description 数组)与内部
// roles.id::text(**仅**供构造不透明游标,绝不进响应)。绝不投影任何内部 UUID(permissions.id、
// role_permissions 的 (role_id, permission_id) 链接只出现在 JOIN/WHERE 谓词、从不进 item),
// 绝不触及 auth.user_role_bindings / auth.users。对本三表而言,definer 的"DB 边界投影"相较
// Go 层投影**不增任何实质防护**:app 池对这三表本就持全列 SELECT,即便被攻陷也能直读 UUID——
// definer 从不限制 app 池"能读什么",只限制该函数"返回什么"(这正是 migrations/000065 自述
// HONEST NOTE 的判断)。
//
// **与 STAGED 000065 的关系**:migrations/000065 定义了等价投影的 SECURITY DEFINER 函数,作为
// **可选的 post-cutover DB 边界纵深收口**保留在迁移序列中(编号连续、v54 上惰性),但本 live
// reader 不调用它——它在 v54 上直读表即可满足功能,不必等 cutover。若 owner 日后偏好 DB 边界
// 投影,可在 cutover 后把本 SQL 切回调用该 definer。
//
// keyset 分页(内部 id 降序、最新优先)以三参在 SQL 内施加:$1 为 noCursor 布尔(首页 true →
// OR 短路 $2 比较、从最新一条起),$2 为游标 id(首页传哨兵、被短路),$3 为 fetchLimit。角色级
// grain:role_permissions 主键为复合 (role_id, permission_id) 无单列稳定 id,故以 auth.roles 的
// 单列 uuid 主键作 keyset;每角色的权限数组由 LATERAL 聚合,无授予的角色以 COALESCE('[]') 正确
// 产出空数组、permission_count 0(绝不丢行)。
const listRbacRolePermissionsSQL = `
	SELECT
	    jsonb_build_object(
	        'role_code', role_row.code,
	        'role_name', role_row.name,
	        'scope_type', role_row.scope_type,
	        'is_system', role_row.is_system,
	        'permission_count', granted.permission_count,
	        'permissions', granted.permissions,
	        'created_at', role_row.created_at,
	        'updated_at', role_row.updated_at
	    ) AS item,
	    role_row.id::text AS cursor_id
	FROM auth.roles AS role_row
	CROSS JOIN LATERAL (
	    SELECT
	        COALESCE(
	            jsonb_agg(
	                jsonb_build_object(
	                    'permission_code', perm.code,
	                    'permission_description', perm.description
	                )
	                ORDER BY perm.code
	            ),
	            '[]'::jsonb
	        ) AS permissions,
	        count(*)::integer AS permission_count
	    FROM auth.role_permissions AS grant_row
	    JOIN auth.permissions AS perm
	      ON perm.id = grant_row.permission_id
	    WHERE grant_row.role_id = role_row.id
	) AS granted
	WHERE ($1::boolean OR role_row.id < $2::uuid)
	ORDER BY role_row.id DESC
	LIMIT $3::integer`

// rbacRolePermissionCursorSentinelID 是游标缺席时绑定给 $2::uuid 的哨兵值。首页 noCursor=true
// 会让 WHERE 里的 OR 短路整个 id 比较,哨兵永不参与比较;提供一个合法 UUID 只是为了保证参数
// 强制转换在任何执行计划下都不会报错。
const rbacRolePermissionCursorSentinelID = "00000000-0000-0000-0000-000000000000"

// PostgresRbacRolePermissionRepository 只读取公共 curated 全局 RBAC 角色 -> 权限定义模型,
// 经 app 池(w2cpay_api)直读 auth.roles / auth.permissions / auth.role_permissions 三表并在
// Go 层做白名单投影(v54-live,不经 definer)。
type PostgresRbacRolePermissionRepository struct {
	queryer postgresQueryer
}

// NewPostgresRbacRolePermissionRepository 接收 **app 池**(w2cpay_api)——该角色对三张 RBAC
// 表持有直接 SELECT(000004:33 净 000005:410 REVOKE + 438 重新 GRANT)且持 schema auth USAGE
// (000004:16),故可在 v54 上直读;只读池(w2cpay_readonly)对本三表既无 SELECT、连 schema
// auth USAGE 都不持有,直读会 42501,故这里刻意不用只读池。
func NewPostgresRbacRolePermissionRepository(
	pool *pgxpool.Pool,
) (*PostgresRbacRolePermissionRepository, error) {
	if pool == nil {
		return nil, ErrInvalidServiceConfig
	}
	return newPostgresRbacRolePermissionRepository(pgxPoolQueryer{pool: pool})
}

// newPostgresRbacRolePermissionRepository 是包内测试缝隙:测试可观测 SQL 与参数,
// 无需构造真实的 PostgreSQL 连接池。
func newPostgresRbacRolePermissionRepository(
	queryer postgresQueryer,
) (*PostgresRbacRolePermissionRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidServiceConfig
	}
	return &PostgresRbacRolePermissionRepository{queryer: queryer}, nil
}

func (repository *PostgresRbacRolePermissionRepository) ListRbacRolePermissions(
	ctx context.Context,
	scope AuthorizationScope,
	cursor rbacRolePermissionCursor,
	fetchLimit int,
) ([]rbacRolePermissionRow, error) {
	if repository == nil || isNilDependency(repository.queryer) {
		return nil, ErrUnavailable
	}
	cursorInputsValid := !cursor.present || validCanonicalUUID(cursor.id)
	if err := validateRepositoryCommand(
		ctx,
		scope,
		cursorInputsValid,
		fetchLimit,
	); err != nil {
		return nil, err
	}

	afterID := rbacRolePermissionCursorSentinelID
	if cursor.present {
		afterID = cursor.id
	}

	rows, err := repository.queryer.Query(
		ctx,
		listRbacRolePermissionsSQL,
		!cursor.present,
		afterID,
		fetchLimit,
	)
	if err != nil {
		return nil, postgresReadError(ctx, err)
	}
	defer rows.Close()

	items := make([]rbacRolePermissionRow, 0, fetchLimit)
	for rows.Next() {
		var (
			encoded []byte
			id      string
		)
		if err := rows.Scan(&encoded, &id); err != nil {
			return nil, postgresReadError(ctx, err)
		}
		var entry RbacRolePermission
		if err := decodeMetadataJSON(encoded, &entry); err != nil ||
			!validRbacRolePermission(entry) || !validCanonicalUUID(id) {
			return nil, ErrUnavailable
		}
		items = append(items, rbacRolePermissionRow{
			entry:  entry,
			cursor: encodeRbacRolePermissionCursor(id),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, postgresReadError(ctx, err)
	}
	return items, nil
}

var _ RbacRolePermissionRepository = (*PostgresRbacRolePermissionRepository)(nil)
