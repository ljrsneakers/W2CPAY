package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/tenant"
)

var ErrInvalidAdminRbacRolePermissionRuntime = errors.New(
	"invalid administrator rbac role permission runtime",
)

type adminRbacRolePermissionRuntime struct {
	handlers AdminRbacRolePermissionHTTPHandlers
}

// newAdminRbacRolePermissionRuntime 组装只读全局 RBAC 角色 -> 权限定义模型端点:Postgres
// 仓储(app 池直读三张 RBAC 表 + Go 层白名单投影)→ 服务(setting.read 权限范围 + 平台范围
// 断言)→ 只读 HTTP 处理器,使用与其它管理端读接口一致的主体解析器与操作超时。
//
// **传入 app 池(w2cpay_api)**——与 currencies / chain-assets / rate-pairs 等 v54-live
// 只读端点一致的直读池范式。读经 app 池对 auth.roles / auth.permissions /
// auth.role_permissions 三表直接 SELECT 完成:净态坐实 w2cpay_api 对这三表持有直接 SELECT
// (000004:33 GRANT 净 000005:410 REVOKE + 438 重新 GRANT,此后无迁移含 cutover 再撤)且持
// schema auth USAGE(000004:16 从未撤)。curated 白名单投影在 Go 层(SQL 里的
// jsonb_build_object)完成:只暴露 role/permission 的公共 code 与描述,绝不投影内部 UUID、
// 绝不触及 auth.user_role_bindings / auth.users。
//
// **与 STAGED 000065 的关系**:migrations/000065 定义了等价投影的 SECURITY DEFINER 函数,作为
// 可选的 post-cutover DB 边界纵深收口保留在迁移序列中(v54 上惰性),但本 runtime 走 v54-live
// 直读、不调用它;对这三表而言 definer 相较 Go 层投影不增实质防护(app 池本就持全列 SELECT)。
//
// **默认关 flag**:本 runtime 只在 W2CPAY_RBAC_ROLE_PERMISSION_READ_ENABLED 显式开启时才构造
// 并注册路由(默认关、fail-closed)。这不是"函数不存在"的构造性缓解(直读在 v54 上即可工作),
// 而是对"全平台权限矩阵"这一敏感配置读面的运营 opt-in 姿态:运营方按需翻一个环境变量即启用。
// 它不新增迁移以外的数据依赖、复用已种子的 setting.read(不新增 RBAC)。
func newAdminRbacRolePermissionRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRbacRolePermissionRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRbacRolePermissionRuntime
	}
	repository, err := tenant.NewPostgresRbacRolePermissionRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRbacRolePermissionRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRbacRolePermissionService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRbacRolePermissionRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRbacRolePermissionReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRbacRolePermissionRuntime,
			err,
		)
	}
	return &adminRbacRolePermissionRuntime{
		handlers: AdminRbacRolePermissionHTTPHandlers{
			Authenticate:            authenticate,
			ListRbacRolePermissions: http.HandlerFunc(handler.ListRbacRolePermissions),
		},
	}, nil
}
