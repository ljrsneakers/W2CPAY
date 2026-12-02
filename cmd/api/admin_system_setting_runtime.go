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

var ErrInvalidAdminSystemSettingRuntime = errors.New(
	"invalid administrator system setting runtime",
)

type adminSystemSettingRuntime struct {
	handlers AdminSystemSettingHTTPHandlers
}

// newAdminSystemSettingRuntime 组装只读全局系统配置台账端点:Postgres 仓储
// (经 SECURITY DEFINER 函数,不直读原始表)→ 服务(setting.read 权限范围 + 平台
// 范围断言)→ 只读 HTTP 处理器,使用与其它管理端读接口一致的主体解析器与操作超时。
//
// **传入 app 池(w2cpay_api),而非只读池**。infra.system_settings 的 setting_value 在
// is_encrypted=true 时存密文;为杜绝密文外泄,读经 app 池调用 SECURITY DEFINER 函数
// infra.admin_list_system_settings_v1(migrations/000066)完成,该函数以定义者
// w2cpay_table_owner(持 infra.system_settings 全列 SELECT)身份运行、在 SQL 内强制
// is_encrypted→NULL 的值遮罩、对 w2cpay_api 授 EXECUTE、对 w2cpay_readonly 被 REVOKE。
// app 池对 schema infra 早已持有 USAGE(000004:16)。这与 quote / observation /
// reconciliation-finding / webhook 既定的 "app 池调 definer 函数" 池范式一致。
//
// **STAGED 能力**:migrations/000066 是编号 000066 的迁移,只能在不可逆的 000055-000057
// cutover 之后、且 ReleaseSchemaMax 抬过 54 之后才可 apply。故本 runtime 只在
// W2CPAY_SYSTEM_SETTING_READ_ENABLED 显式开启时才构造并注册路由(默认关、fail-closed,
// 对镜 checkout / invoice-cancel / rate-observation / quote-candidate /
// reconciliation-finding / webhook-delivery 门):函数不存在时开启会 42883/42501,
// 默认关可保 API 启动永不被其阻塞。它不新增迁移以外的数据依赖、复用已种子的 setting.read
// (不新增 RBAC)。
func newAdminSystemSettingRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminSystemSettingRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminSystemSettingRuntime
	}
	repository, err := tenant.NewPostgresSystemSettingRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminSystemSettingRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminSystemSettingService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminSystemSettingRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminSystemSettingReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminSystemSettingRuntime,
			err,
		)
	}
	return &adminSystemSettingRuntime{
		handlers: AdminSystemSettingHTTPHandlers{
			Authenticate:       authenticate,
			ListSystemSettings: http.HandlerFunc(handler.ListSystemSettings),
		},
	}, nil
}
