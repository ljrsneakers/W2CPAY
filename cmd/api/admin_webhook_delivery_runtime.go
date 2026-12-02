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

var ErrInvalidAdminWebhookDeliveryRuntime = errors.New(
	"invalid administrator webhook delivery runtime",
)

type adminWebhookDeliveryRuntime struct {
	handlers AdminWebhookDeliveryHTTPHandlers
}

// newAdminWebhookDeliveryRuntime 组装只读全局 webhook 投递台账端点:Postgres 仓储
// (经 SECURITY DEFINER 函数,不直读原始表)→ 服务(setting.read 权限范围 + 平台
// 范围断言)→ 只读 HTTP 处理器,使用与其它管理端读接口一致的主体解析器与操作超时。
//
// **传入 app 池(w2cpay_api),而非只读池**——这是与其它只读读端点的关键差异。
// migrations/000030 对整个 webhook schema `REVOKE ALL FROM PUBLIC`,每张 webhook 表的
// SELECT 除属主外仅授给 w2cpay_backup(灾备);没有任何 admin 运行时角色能直读任何 webhook
// 表,且 w2cpay_readonly 连 schema webhook 的 USAGE 都不持有。读改经 app 池调用 SECURITY
// DEFINER 函数 webhook.admin_list_webhook_deliveries_v1(migrations/000062)完成,该函数以
// 定义者 w2cpay_table_owner(持 webhook 全部表及 payments.invoices 的 SELECT)身份运行、
// 对 w2cpay_api 授 EXECUTE、对 w2cpay_readonly 被 REVOKE。app 池对 schema webhook 早已持有
// USAGE(000031:470)。这与 quote / observation / reconciliation-finding 既定的
// "app 池调 definer 函数" 池范式一致。
//
// **STAGED 能力**:migrations/000062 是编号 000062 的迁移,只能在不可逆的 000055-000057
// cutover 之后、且 ReleaseSchemaMax 抬过 54 之后才可 apply。故本 runtime 只在
// W2CPAY_WEBHOOK_DELIVERY_READ_ENABLED 显式开启时才构造并注册路由(默认关、fail-closed,
// 对镜 checkout / invoice-cancel / rate-observation / quote-candidate / reconciliation-finding
// 门):函数不存在时开启会 42883/42501,默认关可保 API 启动永不被其阻塞。它不新增迁移以外的
// 数据依赖、复用已种子的 setting.read(不新增 RBAC)。
func newAdminWebhookDeliveryRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminWebhookDeliveryRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminWebhookDeliveryRuntime
	}
	repository, err := tenant.NewPostgresWebhookDeliveryRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminWebhookDeliveryRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminWebhookDeliveryService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminWebhookDeliveryRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminWebhookDeliveryReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminWebhookDeliveryRuntime,
			err,
		)
	}
	return &adminWebhookDeliveryRuntime{
		handlers: AdminWebhookDeliveryHTTPHandlers{
			Authenticate:          authenticate,
			ListWebhookDeliveries: http.HandlerFunc(handler.ListWebhookDeliveries),
		},
	}, nil
}
