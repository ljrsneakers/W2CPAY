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

var ErrInvalidAdminReconciliationFindingRuntime = errors.New(
	"invalid administrator reconciliation finding runtime",
)

type adminReconciliationFindingRuntime struct {
	handlers AdminReconciliationFindingHTTPHandlers
}

// newAdminReconciliationFindingRuntime 组装只读全局对账发现台账端点:Postgres 仓储
// (经 SECURITY DEFINER 函数,不直读原始表)→ 服务(setting.read 权限范围 + 平台
// 范围断言)→ 只读 HTTP 处理器,使用与其它管理端读接口一致的主体解析器与操作超时。
//
// **传入 app 池(w2cpay_api),而非只读池**——这是与其它只读读端点的关键差异。
// payments.payment_reconciliation_findings 的 SELECT 仅授给 w2cpay_state_owner
// (000029:471-474,对账写者),w2cpay_backup 经默认权限得读;没有任何 admin 运行时角色
// 能直读该表。读改经 app 池调用 SECURITY DEFINER 函数
// payments.admin_list_payment_reconciliation_findings_v1(migrations/000061)完成,
// 该函数以定义者 w2cpay_table_owner(持该表及 payments.invoices /
// payments.manual_review_cases 全部 SELECT)身份运行、对 w2cpay_api 授 EXECUTE、
// 对 w2cpay_readonly 被 REVOKE。这与 webhook / quote / observation 既定的
// "app 池调 definer 函数" 池范式一致。
//
// **STAGED 能力**:migrations/000061 是编号 000061 的迁移,只能在不可逆的 000055-000057
// cutover 之后、且 ReleaseSchemaMax 抬过 54 之后才可 apply。故本 runtime 只在
// W2CPAY_RECONCILIATION_FINDING_READ_ENABLED 显式开启时才构造并注册路由(默认关、
// fail-closed,对镜 checkout / invoice-cancel / rate-observation / quote-candidate 门):
// 函数不存在时开启会 42883/42501,默认关可保 API 启动永不被其阻塞。它不新增迁移以外的
// 数据依赖、复用已种子的 setting.read(不新增 RBAC)。
func newAdminReconciliationFindingRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminReconciliationFindingRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminReconciliationFindingRuntime
	}
	repository, err := tenant.NewPostgresReconciliationFindingRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminReconciliationFindingRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminReconciliationFindingService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminReconciliationFindingRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminReconciliationFindingReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminReconciliationFindingRuntime,
			err,
		)
	}
	return &adminReconciliationFindingRuntime{
		handlers: AdminReconciliationFindingHTTPHandlers{
			Authenticate:               authenticate,
			ListReconciliationFindings: http.HandlerFunc(handler.ListReconciliationFindings),
		},
	}, nil
}
