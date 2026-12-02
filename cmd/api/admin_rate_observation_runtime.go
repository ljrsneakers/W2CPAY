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

var ErrInvalidAdminRateObservationRuntime = errors.New(
	"invalid administrator rate observation runtime",
)

type adminRateObservationRuntime struct {
	handlers AdminRateObservationHTTPHandlers
}

// newAdminRateObservationRuntime 组装只读全局原始汇率观测台账端点:Postgres 仓储
// (经 SECURITY DEFINER 函数,不直读原始表)→ 服务(setting.read 权限范围 + 平台
// 范围断言)→ 只读 HTTP 处理器,使用与其它管理端读接口一致的主体解析器与操作超时。
//
// **传入 app 池(w2cpay_api),而非只读池**——这是与其它只读读端点的关键差异。观测的
// 调试列不在任何 admin 运行时角色的直接 SELECT 授权内(000024 REVOKE ALL 后只把 8 个
// 溯源列重授给只读池,明文排除原始证据 / 指纹 / 外部 id 摘要);读改经 app 池调用
// SECURITY DEFINER 函数 pricing.admin_list_exchange_rate_observations_v1
// (migrations/000058)完成,该函数对 w2cpay_api 授 EXECUTE、对 w2cpay_readonly 被
// REVOKE。这与 webhook / quote 既定的 "app 池调 definer 函数" 池范式一致。
//
// **STAGED 能力**:migrations/000058 是编号 000058 的迁移,只能在不可逆的 000055-000057
// cutover 之后、且 ReleaseSchemaMax 抬过 54 之后才可 apply。故本 runtime 只在
// W2CPAY_RATE_OBSERVATION_READ_ENABLED 显式开启时才构造并注册路由(默认关、fail-closed,
// 对镜 checkout / invoice-cancel 门):函数不存在时开启会 42883/42501,默认关可保 API
// 启动永不被其阻塞。它不新增迁移以外的数据依赖、复用已种子的 setting.read(不新增 RBAC)。
func newAdminRateObservationRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRateObservationRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRateObservationRuntime
	}
	repository, err := tenant.NewPostgresRateObservationRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRateObservationRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRateObservationService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRateObservationRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRateObservationReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRateObservationRuntime,
			err,
		)
	}
	return &adminRateObservationRuntime{
		handlers: AdminRateObservationHTTPHandlers{
			Authenticate:         authenticate,
			ListRateObservations: http.HandlerFunc(handler.ListRateObservations),
		},
	}, nil
}
