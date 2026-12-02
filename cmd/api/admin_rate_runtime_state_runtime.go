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

var ErrInvalidAdminRateRuntimeStateRuntime = errors.New(
	"invalid administrator rate provider runtime state runtime",
)

type adminRateRuntimeStateRuntime struct {
	handlers AdminRateRuntimeStateHTTPHandlers
}

// newAdminRateRuntimeStateRuntime 组装只读受信来源运行时/健康状态端点：Postgres 只读
// 仓储（setting.read 权限范围 + 平台范围断言）→ 服务 → 只读 HTTP 处理器，使用与其它
// 管理端读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——它对
// pricing.rate_provider_runtime_states 持全表 SELECT（000024:2247-2249）、对
// pricing.rate_providers 与 pricing.rate_provider_pair_configs 持列级 SELECT
// （000024:2185-2198 / 2221-2245，均不含密列）；本能力不引入任何新的数据依赖、不新增
// 迁移、不新增 RBAC 权限（复用已种子的 setting.read——运行时/健康状态是平台采集运营
// 视图，与受信来源端点/受信来源/币种/链上资产同属平台引用/配置/健康一类）。
func newAdminRateRuntimeStateRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRateRuntimeStateRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRateRuntimeStateRuntime
	}
	repository, err := tenant.NewPostgresRateRuntimeStateRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRateRuntimeStateRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRateRuntimeStateService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRateRuntimeStateRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRateRuntimeStateReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRateRuntimeStateRuntime,
			err,
		)
	}
	return &adminRateRuntimeStateRuntime{
		handlers: AdminRateRuntimeStateHTTPHandlers{
			Authenticate:          authenticate,
			ListRateRuntimeStates: http.HandlerFunc(handler.ListRateRuntimeStates),
		},
	}, nil
}
