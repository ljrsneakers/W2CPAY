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

var ErrInvalidAdminRateProviderEndpointRuntime = errors.New(
	"invalid administrator rate provider endpoint runtime",
)

type adminRateProviderEndpointRuntime struct {
	handlers AdminRateProviderEndpointHTTPHandlers
}

// newAdminRateProviderEndpointRuntime 组装只读受信来源端点配置端点：Postgres 只读
// 仓储（setting.read 权限范围 + 平台范围断言）→ 服务 → 只读 HTTP 处理器，使用与其它
// 管理端读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——它对
// pricing.rate_provider_endpoints 与 pricing.rate_providers 持列级 SELECT
// （000024:2200-2219 / 2185-2198，均不含密列）；本能力不引入任何新的数据依赖、不新增
// 迁移、不新增 RBAC 权限（复用已种子的 setting.read——受信来源端点是平台取数/风控
// 配置，与受信来源/币种/链上资产同属平台引用/配置表一类）。
func newAdminRateProviderEndpointRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRateProviderEndpointRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRateProviderEndpointRuntime
	}
	repository, err := tenant.NewPostgresRateProviderEndpointRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRateProviderEndpointRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRateProviderEndpointService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRateProviderEndpointRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRateProviderEndpointReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRateProviderEndpointRuntime,
			err,
		)
	}
	return &adminRateProviderEndpointRuntime{
		handlers: AdminRateProviderEndpointHTTPHandlers{
			Authenticate:              authenticate,
			ListRateProviderEndpoints: http.HandlerFunc(handler.ListRateProviderEndpoints),
		},
	}, nil
}
