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

var ErrInvalidAdminRateProviderPairRuntime = errors.New(
	"invalid administrator rate provider pair runtime",
)

type adminRateProviderPairRuntime struct {
	handlers AdminRateProviderPairHTTPHandlers
}

// newAdminRateProviderPairRuntime 组装只读"受信来源 × 汇率对"配置端点：Postgres 只读
// 仓储（setting.read 权限范围 + 平台范围断言）→ 服务 → 只读 HTTP 处理器，使用与其它
// 管理端读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——它保有
// pricing.rate_provider_pair_configs 白名单列（000024:2221-2245）、
// pricing.rate_providers 白名单列（000024:2185-2198，含 provider_code）、
// pricing.exchange_rate_pairs / pricing.currencies / chain.chain_assets 全表 SELECT
// （000004:112 / 112 / 117）；本能力不引入任何新的数据依赖、不新增迁移、不新增 RBAC
// 权限（复用已种子的 setting.read——该配置是平台采集/风控配置，与币种/链上资产/汇率对
// /受信来源同属平台引用/配置表一类）。
func newAdminRateProviderPairRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRateProviderPairRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRateProviderPairRuntime
	}
	repository, err := tenant.NewPostgresRateProviderPairRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRateProviderPairRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRateProviderPairService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRateProviderPairRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRateProviderPairReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRateProviderPairRuntime,
			err,
		)
	}
	return &adminRateProviderPairRuntime{
		handlers: AdminRateProviderPairHTTPHandlers{
			Authenticate:                authenticate,
			ListRateProviderPairConfigs: http.HandlerFunc(handler.ListRateProviderPairConfigs),
		},
	}, nil
}
