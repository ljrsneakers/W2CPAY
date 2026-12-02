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

var ErrInvalidAdminRatePairRuntime = errors.New(
	"invalid administrator rate pair runtime",
)

type adminRatePairRuntime struct {
	handlers AdminRatePairHTTPHandlers
}

// newAdminRatePairRuntime 组装只读汇率对配置端点：Postgres 只读仓储（setting.read
// 权限范围 + 平台范围断言）→ 服务 → 只读 HTTP 处理器，使用与其它管理端读接口一致的
// 主体解析器与操作超时。传入只读池（w2cpay_readonly）——它保有
// pricing.exchange_rate_pairs、pricing.currencies、chain.chain_assets 全表 SELECT
// （000004:112 / 112 / 117）；本能力不引入任何新的数据依赖、不新增迁移、不新增
// RBAC 权限（复用已种子的 setting.read——汇率对是平台定价/风控配置，与币种/链上
// 资产同属平台引用/配置表一类）。
func newAdminRatePairRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRatePairRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRatePairRuntime
	}
	repository, err := tenant.NewPostgresRatePairRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRatePairRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRatePairService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRatePairRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRatePairReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRatePairRuntime,
			err,
		)
	}
	return &adminRatePairRuntime{
		handlers: AdminRatePairHTTPHandlers{
			Authenticate:  authenticate,
			ListRatePairs: http.HandlerFunc(handler.ListRatePairs),
		},
	}, nil
}
