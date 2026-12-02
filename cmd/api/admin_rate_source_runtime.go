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

var ErrInvalidAdminRateSourceRuntime = errors.New(
	"invalid administrator rate source runtime",
)

type adminRateSourceRuntime struct {
	handlers AdminRateSourceHTTPHandlers
}

// newAdminRateSourceRuntime 组装只读受信汇率来源端点：Postgres 只读仓储 → 服务
// （setting.read 权限范围 + 平台范围断言）→ 只读 HTTP 处理器，使用与其它管理端
// 读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——它保有
// pricing.rate_providers 的列级 SELECT（000024:2185-2198，不含任何密钥列）；本
// 能力不引入任何新的数据依赖、不新增迁移、不新增 RBAC 权限（复用已种子的
// setting.read）。live 健康快照（Registry.Health()）属运行时态、需另接入
// internal/rates/registry，不在本免迁移只读投影范围内。
func newAdminRateSourceRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRateSourceRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRateSourceRuntime
	}
	repository, err := tenant.NewPostgresRateSourceRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRateSourceRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRateSourceService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRateSourceRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRateSourceReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRateSourceRuntime,
			err,
		)
	}
	return &adminRateSourceRuntime{
		handlers: AdminRateSourceHTTPHandlers{
			Authenticate:    authenticate,
			ListRateSources: http.HandlerFunc(handler.ListRateSources),
		},
	}, nil
}
