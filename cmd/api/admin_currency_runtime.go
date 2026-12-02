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

var ErrInvalidAdminCurrencyRuntime = errors.New(
	"invalid administrator currency runtime",
)

type adminCurrencyRuntime struct {
	handlers AdminCurrencyHTTPHandlers
}

// newAdminCurrencyRuntime 组装只读计价币种端点：Postgres 只读仓储 → 服务
// （setting.read 权限范围 + 平台范围断言）→ 只读 HTTP 处理器，使用与其它管理端
// 读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——它保有
// pricing.currencies 全表 SELECT（000004:112）；本能力不引入任何新的数据依赖、
// 不新增迁移、不新增 RBAC 权限（复用已种子的 setting.read）。
func newAdminCurrencyRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminCurrencyRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminCurrencyRuntime
	}
	repository, err := tenant.NewPostgresCurrencyRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminCurrencyRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminCurrencyService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminCurrencyRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminCurrencyReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminCurrencyRuntime,
			err,
		)
	}
	return &adminCurrencyRuntime{
		handlers: AdminCurrencyHTTPHandlers{
			Authenticate:   authenticate,
			ListCurrencies: http.HandlerFunc(handler.ListCurrencies),
		},
	}, nil
}
