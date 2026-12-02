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

var ErrInvalidAdminRateQuoteRuntime = errors.New(
	"invalid administrator rate quote runtime",
)

type adminRateQuoteRuntime struct {
	handlers AdminRateQuoteHTTPHandlers
}

// newAdminRateQuoteRuntime 组装只读全局汇率报价台账端点：Postgres 只读仓储 → 服务
// （setting.read 权限范围 + 平台范围断言）→ 只读 HTTP 处理器，使用与其它管理端
// 读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——它保有
// pricing.exchange_rate_quotes 的列级 SELECT（000004:136-143，不含 source_rates
// jsonb），以及 pricing.currencies / chain.chain_assets 的全表 SELECT
// （000004:112 / 117）；本能力不引入任何新的数据依赖、不新增迁移、不新增 RBAC
// 权限（复用已种子的 setting.read）。它是全平台报价台账的分页列表，区别于按发票
// invoice.read 1:1 解析的 admin_quote_read。
func newAdminRateQuoteRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRateQuoteRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRateQuoteRuntime
	}
	repository, err := tenant.NewPostgresRateQuoteRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRateQuoteRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRateQuoteService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRateQuoteRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRateQuoteReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRateQuoteRuntime,
			err,
		)
	}
	return &adminRateQuoteRuntime{
		handlers: AdminRateQuoteHTTPHandlers{
			Authenticate:   authenticate,
			ListRateQuotes: http.HandlerFunc(handler.ListRateQuotes),
		},
	}, nil
}
