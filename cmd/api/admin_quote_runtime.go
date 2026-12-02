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

var ErrInvalidAdminQuoteRuntime = errors.New(
	"invalid administrator exchange rate quote runtime",
)

type adminQuoteRuntime struct {
	handlers AdminQuoteHTTPHandlers
}

// newAdminQuoteRuntime 组装只读发票汇率报价端点：Postgres 只读仓储 → 服务
// （invoice.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的主体
// 解析器与操作超时。必须传入只读池（w2cpay_readonly）——pricing.exchange_rate_quotes
// 对 w2cpay_readonly 为列级 SELECT（migrations/000004:136-143，仅授权白名单列，绝不
// 含 source_rates jsonb），app 池（w2cpay_api）无此 SELECT，直连必 42501。不引入
// 任何新的数据依赖、不新增迁移。
func newAdminQuoteRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminQuoteRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminQuoteRuntime
	}
	repository, err := tenant.NewPostgresQuoteRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminQuoteRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminQuoteService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminQuoteRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminQuoteReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminQuoteRuntime,
			err,
		)
	}
	return &adminQuoteRuntime{
		handlers: AdminQuoteHTTPHandlers{
			Authenticate: authenticate,
			GetQuote:     http.HandlerFunc(handler.GetQuote),
		},
	}, nil
}
