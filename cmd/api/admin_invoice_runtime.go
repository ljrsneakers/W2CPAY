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

var ErrInvalidAdminInvoiceRuntime = errors.New(
	"invalid administrator invoice runtime",
)

type adminInvoiceRuntime struct {
	handlers AdminInvoiceHTTPHandlers
}

// newAdminInvoiceRuntime 组装只读发票端点：Postgres 只读仓储 → 服务
// （invoice.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的
// 主体解析器与操作超时。不引入任何新的数据依赖、不新增迁移。
func newAdminInvoiceRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminInvoiceRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminInvoiceRuntime
	}
	repository, err := tenant.NewPostgresInvoiceRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminInvoiceRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminInvoiceService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminInvoiceRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminInvoiceReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminInvoiceRuntime,
			err,
		)
	}
	return &adminInvoiceRuntime{
		handlers: AdminInvoiceHTTPHandlers{
			Authenticate:      authenticate,
			ListInvoices:      http.HandlerFunc(handler.ListInvoices),
			GetInvoice:        http.HandlerFunc(handler.GetInvoice),
			ListStatusHistory: http.HandlerFunc(handler.ListStatusHistory),
		},
	}, nil
}
