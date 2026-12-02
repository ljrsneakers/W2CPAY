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

var ErrInvalidAdminInvoiceExportRuntime = errors.New(
	"invalid administrator invoice export runtime",
)

type adminInvoiceExportRuntime struct {
	handlers AdminInvoiceExportHTTPHandlers
}

// newAdminInvoiceExportRuntime 组装只读发票流式导出端点：Postgres 只读仓储（keyset
// 分批）→ 服务（invoice.read 权限范围 + 硬性行数上界）→ 流式 NDJSON HTTP 处理器，
// 使用与其它管理端读接口一致的主体解析器与操作超时。必须传入只读池（w2cpay_readonly）
// ——invoices 对 w2cpay_readonly 是列级 SELECT（migrations/000004:120-131），且导出
// 经 JOIN payments.payment_intents 暴露 payment_id / 匹配 external_order_id，
// payment_intents 的 SELECT 亦仅 readonly 持有（000022 已从 w2cpay_api 撤销）。
// 不引入任何新的数据依赖、不新增迁移、不新增权限。
func newAdminInvoiceExportRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminInvoiceExportRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminInvoiceExportRuntime
	}
	repository, err := tenant.NewPostgresInvoiceExportRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminInvoiceExportRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminInvoiceExportService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminInvoiceExportRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminInvoiceExportHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminInvoiceExportRuntime,
			err,
		)
	}
	return &adminInvoiceExportRuntime{
		handlers: AdminInvoiceExportHTTPHandlers{
			Authenticate:   authenticate,
			ExportInvoices: http.HandlerFunc(handler.ExportInvoices),
		},
	}, nil
}
