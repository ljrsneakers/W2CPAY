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

var ErrInvalidAdminPaymentIntentExportRuntime = errors.New(
	"invalid administrator payment intent export runtime",
)

type adminPaymentIntentExportRuntime struct {
	handlers AdminPaymentIntentExportHTTPHandlers
}

// newAdminPaymentIntentExportRuntime 组装只读支付意图（订单）流式导出端点：Postgres
// 只读仓储（keyset 分批）→ 服务（invoice.read 权限范围 + 硬性行数上界）→ 流式 NDJSON
// HTTP 处理器，使用与其它管理端读接口一致的主体解析器与操作超时。必须传入只读池
// （w2cpay_readonly）——migrations/000022 已从 w2cpay_api 撤销
// payments.payment_intents 的 SELECT，app 池直连必 42501。不引入任何新的数据依赖、
// 不新增迁移、不新增权限。
func newAdminPaymentIntentExportRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminPaymentIntentExportRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminPaymentIntentExportRuntime
	}
	repository, err := tenant.NewPostgresPaymentIntentExportRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminPaymentIntentExportRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminPaymentIntentExportService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminPaymentIntentExportRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminPaymentIntentExportHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminPaymentIntentExportRuntime,
			err,
		)
	}
	return &adminPaymentIntentExportRuntime{
		handlers: AdminPaymentIntentExportHTTPHandlers{
			Authenticate:         authenticate,
			ExportPaymentIntents: http.HandlerFunc(handler.ExportPaymentIntents),
		},
	}, nil
}
