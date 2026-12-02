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

var ErrInvalidAdminPaymentIntentRuntime = errors.New(
	"invalid administrator payment intent runtime",
)

type adminPaymentIntentRuntime struct {
	handlers AdminPaymentIntentHTTPHandlers
}

// newAdminPaymentIntentRuntime 组装只读支付意图（订单）端点：Postgres 只读仓储
// → 服务（invoice.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口
// 一致的主体解析器与操作超时。必须传入只读池（w2cpay_readonly）——migrations/
// 000022 已从 w2cpay_api 撤销 payments.payment_intents 的 SELECT，app 池直连必
// 42501。不引入任何新的数据依赖、不新增迁移。
func newAdminPaymentIntentRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminPaymentIntentRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminPaymentIntentRuntime
	}
	repository, err := tenant.NewPostgresPaymentIntentRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminPaymentIntentRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminPaymentIntentService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminPaymentIntentRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminPaymentIntentReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminPaymentIntentRuntime,
			err,
		)
	}
	return &adminPaymentIntentRuntime{
		handlers: AdminPaymentIntentHTTPHandlers{
			Authenticate:       authenticate,
			ListPaymentIntents: http.HandlerFunc(handler.ListPaymentIntents),
		},
	}, nil
}
