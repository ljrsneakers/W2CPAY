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

var ErrInvalidAdminReservationRuntime = errors.New(
	"invalid administrator reservation runtime",
)

type adminReservationRuntime struct {
	handlers AdminReservationHTTPHandlers
}

// newAdminReservationRuntime 组装只读发票金额预留端点：Postgres 只读仓储 → 服务
// （invoice.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的主体
// 解析器与操作超时。必须传入只读池（w2cpay_readonly）——只读池自基线起即保有
// payments.invoice_amount_reservations 的全表 SELECT（migrations/000004:114），
// 从未被撤销；app 池（w2cpay_api）不应用于此只读子资源。不引入任何新的数据依赖、
// 不新增迁移。
func newAdminReservationRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminReservationRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminReservationRuntime
	}
	repository, err := tenant.NewPostgresReservationRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminReservationRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminReservationService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminReservationRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminReservationReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminReservationRuntime,
			err,
		)
	}
	return &adminReservationRuntime{
		handlers: AdminReservationHTTPHandlers{
			Authenticate:   authenticate,
			GetReservation: http.HandlerFunc(handler.GetReservation),
		},
	}, nil
}
