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

var ErrInvalidAdminAllocationRuntime = errors.New(
	"invalid administrator allocation runtime",
)

type adminAllocationRuntime struct {
	handlers AdminAllocationHTTPHandlers
}

// newAdminAllocationRuntime 组装只读支付分配端点：Postgres 只读仓储 → 服务
// （invoice.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的
// 主体解析器与操作超时。必须传入只读池（w2cpay_readonly）——migrations/000022
// 已从 w2cpay_api 撤销 payments.payment_allocations 的 SELECT，app 池直连必
// 42501。不引入任何新的数据依赖、不新增迁移。
func newAdminAllocationRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminAllocationRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminAllocationRuntime
	}
	repository, err := tenant.NewPostgresAllocationRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminAllocationRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminAllocationService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminAllocationRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminAllocationReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminAllocationRuntime,
			err,
		)
	}
	return &adminAllocationRuntime{
		handlers: AdminAllocationHTTPHandlers{
			Authenticate:    authenticate,
			ListAllocations: http.HandlerFunc(handler.ListAllocations),
		},
	}, nil
}
