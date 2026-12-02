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

var ErrInvalidAdminManualReviewRuntime = errors.New(
	"invalid administrator manual review runtime",
)

type adminManualReviewRuntime struct {
	handlers AdminManualReviewHTTPHandlers
}

// newAdminManualReviewRuntime 组装只读人工审查案端点：Postgres 只读仓储 → 服务
// （invoice.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的
// 主体解析器与操作超时。pool 由调用方传入 w2cpay_readonly 只读池；不引入任何新
// 的数据依赖、不新增迁移、不新增授权。
func newAdminManualReviewRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminManualReviewRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminManualReviewRuntime
	}
	repository, err := tenant.NewPostgresManualReviewCaseRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminManualReviewRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminManualReviewCaseService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminManualReviewRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminManualReviewCaseReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminManualReviewRuntime,
			err,
		)
	}
	return &adminManualReviewRuntime{
		handlers: AdminManualReviewHTTPHandlers{
			Authenticate: authenticate,
			List:         http.HandlerFunc(handler.List),
			Get:          http.HandlerFunc(handler.Get),
		},
	}, nil
}
