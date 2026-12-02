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

var ErrInvalidAdminAuditRuntime = errors.New(
	"invalid administrator audit runtime",
)

type adminAuditRuntime struct {
	handlers AdminAuditHTTPHandlers
}

// newAdminAuditRuntime 组装只读审计端点：Postgres 只读仓储 → 服务
// （audit.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的
// 主体解析器与操作超时。不引入任何新的数据依赖、不新增迁移。
func newAdminAuditRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminAuditRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminAuditRuntime
	}
	repository, err := tenant.NewPostgresAuditRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminAuditRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminAuditService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminAuditRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminAuditReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminAuditRuntime,
			err,
		)
	}
	return &adminAuditRuntime{
		handlers: AdminAuditHTTPHandlers{
			Authenticate:  authenticate,
			ListAuditLogs: http.HandlerFunc(handler.ListAuditLogs),
		},
	}, nil
}
