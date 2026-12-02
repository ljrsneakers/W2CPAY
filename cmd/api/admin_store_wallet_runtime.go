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

var ErrInvalidAdminStoreWalletRuntime = errors.New(
	"invalid administrator store wallet runtime",
)

type adminStoreWalletRuntime struct {
	handlers AdminStoreWalletHTTPHandlers
}

// newAdminStoreWalletRuntime 组装只读 store→wallet 绑定端点：Postgres 只读仓储 →
// 服务（wallet.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的
// 主体解析器与操作超时。不引入任何新的数据依赖、不新增迁移。
func newAdminStoreWalletRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminStoreWalletRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminStoreWalletRuntime
	}
	repository, err := tenant.NewPostgresStoreWalletRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminStoreWalletRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminStoreWalletService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminStoreWalletRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminStoreWalletReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminStoreWalletRuntime,
			err,
		)
	}
	return &adminStoreWalletRuntime{
		handlers: AdminStoreWalletHTTPHandlers{
			Authenticate:     authenticate,
			ListStoreWallets: http.HandlerFunc(handler.ListStoreWallets),
		},
	}, nil
}
