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

var ErrInvalidAdminWalletRuntime = errors.New(
	"invalid administrator wallet runtime",
)

type adminWalletRuntime struct {
	handlers AdminWalletHTTPHandlers
}

// newAdminWalletRuntime 组装只读钱包端点：Postgres 只读仓储 → 服务
// （wallet.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的
// 主体解析器与操作超时。不引入任何新的数据依赖、不新增迁移。
func newAdminWalletRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminWalletRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminWalletRuntime
	}
	repository, err := tenant.NewPostgresWalletRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminWalletRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminWalletService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminWalletRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminWalletReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminWalletRuntime,
			err,
		)
	}
	return &adminWalletRuntime{
		handlers: AdminWalletHTTPHandlers{
			Authenticate: authenticate,
			ListWallets:  http.HandlerFunc(handler.ListWallets),
			GetWallet:    http.HandlerFunc(handler.GetWallet),
		},
	}, nil
}
