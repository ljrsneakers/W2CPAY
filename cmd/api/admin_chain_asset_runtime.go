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

var ErrInvalidAdminChainAssetRuntime = errors.New(
	"invalid administrator chain asset runtime",
)

type adminChainAssetRuntime struct {
	handlers AdminChainAssetHTTPHandlers
}

// newAdminChainAssetRuntime 组装只读受信链上资产端点：Postgres 只读仓储
// （setting.read 权限范围 + 平台范围断言）→ 服务 → 只读 HTTP 处理器，使用与其它
// 管理端读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——它保有
// chain.chain_assets 与 pricing.currencies 全表 SELECT（000004:117 / 112）；本能力
// 不引入任何新的数据依赖、不新增迁移、不新增 RBAC 权限（复用已种子的 setting.read）。
func newAdminChainAssetRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminChainAssetRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminChainAssetRuntime
	}
	repository, err := tenant.NewPostgresChainAssetRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminChainAssetRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminChainAssetService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminChainAssetRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminChainAssetReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminChainAssetRuntime,
			err,
		)
	}
	return &adminChainAssetRuntime{
		handlers: AdminChainAssetHTTPHandlers{
			Authenticate:    authenticate,
			ListChainAssets: http.HandlerFunc(handler.ListChainAssets),
		},
	}, nil
}
