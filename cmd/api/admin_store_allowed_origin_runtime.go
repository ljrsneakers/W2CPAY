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

var ErrInvalidAdminStoreAllowedOriginRuntime = errors.New(
	"invalid administrator store allowed origin runtime",
)

type adminStoreAllowedOriginRuntime struct {
	handlers AdminStoreAllowedOriginHTTPHandlers
}

// newAdminStoreAllowedOriginRuntime 组装只读"店铺 checkout 跨域来源白名单"端点：
// Postgres 只读仓储 → 服务（store.read 权限范围，商户维度）→ 只读 HTTP 处理器，
// 使用与其它管理端读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——
// 它保有 merchant.store_allowed_origins 全表 SELECT（000004:110-111）与 merchant.stores
// （含 store_no / merchant_id，000004:110）全表 SELECT；本能力不引入任何新的数据依赖、
// 不新增迁移、不新增 RBAC 权限（复用已种子的 store.read）。
func newAdminStoreAllowedOriginRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminStoreAllowedOriginRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminStoreAllowedOriginRuntime
	}
	repository, err := tenant.NewPostgresStoreAllowedOriginRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminStoreAllowedOriginRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminStoreAllowedOriginService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminStoreAllowedOriginRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminStoreAllowedOriginReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminStoreAllowedOriginRuntime,
			err,
		)
	}
	return &adminStoreAllowedOriginRuntime{
		handlers: AdminStoreAllowedOriginHTTPHandlers{
			Authenticate:            authenticate,
			ListStoreAllowedOrigins: http.HandlerFunc(handler.ListStoreAllowedOrigins),
		},
	}, nil
}
