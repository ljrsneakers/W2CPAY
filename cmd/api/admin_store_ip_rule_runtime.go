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

var ErrInvalidAdminStoreIPRuleRuntime = errors.New(
	"invalid administrator store ip rule runtime",
)

type adminStoreIPRuleRuntime struct {
	handlers AdminStoreIPRuleHTTPHandlers
}

// newAdminStoreIPRuleRuntime 组装只读"每店铺 API 调用来源 IP 允许规则"端点：
// Postgres 只读仓储 → 服务（store.read 权限范围，商户维度）→ 只读 HTTP 处理器，
// 使用与其它管理端读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——
// 它保有 merchant.store_ip_rules 全表 SELECT（000004:110-111，全程无 REVOKE）与
// merchant.stores（含 store_no / merchant_id）全表 SELECT（000004:110）；本能力不
// 引入任何新的数据依赖、不新增迁移、不新增 RBAC 权限（复用已种子的 store.read）。
func newAdminStoreIPRuleRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminStoreIPRuleRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminStoreIPRuleRuntime
	}
	repository, err := tenant.NewPostgresStoreIPRuleRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminStoreIPRuleRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminStoreIPRuleService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminStoreIPRuleRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminStoreIPRuleReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminStoreIPRuleRuntime,
			err,
		)
	}
	return &adminStoreIPRuleRuntime{
		handlers: AdminStoreIPRuleHTTPHandlers{
			Authenticate:     authenticate,
			ListStoreIPRules: http.HandlerFunc(handler.ListStoreIPRules),
		},
	}, nil
}
