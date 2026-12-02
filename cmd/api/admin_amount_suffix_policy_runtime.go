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

var ErrInvalidAdminAmountSuffixPolicyRuntime = errors.New(
	"invalid administrator amount suffix policy runtime",
)

type adminAmountSuffixPolicyRuntime struct {
	handlers AdminAmountSuffixPolicyHTTPHandlers
}

// newAdminAmountSuffixPolicyRuntime 组装只读"每店铺·每结算资产"后缀策略端点：
// Postgres 只读仓储 → 服务（store.read 权限范围，商户维度）→ 只读 HTTP 处理器，
// 使用与其它管理端读接口一致的主体解析器与操作超时。传入只读池（w2cpay_readonly）——
// 它保有 payments.store_amount_suffix_policies 全表 SELECT（000022:194-197）、
// merchant.stores（含 store_no / merchant_id）与 chain.chain_assets 全表 SELECT
// （000004:110 / 117）；本能力不引入任何新的数据依赖、不新增迁移、不新增 RBAC
// 权限（复用已种子的 store.read）。
func newAdminAmountSuffixPolicyRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminAmountSuffixPolicyRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminAmountSuffixPolicyRuntime
	}
	repository, err := tenant.NewPostgresAmountSuffixPolicyRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminAmountSuffixPolicyRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminAmountSuffixPolicyService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminAmountSuffixPolicyRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminAmountSuffixPolicyReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminAmountSuffixPolicyRuntime,
			err,
		)
	}
	return &adminAmountSuffixPolicyRuntime{
		handlers: AdminAmountSuffixPolicyHTTPHandlers{
			Authenticate:             authenticate,
			ListAmountSuffixPolicies: http.HandlerFunc(handler.ListAmountSuffixPolicies),
		},
	}, nil
}
