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

var ErrInvalidAdminAmountAllocationBucketRuntime = errors.New(
	"invalid administrator amount allocation bucket runtime",
)

type adminAmountAllocationBucketRuntime struct {
	handlers AdminAmountAllocationBucketHTTPHandlers
}

// newAdminAmountAllocationBucketRuntime 组装只读"每店铺·每钱包·每结算资产·每名义
// 基础金额"分配桶容量占用端点：Postgres 只读仓储 → 服务（store.read 权限范围，商户
// 维度）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的主体解析器与操作超时。传入
// 只读池（w2cpay_readonly）——它保有 payments.amount_allocation_buckets 全表 SELECT
// （000004:115）、merchant.stores（含 store_no / merchant_id）、wallet.wallets（含
// address）与 chain.chain_assets 全表 SELECT（000004:110 / 113 / 117）；本能力不引入
// 任何新的数据依赖、不新增迁移、不新增 RBAC 权限（复用已种子的 store.read）。
func newAdminAmountAllocationBucketRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminAmountAllocationBucketRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminAmountAllocationBucketRuntime
	}
	repository, err := tenant.NewPostgresAmountAllocationBucketRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminAmountAllocationBucketRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminAmountAllocationBucketService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminAmountAllocationBucketRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminAmountAllocationBucketReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminAmountAllocationBucketRuntime,
			err,
		)
	}
	return &adminAmountAllocationBucketRuntime{
		handlers: AdminAmountAllocationBucketHTTPHandlers{
			Authenticate:                authenticate,
			ListAmountAllocationBuckets: http.HandlerFunc(handler.ListAmountAllocationBuckets),
		},
	}, nil
}
