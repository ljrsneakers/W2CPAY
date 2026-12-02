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

var ErrInvalidAdminWalletDailyCounterRuntime = errors.New(
	"invalid administrator wallet daily counter runtime",
)

type adminWalletDailyCounterRuntime struct {
	handlers AdminWalletDailyCounterHTTPHandlers
}

// newAdminWalletDailyCounterRuntime 组装只读钱包每日计数器历史端点：Postgres 只读
// 仓储 → 服务（wallet.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口
// 一致的主体解析器与操作超时。必须传入只读池（w2cpay_readonly）——
// wallet.wallet_daily_counters 的只读 SELECT 见 migrations/000022:194-197，
// w2cpay_readonly 从未被任何迁移撤销该权限；本端点不引入任何新的数据依赖、
// 不新增迁移。
func newAdminWalletDailyCounterRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminWalletDailyCounterRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminWalletDailyCounterRuntime
	}
	repository, err := tenant.NewPostgresWalletDailyCounterRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminWalletDailyCounterRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminWalletDailyCounterService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminWalletDailyCounterRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminWalletDailyCounterReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminWalletDailyCounterRuntime,
			err,
		)
	}
	return &adminWalletDailyCounterRuntime{
		handlers: AdminWalletDailyCounterHTTPHandlers{
			Authenticate:      authenticate,
			ListDailyCounters: http.HandlerFunc(handler.ListDailyCounters),
		},
	}, nil
}
