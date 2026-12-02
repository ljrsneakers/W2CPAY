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

var ErrInvalidAdminWalletComplianceRuntime = errors.New(
	"invalid administrator wallet compliance runtime",
)

type adminWalletComplianceRuntime struct {
	handlers AdminWalletComplianceHTTPHandlers
}

// newAdminWalletComplianceRuntime 组装只读钱包合规检查历史端点：Postgres 只读仓储
// → 服务（wallet.read 权限范围）→ 只读 HTTP 处理器，使用与其它管理端读接口一致的
// 主体解析器与操作超时。必须传入只读池（w2cpay_readonly）——
// wallet.wallet_compliance_checks 的只读 SELECT 见 migrations/000004:113，
// w2cpay_readonly 从未被任何迁移撤销该权限；本端点不引入任何新的数据依赖、
// 不新增迁移。
func newAdminWalletComplianceRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminWalletComplianceRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminWalletComplianceRuntime
	}
	repository, err := tenant.NewPostgresWalletComplianceRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminWalletComplianceRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminWalletComplianceService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminWalletComplianceRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminWalletComplianceReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminWalletComplianceRuntime,
			err,
		)
	}
	return &adminWalletComplianceRuntime{
		handlers: AdminWalletComplianceHTTPHandlers{
			Authenticate:         authenticate,
			ListComplianceChecks: http.HandlerFunc(handler.ListComplianceChecks),
		},
	}, nil
}
