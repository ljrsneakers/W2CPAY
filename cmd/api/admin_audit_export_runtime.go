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

var ErrInvalidAdminAuditExportRuntime = errors.New(
	"invalid administrator audit export runtime",
)

type adminAuditExportRuntime struct {
	handlers AdminAuditExportHTTPHandlers
}

// newAdminAuditExportRuntime 组装只读审计日志流式导出端点：Postgres 只读审计仓储
// （既有 keyset 分批原语，无新 SQL）→ 服务（audit.read 权限范围 + 硬性行数上界）→
// 流式 NDJSON HTTP 处理器，使用与其它管理端读接口一致的主体解析器与操作超时。传入
// 只读池（w2cpay_readonly）以贯彻最小权限——该池对 audit.audit_logs 持 SELECT
// （migrations/000004），SELECT-only 角色结构上不可变更状态。不引入任何新的数据依赖、
// 不新增迁移、不新增权限。
func newAdminAuditExportRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminAuditExportRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminAuditExportRuntime
	}
	repository, err := tenant.NewPostgresAuditRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminAuditExportRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminAuditExportService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminAuditExportRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminAuditExportHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminAuditExportRuntime,
			err,
		)
	}
	return &adminAuditExportRuntime{
		handlers: AdminAuditExportHTTPHandlers{
			Authenticate:    authenticate,
			ExportAuditLogs: http.HandlerFunc(handler.ExportAuditLogs),
		},
	}, nil
}
