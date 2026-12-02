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

var ErrInvalidAdminManualReviewExportRuntime = errors.New(
	"invalid administrator manual review export runtime",
)

type adminManualReviewExportRuntime struct {
	handlers AdminManualReviewExportHTTPHandlers
}

// newAdminManualReviewExportRuntime 组装只读人工审查案流式导出端点：Postgres 只读人工
// 审查仓储（既有 keyset 分批原语，无新 SQL）→ 服务（invoice.read 权限范围 + 硬性行数
// 上界）→ 流式 NDJSON HTTP 处理器，使用与其它管理端读接口一致的主体解析器与操作超时。
// 传入只读池（w2cpay_readonly）以贯彻最小权限——该池对 payments.manual_review_cases 持
// SELECT（migrations/000004:116），SELECT-only 角色结构上不可变更状态；000022 的 REVOKE
// 只 FROM w2cpay_api、从不动 readonly。复用既有人工审查只读仓储，不引入任何新的数据依赖、
// 不新增迁移、不新增权限。
func newAdminManualReviewExportRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminManualReviewExportRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminManualReviewExportRuntime
	}
	repository, err := tenant.NewPostgresManualReviewCaseRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminManualReviewExportRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminManualReviewExportService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminManualReviewExportRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminManualReviewExportHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminManualReviewExportRuntime,
			err,
		)
	}
	return &adminManualReviewExportRuntime{
		handlers: AdminManualReviewExportHTTPHandlers{
			Authenticate:            authenticate,
			ExportManualReviewCases: http.HandlerFunc(handler.ExportManualReviewCases),
		},
	}, nil
}
