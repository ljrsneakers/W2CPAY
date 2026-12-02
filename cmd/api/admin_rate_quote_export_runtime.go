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

var ErrInvalidAdminRateQuoteExportRuntime = errors.New(
	"invalid administrator rate quote export runtime",
)

type adminRateQuoteExportRuntime struct {
	handlers AdminRateQuoteExportHTTPHandlers
}

// newAdminRateQuoteExportRuntime 组装只读全局汇率报价台账流式导出端点：Postgres 只读报价
// 仓储（既有 keyset 分批原语，无新 SQL）→ 服务（setting.read 权限范围 + 平台范围断言 +
// 硬性行数上界）→ 流式 NDJSON HTTP 处理器，使用与其它管理端读接口一致的主体解析器与操作
// 超时。传入只读池（w2cpay_readonly）以贯彻最小权限——该池对 pricing.exchange_rate_quotes
// 持列级 SELECT（000004:136-143，不含 source_rates），对 pricing.currencies /
// chain.chain_assets 持全表 SELECT（000004:112 / 117），SELECT-only 角色结构上不可变更
// 状态。不引入任何新的数据依赖、不新增迁移、不新增权限（复用已种子的 setting.read）。
func newAdminRateQuoteExportRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminRateQuoteExportRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminRateQuoteExportRuntime
	}
	repository, err := tenant.NewPostgresRateQuoteRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminRateQuoteExportRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminRateQuoteExportService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminRateQuoteExportRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminRateQuoteExportHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminRateQuoteExportRuntime,
			err,
		)
	}
	return &adminRateQuoteExportRuntime{
		handlers: AdminRateQuoteExportHTTPHandlers{
			Authenticate:     authenticate,
			ExportRateQuotes: http.HandlerFunc(handler.ExportRateQuotes),
		},
	}, nil
}
