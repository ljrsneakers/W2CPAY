package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/invoicecancel"
)

var ErrInvalidAdminInvoiceCancelRuntime = errors.New(
	"invalid administrator invoice-cancel runtime",
)

type adminInvoiceCancelRuntime struct {
	handlers AdminInvoiceCancelHTTPHandlers
}

// newAdminInvoiceCancelRuntime 组装取消未入账发票的写端点：双池具体仓储
// （app 池 w2cpay_api 执行 payments.cancel_unfunded_invoice；只读池
// w2cpay_readonly 作 invoice_no→(id,merchant_id) 的 scope 绑定解析，因 000022
// 已从 w2cpay_api 撤销 payments.invoices 的 SELECT）→ 服务（invoice.cancel 权限、
// 主体授权快照施行 scope）→ step-up-free HTTP 处理器（浏览器边界为
// ValidateBrowserStateChange：POST + Origin allowlist + 双提交 CSRF；重放守卫为
// invoice_version 乐观 CAS，无 Idempotency-Key）。零迁移、零新授权：函数、RBAC
// 权限均早已就位；仅在 W2CPAY_INVOICE_CANCEL_ENABLED 显式开启时由 main 构造并注册。
func newAdminInvoiceCancelRuntime(
	appPool *pgxpool.Pool,
	readonlyPool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	browser *auth.BrowserSecurity,
	operationTimeout time.Duration,
) (*adminInvoiceCancelRuntime, error) {
	if appPool == nil || readonlyPool == nil || authenticate == nil ||
		browser == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminInvoiceCancelRuntime
	}
	repository, err := invoicecancel.NewPostgresRepository(appPool, readonlyPool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: repository: %w",
			ErrInvalidAdminInvoiceCancelRuntime,
			err,
		)
	}
	service, err := invoicecancel.NewService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: service: %w",
			ErrInvalidAdminInvoiceCancelRuntime,
			err,
		)
	}
	options := invoicecancel.DefaultHTTPOptions()
	options.OperationTimeout = operationTimeout
	handler, err := invoicecancel.NewHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		browser,
		options,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: HTTP handler: %w",
			ErrInvalidAdminInvoiceCancelRuntime,
			err,
		)
	}
	return &adminInvoiceCancelRuntime{
		handlers: AdminInvoiceCancelHTTPHandlers{
			Authenticate: authenticate,
			Cancel:       http.HandlerFunc(handler.CancelInvoice),
		},
	}, nil
}
