package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	AdminInvoicesPath             = "/api/admin/v1/invoices"
	AdminInvoicePath              = "/api/admin/v1/invoices/:invoice_no"
	AdminInvoiceStatusHistoryPath = "/api/admin/v1/invoices/:invoice_no/status-history"
)

var ErrInvalidAdminInvoiceRoutes = errors.New(
	"invalid administrator invoice route configuration",
)

// AdminInvoiceHTTPHandlers 仅包含只读发票端点。每个路由都先经过与其它管理端
// 一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），
// 再进入 net/http 处理器；RBAC（invoice.read）在服务层依据主体授权快照执行，
// 查询参数绝不作为授权范围。
type AdminInvoiceHTTPHandlers struct {
	Authenticate      gin.HandlerFunc
	ListInvoices      http.Handler
	GetInvoice        http.Handler
	ListStatusHistory http.Handler
}

// RegisterAdminInvoiceRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminInvoiceRoutes(
	router gin.IRoutes,
	h AdminInvoiceHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListInvoices) ||
		isNilHTTPHandler(h.GetInvoice) ||
		isNilHTTPHandler(h.ListStatusHistory) {
		return ErrInvalidAdminInvoiceRoutes
	}
	router.GET(
		AdminInvoicesPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListInvoices),
	)
	router.GET(
		AdminInvoicePath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.GetInvoice, "invoice_no"),
	)
	router.GET(
		AdminInvoiceStatusHistoryPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListStatusHistory, "invoice_no"),
	)
	return nil
}
