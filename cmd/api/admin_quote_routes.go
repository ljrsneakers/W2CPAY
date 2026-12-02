package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读发票汇率报价（快照）详情，嵌套于父发票之下（与发票 1:1）。
	// 路径通配名必须为 :invoice_no，与已注册的 /api/admin/v1/invoices/:invoice_no
	// 系列同位置通配名一致，否则 gin 会因同段不同通配名而 panic。
	AdminInvoiceExchangeRateQuotePath = "/api/admin/v1/invoices/:invoice_no/exchange-rate-quote"
)

var ErrInvalidAdminQuoteRoutes = errors.New(
	"invalid administrator exchange rate quote route configuration",
)

// AdminQuoteHTTPHandlers 仅包含只读汇率报价端点。路由先经过与其它管理端一致的
// access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（invoice.read）在服务层依据主体授权快照执行，查询参数
// 与路径参数绝不作为授权范围。
type AdminQuoteHTTPHandlers struct {
	Authenticate gin.HandlerFunc
	GetQuote     http.Handler
}

// RegisterAdminQuoteRoutes 在改动路由前先校验整体组合。全部为只读 GET，使用只读
// 适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminQuoteRoutes(
	router gin.IRoutes,
	h AdminQuoteHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.GetQuote) {
		return ErrInvalidAdminQuoteRoutes
	}
	router.GET(
		AdminInvoiceExchangeRateQuotePath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.GetQuote, "invoice_no"),
	)
	return nil
}
