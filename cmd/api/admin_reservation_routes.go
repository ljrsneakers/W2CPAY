package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读发票金额预留（单对象，1:1）详情，嵌套于父发票之下。
	// 路径通配名必须为 :invoice_no，与已注册的 /api/admin/v1/invoices/:invoice_no
	// 系列同位置通配名一致，否则 gin 会因同段不同通配名而 panic。
	AdminInvoiceReservationPath = "/api/admin/v1/invoices/:invoice_no/reservation"
)

var ErrInvalidAdminReservationRoutes = errors.New(
	"invalid administrator reservation route configuration",
)

// AdminReservationHTTPHandlers 仅包含只读金额预留端点。路由先经过与其它管理端
// 一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（invoice.read）在服务层依据主体授权快照执行，查询参数与
// 路径参数绝不作为授权范围。
type AdminReservationHTTPHandlers struct {
	Authenticate   gin.HandlerFunc
	GetReservation http.Handler
}

// RegisterAdminReservationRoutes 在改动路由前先校验整体组合。为只读 GET，使用只
// 读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminReservationRoutes(
	router gin.IRoutes,
	h AdminReservationHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.GetReservation) {
		return ErrInvalidAdminReservationRoutes
	}
	router.GET(
		AdminInvoiceReservationPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.GetReservation, "invoice_no"),
	)
	return nil
}
