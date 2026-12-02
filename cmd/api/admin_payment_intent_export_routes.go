package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读支付意图（订单）流式导出。静态段 /export，无路径参数、无通配（`:`）；
	// 与列表路径 /api/admin/v1/payment-intents 同前缀但为不同静态路径，httprouter
	// 下不冲突。与商户建单路径 /api/v1/payment-intents 亦不冲突（前缀 /api/admin/v1）。
	AdminPaymentIntentsExportPath = "/api/admin/v1/payment-intents/export"
)

var ErrInvalidAdminPaymentIntentExportRoutes = errors.New(
	"invalid administrator payment intent export route configuration",
)

// AdminPaymentIntentExportHTTPHandlers 仅包含只读支付意图流式导出端点。路由先经过与
// 其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），
// 再进入 net/http 处理器；RBAC（invoice.read）在服务层依据主体授权快照执行，查询参数
// 绝不作为授权范围。
type AdminPaymentIntentExportHTTPHandlers struct {
	Authenticate         gin.HandlerFunc
	ExportPaymentIntents http.Handler
}

// RegisterAdminPaymentIntentExportRoutes 在改动路由前先校验整体组合。为只读 GET，
// 使用只读适配器（仅注入路径参数——本端点无路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminPaymentIntentExportRoutes(
	router gin.IRoutes,
	h AdminPaymentIntentExportHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ExportPaymentIntents) {
		return ErrInvalidAdminPaymentIntentExportRoutes
	}
	router.GET(
		AdminPaymentIntentsExportPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ExportPaymentIntents),
	)
	return nil
}
