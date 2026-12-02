package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读支付意图（订单）列表。与商户建单路径 /api/v1/payment-intents
	// 不冲突（前缀 /api/admin/v1）。列表无路径参数（同 audit-logs）。
	AdminPaymentIntentsPath = "/api/admin/v1/payment-intents"
)

var ErrInvalidAdminPaymentIntentRoutes = errors.New(
	"invalid administrator payment intent route configuration",
)

// AdminPaymentIntentHTTPHandlers 仅包含只读支付意图端点。路由先经过与其它管理
// 端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），
// 再进入 net/http 处理器；RBAC（invoice.read）在服务层依据主体授权快照执行，
// 查询参数绝不作为授权范围。
type AdminPaymentIntentHTTPHandlers struct {
	Authenticate       gin.HandlerFunc
	ListPaymentIntents http.Handler
}

// RegisterAdminPaymentIntentRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。支付意图列表
// 无路径参数。
func RegisterAdminPaymentIntentRoutes(
	router gin.IRoutes,
	h AdminPaymentIntentHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListPaymentIntents) {
		return ErrInvalidAdminPaymentIntentRoutes
	}
	router.GET(
		AdminPaymentIntentsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListPaymentIntents),
	)
	return nil
}
