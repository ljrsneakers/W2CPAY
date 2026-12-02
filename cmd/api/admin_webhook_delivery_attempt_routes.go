package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读全局 webhook 投递尝试(attempt 级)取证台账列表。前缀 /api/admin/v1,
	// 列表无路径参数(同 webhook-deliveries / reconciliation-findings / quote-candidates)。
	// 它是 webhook-deliveries(投递级脊柱)的尝试级下钻:每次单独 HTTP 尝试的结局 / 解析 IP /
	// 状态 / 响应正文 sha256 摘要 / 错误码 / 耗时 / 重试时刻。
	AdminWebhookDeliveryAttemptsPath = "/api/admin/v1/webhook-delivery-attempts"
)

var ErrInvalidAdminWebhookDeliveryAttemptRoutes = errors.New(
	"invalid administrator webhook delivery attempt route configuration",
)

// AdminWebhookDeliveryAttemptHTTPHandlers 仅包含只读全局 webhook 投递尝试台账端点。路由先经过
// 与其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件(h.Authenticate),再进入
// net/http 处理器;RBAC(setting.read + 平台范围断言)在服务层依据主体授权快照执行,查询参数
// 绝不作为授权范围。
type AdminWebhookDeliveryAttemptHTTPHandlers struct {
	Authenticate                 gin.HandlerFunc
	ListWebhookDeliveryAttempts  http.Handler
}

// RegisterAdminWebhookDeliveryAttemptRoutes 在改动路由前先校验整体组合。全部为只读 GET,
// 使用只读适配器(仅注入路径参数,无客户端 IP / step-up 上下文)。webhook 投递尝试台账列表
// 无路径参数。
func RegisterAdminWebhookDeliveryAttemptRoutes(
	router gin.IRoutes,
	h AdminWebhookDeliveryAttemptHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListWebhookDeliveryAttempts) {
		return ErrInvalidAdminWebhookDeliveryAttemptRoutes
	}
	router.GET(
		AdminWebhookDeliveryAttemptsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListWebhookDeliveryAttempts),
	)
	return nil
}
