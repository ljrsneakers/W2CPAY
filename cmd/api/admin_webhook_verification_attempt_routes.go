package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读全局 webhook 端点验证尝试(SSRF / 端点验证取证)台账列表。前缀 /api/admin/v1,
	// 列表无路径参数(同 webhook-deliveries / webhook-delivery-attempts /
	// reconciliation-findings / quote-candidates)。它回答"端点 X 是否曾验证通过、该次验证尝试
	// 实际解析到 / 连接自哪个 IP、若失败因何失败"。
	AdminWebhookVerificationAttemptsPath = "/api/admin/v1/webhook-verification-attempts"
)

var ErrInvalidAdminWebhookVerificationAttemptRoutes = errors.New(
	"invalid administrator webhook verification attempt route configuration",
)

// AdminWebhookVerificationAttemptHTTPHandlers 仅包含只读全局 webhook 验证尝试台账端点。路由先
// 经过与其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件(h.Authenticate),再
// 进入 net/http 处理器;RBAC(setting.read + 平台范围断言)在服务层依据主体授权快照执行,查询
// 参数绝不作为授权范围。
type AdminWebhookVerificationAttemptHTTPHandlers struct {
	Authenticate                    gin.HandlerFunc
	ListWebhookVerificationAttempts http.Handler
}

// RegisterAdminWebhookVerificationAttemptRoutes 在改动路由前先校验整体组合。全部为只读 GET,
// 使用只读适配器(仅注入路径参数,无客户端 IP / step-up 上下文)。webhook 验证尝试台账列表
// 无路径参数。
func RegisterAdminWebhookVerificationAttemptRoutes(
	router gin.IRoutes,
	h AdminWebhookVerificationAttemptHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListWebhookVerificationAttempts) {
		return ErrInvalidAdminWebhookVerificationAttemptRoutes
	}
	router.GET(
		AdminWebhookVerificationAttemptsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListWebhookVerificationAttempts),
	)
	return nil
}
