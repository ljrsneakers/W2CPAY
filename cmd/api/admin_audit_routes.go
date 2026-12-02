package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	AdminAuditLogsPath = "/api/admin/v1/audit-logs"
)

var ErrInvalidAdminAuditRoutes = errors.New(
	"invalid administrator audit route configuration",
)

// AdminAuditHTTPHandlers 仅包含只读审计端点。路由先经过与其它管理端一致的
// access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（audit.read）在服务层依据主体授权快照执行，查询参数
// 绝不作为授权范围。
type AdminAuditHTTPHandlers struct {
	Authenticate  gin.HandlerFunc
	ListAuditLogs http.Handler
}

// RegisterAdminAuditRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。审计列表
// 无路径参数。
func RegisterAdminAuditRoutes(
	router gin.IRoutes,
	h AdminAuditHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListAuditLogs) {
		return ErrInvalidAdminAuditRoutes
	}
	router.GET(
		AdminAuditLogsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListAuditLogs),
	)
	return nil
}
