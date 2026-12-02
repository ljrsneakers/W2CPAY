package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读审计日志流式导出。静态段 /export，无路径参数、无通配（`:`）；与列表
	// 路径 /api/admin/v1/audit-logs 同前缀但为不同静态路径，httprouter 下不冲突。
	AdminAuditLogsExportPath = "/api/admin/v1/audit-logs/export"
)

var ErrInvalidAdminAuditExportRoutes = errors.New(
	"invalid administrator audit export route configuration",
)

// AdminAuditExportHTTPHandlers 仅包含只读审计日志流式导出端点。路由先经过与其它管理端
// 一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（audit.read）在服务层依据主体授权快照执行，查询参数绝不作为
// 授权范围。
type AdminAuditExportHTTPHandlers struct {
	Authenticate    gin.HandlerFunc
	ExportAuditLogs http.Handler
}

// RegisterAdminAuditExportRoutes 在改动路由前先校验整体组合。为只读 GET，使用只读
// 适配器（仅注入路径参数——本端点无路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminAuditExportRoutes(
	router gin.IRoutes,
	h AdminAuditExportHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ExportAuditLogs) {
		return ErrInvalidAdminAuditExportRoutes
	}
	router.GET(
		AdminAuditLogsExportPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ExportAuditLogs),
	)
	return nil
}
