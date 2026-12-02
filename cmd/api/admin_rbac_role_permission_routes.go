package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读全局 RBAC 角色 -> 权限定义模型(role -> permission grant matrix)列表。
	// 前缀 /api/admin/v1,列表无路径参数(同 currencies / chain-assets / rate-pairs /
	// rate-sources / rate-quotes / rate-observations / quote-candidates /
	// reconciliation-findings / webhook-deliveries / webhook-delivery-attempts)。
	AdminRbacRolePermissionsPath = "/api/admin/v1/rbac-role-permissions"
)

var ErrInvalidAdminRbacRolePermissionRoutes = errors.New(
	"invalid administrator rbac role permission route configuration",
)

// AdminRbacRolePermissionHTTPHandlers 仅包含只读全局 RBAC 角色 -> 权限定义模型端点。路由先
// 经过与其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件(h.Authenticate),
// 再进入 net/http 处理器;RBAC(setting.read + 平台范围断言)在服务层依据主体授权快照执行,
// 查询参数绝不作为授权范围。
type AdminRbacRolePermissionHTTPHandlers struct {
	Authenticate            gin.HandlerFunc
	ListRbacRolePermissions http.Handler
}

// RegisterAdminRbacRolePermissionRoutes 在改动路由前先校验整体组合。全部为只读 GET,
// 使用只读适配器(仅注入路径参数,无客户端 IP / step-up 上下文)。RBAC 角色 -> 权限列表
// 无路径参数。
func RegisterAdminRbacRolePermissionRoutes(
	router gin.IRoutes,
	h AdminRbacRolePermissionHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListRbacRolePermissions) {
		return ErrInvalidAdminRbacRolePermissionRoutes
	}
	router.GET(
		AdminRbacRolePermissionsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListRbacRolePermissions),
	)
	return nil
}
