package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读受信来源端点配置列表。前缀 /api/admin/v1，列表无路径参数
	// （同 audit-logs / payment-intents / currencies / chain-assets / rate-pairs /
	// rate-sources）。
	AdminRateProviderEndpointsPath = "/api/admin/v1/rate-provider-endpoints"
)

var ErrInvalidAdminRateProviderEndpointRoutes = errors.New(
	"invalid administrator rate provider endpoint route configuration",
)

// AdminRateProviderEndpointHTTPHandlers 仅包含只读受信来源端点配置端点。路由先经过与
// 其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），
// 再进入 net/http 处理器；RBAC（setting.read + 平台范围断言）在服务层依据主体授权
// 快照执行，查询参数绝不作为授权范围。
type AdminRateProviderEndpointHTTPHandlers struct {
	Authenticate              gin.HandlerFunc
	ListRateProviderEndpoints http.Handler
}

// RegisterAdminRateProviderEndpointRoutes 在改动路由前先校验整体组合。全部为只读
// GET，使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。端点列表无
// 路径参数。
func RegisterAdminRateProviderEndpointRoutes(
	router gin.IRoutes,
	h AdminRateProviderEndpointHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListRateProviderEndpoints) {
		return ErrInvalidAdminRateProviderEndpointRoutes
	}
	router.GET(
		AdminRateProviderEndpointsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListRateProviderEndpoints),
	)
	return nil
}
