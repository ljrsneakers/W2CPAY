package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读"受信来源 × 汇率对"配置列表。前缀 /api/admin/v1，列表无路径参数
	// （同 audit-logs / payment-intents / currencies / chain-assets / rate-pairs）。
	AdminRateProviderPairConfigsPath = "/api/admin/v1/rate-provider-pair-configs"
)

var ErrInvalidAdminRateProviderPairRoutes = errors.New(
	"invalid administrator rate provider pair route configuration",
)

// AdminRateProviderPairHTTPHandlers 仅包含只读"受信来源 × 汇率对"配置端点。路由先
// 经过与其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件
// （h.Authenticate），再进入 net/http 处理器；RBAC（setting.read + 平台范围断言）在
// 服务层依据主体授权快照执行，查询参数绝不作为授权范围。
type AdminRateProviderPairHTTPHandlers struct {
	Authenticate                gin.HandlerFunc
	ListRateProviderPairConfigs http.Handler
}

// RegisterAdminRateProviderPairRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。配置列表无路径参数。
func RegisterAdminRateProviderPairRoutes(
	router gin.IRoutes,
	h AdminRateProviderPairHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListRateProviderPairConfigs) {
		return ErrInvalidAdminRateProviderPairRoutes
	}
	router.GET(
		AdminRateProviderPairConfigsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListRateProviderPairConfigs),
	)
	return nil
}
