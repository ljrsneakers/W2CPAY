package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读受信来源运行时/健康状态列表。前缀 /api/admin/v1，列表无路径参数
	// （同 audit-logs / payment-intents / currencies / chain-assets / rate-pairs /
	// rate-sources / rate-provider-endpoints）。
	AdminRateRuntimeStatesPath = "/api/admin/v1/rate-provider-runtime-states"
)

var ErrInvalidAdminRateRuntimeStateRoutes = errors.New(
	"invalid administrator rate provider runtime state route configuration",
)

// AdminRateRuntimeStateHTTPHandlers 仅包含只读受信来源运行时/健康状态端点。路由先
// 经过与其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件
// （h.Authenticate），再进入 net/http 处理器；RBAC（setting.read + 平台范围断言）在
// 服务层依据主体授权快照执行，查询参数绝不作为授权范围。
type AdminRateRuntimeStateHTTPHandlers struct {
	Authenticate          gin.HandlerFunc
	ListRateRuntimeStates http.Handler
}

// RegisterAdminRateRuntimeStateRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。运行时状态列表无
// 路径参数。
func RegisterAdminRateRuntimeStateRoutes(
	router gin.IRoutes,
	h AdminRateRuntimeStateHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListRateRuntimeStates) {
		return ErrInvalidAdminRateRuntimeStateRoutes
	}
	router.GET(
		AdminRateRuntimeStatesPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListRateRuntimeStates),
	)
	return nil
}
