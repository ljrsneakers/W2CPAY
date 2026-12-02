package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读汇率对配置列表。前缀 /api/admin/v1，列表无路径参数
	// （同 audit-logs / payment-intents / currencies / chain-assets）。
	AdminRatePairsPath = "/api/admin/v1/rate-pairs"
)

var ErrInvalidAdminRatePairRoutes = errors.New(
	"invalid administrator rate pair route configuration",
)

// AdminRatePairHTTPHandlers 仅包含只读汇率对配置端点。路由先经过与其它管理端一致的
// access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入 net/http
// 处理器；RBAC（setting.read + 平台范围断言）在服务层依据主体授权快照执行，查询参数
// 绝不作为授权范围。
type AdminRatePairHTTPHandlers struct {
	Authenticate  gin.HandlerFunc
	ListRatePairs http.Handler
}

// RegisterAdminRatePairRoutes 在改动路由前先校验整体组合。全部为只读 GET，使用只读
// 适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。汇率对列表无路径参数。
func RegisterAdminRatePairRoutes(
	router gin.IRoutes,
	h AdminRatePairHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListRatePairs) {
		return ErrInvalidAdminRatePairRoutes
	}
	router.GET(
		AdminRatePairsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListRatePairs),
	)
	return nil
}
