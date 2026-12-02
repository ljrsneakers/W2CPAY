package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读受信汇率来源（rate provider）注册表列表。前缀 /api/admin/v1，
	// 列表无路径参数（同 currencies / chain-assets / rate-pairs）。
	AdminRateSourcesPath = "/api/admin/v1/rate-sources"
)

var ErrInvalidAdminRateSourceRoutes = errors.New(
	"invalid administrator rate source route configuration",
)

// AdminRateSourceHTTPHandlers 仅包含只读受信汇率来源端点。路由先经过与其它管理端
// 一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（setting.read + 平台范围断言）在服务层依据主体授权快照
// 执行，查询参数绝不作为授权范围。
type AdminRateSourceHTTPHandlers struct {
	Authenticate    gin.HandlerFunc
	ListRateSources http.Handler
}

// RegisterAdminRateSourceRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。来源列表
// 无路径参数。
func RegisterAdminRateSourceRoutes(
	router gin.IRoutes,
	h AdminRateSourceHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListRateSources) {
		return ErrInvalidAdminRateSourceRoutes
	}
	router.GET(
		AdminRateSourcesPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListRateSources),
	)
	return nil
}
