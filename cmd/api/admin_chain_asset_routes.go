package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读受信链上资产注册表列表。前缀 /api/admin/v1，列表无路径参数
	// （同 audit-logs / payment-intents / currencies）。
	AdminChainAssetsPath = "/api/admin/v1/chain-assets"
)

var ErrInvalidAdminChainAssetRoutes = errors.New(
	"invalid administrator chain asset route configuration",
)

// AdminChainAssetHTTPHandlers 仅包含只读受信链上资产端点。路由先经过与其它管理端
// 一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（setting.read + 平台范围断言）在服务层依据主体授权快照
// 执行，查询参数绝不作为授权范围。
type AdminChainAssetHTTPHandlers struct {
	Authenticate    gin.HandlerFunc
	ListChainAssets http.Handler
}

// RegisterAdminChainAssetRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。链上资产列表
// 无路径参数。
func RegisterAdminChainAssetRoutes(
	router gin.IRoutes,
	h AdminChainAssetHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListChainAssets) {
		return ErrInvalidAdminChainAssetRoutes
	}
	router.GET(
		AdminChainAssetsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListChainAssets),
	)
	return nil
}
