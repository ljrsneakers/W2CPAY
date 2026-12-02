package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读"店铺 checkout 跨域来源白名单"列表。前缀 /api/admin/v1，列表无路径
	// 参数（同 audit-logs / payment-intents / chain-assets / amount-suffix-policies）。
	AdminStoreAllowedOriginsPath = "/api/admin/v1/store-allowed-origins"
)

var ErrInvalidAdminStoreAllowedOriginRoutes = errors.New(
	"invalid administrator store allowed origin route configuration",
)

// AdminStoreAllowedOriginHTTPHandlers 仅包含只读来源白名单端点。路由先经过与其它管理
// 端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（store.read，商户维度）在服务层依据主体授权快照执行，查询
// 参数绝不作为授权范围。
type AdminStoreAllowedOriginHTTPHandlers struct {
	Authenticate            gin.HandlerFunc
	ListStoreAllowedOrigins http.Handler
}

// RegisterAdminStoreAllowedOriginRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。来源白名单列表无
// 路径参数。
func RegisterAdminStoreAllowedOriginRoutes(
	router gin.IRoutes,
	h AdminStoreAllowedOriginHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListStoreAllowedOrigins) {
		return ErrInvalidAdminStoreAllowedOriginRoutes
	}
	router.GET(
		AdminStoreAllowedOriginsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListStoreAllowedOrigins),
	)
	return nil
}
