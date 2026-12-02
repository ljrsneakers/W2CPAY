package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读全局汇率报价台账流式导出。静态段 /export，无路径参数、无通配（`:`）；与
	// 列表路径 /api/admin/v1/rate-quotes 同前缀但为不同静态路径，httprouter 下不冲突。
	AdminRateQuotesExportPath = "/api/admin/v1/rate-quotes/export"
)

var ErrInvalidAdminRateQuoteExportRoutes = errors.New(
	"invalid administrator rate quote export route configuration",
)

// AdminRateQuoteExportHTTPHandlers 仅包含只读全局汇率报价台账流式导出端点。路由先经过与
// 其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再
// 进入 net/http 处理器；RBAC（setting.read + 平台范围断言）在服务层依据主体授权快照
// 执行，查询参数绝不作为授权范围。
type AdminRateQuoteExportHTTPHandlers struct {
	Authenticate     gin.HandlerFunc
	ExportRateQuotes http.Handler
}

// RegisterAdminRateQuoteExportRoutes 在改动路由前先校验整体组合。为只读 GET，使用只读
// 适配器（仅注入路径参数——本端点无路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminRateQuoteExportRoutes(
	router gin.IRoutes,
	h AdminRateQuoteExportHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ExportRateQuotes) {
		return ErrInvalidAdminRateQuoteExportRoutes
	}
	router.GET(
		AdminRateQuotesExportPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ExportRateQuotes),
	)
	return nil
}
