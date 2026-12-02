package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读全局汇率报价台账列表。前缀 /api/admin/v1，列表无路径参数
	// （同 currencies / chain-assets / rate-pairs / rate-sources）。
	AdminRateQuotesPath = "/api/admin/v1/rate-quotes"
)

var ErrInvalidAdminRateQuoteRoutes = errors.New(
	"invalid administrator rate quote route configuration",
)

// AdminRateQuoteHTTPHandlers 仅包含只读全局汇率报价台账端点。路由先经过与其它管理
// 端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（setting.read + 平台范围断言）在服务层依据主体授权快照
// 执行，查询参数绝不作为授权范围。
type AdminRateQuoteHTTPHandlers struct {
	Authenticate   gin.HandlerFunc
	ListRateQuotes http.Handler
}

// RegisterAdminRateQuoteRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。报价台账列表
// 无路径参数。
func RegisterAdminRateQuoteRoutes(
	router gin.IRoutes,
	h AdminRateQuoteHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListRateQuotes) {
		return ErrInvalidAdminRateQuoteRoutes
	}
	router.GET(
		AdminRateQuotesPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListRateQuotes),
	)
	return nil
}
