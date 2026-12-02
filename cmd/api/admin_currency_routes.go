package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读计价币种注册表列表。前缀 /api/admin/v1，列表无路径参数
	// （同 audit-logs / payment-intents）。
	AdminCurrenciesPath = "/api/admin/v1/currencies"
)

var ErrInvalidAdminCurrencyRoutes = errors.New(
	"invalid administrator currency route configuration",
)

// AdminCurrencyHTTPHandlers 仅包含只读计价币种端点。路由先经过与其它管理端一致
// 的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（setting.read + 平台范围断言）在服务层依据主体授权快照
// 执行，查询参数绝不作为授权范围。
type AdminCurrencyHTTPHandlers struct {
	Authenticate   gin.HandlerFunc
	ListCurrencies http.Handler
}

// RegisterAdminCurrencyRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。币种列表
// 无路径参数。
func RegisterAdminCurrencyRoutes(
	router gin.IRoutes,
	h AdminCurrencyHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListCurrencies) {
		return ErrInvalidAdminCurrencyRoutes
	}
	router.GET(
		AdminCurrenciesPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListCurrencies),
	)
	return nil
}
