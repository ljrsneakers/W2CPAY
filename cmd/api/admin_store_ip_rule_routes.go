package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读"每店铺 API 调用来源 IP 允许规则"列表。前缀 /api/admin/v1，
	// 列表无路径参数(同 audit-logs / payment-intents / amount-suffix-policies)。
	AdminStoreIPRulesPath = "/api/admin/v1/store-ip-rules"
)

var ErrInvalidAdminStoreIPRuleRoutes = errors.New(
	"invalid administrator store ip rule route configuration",
)

// AdminStoreIPRuleHTTPHandlers 仅包含只读 IP 规则端点。路由先经过与其它管理端一致
// 的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（store.read，商户维度）在服务层依据主体授权快照执行，查询
// 参数绝不作为授权范围。
type AdminStoreIPRuleHTTPHandlers struct {
	Authenticate     gin.HandlerFunc
	ListStoreIPRules http.Handler
}

// RegisterAdminStoreIPRuleRoutes 在改动路由前先校验整体组合。全部为只读 GET，使用
// 只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。IP 规则列表无路径
// 参数。
func RegisterAdminStoreIPRuleRoutes(
	router gin.IRoutes,
	h AdminStoreIPRuleHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListStoreIPRules) {
		return ErrInvalidAdminStoreIPRuleRoutes
	}
	router.GET(
		AdminStoreIPRulesPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListStoreIPRules),
	)
	return nil
}
