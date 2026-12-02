package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读"每店铺·每结算资产"唯一金额后缀策略列表。前缀 /api/admin/v1，
	// 列表无路径参数（同 audit-logs / payment-intents / chain-assets）。
	AdminAmountSuffixPoliciesPath = "/api/admin/v1/amount-suffix-policies"
)

var ErrInvalidAdminAmountSuffixPolicyRoutes = errors.New(
	"invalid administrator amount suffix policy route configuration",
)

// AdminAmountSuffixPolicyHTTPHandlers 仅包含只读后缀策略端点。路由先经过与其它管理
// 端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（store.read，商户维度）在服务层依据主体授权快照执行，查询
// 参数绝不作为授权范围。
type AdminAmountSuffixPolicyHTTPHandlers struct {
	Authenticate             gin.HandlerFunc
	ListAmountSuffixPolicies http.Handler
}

// RegisterAdminAmountSuffixPolicyRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。后缀策略列表无
// 路径参数。
func RegisterAdminAmountSuffixPolicyRoutes(
	router gin.IRoutes,
	h AdminAmountSuffixPolicyHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListAmountSuffixPolicies) {
		return ErrInvalidAdminAmountSuffixPolicyRoutes
	}
	router.GET(
		AdminAmountSuffixPoliciesPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListAmountSuffixPolicies),
	)
	return nil
}
