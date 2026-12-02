package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读钱包合规检查历史列表，嵌套于父钱包（merchant_no + address）之下。
	// 路径通配名必须为 :merchant_no 与 :address，与已注册的
	// /api/admin/v1/merchants/:merchant_no/wallets/:address 系列同位置通配名一致，
	// 否则 gin 会因同段不同通配名而 panic。
	AdminMerchantWalletComplianceChecksPath = "/api/admin/v1/merchants/:merchant_no/wallets/:address/compliance-checks"
)

var ErrInvalidAdminWalletComplianceRoutes = errors.New(
	"invalid administrator wallet compliance route configuration",
)

// AdminWalletComplianceHTTPHandlers 仅包含只读钱包合规检查历史端点。路由先经过与
// 其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），
// 再进入 net/http 处理器；RBAC（wallet.read）在服务层依据主体授权快照执行，查询
// 参数与路径参数绝不作为授权范围。
type AdminWalletComplianceHTTPHandlers struct {
	Authenticate         gin.HandlerFunc
	ListComplianceChecks http.Handler
}

// RegisterAdminWalletComplianceRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminWalletComplianceRoutes(
	router gin.IRoutes,
	h AdminWalletComplianceHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListComplianceChecks) {
		return ErrInvalidAdminWalletComplianceRoutes
	}
	router.GET(
		AdminMerchantWalletComplianceChecksPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListComplianceChecks, "merchant_no", "address"),
	)
	return nil
}
