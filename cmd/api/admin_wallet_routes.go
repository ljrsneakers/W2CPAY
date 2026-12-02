package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// 钱包为 merchant 归属资源（wallet.wallets.merchant_id NOT NULL），故仿
	// Store 嵌套于 merchant 之下。钱包无公开单列业务键（无 wallet_no），以链上
	// address 作为公开引用与游标。
	AdminMerchantWalletsPath = "/api/admin/v1/merchants/:merchant_no/wallets"
	AdminMerchantWalletPath  = "/api/admin/v1/merchants/:merchant_no/wallets/:address"
)

var ErrInvalidAdminWalletRoutes = errors.New(
	"invalid administrator wallet route configuration",
)

// AdminWalletHTTPHandlers 仅包含只读钱包端点。每个路由都先经过与其它管理端
// 一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），
// 再进入 net/http 处理器；RBAC（wallet.read）在服务层依据主体授权快照执行，
// 查询参数与路径参数绝不作为授权范围。
type AdminWalletHTTPHandlers struct {
	Authenticate gin.HandlerFunc
	ListWallets  http.Handler
	GetWallet    http.Handler
}

// RegisterAdminWalletRoutes 在改动路由前先校验整体组合。全部为只读 GET，使用
// 只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminWalletRoutes(
	router gin.IRoutes,
	h AdminWalletHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListWallets) ||
		isNilHTTPHandler(h.GetWallet) {
		return ErrInvalidAdminWalletRoutes
	}
	router.GET(
		AdminMerchantWalletsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListWallets, "merchant_no"),
	)
	router.GET(
		AdminMerchantWalletPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.GetWallet, "merchant_no", "address"),
	)
	return nil
}
