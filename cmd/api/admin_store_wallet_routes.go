package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// store→wallet 绑定为 merchant 归属资源（wallet.store_wallets 经 store_id →
	// merchant.stores.merchant_id 派生 merchant 范围），故仿 Store / Wallet 嵌套于
	// merchant 之下。绑定无公开单列业务键，以 (store_no, wallet_id) keyset 游标分页。
	// 路径通配名沿用 :merchant_no，与既有钱包路由一致以避免 gin 冲突。
	AdminStoreWalletsPath = "/api/admin/v1/merchants/:merchant_no/store-wallets"
)

var ErrInvalidAdminStoreWalletRoutes = errors.New(
	"invalid administrator store wallet route configuration",
)

// AdminStoreWalletHTTPHandlers 仅包含只读 store→wallet 绑定端点。路由先经过与
// 其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件
// （h.Authenticate），再进入 net/http 处理器；RBAC（wallet.read）在服务层依据
// 主体授权快照执行，查询参数与路径参数绝不作为授权范围。
type AdminStoreWalletHTTPHandlers struct {
	Authenticate     gin.HandlerFunc
	ListStoreWallets http.Handler
}

// RegisterAdminStoreWalletRoutes 在改动路由前先校验整体组合。为只读 GET，使用
// 只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminStoreWalletRoutes(
	router gin.IRoutes,
	h AdminStoreWalletHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListStoreWallets) {
		return ErrInvalidAdminStoreWalletRoutes
	}
	router.GET(
		AdminStoreWalletsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListStoreWallets, "merchant_no"),
	)
	return nil
}
