package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读全局孤儿链上交易(orphan / UNMATCHED on-chain transaction)列表。前缀
	// /api/admin/v1,列表无路径参数(同 currencies / chain-assets / rate-pairs /
	// rate-sources / rate-quotes / rate-observations / quote-candidates /
	// reconciliation-findings / webhook-deliveries)。
	AdminOrphanTransactionsPath = "/api/admin/v1/orphan-transactions"
)

var ErrInvalidAdminOrphanTransactionRoutes = errors.New(
	"invalid administrator orphan transaction route configuration",
)

// AdminOrphanTransactionHTTPHandlers 仅包含只读全局孤儿链上交易台账端点。路由先经过与其它
// 管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件(h.Authenticate),
// 再进入 net/http 处理器;RBAC(setting.read + 平台范围断言)在服务层依据主体授权
// 快照执行,查询参数绝不作为授权范围。孤儿交易无发票 → 无商户,SQL 内无从收窄,平台
// 范围断言是唯一授权闸。
type AdminOrphanTransactionHTTPHandlers struct {
	Authenticate           gin.HandlerFunc
	ListOrphanTransactions http.Handler
}

// RegisterAdminOrphanTransactionRoutes 在改动路由前先校验整体组合。全部为只读 GET,
// 使用只读适配器(仅注入路径参数,无客户端 IP / step-up 上下文)。孤儿交易台账列表
// 无路径参数。
func RegisterAdminOrphanTransactionRoutes(
	router gin.IRoutes,
	h AdminOrphanTransactionHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListOrphanTransactions) {
		return ErrInvalidAdminOrphanTransactionRoutes
	}
	router.GET(
		AdminOrphanTransactionsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListOrphanTransactions),
	)
	return nil
}
