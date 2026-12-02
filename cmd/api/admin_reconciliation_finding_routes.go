package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读全局对账发现台账(payment reconciliation finding)列表。前缀
	// /api/admin/v1,列表无路径参数(同 currencies / chain-assets / rate-pairs /
	// rate-sources / rate-quotes / rate-observations / quote-candidates)。
	AdminReconciliationFindingsPath = "/api/admin/v1/reconciliation-findings"
)

var ErrInvalidAdminReconciliationFindingRoutes = errors.New(
	"invalid administrator reconciliation finding route configuration",
)

// AdminReconciliationFindingHTTPHandlers 仅包含只读全局对账发现台账端点。路由先经过与其它
// 管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件(h.Authenticate),
// 再进入 net/http 处理器;RBAC(setting.read + 平台范围断言)在服务层依据主体授权
// 快照执行,查询参数绝不作为授权范围。
type AdminReconciliationFindingHTTPHandlers struct {
	Authenticate              gin.HandlerFunc
	ListReconciliationFindings http.Handler
}

// RegisterAdminReconciliationFindingRoutes 在改动路由前先校验整体组合。全部为只读 GET,
// 使用只读适配器(仅注入路径参数,无客户端 IP / step-up 上下文)。对账发现台账列表
// 无路径参数。
func RegisterAdminReconciliationFindingRoutes(
	router gin.IRoutes,
	h AdminReconciliationFindingHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListReconciliationFindings) {
		return ErrInvalidAdminReconciliationFindingRoutes
	}
	router.GET(
		AdminReconciliationFindingsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListReconciliationFindings),
	)
	return nil
}
