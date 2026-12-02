package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	AdminManualReviewCasesPath = "/api/admin/v1/manual-review-cases"
	AdminManualReviewCasePath  = "/api/admin/v1/manual-review-cases/:case_no"
)

var ErrInvalidAdminManualReviewRoutes = errors.New(
	"invalid administrator manual review route configuration",
)

// AdminManualReviewHTTPHandlers 仅包含只读人工审查案端点。每个路由都先经过与其它
// 管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（Authenticate），
// 再进入 net/http 处理器；RBAC（invoice.read）在服务层依据主体授权快照执行，
// 查询参数 / 路径参数绝不作为授权范围。
type AdminManualReviewHTTPHandlers struct {
	Authenticate gin.HandlerFunc
	List         http.Handler
	Get          http.Handler
}

// RegisterAdminManualReviewRoutes 在改动路由前先校验整体组合。全部为只读 GET，
// 使用只读适配器（详情端点仅注入 case_no 路径参数，无客户端 IP / step-up
// 上下文）。这是全新路径前缀，与既有 gin 路由无通配冲突。
func RegisterAdminManualReviewRoutes(
	router gin.IRoutes,
	h AdminManualReviewHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.List) ||
		isNilHTTPHandler(h.Get) {
		return ErrInvalidAdminManualReviewRoutes
	}
	router.GET(
		AdminManualReviewCasesPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.List),
	)
	router.GET(
		AdminManualReviewCasePath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.Get, "case_no"),
	)
	return nil
}
