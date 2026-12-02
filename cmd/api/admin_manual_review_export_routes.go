package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读人工审查案流式导出。静态段 /export，无路径参数、无通配（`:`）。
	//
	// 关键：本路径与已注册的人工审查案详情路径 /api/admin/v1/manual-review-cases/:case_no
	// 处于同一树位置——在 /api/admin/v1/manual-review-cases/ 之后同时存在静态子节点 export
	// 与命名参数子节点 :case_no。gin v1.11.0（httprouter 派生，v1.7.0 起支持）允许二者作为
	// 兄弟共存，静态段优先匹配；但路由冲突是在【注册期】panic 的（非请求期），普通单测捕获
	// 不到。因此本包的路由注册测试会在同一 engine 上同时注册 :case_no 详情路由与本导出
	// 路由，断言不 panic，把这一启动期风险转化为 Docker 可测的显式断言。
	AdminManualReviewCasesExportPath = "/api/admin/v1/manual-review-cases/export"
)

var ErrInvalidAdminManualReviewExportRoutes = errors.New(
	"invalid administrator manual review export route configuration",
)

// AdminManualReviewExportHTTPHandlers 仅包含只读人工审查案流式导出端点。路由先经过与其它
// 管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（invoice.read）在服务层依据主体授权快照执行，查询参数绝不作为
// 授权范围（仅可施加可选的服务端过滤，只收窄结果）。
type AdminManualReviewExportHTTPHandlers struct {
	Authenticate            gin.HandlerFunc
	ExportManualReviewCases http.Handler
}

// RegisterAdminManualReviewExportRoutes 在改动路由前先校验整体组合。为只读 GET，使用只读
// 适配器（仅注入路径参数——本端点无路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminManualReviewExportRoutes(
	router gin.IRoutes,
	h AdminManualReviewExportHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ExportManualReviewCases) {
		return ErrInvalidAdminManualReviewExportRoutes
	}
	router.GET(
		AdminManualReviewCasesExportPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ExportManualReviewCases),
	)
	return nil
}
