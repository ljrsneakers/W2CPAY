package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读发票流式导出。静态段 /export，无路径参数、无通配（`:`）。
	//
	// 关键：本路径与已注册的发票详情路径 /api/admin/v1/invoices/:invoice_no 处于同一
	// 树位置——在 /api/admin/v1/invoices/ 之后同时存在静态子节点 export 与命名参数子节点
	// :invoice_no。gin v1.11.0（httprouter 派生，v1.7.0 起支持）允许二者作为兄弟共存，
	// 静态段优先匹配；但路由冲突是在【注册期】panic 的（非请求期），普通单测捕获不到。
	// 因此本包的路由注册测试会在同一 engine 上同时注册 :invoice_no 详情路由与本导出
	// 路由，断言不 panic，把这一启动期风险转化为 Docker 可测的显式断言。
	AdminInvoicesExportPath = "/api/admin/v1/invoices/export"
)

var ErrInvalidAdminInvoiceExportRoutes = errors.New(
	"invalid administrator invoice export route configuration",
)

// AdminInvoiceExportHTTPHandlers 仅包含只读发票流式导出端点。路由先经过与其它管理端
// 一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（invoice.read）在服务层依据主体授权快照执行，查询参数绝不
// 作为授权范围（仅可施加可选的服务端过滤，只收窄结果）。
type AdminInvoiceExportHTTPHandlers struct {
	Authenticate   gin.HandlerFunc
	ExportInvoices http.Handler
}

// RegisterAdminInvoiceExportRoutes 在改动路由前先校验整体组合。为只读 GET，使用只读
// 适配器（仅注入路径参数——本端点无路径参数，无客户端 IP / step-up 上下文）。
func RegisterAdminInvoiceExportRoutes(
	router gin.IRoutes,
	h AdminInvoiceExportHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ExportInvoices) {
		return ErrInvalidAdminInvoiceExportRoutes
	}
	router.GET(
		AdminInvoicesExportPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ExportInvoices),
	)
	return nil
}
