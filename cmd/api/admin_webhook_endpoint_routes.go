package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	AdminWebhookEndpointsPath        = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/webhook-endpoints"
	AdminWebhookEndpointPath         = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/webhook-endpoints/:endpoint_no"
	AdminWebhookEndpointVerifyPath   = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/webhook-endpoints/:endpoint_no/actions/request-verification"
	AdminWebhookEndpointActivatePath = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/webhook-endpoints/:endpoint_no/actions/activate"
	AdminWebhookEndpointRotatePath   = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/webhook-endpoints/:endpoint_no/actions/rotate-secret"
	AdminWebhookEndpointDisablePath  = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/webhook-endpoints/:endpoint_no/actions/disable"
)

var ErrInvalidAdminWebhookEndpointRoutes = errors.New("invalid administrator webhook endpoint route configuration")

type AdminWebhookEndpointHTTPHandlers struct {
	Authenticate                                                 gin.HandlerFunc
	Create, RequestVerification, Activate, RotateSecret, Disable http.Handler
	// GetWebhookEndpoint 是唯一的只读处理器，使用只读适配器挂载（无客户端 IP
	// step-up 上下文），与上面的写生命周期处理器区分开。
	GetWebhookEndpoint http.Handler
}

// RegisterAdminWebhookEndpointRoutes keeps the lifecycle independently
// composable while applying the same authenticated, step-up protected write
// adapter used by all administrator tenant mutations. The single read route
// uses the read adapter instead, so it never requires step-up material.
func RegisterAdminWebhookEndpointRoutes(router gin.IRoutes, h AdminWebhookEndpointHTTPHandlers) error {
	if router == nil || h.Authenticate == nil || isNilHTTPHandler(h.Create) ||
		isNilHTTPHandler(h.RequestVerification) || isNilHTTPHandler(h.Activate) ||
		isNilHTTPHandler(h.RotateSecret) || isNilHTTPHandler(h.Disable) ||
		isNilHTTPHandler(h.GetWebhookEndpoint) {
		return ErrInvalidAdminWebhookEndpointRoutes
	}
	// 只读：获取单个 Webhook 端点。使用只读适配器（仅注入路径参数），
	// 鉴权仍由 h.Authenticate 中间件负责，RBAC（webhook.read）在服务层执行。
	router.GET(AdminWebhookEndpointPath, h.Authenticate, adaptAdminTenantHTTPHandler(h.GetWebhookEndpoint, "merchant_no", "store_no", "endpoint_no"))
	router.POST(AdminWebhookEndpointsPath, h.Authenticate, adaptAdminTenantWriteHTTPHandler(h.Create, "merchant_no", "store_no"))
	router.POST(AdminWebhookEndpointVerifyPath, h.Authenticate, adaptAdminTenantWriteHTTPHandler(h.RequestVerification, "merchant_no", "store_no", "endpoint_no"))
	router.POST(AdminWebhookEndpointActivatePath, h.Authenticate, adaptAdminTenantWriteHTTPHandler(h.Activate, "merchant_no", "store_no", "endpoint_no"))
	router.POST(AdminWebhookEndpointRotatePath, h.Authenticate, adaptAdminTenantWriteHTTPHandler(h.RotateSecret, "merchant_no", "store_no", "endpoint_no"))
	router.POST(AdminWebhookEndpointDisablePath, h.Authenticate, adaptAdminTenantWriteHTTPHandler(h.Disable, "merchant_no", "store_no", "endpoint_no"))
	return nil
}
