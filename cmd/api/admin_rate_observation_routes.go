package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读全局原始汇率观测台账列表。前缀 /api/admin/v1,列表无路径参数
	// (同 currencies / chain-assets / rate-pairs / rate-sources / rate-quotes)。
	AdminRateObservationsPath = "/api/admin/v1/rate-observations"
)

var ErrInvalidAdminRateObservationRoutes = errors.New(
	"invalid administrator rate observation route configuration",
)

// AdminRateObservationHTTPHandlers 仅包含只读全局原始汇率观测台账端点。路由先经过与
// 其它管理端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件(h.Authenticate),
// 再进入 net/http 处理器;RBAC(setting.read + 平台范围断言)在服务层依据主体授权
// 快照执行,查询参数绝不作为授权范围。
type AdminRateObservationHTTPHandlers struct {
	Authenticate         gin.HandlerFunc
	ListRateObservations http.Handler
}

// RegisterAdminRateObservationRoutes 在改动路由前先校验整体组合。全部为只读 GET,
// 使用只读适配器(仅注入路径参数,无客户端 IP / step-up 上下文)。观测台账列表
// 无路径参数。
func RegisterAdminRateObservationRoutes(
	router gin.IRoutes,
	h AdminRateObservationHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListRateObservations) {
		return ErrInvalidAdminRateObservationRoutes
	}
	router.GET(
		AdminRateObservationsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListRateObservations),
	)
	return nil
}
