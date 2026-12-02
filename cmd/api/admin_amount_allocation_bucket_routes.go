package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// admin 只读"每店铺·每钱包·每结算资产·每名义基础金额"唯一金额后缀分配桶容量
	// 占用列表。前缀 /api/admin/v1，列表无路径参数（同 audit-logs / payment-intents /
	// chain-assets / amount-suffix-policies）。
	AdminAmountAllocationBucketsPath = "/api/admin/v1/amount-allocation-buckets"
)

var ErrInvalidAdminAmountAllocationBucketRoutes = errors.New(
	"invalid administrator amount allocation bucket route configuration",
)

// AdminAmountAllocationBucketHTTPHandlers 仅包含只读分配桶端点。路由先经过与其它管理
// 端一致的 access-token / 活跃会话 / 活跃 RBAC 复合中间件（h.Authenticate），再进入
// net/http 处理器；RBAC（store.read，商户维度）在服务层依据主体授权快照执行，查询
// 参数绝不作为授权范围。
type AdminAmountAllocationBucketHTTPHandlers struct {
	Authenticate                gin.HandlerFunc
	ListAmountAllocationBuckets http.Handler
}

// RegisterAdminAmountAllocationBucketRoutes 在改动路由前先校验整体组合。全部为只读 GET,
// 使用只读适配器（仅注入路径参数，无客户端 IP / step-up 上下文）。分配桶列表无路径参数。
func RegisterAdminAmountAllocationBucketRoutes(
	router gin.IRoutes,
	h AdminAmountAllocationBucketHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.ListAmountAllocationBuckets) {
		return ErrInvalidAdminAmountAllocationBucketRoutes
	}
	router.GET(
		AdminAmountAllocationBucketsPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.ListAmountAllocationBuckets),
	)
	return nil
}
