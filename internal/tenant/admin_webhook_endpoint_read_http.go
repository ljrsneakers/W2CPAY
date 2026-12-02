package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpoint"
)

// AdminWebhookEndpointReadHTTPHandler 提供已鉴权、只读的
// “获取单个 Webhook 端点” GET 接口。它复用租户只读平面的响应约定
// （no-store 响应头、success/error 信封、统一错误映射），只返回严格的
// 非密字段白名单，绝不输出明文 webhook 密钥或任何内部数据库标识
// （id / merchant_id / store_id）。
type AdminWebhookEndpointReadHTTPHandler struct {
	service          AdminWebhookEndpointReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminWebhookEndpointReadHTTPHandler 复用与既有只读处理器一致的
// 超时上下限与 nil 依赖校验（fail-closed 构造）。
func NewAdminWebhookEndpointReadHTTPHandler(service AdminWebhookEndpointReader, principals auth.AdminRequestPrincipalProvider, options AdminReadHTTPOptions) (*AdminWebhookEndpointReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminWebhookEndpointReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// GetWebhookEndpoint 处理只读的 GET 单个 Webhook 端点请求。
func (h *AdminWebhookEndpointReadHTTPHandler) GetWebhookEndpoint(w http.ResponseWriter, r *http.Request) {
	// 复用只读传输校验：仅允许 GET、空查询串、空请求体。
	if !validateAdminReadDetailRequest(w, r) {
		return
	}
	merchantNo := r.PathValue("merchant_no")
	storeNo := r.PathValue("store_no")
	endpointNo := r.PathValue("endpoint_no")
	// 在进入服务层前先做路径参数的本地形态校验，形态非法一律 400。
	if !validateMerchantNo(merchantNo) || !validateStoreNo(storeNo) || !validAdminWebhookEndpointNo(endpointNo) {
		writeAdminReadInvalidRequest(w)
		return
	}
	if !usableAdminWebhookEndpointReadHTTPHandler(h, r) {
		writeAdminReadHTTPError(w, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE", "service temporarily unavailable")
		return
	}
	principal, err := h.principals.ResolveAdminRequestPrincipal(r)
	if err != nil || principal.Authorization == nil {
		writeAdminReadHTTPError(w, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE", "service temporarily unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.operationTimeout)
	defer cancel()
	endpoint, err := h.service.Resolve(ctx, principal.Authorization, merchantNo, storeNo, endpointNo)
	if err != nil {
		writeAdminReadServiceError(w, err)
		return
	}
	if ctx.Err() != nil || r.Context().Err() != nil || endpoint.EndpointNo != endpointNo {
		writeAdminReadHTTPError(w, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE", "service temporarily unavailable")
		return
	}
	writeAdminReadHTTPSuccess(w, projectAdminWebhookEndpointRead(endpoint))
}

func usableAdminWebhookEndpointReadHTTPHandler(h *AdminWebhookEndpointReadHTTPHandler, r *http.Request) bool {
	return h != nil &&
		!isNilAdminReadHTTPValue(h.service) &&
		!isNilAdminReadHTTPValue(h.principals) &&
		h.operationTimeout >= minAdminReadOperationTimeout &&
		h.operationTimeout <= maxAdminReadOperationTimeout &&
		h.operationTimeout%time.Millisecond == 0 &&
		r != nil &&
		r.Context() != nil &&
		r.Context().Err() == nil
}

// projectAdminWebhookEndpointRead 输出与写路径 writeAdminWebhookEndpointResult
// 完全一致的公共非密字段白名单：剔除明文密钥与全部内部数据库标识
// （id / merchant_id / store_id / created_at / updated_at）。
func projectAdminWebhookEndpointRead(e webhookendpoint.Endpoint) any {
	return struct {
		EndpointNo    string `json:"endpoint_no"`
		URL           string `json:"url"`
		Description   string `json:"description,omitempty"`
		Status        string `json:"status"`
		IsDefault     bool   `json:"is_default"`
		SecretVersion int32  `json:"secret_version"`
		Version       int64  `json:"version"`
	}{
		EndpointNo:    e.EndpointNo,
		URL:           e.URL,
		Description:   e.Description,
		Status:        e.Status,
		IsDefault:     e.IsDefault,
		SecretVersion: e.SecretVersion,
		Version:       e.Version,
	}
}
