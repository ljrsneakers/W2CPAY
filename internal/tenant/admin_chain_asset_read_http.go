package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminChainAssetReadHTTPHandler 提供已鉴权、只读的受信链上资产注册表 GET 接口：
// 游标分页列表。它复用租户只读平面的全部约定（no-store 响应头、success/error
// 信封、统一错误映射、超时上下限、fail-closed 构造），只返回 ChainAsset 白名单
// 字段，绝不输出任何内部数据库标识或规范化地址材料。
type AdminChainAssetReadHTTPHandler struct {
	service          AdminChainAssetReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminChainAssetReadHTTPHandler 复用与既有只读处理器一致的超时上下限与
// nil 依赖校验（fail-closed 构造）。
func NewAdminChainAssetReadHTTPHandler(
	service AdminChainAssetReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminChainAssetReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminChainAssetReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ListChainAssets 处理只读的受信链上资产列表请求（游标分页：limit + cursor）。
// 链上资产是全局平台引用数据，无服务端业务过滤维度，故仅接受标准 limit/cursor
// 查询参数（validateAdminReadListRequest 白名单）。
func (h *AdminChainAssetReadHTTPHandler) ListChainAssets(
	w http.ResponseWriter,
	r *http.Request,
) {
	options, ok := validateAdminReadListRequest(w, r)
	if !ok {
		return
	}
	h.serveAuthorized(w, r, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return h.service.List(ctx, authorization, options)
	})
}

// serveAuthorized 复刻共享只读平面的授权+超时+错误映射流程：先校验处理器可用性
// 与请求上下文，再解析主体（失败一律 503，不区分原因以免泄露），随后在受限
// context 内调用服务层并做统一错误映射。
func (h *AdminChainAssetReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminChainAssetReadHTTPHandler(h, r) || operation == nil {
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
	data, err := operation(ctx, principal.Authorization)
	if err != nil {
		writeAdminReadServiceError(w, err)
		return
	}
	if ctx.Err() != nil || r.Context().Err() != nil {
		writeAdminReadHTTPError(w, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE", "service temporarily unavailable")
		return
	}
	writeAdminReadHTTPSuccess(w, data)
}

func usableAdminChainAssetReadHTTPHandler(
	h *AdminChainAssetReadHTTPHandler,
	r *http.Request,
) bool {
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
