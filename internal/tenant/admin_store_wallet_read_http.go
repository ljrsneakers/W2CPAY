package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminStoreWalletReadHTTPHandler 提供已鉴权、只读的 store→wallet 绑定 GET 接口：
// merchant 之下的绑定列表（哪些收款钱包挂载到哪个门店、每条绑定是否 ACTIVE）。
// 它复用租户只读平面的全部约定（no-store 响应头、success/error 信封、统一错误
// 映射、超时上下限、fail-closed 构造），只返回 StoreWallet 白名单字段，绝不输出
// 任何内部数据库标识（store_id / wallet_id / merchant_id）。
type AdminStoreWalletReadHTTPHandler struct {
	service          AdminStoreWalletReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminStoreWalletReadHTTPHandler 复用与既有只读处理器一致的超时上下限与 nil
// 依赖校验（fail-closed 构造）。
func NewAdminStoreWalletReadHTTPHandler(
	service AdminStoreWalletReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminStoreWalletReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminStoreWalletReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ListStoreWallets 处理只读的绑定列表请求（游标分页：limit + cursor），绑定按
// 路径中 merchant_no 指定的 merchant 作用域列出。
func (h *AdminStoreWalletReadHTTPHandler) ListStoreWallets(
	w http.ResponseWriter,
	r *http.Request,
) {
	options, ok := validateAdminReadListRequest(w, r)
	if !ok {
		return
	}
	merchantNo := r.PathValue("merchant_no")
	// 进入服务层前先做路径参数的本地形态校验，形态非法一律 400。
	if !validateMerchantNo(merchantNo) {
		writeAdminReadInvalidRequest(w)
		return
	}
	h.serveAuthorized(w, r, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return h.service.List(ctx, authorization, merchantNo, options)
	})
}

// serveAuthorized 复刻共享只读平面的授权+超时+错误映射流程：先校验处理器可用性
// 与请求上下文，再解析主体（失败一律 503，不区分原因以免泄露），随后在受限
// context 内调用服务层并做统一错误映射。
func (h *AdminStoreWalletReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminStoreWalletReadHTTPHandler(h, r) || operation == nil {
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

func usableAdminStoreWalletReadHTTPHandler(
	h *AdminStoreWalletReadHTTPHandler,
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
