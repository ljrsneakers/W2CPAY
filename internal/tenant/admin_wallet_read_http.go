package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminWalletReadHTTPHandler 提供已鉴权、只读的钱包 GET 接口：merchant 之下的
// 钱包列表与单个钱包详情。它复用租户只读平面的全部约定（no-store 响应头、
// success/error 信封、统一错误映射、超时上下限、fail-closed 构造），只返回
// Wallet 白名单字段，绝不输出任何内部数据库标识或地址派生材料。
type AdminWalletReadHTTPHandler struct {
	service          AdminWalletReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminWalletReadHTTPHandler 复用与既有只读处理器一致的超时上下限与 nil
// 依赖校验（fail-closed 构造）。
func NewAdminWalletReadHTTPHandler(
	service AdminWalletReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminWalletReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminWalletReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ListWallets 处理只读的钱包列表请求（游标分页：limit + cursor），钱包按路径中
// merchant_no 指定的 merchant 作用域列出。
func (h *AdminWalletReadHTTPHandler) ListWallets(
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

// GetWallet 处理只读的单个钱包详情请求（按 merchant_no + address 解析）。
func (h *AdminWalletReadHTTPHandler) GetWallet(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !validateAdminReadDetailRequest(w, r) {
		return
	}
	merchantNo := r.PathValue("merchant_no")
	address := r.PathValue("address")
	if !validateMerchantNo(merchantNo) || !validateWalletAddress(address) {
		writeAdminReadInvalidRequest(w)
		return
	}
	h.serveAuthorized(w, r, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return h.service.Resolve(ctx, authorization, merchantNo, address)
	})
}

// serveAuthorized 复刻共享只读平面的授权+超时+错误映射流程：先校验处理器可用性
// 与请求上下文，再解析主体（失败一律 503，不区分原因以免泄露），随后在受限
// context 内调用服务层并做统一错误映射。
func (h *AdminWalletReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminWalletReadHTTPHandler(h, r) || operation == nil {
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

func usableAdminWalletReadHTTPHandler(
	h *AdminWalletReadHTTPHandler,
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
