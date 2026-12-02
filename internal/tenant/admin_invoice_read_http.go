package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminInvoiceReadHTTPHandler 提供已鉴权、只读的发票 GET 接口：
// 列表、单张详情、状态历史。它复用租户只读平面的全部约定
// （no-store 响应头、success/error 信封、统一错误映射、超时上下限、
// fail-closed 构造），只返回 Invoice / InvoiceStatusHistoryEntry 白名单字段，
// 绝不输出任何内部数据库标识或结账令牌等敏感材料。
type AdminInvoiceReadHTTPHandler struct {
	service          AdminInvoiceReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminInvoiceReadHTTPHandler 复用与既有只读处理器一致的超时上下限与
// nil 依赖校验（fail-closed 构造）。
func NewAdminInvoiceReadHTTPHandler(
	service AdminInvoiceReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminInvoiceReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminInvoiceReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ListInvoices 处理只读的发票列表请求（游标分页：limit + cursor）。
func (h *AdminInvoiceReadHTTPHandler) ListInvoices(
	w http.ResponseWriter,
	r *http.Request,
) {
	options, filter, ok := validateOrderListRequest(w, r)
	if !ok {
		return
	}
	h.serveAuthorized(w, r, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return h.service.List(ctx, authorization, options, filter)
	})
}

// GetInvoice 处理只读的单张发票详情请求。
func (h *AdminInvoiceReadHTTPHandler) GetInvoice(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !validateAdminReadDetailRequest(w, r) {
		return
	}
	invoiceNo := r.PathValue("invoice_no")
	// 进入服务层前先做路径参数的本地形态校验，形态非法一律 400。
	if !validateInvoiceNo(invoiceNo) {
		writeAdminReadInvalidRequest(w)
		return
	}
	h.serveAuthorized(w, r, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return h.service.Resolve(ctx, authorization, invoiceNo)
	})
}

// ListStatusHistory 处理只读的发票状态历史请求（游标分页：limit + cursor）。
func (h *AdminInvoiceReadHTTPHandler) ListStatusHistory(
	w http.ResponseWriter,
	r *http.Request,
) {
	options, ok := validateAdminReadListRequest(w, r)
	if !ok {
		return
	}
	invoiceNo := r.PathValue("invoice_no")
	if !validateInvoiceNo(invoiceNo) {
		writeAdminReadInvalidRequest(w)
		return
	}
	h.serveAuthorized(w, r, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return h.service.ListStatusHistory(ctx, authorization, invoiceNo, options)
	})
}

// serveAuthorized 复刻共享只读平面的授权+超时+错误映射流程：先校验处理器可用性
// 与请求上下文，再解析主体（失败一律 503，不区分原因以免泄露），随后在受限
// context 内调用服务层并做统一错误映射。
func (h *AdminInvoiceReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminInvoiceReadHTTPHandler(h, r) || operation == nil {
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

func usableAdminInvoiceReadHTTPHandler(
	h *AdminInvoiceReadHTTPHandler,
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
