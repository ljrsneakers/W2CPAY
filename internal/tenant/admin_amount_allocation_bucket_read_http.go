package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminAmountAllocationBucketReadHTTPHandler 提供已鉴权、只读的"每店铺·每钱包·
// 每结算资产·每名义基础金额"唯一金额后缀分配桶容量占用 GET 接口：游标分页列表。
// 它复用租户只读平面的全部约定（no-store 响应头、success/error 信封、统一错误映射、
// 超时上下限、fail-closed 构造），只返回 AmountAllocationBucket 白名单字段，绝不输出
// 任何内部数据库标识。
type AdminAmountAllocationBucketReadHTTPHandler struct {
	service          AdminAmountAllocationBucketReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminAmountAllocationBucketReadHTTPHandler 复用与既有只读处理器一致的超时上下限与
// nil 依赖校验（fail-closed 构造）。
func NewAdminAmountAllocationBucketReadHTTPHandler(
	service AdminAmountAllocationBucketReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminAmountAllocationBucketReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminAmountAllocationBucketReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ListAmountAllocationBuckets 处理只读的分配桶列表请求（游标分页：limit + cursor）。
// 分配桶无服务端业务过滤维度，故仅接受标准 limit/cursor 查询参数
// （validateAdminReadListRequest 白名单）。
func (h *AdminAmountAllocationBucketReadHTTPHandler) ListAmountAllocationBuckets(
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
func (h *AdminAmountAllocationBucketReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminAmountAllocationBucketReadHTTPHandler(h, r) || operation == nil {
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

func usableAdminAmountAllocationBucketReadHTTPHandler(
	h *AdminAmountAllocationBucketReadHTTPHandler,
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
