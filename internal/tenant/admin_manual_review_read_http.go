package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminManualReviewCaseReadHTTPHandler 提供已鉴权、只读的人工审查案 GET 接口：
// 游标分页列表（支持可选服务端过滤：status / reason_code / created_from /
// created_to / pending_chain_work）与单条详情。它复用租户只读平面的全部约定
// （no-store 响应头、success/error 信封、统一错误映射、超时上下限、fail-closed
// 构造），只返回 ManualReviewCase 白名单字段，绝不输出任何内部数据库标识
// （id / merchant_id / store_id / invoice_id / transaction_id / assigned_user_id）
// 或 risk_snapshot 等敏感材料。
type AdminManualReviewCaseReadHTTPHandler struct {
	service          AdminManualReviewCaseReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminManualReviewCaseReadHTTPHandler 复用与既有只读处理器一致的超时上下限与
// nil 依赖校验（fail-closed 构造）。
func NewAdminManualReviewCaseReadHTTPHandler(
	service AdminManualReviewCaseReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminManualReviewCaseReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminManualReviewCaseReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// List 处理只读的人工审查案列表请求（游标分页：limit + cursor），并接受可选的
// 服务端过滤参数（status / reason_code / created_from / created_to /
// pending_chain_work）。过滤参数只收窄结果，绝不参与授权范围计算；非法过滤参数
// 在传输层即被拒为 400，绝不触达主体解析与服务层。
func (h *AdminManualReviewCaseReadHTTPHandler) List(
	w http.ResponseWriter,
	r *http.Request,
) {
	options, filter, ok := validateManualReviewListRequest(w, r)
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

// Get 处理只读的单条人工审查案详情请求。
func (h *AdminManualReviewCaseReadHTTPHandler) Get(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !validateAdminReadDetailRequest(w, r) {
		return
	}
	caseNo := r.PathValue("case_no")
	// 进入服务层前先做路径参数的本地形态校验，形态非法一律 400。
	if !validateCaseNo(caseNo) {
		writeAdminReadInvalidRequest(w)
		return
	}
	h.serveAuthorized(w, r, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return h.service.Get(ctx, authorization, caseNo)
	})
}

// serveAuthorized 复刻共享只读平面的授权+超时+错误映射流程：先校验处理器可用性
// 与请求上下文，再解析主体（失败一律 503，不区分原因以免泄露），随后在受限
// context 内调用服务层并做统一错误映射。
func (h *AdminManualReviewCaseReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminManualReviewCaseReadHTTPHandler(h, r) || operation == nil {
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

func usableAdminManualReviewCaseReadHTTPHandler(
	h *AdminManualReviewCaseReadHTTPHandler,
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
