package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminRateQuoteReadHTTPHandler 提供已鉴权、只读的全局汇率报价台账 GET 接口：
// 游标分页列表（按内部 id 降序、最新优先）。它复用租户只读平面的全部约定
// （no-store 响应头、success/error 信封、统一错误映射、超时上下限、fail-closed
// 构造），只返回 RateQuote 白名单字段，绝不输出任何内部数据库标识、原始来源汇率
// 载荷（source_rates）或 merchant 维度。
type AdminRateQuoteReadHTTPHandler struct {
	service          AdminRateQuoteReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminRateQuoteReadHTTPHandler 复用与既有只读处理器一致的超时上下限与
// nil 依赖校验（fail-closed 构造）。
func NewAdminRateQuoteReadHTTPHandler(
	service AdminRateQuoteReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminRateQuoteReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminRateQuoteReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ListRateQuotes 处理只读的全局汇率报价台账列表请求（游标分页：limit + cursor），
// 并支持可选的服务端过滤（pricing_currency_code / payment_network /
// payment_asset_code / source_name / created_from / created_to / consumed）。过滤参数
// 只收窄结果、绝不参与授权范围——它经 validateRateQuoteListRequest 在传输层严格解析，
// 由服务层依主体授权快照独立施行 RBAC（setting.read + 平台范围断言）后再作为附加
// 谓词下推。报价台账无服务端过滤时几乎无法用于定价审计与对账，故这些过滤维度是本
// 端点的核心可用性能力。
func (h *AdminRateQuoteReadHTTPHandler) ListRateQuotes(
	w http.ResponseWriter,
	r *http.Request,
) {
	options, filter, ok := validateRateQuoteListRequest(w, r)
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

// serveAuthorized 复刻共享只读平面的授权+超时+错误映射流程：先校验处理器可用性
// 与请求上下文，再解析主体（失败一律 503，不区分原因以免泄露），随后在受限
// context 内调用服务层并做统一错误映射。
func (h *AdminRateQuoteReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminRateQuoteReadHTTPHandler(h, r) || operation == nil {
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

func usableAdminRateQuoteReadHTTPHandler(
	h *AdminRateQuoteReadHTTPHandler,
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
