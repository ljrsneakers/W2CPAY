package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminWalletComplianceReadHTTPHandler 提供已鉴权、只读的钱包合规检查历史 GET
// 接口：父钱包（merchant_no + address）之下的合规检查列表，支持游标分页与可选的
// 服务端过滤（result / check_type / checked_at 时间窗）。它复用租户只读平面的全部
// 约定（no-store 响应头、success/error 信封、统一错误映射、超时上下限、fail-closed
// 构造），只返回 WalletComplianceCheck 白名单字段，绝不输出任何内部数据库标识或证据
// 摘要字节。
type AdminWalletComplianceReadHTTPHandler struct {
	service          AdminWalletComplianceReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminWalletComplianceReadHTTPHandler 复用与既有只读处理器一致的超时上下限与
// nil 依赖校验（fail-closed 构造）。
func NewAdminWalletComplianceReadHTTPHandler(
	service AdminWalletComplianceReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminWalletComplianceReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminWalletComplianceReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ListComplianceChecks 处理只读的合规检查历史列表请求（游标分页：limit + cursor），
// 合规检查按路径中 merchant_no + address 指定的父钱包作用域列出。除分页外还接受可选的
// 服务端过滤参数（result / check_type / checked_from / checked_to）：它们仅收窄结果、
// 绝不参与授权范围，非法过滤参数与未知查询参数一律在传输层被拒为 400。路径参数
// （merchant_no / address）仍由本处理器经 r.PathValue 提取并单独形态校验，过滤校验器
// 只处理查询串、绝不触碰路径提取。
func (h *AdminWalletComplianceReadHTTPHandler) ListComplianceChecks(
	w http.ResponseWriter,
	r *http.Request,
) {
	options, filter, ok := validateComplianceListRequest(w, r)
	if !ok {
		return
	}
	merchantNo := r.PathValue("merchant_no")
	address := r.PathValue("address")
	// 进入服务层前先做路径参数的本地形态校验，任一形态非法一律 400。
	if !validateMerchantNo(merchantNo) || !validateWalletAddress(address) {
		writeAdminReadInvalidRequest(w)
		return
	}
	h.serveAuthorized(w, r, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return h.service.ListComplianceChecks(ctx, authorization, merchantNo, address, options, filter)
	})
}

// serveAuthorized 复刻共享只读平面的授权+超时+错误映射流程：先校验处理器可用性
// 与请求上下文，再解析主体（失败一律 503，不区分原因以免泄露），随后在受限
// context 内调用服务层并做统一错误映射。
func (h *AdminWalletComplianceReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminWalletComplianceReadHTTPHandler(h, r) || operation == nil {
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

func usableAdminWalletComplianceReadHTTPHandler(
	h *AdminWalletComplianceReadHTTPHandler,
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
