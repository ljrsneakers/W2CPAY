package tenant

import (
	"context"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminAuditReadHTTPHandler 提供已鉴权、只读的审计日志列表 GET 接口。
// 它复用租户只读平面的全部约定（no-store 响应头、success/error 信封、统一
// 错误映射、超时上下限、fail-closed 构造），只返回 AuditLog 白名单字段，
// 绝不输出任何内部数据库标识、前后镜像快照、客户端 IP / UA 或防篡改哈希。
//
// 本能力仅提供列表：审计表无任何非 UUID 的公开引用列，因此不提供"按引用取
// 单条"的详情端点——那样会被迫把内部 UUID 主键作为路径参数暴露，违反最小
// 披露。列表的游标为不透明令牌，不构成跨租户枚举向量（范围在 SQL 内约束）。
type AdminAuditReadHTTPHandler struct {
	service          AdminAuditReader
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminAuditReadHTTPHandler 复用与既有只读处理器一致的超时上下限与
// nil 依赖校验（fail-closed 构造）。
func NewAdminAuditReadHTTPHandler(
	service AdminAuditReader,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminAuditReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminAuditReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ListAuditLogs 处理只读的审计日志列表请求（游标分页：limit + cursor），并支持可选的
// 服务端过滤（action / resource_type / actor_type / created_from / created_to）。过滤
// 参数只收窄结果、绝不参与授权范围——它经 validateAuditListRequest 在传输层严格解析，
// 由服务层依主体授权快照独立施行 RBAC 后再作为附加谓词下推。
func (h *AdminAuditReadHTTPHandler) ListAuditLogs(
	w http.ResponseWriter,
	r *http.Request,
) {
	options, filter, ok := validateAuditListRequest(w, r)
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
func (h *AdminAuditReadHTTPHandler) serveAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	operation func(context.Context, *auth.Authorization) (any, error),
) {
	if w == nil {
		return
	}
	if !usableAdminAuditReadHTTPHandler(h, r) || operation == nil {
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

func usableAdminAuditReadHTTPHandler(
	h *AdminAuditReadHTTPHandler,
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
