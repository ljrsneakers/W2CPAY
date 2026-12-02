package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminAuditExportHTTPHandler 提供已鉴权、只读的审计日志批量导出：以 NDJSON（每行一个
// 审计日志对象）流式返回运营方在 audit.read 范围内可见的全部审计日志（最新在前）。它
// 复用租户只读平面的全部约定（no-store / nosniff 响应头、fail-closed 构造、主体解析
// 失败一律 503、超时上下限、错误映射），只输出 AuditLog 白名单字段，绝不输出任何内部
// 数据库标识、前后镜像快照、客户端 IP / UA 或防篡改哈希。
//
// 授权范围只从已鉴权的 Authorization 快照推导（服务层 permissionScope + audit.read）；
// 查询参数仅可施加可选的服务端过滤（action / resource_type / actor_type / created_from /
// created_to），只能收窄结果，绝不参与范围计算（scope-not-from-query）。未知查询参数
// 一律 400——传输 + 过滤白名单由 validateAuditExportRequest 施加（GET + 空体 + no-store
// 头，之上叠加过滤参数白名单与解析）。
type AdminAuditExportHTTPHandler struct {
	exporter         AdminAuditExporter
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminAuditExportHTTPHandler 复用与既有只读处理器一致的超时上下限与 nil 依赖校验
// （fail-closed 构造）。
func NewAdminAuditExportHTTPHandler(
	exporter AdminAuditExporter,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminAuditExportHTTPHandler, error) {
	if isNilAdminReadHTTPValue(exporter) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminAuditExportHTTPHandler{
		exporter:         exporter,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ExportAuditLogs 处理只读的审计日志流式导出请求（无客户端分页；接受可选服务端过滤参数）。
//
// 错误映射语义（与兄弟只读导出端点一致）：所有可能失败的判定都发生在写出任何响应体
// 之前——传输非法（405/400）、处理器不可用或主体解析失败（503）、以及导出在产出第一行
// 之前失败（授权 403 / 无效 400 / 不存在 404 / 依赖不可用 503）。一旦第一行 NDJSON
// 连同 200 响应头已发出，就不可能再改状态码：此后若导出中途出错，处理器以
// panic(http.ErrAbortHandler) 中断连接，让客户端读到不完整的分块流（触发意外 EOF），
// 而绝不以一个具误导性的"完整 200"收尾。
func (handler *AdminAuditExportHTTPHandler) ExportAuditLogs(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil {
		return
	}
	// 传输校验 + 过滤参数白名单解析：两者都在写出任何响应体之前完成。非法传输
	// （405/400）或非法过滤（400）在此干净返回，绝不进入流式路径（streamStarted 恒 false）。
	filter, ok := validateAuditExportRequest(writer, request)
	if !ok {
		return
	}
	if !usableAdminAuditExportHTTPHandler(handler, request) {
		writeAdminReadHTTPError(
			writer,
			http.StatusServiceUnavailable,
			"TEMPORARILY_UNAVAILABLE",
			"service temporarily unavailable",
		)
		return
	}

	principal, err := handler.principals.ResolveAdminRequestPrincipal(request)
	if err != nil || principal.Authorization == nil {
		writeAdminReadHTTPError(
			writer,
			http.StatusServiceUnavailable,
			"TEMPORARILY_UNAVAILABLE",
			"service temporarily unavailable",
		)
		return
	}

	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()

	flusher, _ := writer.(http.Flusher)
	streamStarted := false
	emit := func(item AuditLog) error {
		if !streamStarted {
			setAuditExportHTTPHeaders(writer)
			writer.WriteHeader(http.StatusOK)
			streamStarted = true
		}
		line, marshalErr := json.Marshal(item)
		if marshalErr != nil {
			return marshalErr
		}
		line = append(line, '\n')
		if _, writeErr := writer.Write(line); writeErr != nil {
			return writeErr
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}

	err = handler.exporter.Export(operationContext, principal.Authorization, filter, emit)
	if err != nil {
		if streamStarted {
			// 响应头与 200 已发出，无法再改状态码：中断连接，绝不写误导性尾部。
			panic(http.ErrAbortHandler)
		}
		writeAdminReadServiceError(writer, err)
		return
	}
	if streamStarted {
		// 已成功流式输出完整数据集（含触及硬上界后的干净停止）：无需再写任何内容。
		return
	}
	// 零行且无错误：若 context 已到期则优先 503，否则以格式良好的空 NDJSON 200 收尾。
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminReadHTTPError(
			writer,
			http.StatusServiceUnavailable,
			"TEMPORARILY_UNAVAILABLE",
			"service temporarily unavailable",
		)
		return
	}
	setAuditExportHTTPHeaders(writer)
	writer.WriteHeader(http.StatusOK)
}

func setAuditExportHTTPHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/x-ndjson; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}

func usableAdminAuditExportHTTPHandler(
	handler *AdminAuditExportHTTPHandler,
	request *http.Request,
) bool {
	return handler != nil &&
		!isNilAdminReadHTTPValue(handler.exporter) &&
		!isNilAdminReadHTTPValue(handler.principals) &&
		handler.operationTimeout >= minAdminReadOperationTimeout &&
		handler.operationTimeout <= maxAdminReadOperationTimeout &&
		handler.operationTimeout%time.Millisecond == 0 &&
		request != nil &&
		request.Context() != nil &&
		request.Context().Err() == nil
}
