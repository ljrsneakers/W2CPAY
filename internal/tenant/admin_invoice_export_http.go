package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminInvoiceExportHTTPHandler 提供已鉴权、只读的发票批量导出：以 NDJSON（每行一个
// 发票对象）流式返回运营方在 invoice.read 范围内可见的全部发票。它复用租户只读平面的
// 全部约定（no-store / nosniff 响应头、fail-closed 构造、主体解析失败一律 503、超时
// 上下限、错误映射），只输出 Invoice 白名单字段，绝不输出任何内部数据库标识、
// checkout_token 材料或 metadata_snapshot 等敏感字段。
//
// 授权范围只从已鉴权的 Authorization 快照推导（服务层 permissionScope + invoice.read）；
// 查询参数仅可施加可选的服务端过滤（status / created_from / created_to /
// external_order_id / funding_outcome / review_required），只能收窄结果，绝不参与范围
// 计算（scope-not-from-query）。未知查询参数一律 400。
type AdminInvoiceExportHTTPHandler struct {
	exporter         AdminInvoiceExporter
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminInvoiceExportHTTPHandler 复用与既有只读处理器一致的超时上下限与 nil 依赖
// 校验（fail-closed 构造）。
func NewAdminInvoiceExportHTTPHandler(
	exporter AdminInvoiceExporter,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminInvoiceExportHTTPHandler, error) {
	if isNilAdminReadHTTPValue(exporter) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminInvoiceExportHTTPHandler{
		exporter:         exporter,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ExportInvoices 处理只读的发票流式导出请求（无客户端分页参数）。
//
// 错误映射语义（与兄弟只读端点一致）：所有可能失败的判定都发生在写出任何响应体之前——
// 传输非法（405/400）、处理器不可用或主体解析失败（503）、以及导出在产出第一行之前
// 失败（授权 403 / 无效 400 / 不存在 404 / 依赖不可用 503）。一旦第一行 NDJSON 连同
// 200 响应头已发出，就不可能再改状态码：此后若导出中途出错，处理器以
// panic(http.ErrAbortHandler) 中断连接，让客户端读到不完整的分块流（触发意外 EOF），
// 而绝不以一个具误导性的“完整 200”收尾。
func (handler *AdminInvoiceExportHTTPHandler) ExportInvoices(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil {
		return
	}
	// 传输校验 + 过滤参数白名单解析：两者都在写出任何响应体之前完成。非法传输（405/400）
	// 或非法过滤（400）在此干净返回，绝不进入流式路径（streamStarted 恒 false）。复用与
	// 支付意图导出完全一致的 validateOrderExportRequest（GET + 空体 + 过滤白名单）。
	filter, ok := validateOrderExportRequest(writer, request)
	if !ok {
		return
	}
	if !usableAdminInvoiceExportHTTPHandler(handler, request) {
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
	emit := func(item Invoice) error {
		if !streamStarted {
			setInvoiceExportHTTPHeaders(writer)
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

	err = handler.exporter.Export(
		operationContext,
		principal.Authorization,
		filter,
		emit,
	)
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
	setInvoiceExportHTTPHeaders(writer)
	writer.WriteHeader(http.StatusOK)
}

func setInvoiceExportHTTPHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/x-ndjson; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}

func usableAdminInvoiceExportHTTPHandler(
	handler *AdminInvoiceExportHTTPHandler,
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
