package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AdminPaymentIntentExportHTTPHandler 提供已鉴权、只读的支付意图（订单）批量导出：
// 以 NDJSON（每行一个支付意图对象）流式返回运营方在 invoice.read 范围内可见的全部
// 支付意图。它复用租户只读平面的全部约定（no-store / nosniff 响应头、fail-closed
// 构造、主体解析失败一律 503、超时上下限、错误映射），只输出 PaymentIntent 白名单
// 字段，绝不输出任何内部数据库标识或请求指纹等敏感材料。
//
// 授权范围只从已鉴权的 Authorization 快照推导（服务层 permissionScope +
// invoice.read）；查询参数仅可施加可选的服务端过滤（status / created_from /
// created_to），只能收窄结果，绝不参与范围计算（scope-not-from-query）。未知查询
// 参数一律 400。
type AdminPaymentIntentExportHTTPHandler struct {
	exporter         AdminPaymentIntentExporter
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

// NewAdminPaymentIntentExportHTTPHandler 复用与既有只读处理器一致的超时上下限与
// nil 依赖校验（fail-closed 构造）。
func NewAdminPaymentIntentExportHTTPHandler(
	exporter AdminPaymentIntentExporter,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminPaymentIntentExportHTTPHandler, error) {
	if isNilAdminReadHTTPValue(exporter) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminPaymentIntentExportHTTPHandler{
		exporter:         exporter,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// ExportPaymentIntents 处理只读的支付意图流式导出请求（无客户端分页参数）。
//
// 错误映射语义（与兄弟只读端点一致）：所有可能失败的判定都发生在写出任何响应体
// 之前——传输非法（405/400）、处理器不可用或主体解析失败（503）、以及导出在产出
// 第一行之前失败（授权 403 / 无效 400 / 不存在 404 / 依赖不可用 503）。一旦第一行
// NDJSON 连同 200 响应头已发出，就不可能再改状态码：此后若导出中途出错，处理器以
// panic(http.ErrAbortHandler) 中断连接，让客户端读到不完整的分块流（触发意外 EOF），
// 而绝不以一个具误导性的“完整 200”收尾。
func (handler *AdminPaymentIntentExportHTTPHandler) ExportPaymentIntents(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil {
		return
	}
	// 传输校验 + 过滤参数白名单解析：两者都在写出任何响应体之前完成。非法传输
	// （405/400）或非法过滤（400）在此干净返回，绝不进入流式路径（streamStarted 恒 false）。
	filter, ok := validateOrderExportRequest(writer, request)
	if !ok {
		return
	}
	if !usableAdminPaymentIntentExportHTTPHandler(handler, request) {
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
	emit := func(item PaymentIntent) error {
		if !streamStarted {
			setPaymentIntentExportHTTPHeaders(writer)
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
	setPaymentIntentExportHTTPHeaders(writer)
	writer.WriteHeader(http.StatusOK)
}

// validateAdminPaymentIntentExportTransport 只在方法维度校验（GET）并要求空请求体，
// 刻意不看查询字符串——查询参数的白名单与过滤解析由 validateOrderExportRequest 在其
// 之上叠加。无论是否带过滤参数，授权范围都只从主体授权快照推导，查询参数绝不参与范围
// 计算（scope-not-from-query）。所有路径先落 no-store / nosniff。
func validateAdminPaymentIntentExportTransport(
	writer http.ResponseWriter,
	request *http.Request,
) bool {
	if writer == nil {
		return false
	}
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	if request == nil || request.Method != http.MethodGet {
		header.Set("Allow", http.MethodGet)
		writeAdminReadHTTPError(
			writer,
			http.StatusMethodNotAllowed,
			"METHOD_NOT_ALLOWED",
			"method not allowed",
		)
		return false
	}
	if request.Context() == nil ||
		request.Context().Err() != nil ||
		request.URL == nil ||
		!emptyAdminReadHTTPRequestBody(request) {
		writeAdminReadInvalidRequest(writer)
		return false
	}
	return true
}

func setPaymentIntentExportHTTPHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/x-ndjson; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}

func usableAdminPaymentIntentExportHTTPHandler(
	handler *AdminPaymentIntentExportHTTPHandler,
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
