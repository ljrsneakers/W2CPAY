package invoicecancel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

type Operations interface {
	CancelInvoice(
		context.Context,
		*auth.Authorization,
		Input,
	) (Cancellation, error)
}

type HTTPOptions struct {
	OperationTimeout time.Duration
	MaxBodyBytes     int64
	RequestIDEntropy io.Reader
}

func DefaultHTTPOptions() HTTPOptions {
	return HTTPOptions{
		OperationTimeout: DefaultOperationTimeout,
		MaxBodyBytes:     DefaultMaxBodyBytes,
		RequestIDEntropy: rand.Reader,
	}
}

// HTTPHandler is intentionally not an http.Handler and is not registered by
// this package. A future route may call CancelInvoice only after the normal
// authenticated administrator middleware has installed a trusted
// AdminRequestPrincipalProvider.
//
// Cancel is step-up FREE (docs/architecture/04 §5.3): the browser boundary is
// ValidateBrowserStateChange (POST + Origin allowlist + double-submit CSRF).
// There is no step-up proof header and no Idempotency-Key header — the
// optimistic invoice_version CAS in payments.cancel_unfunded_invoice rejects a
// replayed request with a version conflict.
type HTTPHandler struct {
	service          Operations
	principals       auth.AdminRequestPrincipalProvider
	browser          *auth.BrowserSecurity
	operationTimeout time.Duration
	maxBodyBytes     int64
	requestIDEntropy io.Reader
	entropyMu        sync.Mutex
}

func NewHTTPHandler(
	service Operations,
	principals auth.AdminRequestPrincipalProvider,
	browser *auth.BrowserSecurity,
	options HTTPOptions,
) (*HTTPHandler, error) {
	if isNilValue(service) || isNilValue(principals) || browser == nil ||
		options.OperationTimeout < 100*time.Millisecond ||
		options.OperationTimeout > 15*time.Second || options.MaxBodyBytes < 128 ||
		options.MaxBodyBytes > 16<<10 || isNilValue(options.RequestIDEntropy) {
		return nil, ErrInvalidConfiguration
	}
	return &HTTPHandler{
		service:          service,
		principals:       principals,
		browser:          browser,
		operationTimeout: options.OperationTimeout,
		maxBodyBytes:     options.MaxBodyBytes,
		requestIDEntropy: options.RequestIDEntropy,
	}, nil
}

func (handler *HTTPHandler) CancelInvoice(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil {
		return
	}
	setResponseHeaders(writer)
	if handler == nil || isNilValue(handler.service) ||
		isNilValue(handler.principals) || handler.browser == nil ||
		request == nil || request.Context().Err() != nil {
		writeError(writer, ErrUnavailable)
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeHTTPError(writer, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery ||
		headerPresent(request.Header, "Content-Encoding") ||
		headerPresent(request.Header, "Transfer-Encoding") ||
		headerPresent(request.Header, "Trailer") ||
		headerPresent(request.Header, "Expect") || len(request.TransferEncoding) != 0 ||
		len(request.Trailer) != 0 {
		writeError(writer, ErrInvalidRequest)
		return
	}

	invoiceNo := request.PathValue("invoice_no")
	if !validInvoiceNo(invoiceNo) {
		writeError(writer, ErrInvalidRequest)
		return
	}
	// Step-up free: a POST + exact HTTPS Origin allowlist + double-submit CSRF
	// is the complete browser boundary for cancel. Any failure is reported as a
	// single opaque FORBIDDEN so the caller cannot probe which check failed.
	if err := handler.browser.ValidateBrowserStateChange(request); err != nil {
		writeError(writer, ErrForbidden)
		return
	}

	rawBody, ok := handler.readStrictBody(writer, request)
	if !ok {
		writeError(writer, ErrInvalidRequest)
		return
	}
	defer wipeBytes(rawBody)
	payload, ok := decodePayload(rawBody)
	if !ok || !validReason(payload.Reason) {
		writeError(writer, ErrInvalidRequest)
		return
	}
	requestID, err := handler.resolveRequestID(request.Header)
	if err != nil {
		writeError(writer, err)
		return
	}
	principal, err := handler.principals.ResolveAdminRequestPrincipal(request)
	if err != nil || principal.Authorization == nil {
		writeError(writer, ErrUnavailable)
		return
	}

	input := Input{
		UserID:          principal.UserID,
		InvoiceNo:       invoiceNo,
		ExpectedVersion: payload.ExpectedVersion,
		Reason:          payload.Reason,
		RequestID:       requestID,
	}
	operationContext, cancel := context.WithTimeout(request.Context(), handler.operationTimeout)
	defer cancel()
	result, err := handler.service.CancelInvoice(
		operationContext,
		principal.Authorization,
		input,
	)
	if err != nil {
		writeError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeError(writer, ErrUnavailable)
		return
	}
	writeSuccess(writer, result, requestID)
}

type requestPayload struct {
	ExpectedVersion int64
	Reason          string
}

func decodePayload(raw []byte) (requestPayload, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return requestPayload{}, false
	}
	seen := make(map[string]struct{}, 2)
	var payload requestPayload
	for decoder.More() {
		token, err = decoder.Token()
		name, stringOK := token.(string)
		if err != nil || !stringOK {
			return requestPayload{}, false
		}
		if _, duplicate := seen[name]; duplicate {
			return requestPayload{}, false
		}
		seen[name] = struct{}{}
		switch name {
		case "expected_invoice_version":
			if decoder.Decode(&payload.ExpectedVersion) != nil {
				return requestPayload{}, false
			}
		case "reason":
			if decoder.Decode(&payload.Reason) != nil {
				return requestPayload{}, false
			}
		default:
			return requestPayload{}, false
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') || len(seen) != 2 {
		return requestPayload{}, false
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return requestPayload{}, false
	}
	return payload, true
}

func (handler *HTTPHandler) readStrictBody(
	writer http.ResponseWriter,
	request *http.Request,
) ([]byte, bool) {
	contentType, ok := requiredScalarHeader(request.Header, "Content-Type")
	if !ok {
		return nil, false
	}
	mediaType, parameters, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" || len(parameters) > 1 {
		return nil, false
	}
	if len(parameters) == 1 {
		charset, exists := parameters["charset"]
		if !exists || !strings.EqualFold(charset, "utf-8") {
			return nil, false
		}
	}
	if request.Body == nil || request.Body == http.NoBody ||
		request.ContentLength == 0 || request.ContentLength > handler.maxBodyBytes {
		return nil, false
	}
	body := http.MaxBytesReader(writer, request.Body, handler.maxBodyBytes)
	raw, err := io.ReadAll(body)
	if err != nil || len(raw) == 0 || int64(len(raw)) > handler.maxBodyBytes ||
		!json.Valid(raw) {
		wipeBytes(raw)
		return nil, false
	}
	return raw, true
}

func (handler *HTTPHandler) resolveRequestID(header http.Header) (string, error) {
	value, count := headerValues(header, RequestIDHeaderName)
	switch count {
	case 0:
		if headerPresent(header, RequestIDHeaderName) {
			return "", ErrInvalidRequest
		}
		var entropy [16]byte
		handler.entropyMu.Lock()
		_, err := io.ReadFull(handler.requestIDEntropy, entropy[:])
		handler.entropyMu.Unlock()
		if err != nil {
			wipeBytes(entropy[:])
			return "", ErrUnavailable
		}
		result := hex.EncodeToString(entropy[:])
		wipeBytes(entropy[:])
		return result, nil
	case 1:
		if !validRequestID(value) || strings.Contains(value, ",") {
			return "", ErrInvalidRequest
		}
		return value, nil
	default:
		return "", ErrInvalidRequest
	}
}

func requiredScalarHeader(header http.Header, name string) (string, bool) {
	value, count := headerValues(header, name)
	return value, count == 1 && value != "" && !strings.Contains(value, ",")
}

func headerValues(header http.Header, name string) (string, int) {
	count := 0
	value := ""
	for key, values := range header {
		if !strings.EqualFold(key, name) {
			continue
		}
		for _, item := range values {
			count++
			if count == 1 {
				value = item
			}
		}
	}
	return value, count
}

func headerPresent(header http.Header, name string) bool {
	for key := range header {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

func writeSuccess(writer http.ResponseWriter, result Cancellation, requestID string) {
	body, err := json.Marshal(struct {
		Success bool         `json:"success"`
		Data    Cancellation `json:"data"`
	}{Success: true, Data: result})
	if err != nil {
		writeError(writer, ErrUnavailable)
		return
	}
	writer.Header().Set(RequestIDHeaderName, requestID)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(append(body, '\n'))
}

func writeError(writer http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	code := "TEMPORARILY_UNAVAILABLE"
	switch {
	case errors.Is(err, ErrInvalidRequest):
		status, code = http.StatusBadRequest, "INVALID_REQUEST"
	case errors.Is(err, ErrForbidden):
		status, code = http.StatusForbidden, "FORBIDDEN"
	case errors.Is(err, ErrNotFound):
		status, code = http.StatusNotFound, "NOT_FOUND"
	case errors.Is(err, ErrVersionConflict):
		status, code = http.StatusConflict, "VERSION_CONFLICT"
	case errors.Is(err, ErrInvalidState):
		status, code = http.StatusConflict, "INVALID_STATE"
	case errors.Is(err, ErrConflict):
		status, code = http.StatusConflict, "CONFLICT"
	}
	writeHTTPError(writer, status, code)
}

func writeHTTPError(writer http.ResponseWriter, status int, code string) {
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(`{"success":false,"error":{"code":` +
		strconv.Quote(code) + `}}` + "\n"))
}

func setResponseHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
