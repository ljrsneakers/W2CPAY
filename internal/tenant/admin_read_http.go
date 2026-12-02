package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	DefaultAdminReadOperationTimeout = 5 * time.Second

	minAdminReadOperationTimeout = 100 * time.Millisecond
	maxAdminReadOperationTimeout = 15 * time.Second
)

var ErrInvalidAdminReadHTTPConfig = errors.New(
	"invalid tenant administrator read HTTP configuration",
)

// AdminReadService is the narrow transport boundary for non-secret tenant
// metadata. Implementations must apply the supplied live authorization scope
// in the same SQL statement that selects each resource.
type AdminReadService interface {
	ListMerchants(
		context.Context,
		*auth.Authorization,
		ListOptions,
	) (Page[Merchant], error)
	GetMerchant(
		context.Context,
		*auth.Authorization,
		string,
	) (Merchant, error)
	ListStores(
		context.Context,
		*auth.Authorization,
		string,
		ListOptions,
	) (Page[Store], error)
	GetStore(
		context.Context,
		*auth.Authorization,
		string,
		string,
	) (Store, error)
	ListAPIKeys(
		context.Context,
		*auth.Authorization,
		string,
		string,
		ListOptions,
	) (Page[APIKeyMetadata], error)
	GetAPIKey(
		context.Context,
		*auth.Authorization,
		string,
		string,
		string,
	) (APIKeyMetadata, error)
}

type AdminReadHTTPOptions struct {
	OperationTimeout time.Duration
}

func DefaultAdminReadHTTPOptions() AdminReadHTTPOptions {
	return AdminReadHTTPOptions{
		OperationTimeout: DefaultAdminReadOperationTimeout,
	}
}

// AdminReadHTTPHandler serves authenticated administrator GET endpoints for
// Merchant, Store, and API Key metadata. It never returns internal UUIDs or
// API Secret material.
type AdminReadHTTPHandler struct {
	service          AdminReadService
	principals       auth.AdminRequestPrincipalProvider
	operationTimeout time.Duration
}

func NewAdminReadHTTPHandler(
	service AdminReadService,
	principals auth.AdminRequestPrincipalProvider,
	options AdminReadHTTPOptions,
) (*AdminReadHTTPHandler, error) {
	if isNilAdminReadHTTPValue(service) ||
		isNilAdminReadHTTPValue(principals) ||
		options.OperationTimeout < minAdminReadOperationTimeout ||
		options.OperationTimeout > maxAdminReadOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminReadHTTPConfig
	}
	return &AdminReadHTTPHandler{
		service:          service,
		principals:       principals,
		operationTimeout: options.OperationTimeout,
	}, nil
}

func (handler *AdminReadHTTPHandler) ListMerchants(
	writer http.ResponseWriter,
	request *http.Request,
) {
	options, ok := validateAdminReadListRequest(writer, request)
	if !ok {
		return
	}
	handler.serveAuthorized(writer, request, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return handler.service.ListMerchants(ctx, authorization, options)
	})
}

func (handler *AdminReadHTTPHandler) GetMerchant(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if !validateAdminReadDetailRequest(writer, request) {
		return
	}
	merchantNo := request.PathValue("merchant_no")
	handler.serveAuthorized(writer, request, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return handler.service.GetMerchant(ctx, authorization, merchantNo)
	})
}

func (handler *AdminReadHTTPHandler) ListStores(
	writer http.ResponseWriter,
	request *http.Request,
) {
	options, ok := validateAdminReadListRequest(writer, request)
	if !ok {
		return
	}
	merchantNo := request.PathValue("merchant_no")
	handler.serveAuthorized(writer, request, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return handler.service.ListStores(
			ctx,
			authorization,
			merchantNo,
			options,
		)
	})
}

func (handler *AdminReadHTTPHandler) GetStore(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if !validateAdminReadDetailRequest(writer, request) {
		return
	}
	merchantNo := request.PathValue("merchant_no")
	storeNo := request.PathValue("store_no")
	handler.serveAuthorized(writer, request, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return handler.service.GetStore(
			ctx,
			authorization,
			merchantNo,
			storeNo,
		)
	})
}

func (handler *AdminReadHTTPHandler) ListAPIKeys(
	writer http.ResponseWriter,
	request *http.Request,
) {
	options, ok := validateAdminReadListRequest(writer, request)
	if !ok {
		return
	}
	merchantNo := request.PathValue("merchant_no")
	storeNo := request.PathValue("store_no")
	handler.serveAuthorized(writer, request, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return handler.service.ListAPIKeys(
			ctx,
			authorization,
			merchantNo,
			storeNo,
			options,
		)
	})
}

func (handler *AdminReadHTTPHandler) GetAPIKey(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if !validateAdminReadDetailRequest(writer, request) {
		return
	}
	merchantNo := request.PathValue("merchant_no")
	storeNo := request.PathValue("store_no")
	keyID := request.PathValue("key_id")
	handler.serveAuthorized(writer, request, func(
		ctx context.Context,
		authorization *auth.Authorization,
	) (any, error) {
		return handler.service.GetAPIKey(
			ctx,
			authorization,
			merchantNo,
			storeNo,
			keyID,
		)
	})
}

type adminReadOperation func(
	context.Context,
	*auth.Authorization,
) (any, error)

func (handler *AdminReadHTTPHandler) serveAuthorized(
	writer http.ResponseWriter,
	request *http.Request,
	operation adminReadOperation,
) {
	if writer == nil {
		return
	}
	if !usableAdminReadHTTPHandler(handler, request) || operation == nil {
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
	data, err := operation(operationContext, principal.Authorization)
	if err != nil {
		writeAdminReadServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminReadHTTPError(
			writer,
			http.StatusServiceUnavailable,
			"TEMPORARILY_UNAVAILABLE",
			"service temporarily unavailable",
		)
		return
	}
	writeAdminReadHTTPSuccess(writer, data)
}

func validateAdminReadListRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (ListOptions, bool) {
	if !validateAdminReadTransport(writer, request) {
		return ListOptions{}, false
	}

	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeAdminReadInvalidRequest(writer)
		return ListOptions{}, false
	}
	for name, entries := range values {
		if (name != "limit" && name != "cursor") ||
			len(entries) != 1 {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, false
		}
	}

	var options ListOptions
	if entries, exists := values["limit"]; exists {
		value := entries[0]
		if !isCanonicalPositiveDecimal(value) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, false
		}
		limit, parseErr := strconv.Atoi(value)
		if parseErr != nil || limit < 1 || limit > 100 {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, false
		}
		options.Limit = limit
	}
	if entries, exists := values["cursor"]; exists {
		if entries[0] == "" ||
			len(entries[0]) > 128 ||
			entries[0] != strings.TrimSpace(entries[0]) {
			writeAdminReadInvalidRequest(writer)
			return ListOptions{}, false
		}
		options.After = entries[0]
	}
	return options, true
}

func validateAdminReadDetailRequest(
	writer http.ResponseWriter,
	request *http.Request,
) bool {
	if !validateAdminReadTransport(writer, request) {
		return false
	}
	if request.URL.RawQuery != "" {
		writeAdminReadInvalidRequest(writer)
		return false
	}
	return true
}

func validateAdminReadTransport(
	writer http.ResponseWriter,
	request *http.Request,
) bool {
	if writer == nil {
		return false
	}
	setAdminReadHTTPHeaders(writer)
	if request == nil || request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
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

func emptyAdminReadHTTPRequestBody(request *http.Request) bool {
	if request == nil ||
		request.Body == nil ||
		request.Body == http.NoBody {
		return true
	}
	var probe [1]byte
	count, err := request.Body.Read(probe[:])
	return count == 0 && errors.Is(err, io.EOF)
}

func isCanonicalPositiveDecimal(value string) bool {
	if value == "" || len(value) > 3 {
		return false
	}
	if value[0] == '0' && len(value) > 1 {
		return false
	}
	for _, character := range []byte(value) {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func writeAdminReadServiceError(
	writer http.ResponseWriter,
	err error,
) {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		writeAdminReadInvalidRequest(writer)
	case errors.Is(err, ErrForbidden):
		writeAdminReadHTTPError(
			writer,
			http.StatusForbidden,
			"FORBIDDEN",
			"request is not permitted",
		)
	case errors.Is(err, ErrNotFound):
		writeAdminReadHTTPError(
			writer,
			http.StatusNotFound,
			"RESOURCE_NOT_FOUND",
			"resource not found",
		)
	default:
		writeAdminReadHTTPError(
			writer,
			http.StatusServiceUnavailable,
			"TEMPORARILY_UNAVAILABLE",
			"service temporarily unavailable",
		)
	}
}

func writeAdminReadInvalidRequest(writer http.ResponseWriter) {
	writeAdminReadHTTPError(
		writer,
		http.StatusBadRequest,
		"INVALID_REQUEST",
		"invalid request",
	)
}

type adminReadSuccessEnvelope struct {
	Success bool `json:"success"`
	Data    any  `json:"data"`
}

type adminReadErrorEnvelope struct {
	Success bool                   `json:"success"`
	Error   adminReadErrorResponse `json:"error"`
}

type adminReadErrorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeAdminReadHTTPSuccess(
	writer http.ResponseWriter,
	data any,
) {
	if writer == nil {
		return
	}
	setAdminReadHTTPHeaders(writer)
	body, err := json.Marshal(adminReadSuccessEnvelope{
		Success: true,
		Data:    data,
	})
	if err != nil {
		writeAdminReadHTTPError(
			writer,
			http.StatusServiceUnavailable,
			"TEMPORARILY_UNAVAILABLE",
			"service temporarily unavailable",
		)
		return
	}
	body = append(body, '\n')
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(body)
}

func writeAdminReadHTTPError(
	writer http.ResponseWriter,
	status int,
	code string,
	message string,
) {
	if writer == nil {
		return
	}
	setAdminReadHTTPHeaders(writer)
	body, err := json.Marshal(adminReadErrorEnvelope{
		Success: false,
		Error: adminReadErrorResponse{
			Code:    code,
			Message: message,
		},
	})
	if err != nil {
		body = []byte(
			"{\"success\":false,\"error\":{\"code\":\"TEMPORARILY_UNAVAILABLE\",\"message\":\"service temporarily unavailable\"}}",
		)
	}
	body = append(body, '\n')
	writer.WriteHeader(status)
	_, _ = writer.Write(body)
}

func setAdminReadHTTPHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}

func usableAdminReadHTTPHandler(
	handler *AdminReadHTTPHandler,
	request *http.Request,
) bool {
	return handler != nil &&
		!isNilAdminReadHTTPValue(handler.service) &&
		!isNilAdminReadHTTPValue(handler.principals) &&
		handler.operationTimeout >= minAdminReadOperationTimeout &&
		handler.operationTimeout <= maxAdminReadOperationTimeout &&
		handler.operationTimeout%time.Millisecond == 0 &&
		request != nil &&
		request.Context() != nil &&
		request.Context().Err() == nil
}

func isNilAdminReadHTTPValue(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
