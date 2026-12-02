package merchantauth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"
)

const (
	invalidAuthHeadersBody        = `{"success":false,"error":{"code":"INVALID_AUTH_HEADERS","message":"invalid authentication headers"}}`
	invalidAuthRequestBody        = `{"success":false,"error":{"code":"INVALID_AUTH_REQUEST","message":"invalid authentication request"}}`
	requestTooLargeBody           = `{"success":false,"error":{"code":"REQUEST_TOO_LARGE","message":"request body is too large"}}`
	authenticationFailedBody      = `{"success":false,"error":{"code":"AUTHENTICATION_FAILED","message":"authentication failed"}}`
	permissionDeniedBody          = `{"success":false,"error":{"code":"PERMISSION_DENIED","message":"permission denied"}}`
	authDependencyUnavailableBody = `{"success":false,"error":{"code":"AUTH_DEPENDENCY_UNAVAILABLE","message":"authentication temporarily unavailable"}}`
)

type HTTPAuthenticator struct {
	authenticator    *Authenticator
	clientIPs        ClientIPResolver
	maxBodyBytes     int64
	operationTimeout time.Duration
}

func NewHTTPAuthenticator(
	authenticator *Authenticator,
	clientIPs ClientIPResolver,
	options HTTPOptions,
) (*HTTPAuthenticator, error) {
	if authenticator == nil || isNilDependency(clientIPs) {
		return nil, ErrInvalidConfiguration
	}
	if options.MaxBodyBytes == 0 {
		options.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if options.MaxBodyBytes < 1 || options.MaxBodyBytes > 1<<20 {
		return nil, ErrInvalidConfiguration
	}
	if options.OperationTimeout == 0 {
		options.OperationTimeout = DefaultOperationTimeout
	}
	if options.OperationTimeout < 100*time.Millisecond ||
		options.OperationTimeout > 15*time.Second {
		return nil, ErrInvalidConfiguration
	}
	return &HTTPAuthenticator{
		authenticator:    authenticator,
		clientIPs:        clientIPs,
		maxBodyBytes:     options.MaxBodyBytes,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// Protect constructs a route-specific authentication boundary. ExactPath is
// compared with the raw path component of RequestURI before the request reaches
// the business handler.
func (handler *HTTPAuthenticator) Protect(
	policy HTTPRoutePolicy,
	next http.Handler,
) (http.Handler, error) {
	if handler == nil ||
		handler.authenticator == nil ||
		isNilDependency(handler.clientIPs) ||
		isNilHTTPHandler(next) ||
		!validHTTPRoutePolicy(policy) {
		return nil, ErrInvalidConfiguration
	}
	return http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		handler.serveProtected(writer, request, policy, next)
	}), nil
}

func (handler *HTTPAuthenticator) serveProtected(
	writer http.ResponseWriter,
	request *http.Request,
	policy HTTPRoutePolicy,
	next http.Handler,
) {
	setAuthenticationResponseHeaders(writer)
	if request == nil {
		writeAuthenticationError(writer, ErrInvalidAuthRequest)
		return
	}

	downstreamContext := request.Context()
	operationCtx, cancel := context.WithTimeout(
		downstreamContext,
		handler.operationTimeout,
	)
	defer cancel()
	request = request.WithContext(operationCtx)

	evidence, rawBody, err := parseRequestEvidence(
		writer,
		request,
		policy,
		handler.maxBodyBytes,
		handler.clientIPs,
	)
	if err != nil {
		writeAuthenticationError(writer, err)
		return
	}
	defer wipeBytes(evidence.SigningString)
	defer wipeBytes(rawBody)

	principal, err := handler.authenticator.Authenticate(
		operationCtx,
		evidence,
		policy.RequiredPermission,
	)
	if err != nil {
		writeAuthenticationError(writer, err)
		return
	}

	stripAuthenticationHeaders(request.Header)
	request.Body = http.NoBody
	if len(rawBody) != 0 {
		request.Body = ioNopCloser{Reader: bytes.NewReader(rawBody)}
	}
	request.ContentLength = int64(len(rawBody))
	authenticated := AuthenticatedRequest{
		Principal:          principal,
		IdempotencyKeyHash: evidence.IdempotencyKeyHash,
		BodySHA256:         evidence.BodySHA256,
		ClientIP:           evidence.ClientIP.Unmap(),
	}
	next.ServeHTTP(
		writer,
		request.WithContext(
			withAuthenticatedRequest(
				downstreamContext,
				authenticated,
			),
		),
	)
}

// ioNopCloser avoids retaining an interface to the original request body,
// which has already been bounded, read, and closed.
type ioNopCloser struct {
	*bytes.Reader
}

func (ioNopCloser) Close() error {
	return nil
}

func validHTTPRoutePolicy(policy HTTPRoutePolicy) bool {
	if policy.Method == "" ||
		policy.Method != strings.ToUpper(policy.Method) ||
		policy.ExactPath == "" ||
		len(policy.ExactPath) > MaxRawRequestTargetBytes ||
		policy.ExactPath[0] != '/' ||
		strings.ContainsAny(policy.ExactPath, "?#\\") ||
		strings.Contains(policy.ExactPath, "%") ||
		strings.Contains(policy.ExactPath, "//") ||
		hasDotSegment(policy.ExactPath) ||
		!validPermission(policy.RequiredPermission) {
		return false
	}
	for index := 0; index < len(policy.Method); index++ {
		character := policy.Method[index]
		if (character < 'A' || character > 'Z') &&
			character != '-' {
			return false
		}
	}
	for index := 0; index < len(policy.ExactPath); index++ {
		character := policy.ExactPath[index]
		if character <= 0x20 || character > 0x7e {
			return false
		}
	}
	return true
}

func stripAuthenticationHeaders(header http.Header) {
	for name := range header {
		if strings.EqualFold(name, APIKeyHeaderName) ||
			strings.EqualFold(name, TimestampHeaderName) ||
			strings.EqualFold(name, NonceHeaderName) ||
			strings.EqualFold(name, SignatureHeaderName) ||
			strings.EqualFold(name, IdempotencyHeaderName) {
			delete(header, name)
		}
	}
}

func setAuthenticationResponseHeaders(writer http.ResponseWriter) {
	if writer == nil {
		return
	}
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}

func writeAuthenticationError(writer http.ResponseWriter, err error) {
	if writer == nil {
		return
	}
	setAuthenticationResponseHeaders(writer)
	status := http.StatusServiceUnavailable
	body := authDependencyUnavailableBody
	switch {
	case errors.Is(err, ErrInvalidAuthHeaders):
		status = http.StatusBadRequest
		body = invalidAuthHeadersBody
	case errors.Is(err, ErrInvalidAuthRequest):
		status = http.StatusBadRequest
		body = invalidAuthRequestBody
	case errors.Is(err, ErrRequestBodyTooLarge):
		status = http.StatusRequestEntityTooLarge
		body = requestTooLargeBody
	case errors.Is(err, ErrAuthenticationFailed):
		status = http.StatusUnauthorized
		body = authenticationFailedBody
	case errors.Is(err, ErrPermissionDenied):
		status = http.StatusForbidden
		body = permissionDeniedBody
	}
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(body))
}

func isNilHTTPHandler(handler http.Handler) bool {
	if handler == nil {
		return true
	}
	value := reflect.ValueOf(handler)
	switch value.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
