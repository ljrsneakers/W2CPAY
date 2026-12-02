// Package finalityanchorwitnesscredentialrotationhttpv2 exposes the narrow
// administrator HTTP boundary for an already assembled credential-rotation
// WriterV2. It never accepts certificate, private-key, or approval material.
package finalityanchorwitnesscredentialrotationhttpv2

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	credentialrotationwriterv2 "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationwriterv2"
)

const (
	StepUpProofHeaderName = "X-W2CPay-Step-Up"
	IdempotencyHeaderName = "Idempotency-Key"
	RequestIDHeaderName   = "X-Request-ID"

	DefaultOperationTimeoutV2 = 15 * time.Second
	maximumBodyBytesV2        = 8 * 1024
	minimumOperationTimeoutV2 = time.Second
	maximumOperationTimeoutV2 = 30 * time.Second
)

var (
	ErrInvalidHTTPConfigV2 = errors.New("invalid witness credential rotation HTTP configuration")
	errInvalidRequestIDV2  = errors.New("invalid request ID")
	requestIDV2            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{7,63}$`)
)

type OptionsV2 struct {
	OperationTimeout time.Duration
	RequestIDEntropy io.Reader
}

func DefaultOptionsV2() OptionsV2 {
	return OptionsV2{OperationTimeout: DefaultOperationTimeoutV2, RequestIDEntropy: rand.Reader}
}

// RouteV2 is the exact path owned by this handler. Router adapters compare it
// to their frozen literal so path drift fails during composition.
func RouteV2() string { return credentialrotationwriterv2.RouteV2 }

type commandExecutorV2 interface {
	AuthorizeAndExecuteV2(
		context.Context,
		auth.AdminRequestPrincipal,
		credentialrotationwriterv2.CommandFieldsV2,
	) (credentialrotationwriterv2.OutcomeV2, error)
}

type HandlerV2 struct {
	executor         commandExecutorV2
	principals       auth.AdminRequestPrincipalProvider
	clientIPs        auth.AdminClientIPResolver
	browser          *auth.BrowserSecurity
	operationTimeout time.Duration
	requestIDEntropy io.Reader
	entropyMu        sync.Mutex
}

// NewV2 accepts only the sealed writer authority. Tests use an unexported seam;
// production callers cannot substitute a plain-fields executor.
func NewV2(
	writer *credentialrotationwriterv2.WriterV2,
	principals auth.AdminRequestPrincipalProvider,
	clientIPs auth.AdminClientIPResolver,
	browser *auth.BrowserSecurity,
	options OptionsV2,
) (*HandlerV2, error) {
	if writer == nil {
		return nil, ErrInvalidHTTPConfigV2
	}
	return newHandlerV2(writer, principals, clientIPs, browser, options)
}

func newHandlerV2(
	executor commandExecutorV2,
	principals auth.AdminRequestPrincipalProvider,
	clientIPs auth.AdminClientIPResolver,
	browser *auth.BrowserSecurity,
	options OptionsV2,
) (*HandlerV2, error) {
	if nilValueV2(executor) || nilValueV2(principals) || nilValueV2(clientIPs) || browser == nil ||
		options.OperationTimeout < minimumOperationTimeoutV2 ||
		options.OperationTimeout > maximumOperationTimeoutV2 ||
		options.OperationTimeout%time.Millisecond != 0 || nilValueV2(options.RequestIDEntropy) {
		return nil, ErrInvalidHTTPConfigV2
	}
	return &HandlerV2{
		executor: executor, principals: principals, clientIPs: clientIPs,
		browser: browser, operationTimeout: options.OperationTimeout,
		requestIDEntropy: options.RequestIDEntropy,
	}, nil
}

func (handler *HandlerV2) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setResponseHeadersV2(writer)
	if writer == nil || !usableHandlerV2(handler) || request == nil || request.URL == nil {
		writeErrorV2(writer, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE")
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeErrorV2(writer, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	if request.URL.Path != credentialrotationwriterv2.RouteV2 || request.URL.RawQuery != "" || request.URL.ForceQuery ||
		headerPresentV2(request.Header, "Content-Encoding") ||
		headerPresentV2(request.Header, "Transfer-Encoding") ||
		headerPresentV2(request.Header, "Trailer") || headerPresentV2(request.Header, "Expect") ||
		len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 {
		writeErrorV2(writer, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}

	bindingCarrier, err := handler.browser.ValidateStepUpStateChange(request)
	if err != nil {
		writeErrorV2(writer, http.StatusForbidden, "STEP_UP_REJECTED")
		return
	}
	proofCarrier, ok := singleHeaderV2(request.Header, StepUpProofHeaderName)
	if !ok {
		writeErrorV2(writer, http.StatusForbidden, "STEP_UP_REJECTED")
		return
	}
	proofHash, proofErr := auth.HashAdminStepUpProofToken(proofCarrier)
	bindingHash, bindingErr := auth.HashAdminStepUpBrowserBindingToken(bindingCarrier)
	if proofErr != nil || bindingErr != nil {
		writeErrorV2(writer, http.StatusForbidden, "STEP_UP_REJECTED")
		return
	}

	idempotencyCarrier, ok := singleHeaderV2(request.Header, IdempotencyHeaderName)
	if !ok || !validIdempotencyCarrierV2(idempotencyCarrier) {
		writeErrorV2(writer, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	idempotencyBytes := []byte(idempotencyCarrier)
	idempotencyHash := sha256.Sum256(idempotencyBytes)
	wipeV2(idempotencyBytes)

	rawBody, payload, ok := readCommandBodyV2(writer, request)
	if !ok {
		writeErrorV2(writer, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	defer wipeV2(rawBody)

	userAgent, ok := optionalHeaderV2(request.Header, "User-Agent")
	if !ok || len(userAgent) > 512 || containsCredentialMaterialV2(userAgent) || !validSafeTextV2(userAgent) {
		writeErrorV2(writer, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	requestID, err := handler.resolveRequestIDV2(request.Header)
	if err != nil {
		if errors.Is(err, errInvalidRequestIDV2) {
			writeErrorV2(writer, http.StatusBadRequest, "INVALID_REQUEST")
		} else {
			writeErrorV2(writer, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE")
		}
		return
	}
	principal, err := handler.principals.ResolveAdminRequestPrincipal(request)
	if err != nil || principal.Authorization == nil {
		writeErrorV2(writer, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE")
		return
	}
	clientIP, err := handler.clientIPs.ResolveAdminClientIP(request)
	if err != nil || !clientIP.IsValid() || clientIP.IsUnspecified() || clientIP.Zone() != "" {
		writeErrorV2(writer, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE")
		return
	}

	operationContext, cancel := context.WithTimeout(request.Context(), handler.operationTimeout)
	defer cancel()
	outcome, err := handler.executor.AuthorizeAndExecuteV2(
		operationContext,
		principal,
		credentialrotationwriterv2.CommandFieldsV2{
			CommandID: payload.commandID, CommandSHA256: payload.commandSHA256,
			RawBodySHA256: sha256.Sum256(rawBody), StepUpProofSHA256: proofHash,
			StepUpBindingSHA256: bindingHash, IdempotencySHA256: idempotencyHash,
			ClientIP: clientIP.Unmap(), Reason: payload.reason,
			RequestID: requestID, UserAgent: userAgent,
		},
	)
	if err != nil {
		switch {
		case errors.Is(err, credentialrotationwriterv2.ErrWriterUnavailableV2),
			errors.Is(err, credentialrotationwriterv2.ErrWriterInvariantV2):
			writeErrorV2(writer, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE")
		case errors.Is(err, credentialrotationwriterv2.ErrWriterForbiddenV2):
			writeErrorV2(writer, http.StatusForbidden, "FORBIDDEN")
		default:
			writeErrorV2(writer, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE")
		}
		return
	}
	writeSuccessV2(writer, requestID, outcome)
}

type commandPayloadV2 struct {
	commandID     string
	commandSHA256 string
	reason        string
}

func readCommandBodyV2(
	writer http.ResponseWriter,
	request *http.Request,
) ([]byte, commandPayloadV2, bool) {
	if request.Body == nil || request.Body == http.NoBody || request.ContentLength > maximumBodyBytesV2 {
		return nil, commandPayloadV2{}, false
	}
	contentType, scalar := singleHeaderV2(request.Header, "Content-Type")
	if !scalar || !validContentTypeV2(contentType) {
		return nil, commandPayloadV2{}, false
	}
	limited := http.MaxBytesReader(writer, request.Body, maximumBodyBytesV2)
	defer limited.Close()
	raw, err := io.ReadAll(limited)
	if err != nil || len(raw) == 0 || len(raw) > maximumBodyBytesV2 || !utf8.Valid(raw) {
		wipeV2(raw)
		return nil, commandPayloadV2{}, false
	}
	payload, valid := decodeCommandPayloadV2(raw)
	if !valid {
		wipeV2(raw)
		return nil, commandPayloadV2{}, false
	}
	return raw, payload, true
}

func decodeCommandPayloadV2(raw []byte) (commandPayloadV2, bool) {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return commandPayloadV2{}, false
	}
	var payload commandPayloadV2
	seen := make(map[string]struct{}, 3)
	for decoder.More() {
		fieldToken, tokenErr := decoder.Token()
		field, fieldOK := fieldToken.(string)
		if tokenErr != nil || !fieldOK {
			return commandPayloadV2{}, false
		}
		if _, duplicate := seen[field]; duplicate {
			return commandPayloadV2{}, false
		}
		seen[field] = struct{}{}
		var value *string
		if decoder.Decode(&value) != nil || value == nil {
			return commandPayloadV2{}, false
		}
		switch field {
		case "command_id":
			payload.commandID = *value
		case "command_sha256":
			payload.commandSHA256 = *value
		case "reason":
			payload.reason = *value
		default:
			return commandPayloadV2{}, false
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') || len(seen) != 3 {
		return commandPayloadV2{}, false
	}
	var trailing any
	return payload, errors.Is(decoder.Decode(&trailing), io.EOF)
}

func (handler *HandlerV2) resolveRequestIDV2(header http.Header) (string, error) {
	value, count := headerValueV2(header, RequestIDHeaderName)
	switch count {
	case 0:
		if headerPresentV2(header, RequestIDHeaderName) {
			return "", errInvalidRequestIDV2
		}
		var entropy [16]byte
		handler.entropyMu.Lock()
		_, err := io.ReadFull(handler.requestIDEntropy, entropy[:])
		handler.entropyMu.Unlock()
		if err != nil {
			wipeV2(entropy[:])
			return "", err
		}
		result := hex.EncodeToString(entropy[:])
		wipeV2(entropy[:])
		return result, nil
	case 1:
		if !requestIDV2.MatchString(value) {
			return "", errInvalidRequestIDV2
		}
		return value, nil
	default:
		return "", errInvalidRequestIDV2
	}
}

type successEnvelopeV2 struct {
	Success bool              `json:"success"`
	Data    successResponseV2 `json:"data"`
}

type successResponseV2 struct {
	CommandSHA256               string `json:"command_sha256"`
	PrincipalID                 string `json:"principal_id"`
	PolicyRevision              int64  `json:"policy_revision"`
	EndpointManifestSHA256      string `json:"endpoint_manifest_sha256"`
	ClientMappingGeneration     int64  `json:"client_mapping_generation"`
	ClientCertificateSPKISHA256 string `json:"client_certificate_spki_sha256"`
}

func writeSuccessV2(writer http.ResponseWriter, requestID string, outcome credentialrotationwriterv2.OutcomeV2) {
	setResponseHeadersV2(writer)
	writer.Header().Set(RequestIDHeaderName, requestID)
	body, err := json.Marshal(successEnvelopeV2{Success: true, Data: successResponseV2(outcome)})
	if err != nil {
		writeErrorV2(writer, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE")
		return
	}
	body = append(body, '\n')
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(body)
}

func writeErrorV2(writer http.ResponseWriter, status int, code string) {
	if writer == nil {
		return
	}
	setResponseHeadersV2(writer)
	body, _ := json.Marshal(struct {
		Success bool `json:"success"`
		Error   struct {
			Code string `json:"code"`
		} `json:"error"`
	}{Success: false, Error: struct {
		Code string `json:"code"`
	}{Code: code}})
	body = append(body, '\n')
	writer.WriteHeader(status)
	_, _ = writer.Write(body)
}

func setResponseHeadersV2(writer http.ResponseWriter) {
	if writer == nil {
		return
	}
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Pragma", "no-cache")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
}

func validContentTypeV2(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(value)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	if len(parameters) == 0 {
		return true
	}
	return len(parameters) == 1 && strings.EqualFold(parameters["charset"], "utf-8")
}

func validIdempotencyCarrierV2(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range []byte(value) {
		if character < 0x21 || character > 0x7e || character == ',' {
			return false
		}
	}
	return true
}

func validSafeTextV2(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func containsCredentialMaterialV2(value string) bool {
	lower := strings.ToLower(value)
	return strings.Contains(lower, "authorization") || strings.Contains(lower, "bearer") ||
		strings.Contains(lower, "password") || strings.Contains(lower, "token=") ||
		strings.Contains(lower, "secret=")
}

func singleHeaderV2(header http.Header, name string) (string, bool) {
	value, count := headerValueV2(header, name)
	return value, count == 1
}

func optionalHeaderV2(header http.Header, name string) (string, bool) {
	value, count := headerValueV2(header, name)
	return value, count <= 1
}

func headerValueV2(header http.Header, name string) (string, int) {
	value, count := "", 0
	for headerName, values := range header {
		if !strings.EqualFold(headerName, name) {
			continue
		}
		for _, candidate := range values {
			if count == 0 {
				value = candidate
			}
			count++
		}
	}
	return value, count
}

func headerPresentV2(header http.Header, name string) bool {
	for headerName := range header {
		if strings.EqualFold(headerName, name) {
			return true
		}
	}
	return false
}

func usableHandlerV2(handler *HandlerV2) bool {
	return handler != nil && !nilValueV2(handler.executor) && !nilValueV2(handler.principals) &&
		!nilValueV2(handler.clientIPs) && handler.browser != nil &&
		handler.operationTimeout >= minimumOperationTimeoutV2 &&
		handler.operationTimeout <= maximumOperationTimeoutV2 && !nilValueV2(handler.requestIDEntropy)
}

func nilValueV2(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func wipeV2(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
