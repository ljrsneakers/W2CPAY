package tenant

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	AdminStepUpProofHeaderName = "X-W2CPay-Step-Up"
	AdminIdempotencyHeaderName = "Idempotency-Key"
	AdminRequestIDHeaderName   = "X-Request-ID"

	DefaultAdminWriteOperationTimeout = 5 * time.Second

	maxAdminWriteHTTPBodyBytes = 8 * 1024
	minAdminWriteTimeout       = 100 * time.Millisecond
	maxAdminWriteTimeout       = 15 * time.Second
)

var ErrInvalidAdminWriteHTTPConfig = errors.New(
	"invalid tenant administrator write HTTP configuration",
)

// AdminWriteOperations is the transport-facing Tenant mutation boundary.
// Implementations must not accept raw step-up or idempotency carriers.
type AdminWriteOperations interface {
	CreateMerchant(
		context.Context,
		*auth.Authorization,
		CreateMerchantCommand,
	) (CreateMerchantResult, error)
	CreateStore(
		context.Context,
		*auth.Authorization,
		CreateStoreCommand,
	) (CreateStoreResult, error)
	UpdateMerchant(
		context.Context,
		*auth.Authorization,
		UpdateMerchantCommand,
	) (MerchantMutationResult, error)
	ActivateMerchant(
		context.Context,
		*auth.Authorization,
		ActivateMerchantCommand,
	) (MerchantMutationResult, error)
	UpdateStore(
		context.Context,
		*auth.Authorization,
		UpdateStoreCommand,
	) (StoreMutationResult, error)
	ActivateStore(
		context.Context,
		*auth.Authorization,
		ActivateStoreCommand,
	) (StoreMutationResult, error)
}

// AdminWriteClientIPProvider resolves a trusted proxy-normalized address. An
// implementation must never derive authority from an untrusted forwarding
// header.
type AdminWriteClientIPProvider interface {
	ResolveAdminWriteClientIP(*http.Request) (netip.Addr, error)
}

type AdminWriteHTTPOptions struct {
	OperationTimeout time.Duration
	RequestIDEntropy io.Reader
}

func DefaultAdminWriteHTTPOptions() AdminWriteHTTPOptions {
	return AdminWriteHTTPOptions{
		OperationTimeout: DefaultAdminWriteOperationTimeout,
		RequestIDEntropy: rand.Reader,
	}
}

// AdminWriteHTTPHandler validates the browser and carrier boundary, hashes all
// secrets immediately, strictly decodes one small JSON object, and forwards
// only a secret-free command.
type AdminWriteHTTPHandler struct {
	service          AdminWriteOperations
	principals       auth.AdminRequestPrincipalProvider
	clientIPs        AdminWriteClientIPProvider
	browser          *auth.BrowserSecurity
	operationTimeout time.Duration
	requestIDEntropy io.Reader
	entropyMu        sync.Mutex
}

func NewAdminWriteHTTPHandler(
	service AdminWriteOperations,
	principals auth.AdminRequestPrincipalProvider,
	clientIPs AdminWriteClientIPProvider,
	browser *auth.BrowserSecurity,
	options AdminWriteHTTPOptions,
) (*AdminWriteHTTPHandler, error) {
	if isNilAdminWriteHTTPValue(service) ||
		isNilAdminWriteHTTPValue(principals) ||
		isNilAdminWriteHTTPValue(clientIPs) ||
		browser == nil ||
		!validAdminWriteHTTPOptions(options) {
		return nil, ErrInvalidAdminWriteHTTPConfig
	}
	return &AdminWriteHTTPHandler{
		service:          service,
		principals:       principals,
		clientIPs:        clientIPs,
		browser:          browser,
		operationTimeout: options.OperationTimeout,
		requestIDEntropy: options.RequestIDEntropy,
	}, nil
}

func (handler *AdminWriteHTTPHandler) CreateMerchant(
	writer http.ResponseWriter,
	request *http.Request,
) {
	prepared, ok := handler.prepareRequest(writer, request, http.MethodPost)
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)

	payload, ok := decodeCreateMerchantPayload(prepared.rawBody)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return
	}
	command := CreateMerchantCommand{
		UserID:             prepared.principal.UserID,
		SessionID:          prepared.principal.SessionID,
		StepUpProofHash:    prepared.proofHash,
		StepUpBindingHash:  prepared.bindingHash,
		RawBodyHash:        prepared.rawBodyHash,
		IdempotencyKeyHash: prepared.idempotencyHash,
		Name:               payload.name,
		Timezone:           payload.timezone,
		PricingCurrency:    payload.pricingCurrency,
		DefaultMarkupBPS:   payload.defaultMarkupBPS,
		Reason:             payload.reason,
		ClientIP:           prepared.clientIP,
		UserAgent:          prepared.userAgent,
		RequestID:          prepared.requestID,
	}

	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()
	result, err := handler.service.CreateMerchant(
		operationContext,
		prepared.principal.Authorization,
		command,
	)
	if err != nil {
		writeAdminWriteServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	writeAdminWriteHTTPSuccess(
		writer,
		result.Merchant,
		result.Replayed,
		prepared.requestID,
	)
}

func (handler *AdminWriteHTTPHandler) CreateStore(
	writer http.ResponseWriter,
	request *http.Request,
) {
	prepared, ok := handler.prepareRequest(writer, request, http.MethodPost)
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)

	merchantNo := request.PathValue("merchant_no")
	if !validateMerchantNo(merchantNo) {
		writeAdminReadInvalidRequest(writer)
		return
	}
	payload, ok := decodeCreateStorePayload(prepared.rawBody)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return
	}
	command := CreateStoreCommand{
		UserID:                prepared.principal.UserID,
		SessionID:             prepared.principal.SessionID,
		StepUpProofHash:       prepared.proofHash,
		StepUpBindingHash:     prepared.bindingHash,
		RawBodyHash:           prepared.rawBodyHash,
		IdempotencyKeyHash:    prepared.idempotencyHash,
		MerchantNo:            merchantNo,
		Name:                  payload.name,
		Domain:                payload.domain,
		PricingCurrency:       payload.pricingCurrency,
		MatchingMode:          payload.matchingMode,
		InvoiceTTLSeconds:     payload.invoiceTTLSeconds,
		LatePaymentWindowSecs: payload.latePaymentWindowSeconds,
		MarkupBPS:             payload.markupBPS,
		Reason:                payload.reason,
		ClientIP:              prepared.clientIP,
		UserAgent:             prepared.userAgent,
		RequestID:             prepared.requestID,
	}

	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()
	result, err := handler.service.CreateStore(
		operationContext,
		prepared.principal.Authorization,
		command,
	)
	if err != nil {
		writeAdminWriteServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	writeAdminWriteHTTPSuccess(
		writer,
		result.Store,
		result.Replayed,
		prepared.requestID,
	)
}

func (handler *AdminWriteHTTPHandler) UpdateMerchant(
	writer http.ResponseWriter,
	request *http.Request,
) {
	prepared, ok := handler.prepareRequest(writer, request, http.MethodPut)
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)
	merchantNo := request.PathValue("merchant_no")
	if !validateMerchantNo(merchantNo) {
		writeAdminReadInvalidRequest(writer)
		return
	}
	payload, ok := decodeUpdateMerchantPayload(prepared.rawBody)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return
	}
	command := UpdateMerchantCommand{
		UserID:             prepared.principal.UserID,
		SessionID:          prepared.principal.SessionID,
		StepUpProofHash:    prepared.proofHash,
		StepUpBindingHash:  prepared.bindingHash,
		RawBodyHash:        prepared.rawBodyHash,
		IdempotencyKeyHash: prepared.idempotencyHash,
		MerchantNo:         merchantNo,
		ExpectedVersion:    payload.expectedVersion,
		Name:               payload.name,
		Timezone:           payload.timezone,
		PricingCurrency:    payload.pricingCurrency,
		DefaultMarkupBPS:   payload.defaultMarkupBPS,
		Reason:             payload.reason,
		ClientIP:           prepared.clientIP,
		UserAgent:          prepared.userAgent,
		RequestID:          prepared.requestID,
	}
	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()
	result, err := handler.service.UpdateMerchant(
		operationContext,
		prepared.principal.Authorization,
		command,
	)
	if err != nil {
		writeAdminWriteServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	writeAdminWriteHTTPMutationSuccess(
		writer,
		result.Merchant,
		result.Replayed,
		prepared.requestID,
	)
}

func (handler *AdminWriteHTTPHandler) ActivateMerchant(
	writer http.ResponseWriter,
	request *http.Request,
) {
	prepared, ok := handler.prepareRequest(writer, request, http.MethodPost)
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)
	merchantNo := request.PathValue("merchant_no")
	if !validateMerchantNo(merchantNo) {
		writeAdminReadInvalidRequest(writer)
		return
	}
	payload, ok := decodeAdminActivationPayload(prepared.rawBody)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return
	}
	command := ActivateMerchantCommand{
		UserID:             prepared.principal.UserID,
		SessionID:          prepared.principal.SessionID,
		StepUpProofHash:    prepared.proofHash,
		StepUpBindingHash:  prepared.bindingHash,
		RawBodyHash:        prepared.rawBodyHash,
		IdempotencyKeyHash: prepared.idempotencyHash,
		MerchantNo:         merchantNo,
		ExpectedVersion:    payload.expectedVersion,
		Reason:             payload.reason,
		ClientIP:           prepared.clientIP,
		UserAgent:          prepared.userAgent,
		RequestID:          prepared.requestID,
	}
	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()
	result, err := handler.service.ActivateMerchant(
		operationContext,
		prepared.principal.Authorization,
		command,
	)
	if err != nil {
		writeAdminWriteServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	writeAdminWriteHTTPMutationSuccess(
		writer,
		result.Merchant,
		result.Replayed,
		prepared.requestID,
	)
}

func (handler *AdminWriteHTTPHandler) UpdateStore(
	writer http.ResponseWriter,
	request *http.Request,
) {
	prepared, ok := handler.prepareRequest(writer, request, http.MethodPut)
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)
	merchantNo := request.PathValue("merchant_no")
	storeNo := request.PathValue("store_no")
	if !validateMerchantNo(merchantNo) || !validateStoreNo(storeNo) {
		writeAdminReadInvalidRequest(writer)
		return
	}
	payload, ok := decodeUpdateStorePayload(prepared.rawBody)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return
	}
	command := UpdateStoreCommand{
		UserID:                prepared.principal.UserID,
		SessionID:             prepared.principal.SessionID,
		StepUpProofHash:       prepared.proofHash,
		StepUpBindingHash:     prepared.bindingHash,
		RawBodyHash:           prepared.rawBodyHash,
		IdempotencyKeyHash:    prepared.idempotencyHash,
		MerchantNo:            merchantNo,
		StoreNo:               storeNo,
		ExpectedVersion:       payload.expectedVersion,
		Name:                  payload.name,
		Domain:                payload.domain,
		PricingCurrency:       payload.pricingCurrency,
		MatchingMode:          payload.matchingMode,
		InvoiceTTLSeconds:     payload.invoiceTTLSeconds,
		LatePaymentWindowSecs: payload.latePaymentWindowSeconds,
		MarkupBPS:             payload.markupBPS,
		Reason:                payload.reason,
		ClientIP:              prepared.clientIP,
		UserAgent:             prepared.userAgent,
		RequestID:             prepared.requestID,
	}
	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()
	result, err := handler.service.UpdateStore(
		operationContext,
		prepared.principal.Authorization,
		command,
	)
	if err != nil {
		writeAdminWriteServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	writeAdminWriteHTTPMutationSuccess(
		writer,
		result.Store,
		result.Replayed,
		prepared.requestID,
	)
}

func (handler *AdminWriteHTTPHandler) ActivateStore(
	writer http.ResponseWriter,
	request *http.Request,
) {
	prepared, ok := handler.prepareRequest(writer, request, http.MethodPost)
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)
	merchantNo := request.PathValue("merchant_no")
	storeNo := request.PathValue("store_no")
	if !validateMerchantNo(merchantNo) || !validateStoreNo(storeNo) {
		writeAdminReadInvalidRequest(writer)
		return
	}
	payload, ok := decodeAdminActivationPayload(prepared.rawBody)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return
	}
	command := ActivateStoreCommand{
		UserID:             prepared.principal.UserID,
		SessionID:          prepared.principal.SessionID,
		StepUpProofHash:    prepared.proofHash,
		StepUpBindingHash:  prepared.bindingHash,
		RawBodyHash:        prepared.rawBodyHash,
		IdempotencyKeyHash: prepared.idempotencyHash,
		MerchantNo:         merchantNo,
		StoreNo:            storeNo,
		ExpectedVersion:    payload.expectedVersion,
		Reason:             payload.reason,
		ClientIP:           prepared.clientIP,
		UserAgent:          prepared.userAgent,
		RequestID:          prepared.requestID,
	}
	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()
	result, err := handler.service.ActivateStore(
		operationContext,
		prepared.principal.Authorization,
		command,
	)
	if err != nil {
		writeAdminWriteServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	writeAdminWriteHTTPMutationSuccess(
		writer,
		result.Store,
		result.Replayed,
		prepared.requestID,
	)
}

type preparedAdminWriteRequest struct {
	principal       auth.AdminRequestPrincipal
	proofHash       [sha256.Size]byte
	bindingHash     [sha256.Size]byte
	rawBodyHash     [sha256.Size]byte
	idempotencyHash [sha256.Size]byte
	rawBody         []byte
	clientIP        netip.Addr
	userAgent       string
	requestID       string
}

func (handler *AdminWriteHTTPHandler) prepareRequest(
	writer http.ResponseWriter,
	request *http.Request,
	expectedMethod string,
) (preparedAdminWriteRequest, bool) {
	if writer == nil {
		return preparedAdminWriteRequest{}, false
	}
	setAdminReadHTTPHeaders(writer)
	if !usableAdminWriteHTTPHandler(handler, request) {
		writeAdminWriteUnavailable(writer)
		return preparedAdminWriteRequest{}, false
	}
	if request.URL == nil ||
		request.URL.RawQuery != "" ||
		request.URL.ForceQuery ||
		adminWriteHeaderPresent(request.Header, "Content-Encoding") ||
		adminWriteHeaderPresent(request.Header, "Transfer-Encoding") ||
		adminWriteHeaderPresent(request.Header, "Trailer") ||
		adminWriteHeaderPresent(request.Header, "Expect") ||
		len(request.TransferEncoding) != 0 ||
		len(request.Trailer) != 0 {
		writeAdminReadInvalidRequest(writer)
		return preparedAdminWriteRequest{}, false
	}

	var (
		bindingCarrier string
		err            error
	)
	switch expectedMethod {
	case http.MethodPost:
		bindingCarrier, err = handler.browser.ValidateStepUpStateChange(request)
	case http.MethodPut:
		bindingCarrier, err =
			handler.browser.ValidateStepUpUpdateStateChange(request)
	default:
		err = auth.ErrBrowserStateChangeRejected
	}
	if err != nil {
		writeAdminWriteStepUpRejected(writer)
		return preparedAdminWriteRequest{}, false
	}
	proofCarrier, scalar := singleAdminWriteHeader(
		request.Header,
		AdminStepUpProofHeaderName,
	)
	if !scalar {
		writeAdminWriteStepUpRejected(writer)
		return preparedAdminWriteRequest{}, false
	}
	proofHash, proofErr := auth.HashAdminStepUpProofToken(proofCarrier)
	bindingHash, bindingErr :=
		auth.HashAdminStepUpBrowserBindingToken(bindingCarrier)
	if proofErr != nil || bindingErr != nil {
		writeAdminWriteStepUpRejected(writer)
		return preparedAdminWriteRequest{}, false
	}

	idempotencyCarrier, scalar := singleAdminWriteHeader(
		request.Header,
		AdminIdempotencyHeaderName,
	)
	if !scalar || !validAdminIdempotencyCarrier(idempotencyCarrier) {
		writeAdminReadInvalidRequest(writer)
		return preparedAdminWriteRequest{}, false
	}
	idempotencyBytes := []byte(idempotencyCarrier)
	idempotencyHash := sha256.Sum256(idempotencyBytes)
	wipeAdminWriteBytes(idempotencyBytes)

	rawBody, ok := readStrictAdminWriteJSON(writer, request)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return preparedAdminWriteRequest{}, false
	}

	userAgent, ok := optionalAdminWriteHeader(request.Header, "User-Agent")
	if !ok ||
		!validOptionalAdminWriteText(userAgent, 512) ||
		containsAdminWriteCredentialMaterial(userAgent) {
		wipeAdminWriteBytes(rawBody)
		writeAdminReadInvalidRequest(writer)
		return preparedAdminWriteRequest{}, false
	}
	requestID, requestIDErr := handler.resolveRequestID(request.Header)
	if requestIDErr != nil {
		wipeAdminWriteBytes(rawBody)
		if errors.Is(requestIDErr, ErrInvalidRequest) {
			writeAdminReadInvalidRequest(writer)
		} else {
			writeAdminWriteUnavailable(writer)
		}
		return preparedAdminWriteRequest{}, false
	}

	principal, err :=
		handler.principals.ResolveAdminRequestPrincipal(request)
	if err != nil || principal.Authorization == nil {
		wipeAdminWriteBytes(rawBody)
		writeAdminWriteUnavailable(writer)
		return preparedAdminWriteRequest{}, false
	}
	clientIP, err := handler.clientIPs.ResolveAdminWriteClientIP(request)
	if err != nil || !clientIP.IsValid() || clientIP.IsUnspecified() {
		wipeAdminWriteBytes(rawBody)
		writeAdminWriteUnavailable(writer)
		return preparedAdminWriteRequest{}, false
	}

	return preparedAdminWriteRequest{
		principal:       principal,
		proofHash:       proofHash,
		bindingHash:     bindingHash,
		rawBodyHash:     sha256.Sum256(rawBody),
		idempotencyHash: idempotencyHash,
		rawBody:         rawBody,
		clientIP:        clientIP.Unmap(),
		userAgent:       userAgent,
		requestID:       requestID,
	}, true
}

func (handler *AdminWriteHTTPHandler) resolveRequestID(
	header http.Header,
) (string, error) {
	value, count := adminWriteHeaderValue(header, AdminRequestIDHeaderName)
	switch count {
	case 0:
		if adminWriteHeaderPresent(header, AdminRequestIDHeaderName) {
			return "", ErrInvalidRequest
		}
		var entropy [16]byte
		handler.entropyMu.Lock()
		_, err := io.ReadFull(handler.requestIDEntropy, entropy[:])
		handler.entropyMu.Unlock()
		if err != nil {
			wipeAdminWriteBytes(entropy[:])
			return "", ErrUnavailable
		}
		result := hex.EncodeToString(entropy[:])
		wipeAdminWriteBytes(entropy[:])
		return result, nil
	case 1:
		if !validAdminWriteRequestID(value) {
			return "", ErrInvalidRequest
		}
		return value, nil
	default:
		return "", ErrInvalidRequest
	}
}

type createMerchantPayload struct {
	name             string
	timezone         string
	pricingCurrency  string
	defaultMarkupBPS int
	reason           string
}

func decodeCreateMerchantPayload(raw []byte) (createMerchantPayload, bool) {
	decoder, seen, ok := beginAdminWriteJSONObject(raw)
	if !ok {
		return createMerchantPayload{}, false
	}
	var payload createMerchantPayload
	for decoder.More() {
		name, unique := nextAdminWriteField(decoder, seen)
		if !unique {
			return createMerchantPayload{}, false
		}
		switch name {
		case "name":
			if decoder.Decode(&payload.name) != nil {
				return createMerchantPayload{}, false
			}
		case "timezone":
			if decoder.Decode(&payload.timezone) != nil {
				return createMerchantPayload{}, false
			}
		case "default_pricing_currency":
			if decoder.Decode(&payload.pricingCurrency) != nil {
				return createMerchantPayload{}, false
			}
		case "default_markup_bps":
			value, valid := decodeAdminWriteInteger(decoder)
			if !valid {
				return createMerchantPayload{}, false
			}
			payload.defaultMarkupBPS = value
		case "reason":
			if decoder.Decode(&payload.reason) != nil {
				return createMerchantPayload{}, false
			}
		default:
			return createMerchantPayload{}, false
		}
	}
	return payload, finishAdminWriteJSONObject(decoder) &&
		len(seen) == 5 &&
		validAdminWriteText(payload.name, 1, 160) &&
		payload.name == strings.TrimSpace(payload.name) &&
		validAdminWriteTimezone(payload.timezone) &&
		validAdminWriteCurrencyCode(payload.pricingCurrency) &&
		payload.defaultMarkupBPS >= 0 &&
		payload.defaultMarkupBPS <= 10000 &&
		validAdminWriteReason(payload.reason)
}

type createStorePayload struct {
	name                     string
	domain                   string
	pricingCurrency          string
	matchingMode             string
	invoiceTTLSeconds        int
	latePaymentWindowSeconds int
	markupBPS                int
	reason                   string
}

func decodeCreateStorePayload(raw []byte) (createStorePayload, bool) {
	decoder, seen, ok := beginAdminWriteJSONObject(raw)
	if !ok {
		return createStorePayload{}, false
	}
	var payload createStorePayload
	for decoder.More() {
		name, unique := nextAdminWriteField(decoder, seen)
		if !unique {
			return createStorePayload{}, false
		}
		switch name {
		case "name":
			if decoder.Decode(&payload.name) != nil {
				return createStorePayload{}, false
			}
		case "domain":
			if decoder.Decode(&payload.domain) != nil {
				return createStorePayload{}, false
			}
		case "default_pricing_currency":
			if decoder.Decode(&payload.pricingCurrency) != nil {
				return createStorePayload{}, false
			}
		case "matching_mode":
			if decoder.Decode(&payload.matchingMode) != nil {
				return createStorePayload{}, false
			}
		case "invoice_ttl_seconds":
			value, valid := decodeAdminWriteInteger(decoder)
			if !valid {
				return createStorePayload{}, false
			}
			payload.invoiceTTLSeconds = value
		case "late_payment_window_seconds":
			value, valid := decodeAdminWriteInteger(decoder)
			if !valid {
				return createStorePayload{}, false
			}
			payload.latePaymentWindowSeconds = value
		case "markup_bps":
			value, valid := decodeAdminWriteInteger(decoder)
			if !valid {
				return createStorePayload{}, false
			}
			payload.markupBPS = value
		case "reason":
			if decoder.Decode(&payload.reason) != nil {
				return createStorePayload{}, false
			}
		default:
			return createStorePayload{}, false
		}
	}
	return payload, finishAdminWriteJSONObject(decoder) &&
		len(seen) == 8 &&
		validAdminWriteText(payload.name, 1, 160) &&
		payload.name == strings.TrimSpace(payload.name) &&
		validAdminWriteDomain(payload.domain) &&
		validAdminWriteCurrencyCode(payload.pricingCurrency) &&
		(payload.matchingMode == "SHARED_EXACT" ||
			payload.matchingMode == "EXCLUSIVE_ADDRESS") &&
		payload.invoiceTTLSeconds >= 60 &&
		payload.invoiceTTLSeconds <= 86400 &&
		payload.latePaymentWindowSeconds >= 0 &&
		payload.latePaymentWindowSeconds <= 2592000 &&
		payload.markupBPS >= 0 &&
		payload.markupBPS <= 10000 &&
		validAdminWriteReason(payload.reason)
}

type updateMerchantPayload struct {
	expectedVersion  int64
	name             string
	timezone         string
	pricingCurrency  string
	defaultMarkupBPS int
	reason           string
}

func decodeUpdateMerchantPayload(raw []byte) (updateMerchantPayload, bool) {
	decoder, seen, ok := beginAdminWriteJSONObject(raw)
	if !ok {
		return updateMerchantPayload{}, false
	}
	var payload updateMerchantPayload
	for decoder.More() {
		name, unique := nextAdminWriteField(decoder, seen)
		if !unique {
			return updateMerchantPayload{}, false
		}
		switch name {
		case "expected_version":
			value, valid := decodeAdminWriteInt64(decoder)
			if !valid {
				return updateMerchantPayload{}, false
			}
			payload.expectedVersion = value
		case "name":
			if decoder.Decode(&payload.name) != nil {
				return updateMerchantPayload{}, false
			}
		case "timezone":
			if decoder.Decode(&payload.timezone) != nil {
				return updateMerchantPayload{}, false
			}
		case "default_pricing_currency":
			if decoder.Decode(&payload.pricingCurrency) != nil {
				return updateMerchantPayload{}, false
			}
		case "default_markup_bps":
			value, valid := decodeAdminWriteInteger(decoder)
			if !valid {
				return updateMerchantPayload{}, false
			}
			payload.defaultMarkupBPS = value
		case "reason":
			if decoder.Decode(&payload.reason) != nil {
				return updateMerchantPayload{}, false
			}
		default:
			return updateMerchantPayload{}, false
		}
	}
	return payload, finishAdminWriteJSONObject(decoder) &&
		len(seen) == 6 &&
		validAdminWriteExpectedVersion(payload.expectedVersion) &&
		validAdminWriteText(payload.name, 1, 160) &&
		payload.name == strings.TrimSpace(payload.name) &&
		validAdminWriteTimezone(payload.timezone) &&
		validAdminWriteCurrencyCode(payload.pricingCurrency) &&
		payload.defaultMarkupBPS >= 0 &&
		payload.defaultMarkupBPS <= 10000 &&
		validAdminWriteReason(payload.reason)
}

type updateStorePayload struct {
	expectedVersion          int64
	name                     string
	domain                   string
	pricingCurrency          string
	matchingMode             string
	invoiceTTLSeconds        int
	latePaymentWindowSeconds int
	markupBPS                int
	reason                   string
}

func decodeUpdateStorePayload(raw []byte) (updateStorePayload, bool) {
	decoder, seen, ok := beginAdminWriteJSONObject(raw)
	if !ok {
		return updateStorePayload{}, false
	}
	var payload updateStorePayload
	for decoder.More() {
		name, unique := nextAdminWriteField(decoder, seen)
		if !unique {
			return updateStorePayload{}, false
		}
		switch name {
		case "expected_version":
			value, valid := decodeAdminWriteInt64(decoder)
			if !valid {
				return updateStorePayload{}, false
			}
			payload.expectedVersion = value
		case "name":
			if decoder.Decode(&payload.name) != nil {
				return updateStorePayload{}, false
			}
		case "domain":
			if decoder.Decode(&payload.domain) != nil {
				return updateStorePayload{}, false
			}
		case "default_pricing_currency":
			if decoder.Decode(&payload.pricingCurrency) != nil {
				return updateStorePayload{}, false
			}
		case "matching_mode":
			if decoder.Decode(&payload.matchingMode) != nil {
				return updateStorePayload{}, false
			}
		case "invoice_ttl_seconds":
			value, valid := decodeAdminWriteInteger(decoder)
			if !valid {
				return updateStorePayload{}, false
			}
			payload.invoiceTTLSeconds = value
		case "late_payment_window_seconds":
			value, valid := decodeAdminWriteInteger(decoder)
			if !valid {
				return updateStorePayload{}, false
			}
			payload.latePaymentWindowSeconds = value
		case "markup_bps":
			value, valid := decodeAdminWriteInteger(decoder)
			if !valid {
				return updateStorePayload{}, false
			}
			payload.markupBPS = value
		case "reason":
			if decoder.Decode(&payload.reason) != nil {
				return updateStorePayload{}, false
			}
		default:
			return updateStorePayload{}, false
		}
	}
	return payload, finishAdminWriteJSONObject(decoder) &&
		len(seen) == 9 &&
		validAdminWriteExpectedVersion(payload.expectedVersion) &&
		validAdminWriteText(payload.name, 1, 160) &&
		payload.name == strings.TrimSpace(payload.name) &&
		validAdminWriteDomain(payload.domain) &&
		validAdminWriteCurrencyCode(payload.pricingCurrency) &&
		(payload.matchingMode == "SHARED_EXACT" ||
			payload.matchingMode == "EXCLUSIVE_ADDRESS") &&
		payload.invoiceTTLSeconds >= 60 &&
		payload.invoiceTTLSeconds <= 86400 &&
		payload.latePaymentWindowSeconds >= 0 &&
		payload.latePaymentWindowSeconds <= 2592000 &&
		payload.markupBPS >= 0 &&
		payload.markupBPS <= 10000 &&
		validAdminWriteReason(payload.reason)
}

type adminActivationPayload struct {
	expectedVersion int64
	reason          string
}

func decodeAdminActivationPayload(raw []byte) (adminActivationPayload, bool) {
	decoder, seen, ok := beginAdminWriteJSONObject(raw)
	if !ok {
		return adminActivationPayload{}, false
	}
	var payload adminActivationPayload
	for decoder.More() {
		name, unique := nextAdminWriteField(decoder, seen)
		if !unique {
			return adminActivationPayload{}, false
		}
		switch name {
		case "expected_version":
			value, valid := decodeAdminWriteInt64(decoder)
			if !valid {
				return adminActivationPayload{}, false
			}
			payload.expectedVersion = value
		case "reason":
			if decoder.Decode(&payload.reason) != nil {
				return adminActivationPayload{}, false
			}
		default:
			return adminActivationPayload{}, false
		}
	}
	return payload, finishAdminWriteJSONObject(decoder) &&
		len(seen) == 2 &&
		validAdminWriteExpectedVersion(payload.expectedVersion) &&
		validAdminWriteReason(payload.reason)
}

func beginAdminWriteJSONObject(
	raw []byte,
) (*json.Decoder, map[string]struct{}, bool) {
	if len(raw) == 0 {
		return nil, nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, nil, false
	}
	return decoder, make(map[string]struct{}), true
}

func nextAdminWriteField(
	decoder *json.Decoder,
	seen map[string]struct{},
) (string, bool) {
	token, err := decoder.Token()
	if err != nil {
		return "", false
	}
	name, ok := token.(string)
	if !ok {
		return "", false
	}
	if _, duplicate := seen[name]; duplicate {
		return "", false
	}
	seen[name] = struct{}{}
	return name, true
}

func decodeAdminWriteInteger(decoder *json.Decoder) (int, bool) {
	var number json.Number
	if decoder.Decode(&number) != nil {
		return 0, false
	}
	value, err := strconv.ParseInt(string(number), 10, 32)
	return int(value), err == nil
}

func decodeAdminWriteInt64(decoder *json.Decoder) (int64, bool) {
	var number json.Number
	if decoder.Decode(&number) != nil {
		return 0, false
	}
	value, err := strconv.ParseInt(string(number), 10, 64)
	return value, err == nil
}

func finishAdminWriteJSONObject(decoder *json.Decoder) bool {
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func readStrictAdminWriteJSON(
	writer http.ResponseWriter,
	request *http.Request,
) ([]byte, bool) {
	if writer == nil ||
		request == nil ||
		request.Body == nil ||
		request.Body == http.NoBody ||
		request.ContentLength > maxAdminWriteHTTPBodyBytes {
		return nil, false
	}
	contentType, scalar := singleAdminWriteHeader(request.Header, "Content-Type")
	if !scalar || !validAdminWriteContentType(contentType) {
		return nil, false
	}
	limited := http.MaxBytesReader(
		writer,
		request.Body,
		maxAdminWriteHTTPBodyBytes,
	)
	defer limited.Close()
	raw, err := io.ReadAll(limited)
	if err != nil ||
		len(raw) == 0 ||
		len(raw) > maxAdminWriteHTTPBodyBytes ||
		!utf8.Valid(raw) {
		wipeAdminWriteBytes(raw)
		return nil, false
	}
	return raw, true
}

func validAdminWriteContentType(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(value)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	if len(parameters) == 0 {
		return true
	}
	if len(parameters) != 1 {
		return false
	}
	charset, exists := parameters["charset"]
	return exists && strings.EqualFold(charset, "utf-8")
}

func validAdminIdempotencyCarrier(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range []byte(value) {
		if character < 0x21 ||
			character > 0x7e ||
			character == ',' {
			return false
		}
	}
	return true
}

func optionalAdminWriteHeader(
	header http.Header,
	name string,
) (string, bool) {
	value, count := adminWriteHeaderValue(header, name)
	return value, count == 0 || count == 1
}

func singleAdminWriteHeader(
	header http.Header,
	name string,
) (string, bool) {
	value, count := adminWriteHeaderValue(header, name)
	return value, count == 1
}

func adminWriteHeaderCount(header http.Header, name string) int {
	_, count := adminWriteHeaderValue(header, name)
	return count
}

func adminWriteHeaderPresent(header http.Header, name string) bool {
	for headerName := range header {
		if strings.EqualFold(headerName, name) {
			return true
		}
	}
	return false
}

func adminWriteHeaderValue(header http.Header, name string) (string, int) {
	value := ""
	count := 0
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

func writeAdminWriteServiceError(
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
	case errors.Is(err, ErrAdminWriteStepUpRejected):
		writeAdminWriteStepUpRejected(writer)
	case errors.Is(err, ErrNotFound):
		writeAdminReadHTTPError(
			writer,
			http.StatusNotFound,
			"RESOURCE_NOT_FOUND",
			"resource not found",
		)
	case errors.Is(err, ErrAdminWriteIdempotencyConflict):
		writeAdminReadHTTPError(
			writer,
			http.StatusConflict,
			"IDEMPOTENCY_CONFLICT",
			"idempotency key conflicts with an earlier request",
		)
	case errors.Is(err, ErrAdminWriteVersionConflict):
		writeAdminReadHTTPError(
			writer,
			http.StatusConflict,
			"VERSION_CONFLICT",
			"resource version conflicts with current state",
		)
	case errors.Is(err, ErrAdminWriteInvalidStateTransition):
		writeAdminReadHTTPError(
			writer,
			http.StatusConflict,
			"INVALID_STATE_TRANSITION",
			"requested resource state transition is not permitted",
		)
	case errors.Is(err, ErrAdminWriteActivationNotReady):
		writeAdminReadHTTPError(
			writer,
			http.StatusConflict,
			"ACTIVATION_NOT_READY",
			"resource activation prerequisites are not satisfied",
		)
	case errors.Is(err, ErrAdminWritePricingCurrencyUnavailable):
		writeAdminReadHTTPError(
			writer,
			http.StatusConflict,
			"PRICING_CURRENCY_UNAVAILABLE",
			"pricing currency is not currently available",
		)
	case errors.Is(err, ErrAdminWriteConflict):
		writeAdminReadHTTPError(
			writer,
			http.StatusConflict,
			"WRITE_CONFLICT",
			"request conflicts with current resource state",
		)
	default:
		writeAdminWriteUnavailable(writer)
	}
}

func writeAdminWriteHTTPMutationSuccess(
	writer http.ResponseWriter,
	data any,
	replayed bool,
	requestID string,
) {
	writeAdminWriteHTTPResponse(
		writer,
		data,
		replayed,
		requestID,
		http.StatusOK,
	)
}

func writeAdminWriteStepUpRejected(writer http.ResponseWriter) {
	writeAdminReadHTTPError(
		writer,
		http.StatusForbidden,
		"STEP_UP_REJECTED",
		"administrator step-up authorization rejected",
	)
}

func writeAdminWriteUnavailable(writer http.ResponseWriter) {
	writeAdminReadHTTPError(
		writer,
		http.StatusServiceUnavailable,
		"TEMPORARILY_UNAVAILABLE",
		"service temporarily unavailable",
	)
}

func writeAdminWriteHTTPSuccess(
	writer http.ResponseWriter,
	data any,
	replayed bool,
	requestID string,
) {
	status := http.StatusCreated
	if replayed {
		status = http.StatusOK
	}
	writeAdminWriteHTTPResponse(
		writer,
		data,
		replayed,
		requestID,
		status,
	)
}

func writeAdminWriteHTTPResponse(
	writer http.ResponseWriter,
	data any,
	replayed bool,
	requestID string,
	status int,
) {
	if writer == nil {
		return
	}
	setAdminReadHTTPHeaders(writer)
	if requestID != "" {
		writer.Header().Set(AdminRequestIDHeaderName, requestID)
	}
	if replayed {
		writer.Header().Set("X-W2CPay-Idempotent-Replayed", "true")
	}
	body, err := json.Marshal(adminReadSuccessEnvelope{
		Success: true,
		Data:    data,
	})
	if err != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	body = append(body, '\n')
	writer.WriteHeader(status)
	_, _ = writer.Write(body)
}

func validAdminWriteHTTPOptions(options AdminWriteHTTPOptions) bool {
	return options.OperationTimeout >= minAdminWriteTimeout &&
		options.OperationTimeout <= maxAdminWriteTimeout &&
		options.OperationTimeout%time.Millisecond == 0 &&
		!isNilAdminWriteHTTPValue(options.RequestIDEntropy)
}

func usableAdminWriteHTTPHandler(
	handler *AdminWriteHTTPHandler,
	request *http.Request,
) bool {
	return handler != nil &&
		!isNilAdminWriteHTTPValue(handler.service) &&
		!isNilAdminWriteHTTPValue(handler.principals) &&
		!isNilAdminWriteHTTPValue(handler.clientIPs) &&
		handler.browser != nil &&
		handler.operationTimeout >= minAdminWriteTimeout &&
		handler.operationTimeout <= maxAdminWriteTimeout &&
		handler.operationTimeout%time.Millisecond == 0 &&
		!isNilAdminWriteHTTPValue(handler.requestIDEntropy) &&
		request != nil &&
		request.Context() != nil &&
		request.Context().Err() == nil
}

func isNilAdminWriteHTTPValue(value any) bool {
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

func wipeAdminWriteBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
