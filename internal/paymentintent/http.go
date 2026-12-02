package paymentintent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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

	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
)

const (
	RequestIDHeaderName        = "X-Request-ID"
	IdempotentReplayHeaderName = "X-W2CPay-Idempotent-Replayed"
)

type Creator interface {
	Create(context.Context, CreateInput) (CreatedPaymentIntent, error)
}

type AuthenticatedRequestResolver interface {
	ResolveAuthenticatedRequest(
		context.Context,
	) (merchantauth.AuthenticatedRequest, bool)
}

type MerchantAuthContextResolver struct{}

func (MerchantAuthContextResolver) ResolveAuthenticatedRequest(
	ctx context.Context,
) (merchantauth.AuthenticatedRequest, bool) {
	return merchantauth.AuthenticatedRequestFromContext(ctx)
}

type HTTPOptions struct {
	MaxBodyBytes     int64
	RequestTimeout   time.Duration
	RequestIDEntropy io.Reader
}

func DefaultHTTPOptions() HTTPOptions {
	return HTTPOptions{
		MaxBodyBytes:     DefaultMaxBodyBytes,
		RequestTimeout:   DefaultRequestTimeout,
		RequestIDEntropy: rand.Reader,
	}
}

type HTTPHandler struct {
	service          Creator
	authenticated    AuthenticatedRequestResolver
	maxBodyBytes     int64
	requestTimeout   time.Duration
	requestIDEntropy io.Reader
	requestIDMu      sync.Mutex
}

func NewHTTPHandler(
	service Creator,
	authenticated AuthenticatedRequestResolver,
	options HTTPOptions,
) (*HTTPHandler, error) {
	defaults := DefaultHTTPOptions()
	if options.MaxBodyBytes == 0 {
		options.MaxBodyBytes = defaults.MaxBodyBytes
	}
	if options.RequestTimeout == 0 {
		options.RequestTimeout = defaults.RequestTimeout
	}
	if options.RequestIDEntropy == nil {
		options.RequestIDEntropy = defaults.RequestIDEntropy
	}
	if isNilValue(service) ||
		isNilValue(authenticated) ||
		isNilValue(options.RequestIDEntropy) ||
		options.MaxBodyBytes < 1 ||
		options.MaxBodyBytes > 1<<20 ||
		options.RequestTimeout < 100*time.Millisecond ||
		options.RequestTimeout > 30*time.Second {
		return nil, ErrInvalidConfiguration
	}
	return &HTTPHandler{
		service:          service,
		authenticated:    authenticated,
		maxBodyBytes:     options.MaxBodyBytes,
		requestTimeout:   options.RequestTimeout,
		requestIDEntropy: options.RequestIDEntropy,
	}, nil
}

func (handler *HTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	setPaymentIntentHeaders(writer)
	if handler == nil ||
		isNilValue(handler.service) ||
		isNilValue(handler.authenticated) ||
		isNilValue(handler.requestIDEntropy) ||
		writer == nil ||
		request == nil {
		writePaymentIntentError(
			writer,
			http.StatusServiceUnavailable,
			"SERVICE_UNAVAILABLE",
			"payment service temporarily unavailable",
			"",
		)
		return
	}
	requestID, err := handler.newRequestID()
	if err != nil {
		writePaymentIntentError(
			writer,
			http.StatusServiceUnavailable,
			"SERVICE_UNAVAILABLE",
			"payment service temporarily unavailable",
			"",
		)
		return
	}
	writer.Header().Set(RequestIDHeaderName, requestID)

	if request.Method != http.MethodPost ||
		request.URL == nil ||
		request.URL.Path != CreatePath ||
		request.URL.RawQuery != "" ||
		request.URL.ForceQuery ||
		len(request.Trailer) != 0 ||
		!validJSONContentTypeHeader(request.Header) {
		writePaymentIntentError(
			writer,
			http.StatusBadRequest,
			"INVALID_REQUEST",
			"invalid payment intent request",
			requestID,
		)
		return
	}

	authenticated, ok := handler.authenticated.
		ResolveAuthenticatedRequest(request.Context())
	if !ok || !validAuthenticatedRequest(authenticated) {
		writePaymentIntentError(
			writer,
			http.StatusServiceUnavailable,
			"SERVICE_UNAVAILABLE",
			"payment service temporarily unavailable",
			requestID,
		)
		return
	}

	raw, ok := handler.readBody(writer, request)
	if !ok {
		writePaymentIntentError(
			writer,
			http.StatusBadRequest,
			"INVALID_REQUEST",
			"invalid payment intent request",
			requestID,
		)
		return
	}
	defer wipeBytes(raw)
	bodyHash := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(
		bodyHash[:],
		authenticated.BodySHA256[:],
	) != 1 {
		writePaymentIntentError(
			writer,
			http.StatusServiceUnavailable,
			"SERVICE_UNAVAILABLE",
			"payment service temporarily unavailable",
			requestID,
		)
		return
	}
	payload, ok := decodeCreatePayload(raw)
	if !ok {
		writePaymentIntentError(
			writer,
			http.StatusBadRequest,
			"INVALID_REQUEST",
			"invalid payment intent request",
			requestID,
		)
		return
	}
	defer wipeBytes(payload.metadata)

	ctx, cancel := context.WithTimeout(
		request.Context(),
		handler.requestTimeout,
	)
	defer cancel()
	result, err := handler.service.Create(
		ctx,
		CreateInput{
			APIKeyID:           authenticated.Principal.APIKeyID,
			MerchantID:         authenticated.Principal.MerchantID,
			StoreID:            authenticated.Principal.StoreID,
			APIKeyVersion:      authenticated.Principal.APIKeyVersion,
			MerchantVersion:    authenticated.Principal.MerchantVersion,
			StoreVersion:       authenticated.Principal.StoreVersion,
			IdempotencyKeyHash: authenticated.IdempotencyKeyHash,
			ExternalOrderID:    payload.orderID,
			PricingCurrency:    payload.pricingCurrency,
			PricingAmount:      payload.pricingAmount,
			PaymentNetwork:     payload.paymentNetwork,
			PaymentAsset:       payload.paymentAsset,
			Description:        payload.description,
			WebhookEndpointID:  payload.webhookEndpointID,
			ReturnURL:          payload.returnURL,
			ExpiresInSeconds:   payload.expiresIn,
			Metadata:           payload.metadata,
			ClientIP:           authenticated.ClientIP,
		},
	)
	if err != nil {
		writeServiceError(writer, err, requestID)
		return
	}

	status := http.StatusCreated
	if result.Disposition == DispositionReplayed {
		status = http.StatusOK
		writer.Header().Set(IdempotentReplayHeaderName, "true")
	} else if result.Disposition != DispositionCreated {
		writePaymentIntentError(
			writer,
			http.StatusServiceUnavailable,
			"SERVICE_UNAVAILABLE",
			"payment service temporarily unavailable",
			requestID,
		)
		return
	}
	writePaymentIntentJSON(
		writer,
		status,
		struct {
			Success   bool               `json:"success"`
			Data      CreateResponseData `json:"data"`
			RequestID string             `json:"request_id"`
		}{
			Success:   true,
			Data:      result.Data,
			RequestID: requestID,
		},
	)
}

type createPayload struct {
	orderID           string
	pricingCurrency   string
	pricingAmount     string
	paymentNetwork    string
	paymentAsset      string
	description       string
	webhookEndpointID string
	returnURL         string
	expiresIn         int
	metadata          []byte
}

func decodeCreatePayload(raw []byte) (createPayload, bool) {
	value, ok := decodeUniqueJSON(raw, 10)
	if !ok {
		return createPayload{}, false
	}
	object, ok := value.(map[string]any)
	if !ok ||
		!onlyAllowedFields(
			object,
			"order_id",
			"pricing",
			"payment_method",
			"description",
			"webhook_endpoint_id",
			"return_url",
			"expires_in",
			"metadata",
		) {
		return createPayload{}, false
	}

	orderID, orderOK := requiredString(object, "order_id")
	pricing, pricingOK := requiredObject(object, "pricing")
	payment, paymentOK := requiredObject(object, "payment_method")
	if !orderOK || !pricingOK || !paymentOK ||
		!onlyAllowedFields(pricing, "currency", "amount") ||
		!onlyAllowedFields(payment, "network", "asset") {
		return createPayload{}, false
	}
	pricingCurrency, currencyOK := requiredString(pricing, "currency")
	pricingAmount, amountOK := requiredString(pricing, "amount")
	paymentNetwork, networkOK := requiredString(payment, "network")
	paymentAsset, assetOK := requiredString(payment, "asset")
	if !currencyOK || !amountOK || !networkOK || !assetOK {
		return createPayload{}, false
	}

	description, descriptionOK := optionalString(object, "description")
	webhookEndpointID, webhookOK :=
		optionalString(object, "webhook_endpoint_id")
	returnURL, returnOK := optionalString(object, "return_url")
	expiresIn, expiresOK := optionalPositiveInteger(object, "expires_in")
	if !descriptionOK || !webhookOK || !returnOK || !expiresOK {
		return createPayload{}, false
	}

	metadata := []byte("{}")
	if metadataValue, exists := object["metadata"]; exists {
		metadataObject, objectOK := metadataValue.(map[string]any)
		if !objectOK {
			return createPayload{}, false
		}
		encoded, err := json.Marshal(metadataObject)
		if err != nil {
			return createPayload{}, false
		}
		metadata = encoded
	}

	return createPayload{
		orderID:           orderID,
		pricingCurrency:   pricingCurrency,
		pricingAmount:     pricingAmount,
		paymentNetwork:    paymentNetwork,
		paymentAsset:      paymentAsset,
		description:       description,
		webhookEndpointID: webhookEndpointID,
		returnURL:         returnURL,
		expiresIn:         expiresIn,
		metadata:          metadata,
	}, true
}

func (handler *HTTPHandler) readBody(
	writer http.ResponseWriter,
	request *http.Request,
) ([]byte, bool) {
	if request.Body == nil || request.Body == http.NoBody {
		return nil, false
	}
	limited := http.MaxBytesReader(
		writer,
		request.Body,
		handler.maxBodyBytes,
	)
	raw, err := io.ReadAll(limited)
	closeErr := limited.Close()
	if err != nil ||
		closeErr != nil ||
		len(raw) == 0 ||
		(request.ContentLength >= 0 &&
			int64(len(raw)) != request.ContentLength) {
		wipeBytes(raw)
		return nil, false
	}
	return raw, true
}

func (handler *HTTPHandler) newRequestID() (string, error) {
	var entropy [16]byte
	handler.requestIDMu.Lock()
	_, err := io.ReadFull(handler.requestIDEntropy, entropy[:])
	handler.requestIDMu.Unlock()
	if err != nil {
		wipeBytes(entropy[:])
		return "", err
	}
	var encoded [32]byte
	hex.Encode(encoded[:], entropy[:])
	wipeBytes(entropy[:])
	return "req_" + string(encoded[:]), nil
}

func writeServiceError(
	writer http.ResponseWriter,
	err error,
	requestID string,
) {
	status := http.StatusServiceUnavailable
	code := "SERVICE_UNAVAILABLE"
	message := "payment service temporarily unavailable"
	switch {
	case errors.Is(err, ErrInvalidCommand):
		status = http.StatusBadRequest
		code = "INVALID_REQUEST"
		message = "invalid payment intent request"
	case errors.Is(err, ErrIdempotencyConflict):
		status = http.StatusConflict
		code = "IDEMPOTENCY_CONFLICT"
		message = "idempotency key conflicts with another request"
	case errors.Is(err, ErrExternalOrderConflict):
		status = http.StatusConflict
		code = "EXTERNAL_ORDER_CONFLICT"
		message = "order id conflicts with another payment intent"
	case errors.Is(err, ErrRequestInProgress):
		status = http.StatusConflict
		code = "REQUEST_IN_PROGRESS"
		message = "payment intent request is still in progress"
		writer.Header().Set("Retry-After", "1")
	case errors.Is(err, ErrStoreIneligible):
		status = http.StatusForbidden
		code = "STORE_INELIGIBLE"
		message = "store is not eligible to accept payments"
	case errors.Is(err, ErrPricingCurrencyUnsupported):
		status = http.StatusUnprocessableEntity
		code = "PRICING_CURRENCY_UNSUPPORTED"
		message = "pricing currency is not supported"
	case errors.Is(err, ErrPaymentMethodUnsupported):
		status = http.StatusUnprocessableEntity
		code = "PAYMENT_METHOD_UNSUPPORTED"
		message = "payment method is not supported"
	case errors.Is(err, ErrReturnURLNotAllowed):
		status = http.StatusUnprocessableEntity
		code = "RETURN_URL_NOT_ALLOWED"
		message = "return URL is not allowed"
	case errors.Is(err, ErrWebhookEndpointNotAllowed):
		status = http.StatusUnprocessableEntity
		code = "WEBHOOK_ENDPOINT_NOT_ALLOWED"
		message = "webhook endpoint is not allowed"
	case errors.Is(err, ErrCapacityUnavailable):
		code = "CAPACITY_UNAVAILABLE"
		message = "receiving capacity is temporarily unavailable"
	case errors.Is(err, ErrQuoteUnavailable):
		code = "QUOTE_UNAVAILABLE"
		message = "payment quote is temporarily unavailable"
	}
	writePaymentIntentError(writer, status, code, message, requestID)
}

func writePaymentIntentError(
	writer http.ResponseWriter,
	status int,
	code string,
	message string,
	requestID string,
) {
	if writer == nil {
		return
	}
	writePaymentIntentJSON(
		writer,
		status,
		struct {
			Success bool `json:"success"`
			Error   struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
			RequestID string `json:"request_id,omitempty"`
		}{
			Success: false,
			Error: struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}{
				Code:    code,
				Message: message,
			},
			RequestID: requestID,
		},
	)
}

func writePaymentIntentJSON(
	writer http.ResponseWriter,
	status int,
	value any,
) {
	setPaymentIntentHeaders(writer)
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func setPaymentIntentHeaders(writer http.ResponseWriter) {
	if writer == nil {
		return
	}
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
}

func validAuthenticatedRequest(
	authenticated merchantauth.AuthenticatedRequest,
) bool {
	return validInternalUUID(authenticated.Principal.APIKeyID) &&
		validInternalUUID(authenticated.Principal.MerchantID) &&
		validInternalUUID(authenticated.Principal.StoreID) &&
		authenticated.Principal.APIKeyVersion >= 1 &&
		authenticated.Principal.MerchantVersion >= 1 &&
		authenticated.Principal.StoreVersion >= 1 &&
		authenticated.IdempotencyKeyHash != [sha256.Size]byte{} &&
		authenticated.BodySHA256 != [sha256.Size]byte{} &&
		validClientIP(authenticated.ClientIP)
}

func validJSONContentTypeHeader(header http.Header) bool {
	value := ""
	count := 0
	for name, values := range header {
		if !strings.EqualFold(name, "Content-Type") {
			continue
		}
		for _, candidate := range values {
			value = candidate
			count++
		}
	}
	if count != 1 ||
		value == "" ||
		strings.TrimSpace(value) != value {
		return false
	}
	mediaType, parameters, err := mime.ParseMediaType(value)
	if err != nil ||
		!strings.EqualFold(mediaType, "application/json") ||
		len(parameters) > 1 {
		return false
	}
	if len(parameters) == 0 {
		return true
	}
	charset, exists := parameters["charset"]
	return exists && strings.EqualFold(charset, "utf-8")
}

func onlyAllowedFields(
	object map[string]any,
	allowed ...string,
) bool {
	set := make(map[string]struct{}, len(allowed))
	for _, field := range allowed {
		set[field] = struct{}{}
	}
	for field := range object {
		if _, ok := set[field]; !ok {
			return false
		}
	}
	return true
}

func requiredString(
	object map[string]any,
	name string,
) (string, bool) {
	value, exists := object[name]
	if !exists {
		return "", false
	}
	result, ok := value.(string)
	return result, ok
}

func optionalString(
	object map[string]any,
	name string,
) (string, bool) {
	value, exists := object[name]
	if !exists {
		return "", true
	}
	result, ok := value.(string)
	return result, ok
}

func requiredObject(
	object map[string]any,
	name string,
) (map[string]any, bool) {
	value, exists := object[name]
	if !exists {
		return nil, false
	}
	result, ok := value.(map[string]any)
	return result, ok
}

func optionalPositiveInteger(
	object map[string]any,
	name string,
) (int, bool) {
	value, exists := object[name]
	if !exists {
		return 0, true
	}
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseInt(number.String(), 10, 32)
	return int(parsed), err == nil && parsed >= 1
}

var (
	_ Creator                      = (*Service)(nil)
	_ AuthenticatedRequestResolver = MerchantAuthContextResolver{}
)
