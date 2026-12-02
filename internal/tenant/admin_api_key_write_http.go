package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

var ErrInvalidAdminAPIKeyWriteHTTPConfig = errors.New(
	"invalid administrator API key write HTTP configuration",
)

type AdminAPIKeyWriteOperations interface {
	CreateAPIKey(
		context.Context,
		*auth.Authorization,
		CreateAdminAPIKeyCommand,
	) (CreateAdminAPIKeyResult, error)
	RevokeAPIKey(
		context.Context,
		*auth.Authorization,
		RevokeAdminAPIKeyCommand,
	) (RevokeAdminAPIKeyResult, error)
}

// AdminAPIKeyWriteHTTPHandler reuses an existing AdminWriteHTTPHandler only as
// its strict browser/step-up/idempotency carrier boundary. It has a separate
// operations interface so existing administrator write stubs remain stable.
type AdminAPIKeyWriteHTTPHandler struct {
	service  AdminAPIKeyWriteOperations
	boundary *AdminWriteHTTPHandler
}

func NewAdminAPIKeyWriteHTTPHandler(
	service AdminAPIKeyWriteOperations,
	boundary *AdminWriteHTTPHandler,
) (*AdminAPIKeyWriteHTTPHandler, error) {
	if isNilAdminWriteHTTPValue(service) || boundary == nil {
		return nil, ErrInvalidAdminAPIKeyWriteHTTPConfig
	}
	return &AdminAPIKeyWriteHTTPHandler{
		service:  service,
		boundary: boundary,
	}, nil
}

func (handler *AdminAPIKeyWriteHTTPHandler) CreateAPIKey(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if !usableAdminAPIKeyWriteHTTPHandler(handler) {
		if writer != nil {
			setAdminReadHTTPHeaders(writer)
			writeAdminWriteUnavailable(writer)
		}
		return
	}
	prepared, ok := handler.boundary.prepareRequest(
		writer,
		request,
		http.MethodPost,
	)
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
	payload, ok := decodeCreateAdminAPIKeyPayload(prepared.rawBody)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return
	}
	command := CreateAdminAPIKeyCommand{
		UserID:             prepared.principal.UserID,
		SessionID:          prepared.principal.SessionID,
		StepUpProofHash:    prepared.proofHash,
		StepUpBindingHash:  prepared.bindingHash,
		RawBodyHash:        prepared.rawBodyHash,
		IdempotencyKeyHash: prepared.idempotencyHash,
		MerchantNo:         merchantNo,
		StoreNo:            storeNo,
		Permissions:        payload.permissions,
		AllowedIPs:         payload.allowedIPs,
		ExpiresAt:          payload.expiresAt,
		Reason:             payload.reason,
		ClientIP:           prepared.clientIP,
		UserAgent:          prepared.userAgent,
		RequestID:          prepared.requestID,
	}

	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.boundary.operationTimeout,
	)
	defer cancel()
	result, err := handler.service.CreateAPIKey(
		operationContext,
		prepared.principal.Authorization,
		command,
	)
	defer result.Wipe()
	if err != nil {
		writeAdminAPIKeyServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	if !validAdminAPIKeyHTTPCreateResult(result) {
		writeAdminWriteUnavailable(writer)
		return
	}
	if result.APIKey.MerchantNo != merchantNo ||
		result.APIKey.StoreNo != storeNo {
		writeAdminWriteUnavailable(writer)
		return
	}
	writeAdminAPIKeyCreateResponse(writer, result, prepared.requestID)
}

func (handler *AdminAPIKeyWriteHTTPHandler) RevokeAPIKey(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if !usableAdminAPIKeyWriteHTTPHandler(handler) {
		if writer != nil {
			setAdminReadHTTPHeaders(writer)
			writeAdminWriteUnavailable(writer)
		}
		return
	}
	prepared, ok := handler.boundary.prepareRequest(
		writer,
		request,
		http.MethodPost,
	)
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)

	merchantNo := request.PathValue("merchant_no")
	storeNo := request.PathValue("store_no")
	keyID := request.PathValue("key_id")
	if !validateMerchantNo(merchantNo) ||
		!validateStoreNo(storeNo) ||
		!validateKeyID(keyID) {
		writeAdminReadInvalidRequest(writer)
		return
	}
	payload, ok := decodeRevokeAdminAPIKeyPayload(prepared.rawBody)
	if !ok {
		writeAdminReadInvalidRequest(writer)
		return
	}
	command := RevokeAdminAPIKeyCommand{
		UserID:             prepared.principal.UserID,
		SessionID:          prepared.principal.SessionID,
		StepUpProofHash:    prepared.proofHash,
		StepUpBindingHash:  prepared.bindingHash,
		RawBodyHash:        prepared.rawBodyHash,
		IdempotencyKeyHash: prepared.idempotencyHash,
		MerchantNo:         merchantNo,
		StoreNo:            storeNo,
		KeyID:              keyID,
		ExpectedVersion:    payload.expectedVersion,
		Reason:             payload.reason,
		ClientIP:           prepared.clientIP,
		UserAgent:          prepared.userAgent,
		RequestID:          prepared.requestID,
	}

	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.boundary.operationTimeout,
	)
	defer cancel()
	result, err := handler.service.RevokeAPIKey(
		operationContext,
		prepared.principal.Authorization,
		command,
	)
	if err != nil {
		writeAdminAPIKeyServiceError(writer, err)
		return
	}
	if operationContext.Err() != nil || request.Context().Err() != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	if !validAPIKeyMetadata(result.APIKey) ||
		result.APIKey.MerchantNo != merchantNo ||
		result.APIKey.StoreNo != storeNo ||
		result.APIKey.KeyID != keyID ||
		result.APIKey.Status != "REVOKED" {
		writeAdminWriteUnavailable(writer)
		return
	}
	writeAdminWriteHTTPMutationSuccess(
		writer,
		result.APIKey,
		result.Replayed,
		prepared.requestID,
	)
}

type createAdminAPIKeyPayload struct {
	permissions []string
	allowedIPs  []string
	expiresAt   *time.Time
	reason      string
}

func decodeCreateAdminAPIKeyPayload(
	raw []byte,
) (createAdminAPIKeyPayload, bool) {
	decoder, seen, ok := beginAdminWriteJSONObject(raw)
	if !ok {
		return createAdminAPIKeyPayload{}, false
	}
	var payload createAdminAPIKeyPayload
	for decoder.More() {
		name, unique := nextAdminWriteField(decoder, seen)
		if !unique {
			return createAdminAPIKeyPayload{}, false
		}
		switch name {
		case "permissions":
			if decoder.Decode(&payload.permissions) != nil {
				return createAdminAPIKeyPayload{}, false
			}
		case "allowed_ips":
			if decoder.Decode(&payload.allowedIPs) != nil {
				return createAdminAPIKeyPayload{}, false
			}
		case "expires_at":
			var value string
			if decoder.Decode(&value) != nil {
				return createAdminAPIKeyPayload{}, false
			}
			parsed, valid := parseAdminAPIKeyExpiry(value)
			if !valid {
				return createAdminAPIKeyPayload{}, false
			}
			payload.expiresAt = &parsed
		case "reason":
			if decoder.Decode(&payload.reason) != nil {
				return createAdminAPIKeyPayload{}, false
			}
		default:
			return createAdminAPIKeyPayload{}, false
		}
	}
	if !finishAdminWriteJSONObject(decoder) ||
		(len(seen) != 3 && len(seen) != 4) ||
		payload.permissions == nil ||
		payload.allowedIPs == nil ||
		len(payload.permissions) != 1 ||
		payload.permissions[0] != adminAPIKeyPermission ||
		!validAdminWriteReason(payload.reason) {
		return createAdminAPIKeyPayload{}, false
	}
	normalized, err := normalizeAdminAPIKeyAllowedIPs(payload.allowedIPs)
	if err != nil {
		return createAdminAPIKeyPayload{}, false
	}
	payload.allowedIPs = normalized
	return payload, true
}

type revokeAdminAPIKeyPayload struct {
	expectedVersion int64
	reason          string
}

func decodeRevokeAdminAPIKeyPayload(
	raw []byte,
) (revokeAdminAPIKeyPayload, bool) {
	decoder, seen, ok := beginAdminWriteJSONObject(raw)
	if !ok {
		return revokeAdminAPIKeyPayload{}, false
	}
	var payload revokeAdminAPIKeyPayload
	for decoder.More() {
		name, unique := nextAdminWriteField(decoder, seen)
		if !unique {
			return revokeAdminAPIKeyPayload{}, false
		}
		switch name {
		case "expected_version":
			value, valid := decodeAdminWriteInt64(decoder)
			if !valid {
				return revokeAdminAPIKeyPayload{}, false
			}
			payload.expectedVersion = value
		case "reason":
			if decoder.Decode(&payload.reason) != nil {
				return revokeAdminAPIKeyPayload{}, false
			}
		default:
			return revokeAdminAPIKeyPayload{}, false
		}
	}
	return payload, finishAdminWriteJSONObject(decoder) &&
		len(seen) == 2 &&
		validAdminWriteExpectedVersion(payload.expectedVersion) &&
		validAdminWriteReason(payload.reason)
}

func parseAdminAPIKeyExpiry(value string) (time.Time, bool) {
	if value == "" || !strings.HasSuffix(value, "Z") {
		return time.Time{}, false
	}
	if separator := strings.LastIndexByte(value, '.'); separator >= 0 &&
		len(value)-separator-2 > 6 {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil ||
		!validCanonicalAdminAPIKeyExpiry(parsed) ||
		parsed.Format(time.RFC3339Nano) != value {
		return time.Time{}, false
	}
	return parsed, true
}

func validAdminAPIKeyHTTPCreateResult(result CreateAdminAPIKeyResult) bool {
	if !validAPIKeyMetadata(result.APIKey) ||
		result.APIKey.Status != "ACTIVE" ||
		result.APIKey.Version != 1 {
		return false
	}
	if result.Replayed {
		return !result.SecretDisclosed &&
			len(result.Secret) == 0 &&
			result.RecoveryAction == adminAPIKeyRecoveryAction
	}
	if !result.SecretDisclosed ||
		!validAdminAPIKeyResponseSecret(result.Secret) {
		return false
	}
	fingerprint, valid := adminAPIKeySecretFingerprint(result.Secret)
	return valid &&
		fingerprint == result.APIKey.SecretFingerprint &&
		result.RecoveryAction == ""
}

func validAdminAPIKeyResponseSecret(secret []byte) bool {
	return validAdminAPIKeySecretCarrier(secret)
}

func writeAdminAPIKeyCreateResponse(
	writer http.ResponseWriter,
	result CreateAdminAPIKeyResult,
	requestID string,
) {
	if writer == nil {
		return
	}
	setAdminReadHTTPHeaders(writer)
	if requestID != "" {
		writer.Header().Set(AdminRequestIDHeaderName, requestID)
	}

	metadata, err := json.Marshal(result.APIKey)
	if err != nil {
		writeAdminWriteUnavailable(writer)
		return
	}
	defer wipeAdminWriteBytes(metadata)

	body := make([]byte, 0, len(metadata)+256)
	body = append(body, `{"success":true,"data":{"api_key":`...)
	body = append(body, metadata...)
	if result.Replayed {
		writer.Header().Set("X-W2CPay-Idempotent-Replayed", "true")
		body = append(
			body,
			`,"secret_disclosed":false,"recovery_action":"`...,
		)
		body = append(body, adminAPIKeyRecoveryAction...)
		body = append(body, "\"}}\n"...)
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(body)
		wipeAdminWriteBytes(body)
		return
	}

	body = append(body, `,"api_secret":"`...)
	body = append(body, result.Secret...)
	body = append(body, `","secret_disclosed":true}}`...)
	body = append(body, '\n')
	writer.WriteHeader(http.StatusCreated)
	_, _ = writer.Write(body)
	wipeAdminWriteBytes(body)
}

func writeAdminAPIKeyServiceError(
	writer http.ResponseWriter,
	err error,
) {
	if errors.Is(err, ErrAdminAPIKeyParentInactive) {
		writeAdminReadHTTPError(
			writer,
			http.StatusConflict,
			"API_KEY_PARENT_INACTIVE",
			"merchant and store must both be active",
		)
		return
	}
	if errors.Is(err, ErrAdminAPIKeyMaterialConflict) {
		writeAdminReadHTTPError(
			writer,
			http.StatusConflict,
			"API_KEY_MATERIAL_CONFLICT",
			"API key issuance conflicts with persisted key material",
		)
		return
	}
	writeAdminWriteServiceError(writer, err)
}

func usableAdminAPIKeyWriteHTTPHandler(
	handler *AdminAPIKeyWriteHTTPHandler,
) bool {
	return handler != nil &&
		!isNilAdminWriteHTTPValue(handler.service) &&
		handler.boundary != nil
}
