package tenant

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpoint"
)

var ErrInvalidAdminWebhookEndpointHTTPConfig = errors.New(
	"invalid administrator webhook endpoint HTTP configuration",
)

// Endpoint lifecycle is Store configuration, so V31 deliberately uses the
// already seeded store.write permission.
const permissionWebhookEndpointWrite = "store.write"

// AdminWebhookEndpointSecurity carries the already validated administrator
// boundary. Bearer step-up and idempotency values never cross this interface.
type AdminWebhookEndpointSecurity struct {
	UserID, SessionID, RequestID                                        string
	StepUpProofHash, StepUpBindingHash, RawBodyHash, IdempotencyKeyHash [32]byte
	ClientIP                                                            netip.Addr
	UserAgent                                                           string
}

type AdminWebhookEndpointCommand struct {
	Security                        AdminWebhookEndpointSecurity
	MerchantNo, StoreNo, EndpointNo string
	URL, Description, Reason        string
	ExpectedVersion                 int64
	VerificationID                  string
	GraceSeconds                    int32
}

type AdminWebhookVerificationResult struct {
	VerificationID string `json:"verification_id"`
	EndpointNo     string `json:"endpoint_no"`
	Status         string `json:"status"`
}

type AdminWebhookEndpointResult struct {
	Endpoint        webhookendpoint.Endpoint `json:"endpoint"`
	Secret          []byte                   `json:"-"`
	SecretDisclosed bool                     `json:"secret_disclosed"`
	Replayed        bool                     `json:"replayed"`
	RecoveryAction  string                   `json:"recovery_action,omitempty"`
}

func (r *AdminWebhookEndpointResult) Wipe() {
	if r == nil {
		return
	}
	wipeAdminWriteBytes(r.Secret)
	r.Secret = nil
}

type AdminWebhookEndpointOperations interface {
	Create(context.Context, *auth.Authorization, AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error)
	RequestVerification(context.Context, *auth.Authorization, AdminWebhookEndpointCommand) (AdminWebhookVerificationResult, error)
	Activate(context.Context, *auth.Authorization, AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error)
	RotateSecret(context.Context, *auth.Authorization, AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error)
	Disable(context.Context, *auth.Authorization, AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error)
}

type AdminWebhookEndpointHTTPHandler struct {
	service  AdminWebhookEndpointOperations
	boundary *AdminWriteHTTPHandler
}

func NewAdminWebhookEndpointHTTPHandler(service AdminWebhookEndpointOperations, boundary *AdminWriteHTTPHandler) (*AdminWebhookEndpointHTTPHandler, error) {
	if isNilAdminWriteHTTPValue(service) || boundary == nil {
		return nil, ErrInvalidAdminWebhookEndpointHTTPConfig
	}
	return &AdminWebhookEndpointHTTPHandler{service: service, boundary: boundary}, nil
}

func (h *AdminWebhookEndpointHTTPHandler) Create(w http.ResponseWriter, r *http.Request) {
	h.handleEndpoint(w, r, "create", h.service.Create)
}
func (h *AdminWebhookEndpointHTTPHandler) Activate(w http.ResponseWriter, r *http.Request) {
	h.handleEndpoint(w, r, "activate", h.service.Activate)
}
func (h *AdminWebhookEndpointHTTPHandler) RotateSecret(w http.ResponseWriter, r *http.Request) {
	h.handleEndpoint(w, r, "rotate", h.service.RotateSecret)
}
func (h *AdminWebhookEndpointHTTPHandler) Disable(w http.ResponseWriter, r *http.Request) {
	h.handleEndpoint(w, r, "disable", h.service.Disable)
}

func (h *AdminWebhookEndpointHTTPHandler) RequestVerification(w http.ResponseWriter, r *http.Request) {
	prepared, command, ok := h.prepare(w, r, "verify")
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)
	ctx, cancel := context.WithTimeout(r.Context(), h.boundary.operationTimeout)
	defer cancel()
	result, err := h.service.RequestVerification(ctx, prepared.principal.Authorization, command)
	if err != nil {
		writeAdminWebhookEndpointError(w, err)
		return
	}
	if ctx.Err() != nil || result.VerificationID == "" || result.EndpointNo != command.EndpointNo {
		writeAdminWriteUnavailable(w)
		return
	}
	writeAdminWebhookJSON(w, http.StatusAccepted, result, prepared.requestID, false)
}

type adminWebhookEndpointOperation func(context.Context, *auth.Authorization, AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error)

func (h *AdminWebhookEndpointHTTPHandler) handleEndpoint(w http.ResponseWriter, r *http.Request, action string, operation adminWebhookEndpointOperation) {
	prepared, command, ok := h.prepare(w, r, action)
	if !ok {
		return
	}
	defer wipeAdminWriteBytes(prepared.rawBody)
	ctx, cancel := context.WithTimeout(r.Context(), h.boundary.operationTimeout)
	defer cancel()
	result, err := operation(ctx, prepared.principal.Authorization, command)
	defer result.Wipe()
	if err != nil {
		writeAdminWebhookEndpointError(w, err)
		return
	}
	if ctx.Err() != nil || !validAdminWebhookEndpointNo(result.Endpoint.EndpointNo) ||
		(action != "create" && result.Endpoint.EndpointNo != command.EndpointNo) {
		writeAdminWriteUnavailable(w)
		return
	}
	if result.Replayed && (result.SecretDisclosed || len(result.Secret) != 0) {
		writeAdminWriteUnavailable(w)
		return
	}
	if !result.Replayed && result.SecretDisclosed && len(result.Secret) != 32 {
		writeAdminWriteUnavailable(w)
		return
	}
	status := http.StatusOK
	if action == "create" && !result.Replayed {
		status = http.StatusCreated
	}
	writeAdminWebhookEndpointResult(w, status, result, prepared.requestID)
}

func (h *AdminWebhookEndpointHTTPHandler) prepare(w http.ResponseWriter, r *http.Request, action string) (preparedAdminWriteRequest, AdminWebhookEndpointCommand, bool) {
	if h == nil || h.boundary == nil || isNilAdminWriteHTTPValue(h.service) {
		if w != nil {
			setAdminReadHTTPHeaders(w)
			writeAdminWriteUnavailable(w)
		}
		return preparedAdminWriteRequest{}, AdminWebhookEndpointCommand{}, false
	}
	prepared, ok := h.boundary.prepareRequest(w, r, http.MethodPost)
	if !ok {
		return preparedAdminWriteRequest{}, AdminWebhookEndpointCommand{}, false
	}
	if _, err := permissionScope(prepared.principal.Authorization, permissionWebhookEndpointWrite); err != nil {
		wipeAdminWriteBytes(prepared.rawBody)
		writeAdminReadHTTPError(w, http.StatusForbidden, "FORBIDDEN", "store.write permission is required")
		return preparedAdminWriteRequest{}, AdminWebhookEndpointCommand{}, false
	}
	merchantNo, storeNo, endpointNo := r.PathValue("merchant_no"), r.PathValue("store_no"), r.PathValue("endpoint_no")
	if !validateMerchantNo(merchantNo) || !validateStoreNo(storeNo) || (action != "create" && !validAdminWebhookEndpointNo(endpointNo)) {
		wipeAdminWriteBytes(prepared.rawBody)
		writeAdminReadInvalidRequest(w)
		return preparedAdminWriteRequest{}, AdminWebhookEndpointCommand{}, false
	}
	payload, ok := decodeAdminWebhookEndpointPayload(prepared.rawBody, action)
	if !ok {
		wipeAdminWriteBytes(prepared.rawBody)
		writeAdminReadInvalidRequest(w)
		return preparedAdminWriteRequest{}, AdminWebhookEndpointCommand{}, false
	}
	return prepared, AdminWebhookEndpointCommand{
		Security:   AdminWebhookEndpointSecurity{UserID: prepared.principal.UserID, SessionID: prepared.principal.SessionID, RequestID: prepared.requestID, StepUpProofHash: prepared.proofHash, StepUpBindingHash: prepared.bindingHash, RawBodyHash: prepared.rawBodyHash, IdempotencyKeyHash: prepared.idempotencyHash, ClientIP: prepared.clientIP, UserAgent: prepared.userAgent},
		MerchantNo: merchantNo, StoreNo: storeNo, EndpointNo: endpointNo,
		URL: payload.URL, Description: payload.Description, Reason: payload.Reason,
		ExpectedVersion: payload.ExpectedVersion, VerificationID: payload.VerificationID, GraceSeconds: payload.GraceSeconds,
	}, true
}

type adminWebhookEndpointPayload struct {
	URL             string `json:"url"`
	Description     string `json:"description"`
	Reason          string `json:"reason"`
	ExpectedVersion int64  `json:"expected_version"`
	VerificationID  string `json:"verification_id"`
	GraceSeconds    int32  `json:"grace_seconds"`
}

func decodeAdminWebhookEndpointPayload(raw []byte, action string) (adminWebhookEndpointPayload, bool) {
	var p adminWebhookEndpointPayload
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(&struct{}{}) != io.EOF || !validAdminWriteReason(p.Reason) {
		return p, false
	}
	switch action {
	case "create":
		return p, p.URL != "" && p.ExpectedVersion == 0 && p.VerificationID == "" && p.GraceSeconds == 0
	case "verify":
		return p, p.URL == "" && p.Description == "" && p.ExpectedVersion > 0 && p.VerificationID == "" && p.GraceSeconds == 0
	case "activate":
		return p, p.URL == "" && p.Description == "" && p.ExpectedVersion > 0 && validAdminWebhookUUID(p.VerificationID) && p.GraceSeconds == 0
	case "rotate":
		return p, p.URL == "" && p.Description == "" && p.ExpectedVersion > 0 && p.VerificationID == "" && p.GraceSeconds >= 60 && p.GraceSeconds <= 86400
	case "disable":
		return p, p.URL == "" && p.Description == "" && p.ExpectedVersion > 0 && p.VerificationID == "" && p.GraceSeconds == 0
	}
	return p, false
}

func validAdminWebhookEndpointNo(v string) bool {
	if len(v) < 21 || len(v) > 69 || v[:5] != "whep_" {
		return false
	}
	for _, c := range v[5:] {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}
func validAdminWebhookUUID(v string) bool {
	if len(v) != 36 || v[8] != '-' || v[13] != '-' || v[18] != '-' || v[23] != '-' {
		return false
	}
	for i, c := range []byte(v) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func writeAdminWebhookEndpointResult(w http.ResponseWriter, status int, result AdminWebhookEndpointResult, requestID string) {
	publicEndpoint := struct {
		EndpointNo    string `json:"endpoint_no"`
		URL           string `json:"url"`
		Description   string `json:"description,omitempty"`
		Status        string `json:"status"`
		IsDefault     bool   `json:"is_default"`
		SecretVersion int32  `json:"secret_version"`
		Version       int64  `json:"version"`
	}{
		EndpointNo: result.Endpoint.EndpointNo, URL: result.Endpoint.URL,
		Description: result.Endpoint.Description, Status: result.Endpoint.Status,
		IsDefault: result.Endpoint.IsDefault, SecretVersion: result.Endpoint.SecretVersion,
		Version: result.Endpoint.Version,
	}
	payload := struct {
		Endpoint        any    `json:"endpoint"`
		WebhookSecret   string `json:"webhook_secret,omitempty"`
		SecretDisclosed bool   `json:"secret_disclosed"`
		RecoveryAction  string `json:"recovery_action,omitempty"`
	}{Endpoint: publicEndpoint, SecretDisclosed: result.SecretDisclosed, RecoveryAction: result.RecoveryAction}
	if result.SecretDisclosed {
		payload.WebhookSecret = base64.RawURLEncoding.EncodeToString(result.Secret)
	}
	writeAdminWebhookJSON(w, status, payload, requestID, result.Replayed)
}

func writeAdminWebhookJSON(w http.ResponseWriter, status int, data any, requestID string, replayed bool) {
	setAdminReadHTTPHeaders(w)
	if requestID != "" {
		w.Header().Set(AdminRequestIDHeaderName, requestID)
	}
	if replayed {
		w.Header().Set("X-W2CPay-Idempotent-Replayed", "true")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Success bool `json:"success"`
		Data    any  `json:"data"`
	}{true, data})
}

func writeAdminWebhookEndpointError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, webhookendpoint.ErrInvalidRequest):
		writeAdminReadInvalidRequest(w)
	case errors.Is(err, webhookendpoint.ErrConflict):
		writeAdminReadHTTPError(w, http.StatusConflict, "WEBHOOK_ENDPOINT_CONFLICT", "webhook endpoint state or version conflict")
	case errors.Is(err, ErrForbidden):
		writeAdminReadHTTPError(w, http.StatusForbidden, "FORBIDDEN", "operation is not permitted")
	case errors.Is(err, ErrNotFound):
		writeAdminReadHTTPError(w, http.StatusNotFound, "NOT_FOUND", "webhook endpoint was not found")
	default:
		writeAdminWriteUnavailable(w)
	}
}
