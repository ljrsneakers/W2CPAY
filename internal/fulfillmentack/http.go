package fulfillmentack

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
)

type Acknowledger interface {
	Acknowledge(context.Context, Command) (Result, error)
}
type HTTPHandler struct {
	service Acknowledger
	timeout time.Duration
	maxBody int64
}

func NewHTTPHandler(service Acknowledger, timeout time.Duration) (*HTTPHandler, error) {
	if service == nil || timeout < 100*time.Millisecond || timeout > 30*time.Second {
		return nil, ErrInvalidConfiguration
	}
	return &HTTPHandler{service: service, timeout: timeout, maxBody: DefaultMaxBodyBytes}, nil
}

type payload struct {
	InvoiceNo           string `json:"invoice_no"`
	DeliveryID          string `json:"delivery_id"`
	EventID             string `json:"event_id"`
	InvoiceVersion      int64  `json:"invoice_version"`
	MerchantOrderStatus string `json:"merchant_order_status"`
	ProcessingResult    string `json:"processing_result"`
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if h == nil || h.service == nil || r == nil {
		writeError(w, 503, "SERVICE_UNAVAILABLE")
		return
	}
	if r.Method != http.MethodPost || r.URL == nil || r.URL.Path != CreatePath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 || !singleJSONContentType(r.Header.Values("Content-Type")) {
		writeError(w, 400, "INVALID_REQUEST")
		return
	}
	auth, ok := merchantauth.AuthenticatedRequestFromContext(r.Context())
	if !ok {
		writeError(w, 503, "SERVICE_UNAVAILABLE")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.maxBody))
	if err != nil {
		writeError(w, 400, "INVALID_REQUEST")
		return
	}
	defer wipe(raw)
	hash := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(hash[:], auth.BodySHA256[:]) != 1 {
		writeError(w, 503, "SERVICE_UNAVAILABLE")
		return
	}
	var p payload
	if !uniqueTopLevelFields(raw) {
		writeError(w, 400, "INVALID_REQUEST")
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&p) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeError(w, 400, "INVALID_REQUEST")
		return
	}
	fingerprint := sha256.Sum256(raw)
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	result, err := h.service.Acknowledge(ctx, Command{APIKeyID: auth.Principal.APIKeyID, MerchantID: auth.Principal.MerchantID, StoreID: auth.Principal.StoreID, APIKeyVersion: auth.Principal.APIKeyVersion, MerchantVersion: auth.Principal.MerchantVersion, StoreVersion: auth.Principal.StoreVersion, IdempotencyKeyHash: auth.IdempotencyKeyHash, RequestFingerprint: fingerprint, InvoiceNo: p.InvoiceNo, DeliveryID: p.DeliveryID, EventID: p.EventID, InvoiceVersion: p.InvoiceVersion, MerchantOrderStatus: p.MerchantOrderStatus, ProcessingResult: p.ProcessingResult, ClientIP: auth.ClientIP})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, 404, "NOT_FOUND")
		} else if errors.Is(err, ErrConflict) {
			writeError(w, 409, "CONFLICT")
		} else if errors.Is(err, ErrInvalidRequest) {
			writeError(w, 400, "INVALID_REQUEST")
		} else {
			writeError(w, 503, "SERVICE_UNAVAILABLE")
		}
		return
	}
	status := http.StatusCreated
	if result.Disposition == "REPLAYED" {
		status = http.StatusOK
		w.Header().Set("X-W2CPay-Idempotent-Replayed", "true")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": result})
}

func uniqueTopLevelFields(raw []byte) bool {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := make(map[string]struct{}, 6)
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return false
		}
		name, ok := key.(string)
		if !ok {
			return false
		}
		if _, exists := seen[name]; exists {
			return false
		}
		seen[name] = struct{}{}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return false
	}
	return decoder.Decode(&struct{}{}) == io.EOF
}

func singleJSONContentType(values []string) bool {
	return len(values) == 1 && strings.EqualFold(strings.TrimSpace(strings.Split(values[0], ";")[0]), "application/json")
}
func writeError(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": map[string]string{"code": code, "message": "request could not be processed"}})
}
func wipe(v []byte) {
	for i := range v {
		v[i] = 0
	}
}
