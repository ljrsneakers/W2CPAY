// Package finalityanchorwitnesshsmbrokerhttpv3 defines the strict internal IPC
// boundary for the isolated Witness HSM broker candidate.
package finalityanchorwitnesshsmbrokerhttpv3

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	broker "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerv3"
	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const (
	SubmitPathV3       = "/internal/v3/witness-dispatch/submit"
	MaximumRequestV3   = 512 << 10
	MaximumPeerIDV3    = 128
	MaximumPrincipalV3 = 128
)

var ErrHTTPInvariantV3 = errors.New("witness HSM broker HTTP invariant")

// PeerV3 is supplied only by authenticated transport middleware (for example,
// a broker-local mTLS or Unix-peer credential verifier). HTTP headers and body
// fields must never construct it.
type PeerV3 struct {
	PeerID             string
	AllowedPrincipalID string
}

type PeerAuthorityV3 interface {
	CurrentPeerV3(*http.Request) (PeerV3, error)
}

type submitterV3 interface {
	SubmitStatusV3(*http.Request, intent.IntentSpecV2) (broker.StatusV3, error)
}

type concreteSubmitterV3 struct{ broker *broker.BrokerV3 }

func (submitter concreteSubmitterV3) SubmitStatusV3(request *http.Request, spec intent.IntentSpecV2) (broker.StatusV3, error) {
	result := submitter.broker.SubmitV3(request.Context(), spec)
	return result.StatusV3()
}

type HandlerV3 struct {
	peers     PeerAuthorityV3
	submitter submitterV3
}

func NewV3(value *broker.BrokerV3, peers PeerAuthorityV3) (*HandlerV3, error) {
	if value == nil || peers == nil {
		return nil, ErrHTTPInvariantV3
	}
	return newHandlerV3(concreteSubmitterV3{broker: value}, peers)
}

func newHandlerV3(submitter submitterV3, peers PeerAuthorityV3) (*HandlerV3, error) {
	if submitter == nil || peers == nil {
		return nil, ErrHTTPInvariantV3
	}
	return &HandlerV3{peers: peers, submitter: submitter}, nil
}

func (handler *HandlerV3) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if handler == nil || handler.peers == nil || handler.submitter == nil || response == nil || request == nil {
		return
	}
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "application/json")
	if request.Method != http.MethodPost || request.URL == nil || request.URL.Path != SubmitPathV3 ||
		request.URL.RawQuery != "" || request.RequestURI != SubmitPathV3 {
		writeV3(response, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if request.Header.Get("Content-Type") != "application/json" ||
		request.Header.Get("Content-Encoding") != "" || request.Header.Get("Transfer-Encoding") != "" ||
		request.Header.Get("Expect") != "" || len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 ||
		request.ContentLength < 0 || request.ContentLength > MaximumRequestV3 {
		writeV3(response, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	peer, err := handler.peers.CurrentPeerV3(request)
	if err != nil || !validIdentityV3(peer.PeerID, MaximumPeerIDV3) ||
		!validIdentityV3(peer.AllowedPrincipalID, MaximumPrincipalV3) {
		writeV3(response, http.StatusForbidden, "FORBIDDEN")
		return
	}

	request.Body = http.MaxBytesReader(response, request.Body, MaximumRequestV3)
	document, err := decodeV3(request.Body)
	if err != nil || document.PrincipalID != peer.AllowedPrincipalID {
		writeV3(response, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	requestRaw, err := base64.RawURLEncoding.Strict().DecodeString(document.CanonicalRequestBase64)
	if err != nil || len(requestRaw) == 0 || len(requestRaw) > intent.MaximumDocumentV2 {
		writeV3(response, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	spec, err := intent.NewIntentSpecV2(intent.IntentSpecFieldsV2{
		IntentID: document.IntentID, EffectID: document.EffectID,
		PrincipalID: document.PrincipalID, CanonicalRequestRaw: requestRaw,
	})
	if err != nil {
		writeV3(response, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	status, err := handler.submitter.SubmitStatusV3(request, spec)
	if err != nil {
		writeV3(response, http.StatusInternalServerError, "BROKER_INVARIANT")
		return
	}
	switch status {
	case broker.StatusDispatchedV3:
		writeV3(response, http.StatusOK, string(status))
	case broker.StatusResolveOnlyV3, broker.StatusUnknownV3:
		writeV3(response, http.StatusAccepted, string(status))
	case broker.StatusUnavailableV3:
		writeV3(response, http.StatusServiceUnavailable, string(status))
	case broker.StatusConflictManualV3:
		writeV3(response, http.StatusConflict, string(status))
	default:
		writeV3(response, http.StatusInternalServerError, "BROKER_INVARIANT")
	}
}

type requestDocumentV3 struct {
	IntentID               string
	EffectID               string
	PrincipalID            string
	CanonicalRequestBase64 string
}

func decodeV3(reader io.Reader) (requestDocumentV3, error) {
	decoder := json.NewDecoder(reader)
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return requestDocumentV3{}, ErrHTTPInvariantV3
	}
	seen := map[string]bool{}
	result := requestDocumentV3{}
	for decoder.More() {
		token, tokenErr := decoder.Token()
		key, ok := token.(string)
		if tokenErr != nil || !ok || seen[key] {
			return requestDocumentV3{}, ErrHTTPInvariantV3
		}
		seen[key] = true
		var value *string
		if err = decoder.Decode(&value); err != nil || value == nil {
			return requestDocumentV3{}, ErrHTTPInvariantV3
		}
		switch key {
		case "intent_id":
			result.IntentID = *value
		case "effect_id":
			result.EffectID = *value
		case "principal_id":
			result.PrincipalID = *value
		case "canonical_request_base64":
			result.CanonicalRequestBase64 = *value
		default:
			return requestDocumentV3{}, ErrHTTPInvariantV3
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') || len(seen) != 4 {
		return requestDocumentV3{}, ErrHTTPInvariantV3
	}
	if _, err = decoder.Token(); !errors.Is(err, io.EOF) {
		return requestDocumentV3{}, ErrHTTPInvariantV3
	}
	return result, nil
}

func validIdentityV3(value string, maximum int) bool {
	if len(value) < 3 || len(value) > maximum {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
			(index > 0 && (character == '.' || character == '_' || character == ':' || character == '-')) {
			continue
		}
		return false
	}
	return !strings.HasSuffix(value, ".") && !strings.HasSuffix(value, "_") &&
		!strings.HasSuffix(value, ":") && !strings.HasSuffix(value, "-")
}

func writeV3(response http.ResponseWriter, status int, code string) {
	response.WriteHeader(status)
	_, _ = io.WriteString(response, `{"status":"`+code+`","retry_mutation":false}`)
}
