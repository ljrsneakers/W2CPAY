package finalityanchorwitnesshttpv2

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

type HandlerV2 struct {
	registry *PeerRegistryV2
	config   HandlerConfigV2
}

func NewHandlerV2(registry *PeerRegistryV2, config HandlerConfigV2) (*HandlerV2, error) {
	if registry == nil || !validEndpointIdentityV2(config.Authority, config.ServerName) ||
		config.MutationTimeout <= 0 || config.MutationTimeout >= finalityanchorexactledgerv2.MaximumFactoryDurationV2 ||
		config.ResolveTimeout <= 0 || config.ResolveTimeout > config.MutationTimeout {
		return nil, ErrConfigurationV2
	}
	return &HandlerV2{registry: registry, config: config}, nil
}

func (handler *HandlerV2) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	prepareResponseHeadersV2(writer.Header())
	if handler == nil || handler.registry == nil || request == nil {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	request.Close = true
	entry, status := handler.authenticateRequestV2(request)
	if status != 0 {
		writeEmptyV2(writer, status)
		return
	}
	permission, status := routePermissionV2(request)
	if status != 0 {
		if status == http.StatusMethodNotAllowed {
			writer.Header().Set("Allow", http.MethodPost)
		}
		writeEmptyV2(writer, status)
		return
	}
	if !entry.permitsV2(permission) {
		writeEmptyV2(writer, http.StatusForbidden)
		return
	}
	if status = validateFramingV2(request); status != 0 {
		writeEmptyV2(writer, status)
		return
	}
	raw, status := readBodyV2(writer, request)
	if status != 0 {
		writeEmptyV2(writer, status)
		return
	}
	if request.URL.Path == ResolvePathV2 {
		handler.resolveV2(writer, request.Context(), entry, raw)
		return
	}
	handler.mutateV2(writer, request.Context(), entry, request.URL.Path, raw)
}

func (handler *HandlerV2) authenticateRequestV2(request *http.Request) (peerEntryV2, int) {
	if request.TLS == nil || !request.TLS.HandshakeComplete || request.TLS.ServerName != handler.config.ServerName ||
		request.TLS.NegotiatedProtocol != "http/1.1" || request.ProtoMajor != 1 || request.ProtoMinor != 1 {
		return peerEntryV2{}, http.StatusForbidden
	}
	if request.Host != handler.config.Authority {
		return peerEntryV2{}, http.StatusMisdirectedRequest
	}
	if request.URL == nil || request.URL.IsAbs() || request.URL.Opaque != "" || request.URL.RawPath != "" ||
		request.URL.RawQuery != "" || request.URL.Fragment != "" {
		return peerEntryV2{}, http.StatusBadRequest
	}
	if hasForwardedIdentityV2(request.Header) {
		return peerEntryV2{}, http.StatusBadRequest
	}
	entry, err := handler.registry.lookupConnectionV2(*request.TLS)
	if err != nil {
		return peerEntryV2{}, http.StatusForbidden
	}
	return entry, 0
}

func routePermissionV2(request *http.Request) (PermissionV2, int) {
	var permission PermissionV2
	switch request.URL.Path {
	case PreparePathV2:
		permission = PermitPrepareV2
	case FinalizePathV2:
		permission = PermitFinalizeV2
	case ResolvePathV2:
		permission = PermitResolveV2
	default:
		return 0, http.StatusNotFound
	}
	if request.Method != http.MethodPost {
		return 0, http.StatusMethodNotAllowed
	}
	return permission, 0
}

func validateFramingV2(request *http.Request) int {
	return validateFramingLimitV2(request, MaximumBodyV2)
}

func validateFramingLimitV2(request *http.Request, maximum int64) int {
	if len(request.TransferEncoding) != 0 || request.ContentLength <= 0 {
		return http.StatusBadRequest
	}
	if request.ContentLength > maximum {
		return http.StatusRequestEntityTooLarge
	}
	if len(request.Header.Values("Content-Type")) != 1 ||
		headerPresentV2(request.Header, "Content-Encoding") ||
		headerPresentV2(request.Header, "Expect") ||
		headerPresentV2(request.Header, "Trailer") || len(request.Trailer) != 0 ||
		headerPresentV2(request.Header, "Upgrade") ||
		headerPresentV2(request.Header, "TE") ||
		headerPresentV2(request.Header, "Connection") {
		return http.StatusBadRequest
	}
	mediaType, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(parameters) != 0 {
		return http.StatusUnsupportedMediaType
	}
	return 0
}

func headerPresentV2(header http.Header, name string) bool {
	_, present := header[http.CanonicalHeaderKey(name)]
	return present
}

func readBodyV2(writer http.ResponseWriter, request *http.Request) ([]byte, int) {
	return readBodyLimitV2(writer, request, MaximumBodyV2)
}

func readBodyLimitV2(writer http.ResponseWriter, request *http.Request, maximum int64) ([]byte, int) {
	defer request.Body.Close()
	limited := http.MaxBytesReader(writer, request.Body, maximum)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, http.StatusRequestEntityTooLarge
		}
		return nil, http.StatusBadRequest
	}
	if len(raw) == 0 || int64(len(raw)) != request.ContentLength {
		return nil, http.StatusBadRequest
	}
	return raw, 0
}

func (handler *HandlerV2) mutateV2(
	writer http.ResponseWriter,
	parent context.Context,
	entry peerEntryV2,
	path string,
	raw []byte,
) {
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(raw)
	expectedOperation := finalityanchorexactresultv2.OperationPrepare
	if path == FinalizePathV2 {
		expectedOperation = finalityanchorexactresultv2.OperationFinalize
	}
	if err != nil || request.Operation != expectedOperation {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	requestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(raw)
	if err != nil {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	// Once the complete canonical request has been authenticated and accepted,
	// client disconnect must not cancel a COMMIT in flight. The server owns one
	// bounded attempt; any lost response is recovered only through Resolve.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), handler.config.MutationTimeout)
	defer cancel()
	outcome, err := entry.service.backend.executeV2(ctx, expectedOperation, raw)
	if err != nil {
		writeEmptyV2(writer, backendErrorStatusV2(err))
		return
	}
	handler.writeOutcomeV2(writer, outcome, expectedBindingV2{
		principalID: entry.service.principalID, idempotencyKey: request.IdempotencyKey,
		operation: expectedOperation, requestDigest: requestDigest,
	}, false)
}

func (handler *HandlerV2) resolveV2(
	writer http.ResponseWriter,
	parent context.Context,
	entry peerEntryV2,
	raw []byte,
) {
	query, err := finalityanchorexactresultv2.ParseCanonicalResultQueryV1(raw)
	if err != nil {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(parent, handler.config.ResolveTimeout)
	defer cancel()
	outcome, err := entry.service.backend.resolveV2(ctx, raw)
	if err != nil {
		writeEmptyV2(writer, backendErrorStatusV2(err))
		return
	}
	handler.writeOutcomeV2(writer, outcome, expectedBindingV2{
		principalID: entry.service.principalID, idempotencyKey: query.IdempotencyKey,
		operation: query.Operation, requestDigest: query.MutationRequestSHA256,
	}, true)
}

type expectedBindingV2 struct {
	principalID    string
	idempotencyKey string
	operation      string
	requestDigest  string
}

func (handler *HandlerV2) writeOutcomeV2(
	writer http.ResponseWriter,
	outcome backendOutcomeV2,
	expected expectedBindingV2,
	resolve bool,
) {
	switch outcome.kind {
	case finalityanchorexactledgerv2.OutcomeAppliedV2:
		if resolve {
			writeEmptyV2(writer, http.StatusInternalServerError)
			return
		}
		writeCommittedRecordV2(writer, outcome, expected)
	case finalityanchorexactledgerv2.OutcomeReplayV2:
		writeCommittedRecordV2(writer, outcome, expected)
	case finalityanchorexactledgerv2.OutcomeConflictV2:
		writeEmptyV2(writer, http.StatusConflict)
	case finalityanchorexactledgerv2.OutcomeGoneV2:
		writeEmptyV2(writer, http.StatusGone)
	case finalityanchorexactledgerv2.OutcomeNotFoundV2:
		if resolve {
			writeEmptyV2(writer, http.StatusNotFound)
			return
		}
		writeEmptyV2(writer, http.StatusInternalServerError)
	case finalityanchorexactledgerv2.OutcomeUnavailableV2:
		writeEmptyV2(writer, http.StatusServiceUnavailable)
	default:
		writeEmptyV2(writer, http.StatusInternalServerError)
	}
}

func writeCommittedRecordV2(
	writer http.ResponseWriter,
	outcome backendOutcomeV2,
	expected expectedBindingV2,
) {
	if len(outcome.recordRaw) == 0 || len(outcome.recordRaw) > MaximumBodyV2 ||
		outcome.principalID != expected.principalID || outcome.idempotencyKey != expected.idempotencyKey ||
		outcome.operation != expected.operation || !sameDigestV2(outcome.requestDigest, expected.requestDigest) {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(outcome.recordRaw)
	if err != nil {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	key, err := record.KeyV2()
	if err != nil {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	fields, err := key.FieldsV2()
	if err != nil {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	operation, operationErr := record.OperationV2()
	requestDigest, digestErr := record.RequestSHA256V2()
	canonical, canonicalErr := record.CanonicalCopyV2()
	if operationErr != nil || digestErr != nil || canonicalErr != nil ||
		fields.PrincipalID != expected.principalID || fields.IdempotencyKey != expected.idempotencyKey ||
		operation != expected.operation || !sameDigestV2(requestDigest, expected.requestDigest) ||
		!bytes.Equal(canonical, outcome.recordRaw) {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Content-Length", strconv.Itoa(len(canonical)))
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(canonical)
}

func backendErrorStatusV2(err error) int {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return http.StatusServiceUnavailable
	}
	if finalityanchorexactledgerv2.ClassOf(err) == finalityanchorexactledgerv2.FailureBinding {
		return http.StatusForbidden
	}
	return http.StatusInternalServerError
}

func hasForwardedIdentityV2(header http.Header) bool {
	for _, name := range []string{
		"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
		"X-Forwarded-Client-Cert", "X-Client-Cert", "X-Principal-ID", "X-W2CPAY-Principal",
	} {
		if _, present := header[http.CanonicalHeaderKey(name)]; present {
			return true
		}
	}
	return false
}

func prepareResponseHeadersV2(header http.Header) {
	header.Set("Cache-Control", "no-store")
	header.Set("Connection", "close")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Del("Content-Encoding")
}

func writeEmptyV2(writer http.ResponseWriter, status int) {
	writer.Header().Del("Content-Type")
	writer.Header().Set("Content-Length", "0")
	writer.WriteHeader(status)
}

func sameDigestV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
