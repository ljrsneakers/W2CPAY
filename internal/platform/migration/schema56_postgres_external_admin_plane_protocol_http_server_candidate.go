package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane HTTP server candidate refused",
)

type schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate struct {
	operation     schema56PostgresExternalAdminPlaneProtocolWireOperation
	requestID     string
	requestSHA256 [sha256.Size]byte
}

// The journal implementation must linearize executeOnce by the complete key,
// durably bind requestRaw before invoking build at most once, and atomically
// persist the exact successful response before returning it. An existing
// request ID with a different operation, request digest, or request bytes must
// fail. resolve must perform a read-only authoritative lookup and return only
// COMMITTED with byte-identical responseRaw, NOT_COMMITTED, or PENDING.
type schema56PostgresExternalAdminPlaneProtocolControllerJournalCandidate interface {
	executeOnce(
		context.Context,
		schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
		[]byte,
		func(context.Context) ([]byte, error),
	) ([]byte, error)
	resolve(
		context.Context,
		schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
	) (schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition, []byte, error)
}

// The executor owns the real external lease, credential, HBA and crash-owner
// mutations. The server overwrites all response-binding fields and accepts
// only the operation-specific payload shape defined by the wire codec.
type schema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate interface {
	executeControllerOperation(
		context.Context,
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
	) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error)
}

type schema56PostgresExternalAdminPlaneProtocolHTTPServerConfigCandidate struct {
	authority               string
	serverName              string
	externalAuthoritySHA256 [sha256.Size]byte
	clientLeafSPKISHA256    [sha256.Size]byte
	mutationTimeout         time.Duration
	resolveTimeout          time.Duration
}

type schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate struct {
	journal                 schema56PostgresExternalAdminPlaneProtocolControllerJournalCandidate
	executor                schema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	authority               string
	serverName              string
	externalAuthoritySHA256 [sha256.Size]byte
	externalAuthorityHex    string
	clientLeafSPKISHA256    [sha256.Size]byte
	mutationTimeout         time.Duration
	resolveTimeout          time.Duration
}

func newSchema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate(
	journal schema56PostgresExternalAdminPlaneProtocolControllerJournalCandidate,
	executor schema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate,
	config schema56PostgresExternalAdminPlaneProtocolHTTPServerConfigCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(journal) ||
		schema56PostgresExternalAdminPlaneNilInterface(executor) ||
		reflect.ValueOf(journal).Kind() != reflect.Pointer ||
		reflect.ValueOf(executor).Kind() != reflect.Pointer ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPValidServerName(config.serverName) ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPValidAuthority(config.authority, config.serverName) ||
		config.externalAuthoritySHA256 == ([sha256.Size]byte{}) ||
		config.clientLeafSPKISHA256 == ([sha256.Size]byte{}) ||
		config.mutationTimeout <= 0 || config.mutationTimeout > 30*time.Second ||
		config.resolveTimeout <= 0 || config.resolveTimeout > config.mutationTimeout {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate{
		journal: journal, executor: executor,
		authority: config.authority, serverName: config.serverName,
		externalAuthoritySHA256: config.externalAuthoritySHA256,
		externalAuthorityHex:    hex.EncodeToString(config.externalAuthoritySHA256[:]),
		clientLeafSPKISHA256:    config.clientLeafSPKISHA256,
		mutationTimeout:         config.mutationTimeout, resolveTimeout: config.resolveTimeout,
	}, nil
}

func (server *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil || server == nil || request == nil || request.URL == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(server.journal) ||
		schema56PostgresExternalAdminPlaneNilInterface(server.executor) {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusServiceUnavailable)
		return
	}
	request.Close = true
	if !server.authenticate(request) {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusForbidden)
		return
	}
	operation, routeStatus := schema56PostgresExternalAdminPlaneProtocolHTTPServerRoute(request)
	if routeStatus != 0 {
		if routeStatus == http.StatusMethodNotAllowed {
			writer.Header().Set("Allow", http.MethodPost)
		}
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, routeStatus)
		return
	}
	if !server.validFraming(request) {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusBadRequest)
		return
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolHTTPServerReadBody(writer, request)
	if err != nil {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusBadRequest)
		return
	}
	requestSHA256 := sha256.Sum256(raw)
	wantRequestSHA256, err := schema56PostgresExternalAdminPlaneProtocolHTTPDecodeDigest(
		request.Header.Get(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader),
	)
	if err != nil || subtle.ConstantTimeCompare(requestSHA256[:], wantRequestSHA256[:]) != 1 {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusBadRequest)
		return
	}
	decoded, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeRequest(raw)
	if err != nil || decoded.Operation != operation {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusBadRequest)
		return
	}
	if operation == schema56PostgresExternalAdminPlaneProtocolWireResolve {
		server.serveResolve(writer, request.Context(), decoded, requestSHA256)
		return
	}
	server.serveMutation(writer, request.Context(), decoded, requestSHA256, raw)
}

func (server *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate) authenticate(request *http.Request) bool {
	if request.TLS == nil || !request.TLS.HandshakeComplete || request.TLS.Version != tls.VersionTLS13 ||
		request.TLS.DidResume || request.TLS.ServerName != server.serverName ||
		request.TLS.NegotiatedProtocol != "http/1.1" || !request.TLS.NegotiatedProtocolIsMutual ||
		len(request.TLS.VerifiedChains) == 0 || len(request.TLS.PeerCertificates) == 0 ||
		request.TLS.PeerCertificates[0] == nil || request.ProtoMajor != 1 || request.ProtoMinor != 1 ||
		request.Host != server.authority || request.URL.IsAbs() || request.URL.Opaque != "" ||
		request.URL.RawPath != "" || request.URL.RawQuery != "" || request.URL.ForceQuery || request.URL.Fragment != "" {
		return false
	}
	clientSPKI := sha256.Sum256(request.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(clientSPKI[:], server.clientLeafSPKISHA256[:]) != 1 {
		return false
	}
	authority := request.Header.Get(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader)
	if len(authority) != len(server.externalAuthorityHex) ||
		subtle.ConstantTimeCompare([]byte(authority), []byte(server.externalAuthorityHex)) != 1 {
		return false
	}
	for _, name := range []string{
		"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
		"X-Forwarded-Client-Cert", "X-Client-Cert", "X-Principal-ID",
	} {
		if _, present := request.Header[http.CanonicalHeaderKey(name)]; present {
			return false
		}
	}
	return true
}

func (server *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate) validFraming(request *http.Request) bool {
	if request.Body == nil || request.Body == http.NoBody || request.ContentLength <= 0 ||
		request.ContentLength > schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument ||
		len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 ||
		len(request.Header.Values("Accept")) != 1 || request.Header.Get("Accept") != "application/json" ||
		len(request.Header.Values("Content-Type")) != 1 || request.Header.Get("Content-Type") != "application/json" ||
		len(request.Header.Values(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader)) != 1 ||
		len(request.Header.Values(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader)) != 1 {
		return false
	}
	for name, values := range request.Header {
		if len(values) != 1 {
			return false
		}
		switch http.CanonicalHeaderKey(name) {
		case "Accept", "Content-Type", "Content-Length", "User-Agent",
			schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader,
			schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader:
		case "Connection":
			if values[0] != "close" {
				return false
			}
		default:
			return false
		}
	}
	if value, present := request.Header["User-Agent"]; present && (len(value) != 1 || value[0] != "") {
		return false
	}
	return true
}

func (server *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate) serveMutation(
	writer http.ResponseWriter,
	parent context.Context,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
	requestSHA256 [sha256.Size]byte,
	requestRaw []byte,
) {
	key := schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate{
		operation: request.Operation, requestID: request.RequestID, requestSHA256: requestSHA256,
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), server.mutationTimeout)
	defer cancel()
	responseRaw, err := server.journal.executeOnce(ctx, key, append([]byte(nil), requestRaw...), func(operationContext context.Context) ([]byte, error) {
		response, executeErr := server.executor.executeControllerOperation(operationContext, request)
		if executeErr != nil {
			return nil, executeErr
		}
		response.Schema = schema56PostgresExternalAdminPlaneProtocolWireSchema
		response.Operation = request.Operation
		response.RequestID = request.RequestID
		response.RequestSHA256 = hex.EncodeToString(requestSHA256[:])
		return schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(response)
	})
	if err != nil {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusServiceUnavailable)
		return
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
		responseRaw, request.Operation, request.RequestID, requestSHA256,
	); err != nil {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusServiceUnavailable)
		return
	}
	server.writeSuccess(writer, requestSHA256, responseRaw)
}

func (server *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate) serveResolve(
	writer http.ResponseWriter,
	parent context.Context,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
	requestSHA256 [sha256.Size]byte,
) {
	targetSHA256, err := schema56PostgresExternalAdminPlaneProtocolHTTPDecodeDigest(request.ResolveRequestSHA256)
	if err != nil {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusBadRequest)
		return
	}
	key := schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate{
		operation: request.ResolveOperation, requestID: request.ResolveRequestID, requestSHA256: targetSHA256,
	}
	ctx, cancel := context.WithTimeout(parent, server.resolveTimeout)
	defer cancel()
	disposition, committedRaw, err := server.journal.resolve(ctx, key)
	if err != nil || !schema56PostgresExternalAdminPlaneProtocolWireValidDisposition(disposition) {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusServiceUnavailable)
		return
	}
	if disposition == schema56PostgresExternalAdminPlaneProtocolWireCommitted {
		if _, err := schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
			committedRaw, key.operation, key.requestID, key.requestSHA256,
		); err != nil {
			schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusServiceUnavailable)
			return
		}
	} else if len(committedRaw) != 0 {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusServiceUnavailable)
		return
	}
	response := schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		Schema:        schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:     schema56PostgresExternalAdminPlaneProtocolWireResolve,
		RequestID:     request.RequestID,
		RequestSHA256: hex.EncodeToString(requestSHA256[:]),
		Disposition:   disposition,
	}
	if disposition == schema56PostgresExternalAdminPlaneProtocolWireCommitted {
		response.CommittedResponseHex = hex.EncodeToString(committedRaw)
	}
	responseRaw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(response)
	if err != nil {
		schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(writer, http.StatusServiceUnavailable)
		return
	}
	server.writeSuccess(writer, requestSHA256, responseRaw)
}

func (server *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate) writeSuccess(
	writer http.ResponseWriter,
	requestSHA256 [sha256.Size]byte,
	responseRaw []byte,
) {
	responseSHA256 := sha256.Sum256(responseRaw)
	header := writer.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Content-Length", strconv.Itoa(len(responseRaw)))
	header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader, server.externalAuthorityHex)
	header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader, hex.EncodeToString(requestSHA256[:]))
	header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeader, hex.EncodeToString(responseSHA256[:]))
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(responseRaw)
}

func schema56PostgresExternalAdminPlaneProtocolHTTPServerRoute(
	request *http.Request,
) (schema56PostgresExternalAdminPlaneProtocolWireOperation, int) {
	if request.Method != http.MethodPost {
		return "", http.StatusMethodNotAllowed
	}
	switch request.URL.Path {
	case schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath:
		return schema56PostgresExternalAdminPlaneProtocolWireAcquireChange, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPFenceCredentialsPath:
		return schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPCloseAdmissionPath:
		return schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPAttestPinnedAdminPath:
		return schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPTerminateControlsPath:
		return schema56PostgresExternalAdminPlaneProtocolWireTerminateControls, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPAttestPasswordNullPath:
		return schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPReleaseChangePath:
		return schema56PostgresExternalAdminPlaneProtocolWireReleaseChange, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPFailStopChangePath:
		return schema56PostgresExternalAdminPlaneProtocolWireFailStopChange, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPAcquireCrashPath:
		return schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPTerminateCrashControlsPath:
		return schema56PostgresExternalAdminPlaneProtocolWireTerminateCrashControls, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPReleaseCrashPath:
		return schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash, 0
	case schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath:
		return schema56PostgresExternalAdminPlaneProtocolWireResolve, 0
	default:
		return "", http.StatusNotFound
	}
}

func schema56PostgresExternalAdminPlaneProtocolHTTPServerReadBody(
	writer http.ResponseWriter,
	request *http.Request,
) ([]byte, error) {
	defer request.Body.Close()
	raw, err := io.ReadAll(http.MaxBytesReader(
		writer,
		request.Body,
		schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument,
	))
	if err != nil || len(raw) == 0 || int64(len(raw)) != request.ContentLength ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPCanonicalDocument(raw) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate
	}
	return raw, nil
}

func schema56PostgresExternalAdminPlaneProtocolHTTPServerWriteEmpty(
	writer http.ResponseWriter,
	status int,
) {
	if writer == nil {
		return
	}
	header := writer.Header()
	for name := range header {
		header.Del(name)
	}
	header.Set("Content-Length", "0")
	header.Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
}
