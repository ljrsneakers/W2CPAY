package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal struct {
	mu      sync.Mutex
	records map[string]schema56PostgresExternalAdminPlaneProtocolControllerMemoryRecord
}

type schema56PostgresExternalAdminPlaneProtocolControllerMemoryRecord struct {
	key      schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate
	request  []byte
	response []byte
	pending  bool
}

func (journal *schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal) executeOnce(
	ctx context.Context,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
	request []byte,
	build func(context.Context) ([]byte, error),
) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || build == nil {
		return nil, errors.New("journal refused")
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if journal.records == nil {
		journal.records = make(map[string]schema56PostgresExternalAdminPlaneProtocolControllerMemoryRecord)
	}
	if existing, ok := journal.records[key.requestID]; ok {
		if existing.key != key || !bytes.Equal(existing.request, request) || existing.pending {
			return nil, errors.New("journal conflict")
		}
		return append([]byte(nil), existing.response...), nil
	}
	journal.records[key.requestID] = schema56PostgresExternalAdminPlaneProtocolControllerMemoryRecord{
		key: key, request: append([]byte(nil), request...), pending: true,
	}
	response, err := build(ctx)
	if err != nil {
		delete(journal.records, key.requestID)
		return nil, err
	}
	journal.records[key.requestID] = schema56PostgresExternalAdminPlaneProtocolControllerMemoryRecord{
		key: key, request: append([]byte(nil), request...), response: append([]byte(nil), response...),
	}
	return append([]byte(nil), response...), nil
}

func (journal *schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal) resolve(
	ctx context.Context,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition, []byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", nil, errors.New("journal refused")
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	record, ok := journal.records[key.requestID]
	if !ok {
		return schema56PostgresExternalAdminPlaneProtocolWireNotCommitted, nil, nil
	}
	if record.key != key {
		return "", nil, errors.New("journal conflict")
	}
	if record.pending {
		return schema56PostgresExternalAdminPlaneProtocolWirePending, nil, nil
	}
	return schema56PostgresExternalAdminPlaneProtocolWireCommitted,
		append([]byte(nil), record.response...), nil
}

type schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake struct {
	identity [sha256.Size]byte
	mu       sync.Mutex
	calls    map[schema56PostgresExternalAdminPlaneProtocolWireOperation]uint32
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake) executeControllerOperation(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	if ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, errors.New("executor refused")
	}
	executor.mu.Lock()
	if executor.calls == nil {
		executor.calls = make(map[schema56PostgresExternalAdminPlaneProtocolWireOperation]uint32)
	}
	executor.calls[request.Operation]++
	executor.mu.Unlock()
	response := schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}
	selectorRaw, _ := hex.DecodeString(request.SelectorHex)
	selector, _ := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	switch request.Operation {
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireChange:
		evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
			selector,
			sha256.Sum256([]byte("server-change-lease")),
		)
		if err != nil {
			return response, err
		}
		raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
		if err != nil {
			return response, err
		}
		response.SessionID = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("server-change-session")
		response.SessionKey = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("server-change-key")
		response.LeaseEvidenceHex = hex.EncodeToString(raw)
	case schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials:
		evidenceRaw, _ := hex.DecodeString(request.LeaseEvidenceHex)
		evidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, evidenceRaw)
		if err != nil {
			return response, err
		}
		receipt := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
		raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, receipt)
		if err != nil {
			return response, err
		}
		response.CredentialReceiptHex = hex.EncodeToString(raw)
	case schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission:
		evidenceRaw, _ := hex.DecodeString(request.LeaseEvidenceHex)
		evidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, evidenceRaw)
		if err != nil {
			return response, err
		}
		credentialRaw, _ := hex.DecodeString(request.CredentialReceiptHex)
		credential, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(selector, evidence, credentialRaw)
		if err != nil {
			return response, err
		}
		receipt := schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential)
		raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeHBAReceipt(evidence, credential, receipt)
		if err != nil {
			return response, err
		}
		response.HBAReceiptHex = hex.EncodeToString(raw)
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash:
		stoppedRaw, _ := hex.DecodeString(request.StoppedReceiptSHA256)
		var stopped [sha256.Size]byte
		copy(stopped[:], stoppedRaw)
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stopped,
			sha256.Sum256([]byte("server-crash-owner")),
			31,
			executor.identity,
		)
		if err != nil {
			return response, err
		}
		raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashOwnerEvidence(selector, stopped, evidence)
		if err != nil {
			return response, err
		}
		response.SessionID = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("server-crash-session")
		response.SessionKey = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("server-crash-key")
		response.CrashOwnerEvidenceHex = hex.EncodeToString(raw)
	case schema56PostgresExternalAdminPlaneProtocolWireReleaseChange,
		schema56PostgresExternalAdminPlaneProtocolWireFailStopChange,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash:
	default:
		return response, errors.New("unknown operation")
	}
	return response, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake) callCount(
	operation schema56PostgresExternalAdminPlaneProtocolWireOperation,
) uint32 {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	return executor.calls[operation]
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPServerEndToEndSessions(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	journal := &schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal{}
	executor := &schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake{identity: pki.authority}
	var handler *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate
	server := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestServer(t, pki, func(writer http.ResponseWriter, request *http.Request) {
		handler.ServeHTTP(writer, request)
	})
	defer server.Close()
	client, _ := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestClient(t, pki, server, pki.serverPin)
	handler = schema56PostgresExternalAdminPlaneProtocolHTTPServerForTest(t, pki, journal, executor, client.endpoint.Host, [sha256.Size]byte{})
	transport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(client, 2*time.Second, 3)
	if err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	leaseContext, changeInterface, err := transport.acquireChangeLease(context.Background(), selector)
	if err != nil || leaseContext == nil {
		selectorRaw, _ := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
		probeRaw, _ := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(
			schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
				Schema:      schema56PostgresExternalAdminPlaneProtocolWireSchema,
				Operation:   schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
				RequestID:   schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("server-probe"),
				SelectorHex: hex.EncodeToString(selectorRaw),
			},
		)
		t.Fatalf("%v; %s", err, schema56PostgresExternalAdminPlaneProtocolHTTPProbe(t, client, probeRaw))
	}
	change := changeInterface.(*schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate)
	evidence, err := change.leaseEvidence()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := change.fenceCredentials(context.Background(), selector, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := change.closeHostAdmission(context.Background(), selector, evidence, credential); err != nil {
		t.Fatal(err)
	}
	if err := change.releaseMaintainingClosedAdmission(context.Background()); err != nil {
		t.Fatal(err)
	}
	stopped := sha256.Sum256([]byte("server-stopped"))
	_, crashInterface, err := transport.acquireCrashRecoveryOwner(context.Background(), selector, stopped)
	if err != nil {
		t.Fatal(err)
	}
	if err := crashInterface.releaseMaintainingClosedAdmission(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPServerExactReplayResolveAndConcurrency(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	journal := &schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal{}
	executor := &schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake{identity: pki.authority}
	var handler *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate
	server := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestServer(t, pki, func(writer http.ResponseWriter, request *http.Request) {
		handler.ServeHTTP(writer, request)
	})
	defer server.Close()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	request := schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
		Schema:      schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:   schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		RequestID:   schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("fixed-replay-request"),
		SelectorHex: hex.EncodeToString(selectorRaw),
	}
	requestRaw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	clients := make([]*schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate, 2)
	for i := range clients {
		clients[i], _ = schema56PostgresExternalAdminPlaneProtocolHTTPNewTestClient(t, pki, server, pki.serverPin)
		defer clients[i].close(context.Background())
	}
	handler = schema56PostgresExternalAdminPlaneProtocolHTTPServerForTest(t, pki, journal, executor, clients[0].endpoint.Host, [sha256.Size]byte{})
	responses := make(chan []byte, 2)
	errorsChannel := make(chan error, 2)
	for _, client := range clients {
		go func(client *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) {
			response, callErr := client.postCanonical(context.Background(), schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath, requestRaw)
			responses <- response
			errorsChannel <- callErr
		}(client)
	}
	first, second := <-responses, <-responses
	if firstErr, secondErr := <-errorsChannel, <-errorsChannel; firstErr != nil || secondErr != nil {
		t.Fatalf("concurrent replay errors %v/%v; %s", firstErr, secondErr,
			schema56PostgresExternalAdminPlaneProtocolHTTPProbe(t, clients[0], requestRaw))
	}
	if !bytes.Equal(first, second) || executor.callCount(schema56PostgresExternalAdminPlaneProtocolWireAcquireChange) != 1 {
		t.Fatalf("exact replay equal=%v calls=%d", bytes.Equal(first, second), executor.callCount(schema56PostgresExternalAdminPlaneProtocolWireAcquireChange))
	}
	requestSHA := sha256.Sum256(requestRaw)
	resolve := schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
		Schema:               schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:            schema56PostgresExternalAdminPlaneProtocolWireResolve,
		RequestID:            schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("resolve-request"),
		ResolveOperation:     request.Operation,
		ResolveRequestID:     request.RequestID,
		ResolveRequestSHA256: hex.EncodeToString(requestSHA[:]),
	}
	resolveRaw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(resolve)
	if err != nil {
		t.Fatal(err)
	}
	resolvedRaw, err := clients[0].postCanonical(context.Background(), schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath, resolveRaw)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeResponse(resolvedRaw)
	if err != nil || resolved.Disposition != schema56PostgresExternalAdminPlaneProtocolWireCommitted {
		t.Fatalf("resolve disposition=%s err=%v", resolved.Disposition, err)
	}
	committed, err := hex.DecodeString(resolved.CommittedResponseHex)
	if err != nil || !bytes.Equal(committed, first) {
		t.Fatalf("resolved exact response equal=%v err=%v", bytes.Equal(committed, first), err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPServerRejectsAuthenticationAndDigestDrift(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	journal := &schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal{}
	executor := &schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake{identity: pki.authority}
	wrongPin := sha256.Sum256([]byte("wrong-client-pin"))
	authority := pki.serverName + ":443"
	handler := schema56PostgresExternalAdminPlaneProtocolHTTPServerForTest(t, pki, journal, executor, authority, wrongPin)
	requestRaw := schema56PostgresExternalAdminPlaneProtocolHTTPServerAcquireRequestForTest(t)
	request := schema56PostgresExternalAdminPlaneProtocolHTTPServerDirectRequest(pki, authority, requestRaw)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden || executor.callCount(schema56PostgresExternalAdminPlaneProtocolWireAcquireChange) != 0 {
		t.Fatalf("wrong client pin status/calls=%d/%d", recorder.Code, executor.callCount(schema56PostgresExternalAdminPlaneProtocolWireAcquireChange))
	}

	handler = schema56PostgresExternalAdminPlaneProtocolHTTPServerForTest(t, pki, journal, executor, authority, [sha256.Size]byte{})
	request = schema56PostgresExternalAdminPlaneProtocolHTTPServerDirectRequest(pki, authority, requestRaw)
	request.Header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader,
		schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("wrong-request-digest"))
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || executor.callCount(schema56PostgresExternalAdminPlaneProtocolWireAcquireChange) != 0 {
		t.Fatalf("wrong digest status/calls=%d/%d", recorder.Code, executor.callCount(schema56PostgresExternalAdminPlaneProtocolWireAcquireChange))
	}
}

func schema56PostgresExternalAdminPlaneProtocolHTTPServerAcquireRequestForTest(t *testing.T) []byte {
	t.Helper()
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(
		schema56PostgresExternalAdminPlaneValidSelector(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:      schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:   schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
			RequestID:   schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("direct-request"),
			SelectorHex: hex.EncodeToString(selectorRaw),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func schema56PostgresExternalAdminPlaneProtocolHTTPServerDirectRequest(
	pki schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI,
	authority string,
	raw []byte,
) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "https://"+authority+schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath, bytes.NewReader(raw))
	request.Host = authority
	request.URL.Scheme = ""
	request.URL.Host = ""
	request.Proto = "HTTP/1.1"
	request.ProtoMajor = 1
	request.ProtoMinor = 1
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader, hex.EncodeToString(pki.authority[:]))
	digest := sha256.Sum256(raw)
	request.Header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader, hex.EncodeToString(digest[:]))
	request.TLS = &tls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true, ServerName: pki.serverName,
		NegotiatedProtocol: "http/1.1", NegotiatedProtocolIsMutual: true,
		PeerCertificates: []*x509.Certificate{pki.client.Leaf},
		VerifiedChains:   [][]*x509.Certificate{{pki.client.Leaf}},
	}
	return request
}

func schema56PostgresExternalAdminPlaneProtocolHTTPServerForTest(
	t *testing.T,
	pki schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI,
	journal *schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal,
	executor *schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake,
	authority string,
	clientPin [sha256.Size]byte,
) *schema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate {
	t.Helper()
	if clientPin == ([sha256.Size]byte{}) {
		clientPin = sha256.Sum256(pki.client.Leaf.RawSubjectPublicKeyInfo)
	}
	handler, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate(
		journal,
		executor,
		schema56PostgresExternalAdminPlaneProtocolHTTPServerConfigCandidate{
			authority: authority, serverName: pki.serverName,
			externalAuthoritySHA256: pki.authority, clientLeafSPKISHA256: clientPin,
			mutationTimeout: 2 * time.Second, resolveTimeout: time.Second,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}
