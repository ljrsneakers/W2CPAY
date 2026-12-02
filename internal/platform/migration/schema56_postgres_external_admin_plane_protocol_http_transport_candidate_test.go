package migration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"
)

type schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake struct {
	identity        [sha256.Size]byte
	failOperation   schema56PostgresExternalAdminPlaneProtocolWireOperation
	disposition     schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition
	pendingCount    uint32
	responseMutator func(*schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate)

	mu        sync.Mutex
	calls     []schema56PostgresExternalAdminPlaneProtocolWireOperation
	committed map[string][]byte
}

func (fake *schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if fake == nil {
		return [sha256.Size]byte{}
	}
	return fake.identity
}

func (fake *schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake) postCanonical(
	ctx context.Context,
	path string,
	raw []byte,
) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("context refused")
	}
	request, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeRequest(raw)
	if err != nil {
		return nil, err
	}
	fake.mu.Lock()
	fake.calls = append(fake.calls, request.Operation)
	fake.mu.Unlock()
	if request.Operation == schema56PostgresExternalAdminPlaneProtocolWireResolve {
		if path != schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath {
			return nil, errors.New("wrong resolve path")
		}
		return fake.resolve(raw, request)
	}
	responseRaw, err := fake.mutationResponse(path, raw, request)
	if err != nil {
		return nil, err
	}
	fake.mu.Lock()
	if fake.committed == nil {
		fake.committed = make(map[string][]byte)
	}
	fake.committed[request.RequestID] = append([]byte(nil), responseRaw...)
	fail := request.Operation == fake.failOperation
	if fail {
		fake.failOperation = ""
	}
	fake.mu.Unlock()
	if fail {
		return nil, errors.New("simulated unknown commit")
	}
	return responseRaw, nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake) mutationResponse(
	path string,
	raw []byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) ([]byte, error) {
	pathForOperation := map[schema56PostgresExternalAdminPlaneProtocolWireOperation]string{
		schema56PostgresExternalAdminPlaneProtocolWireAcquireChange:          schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath,
		schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials:       schema56PostgresExternalAdminPlaneProtocolHTTPFenceCredentialsPath,
		schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission:         schema56PostgresExternalAdminPlaneProtocolHTTPCloseAdmissionPath,
		schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin:      schema56PostgresExternalAdminPlaneProtocolHTTPAttestPinnedAdminPath,
		schema56PostgresExternalAdminPlaneProtocolWireTerminateControls:      schema56PostgresExternalAdminPlaneProtocolHTTPTerminateControlsPath,
		schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull:     schema56PostgresExternalAdminPlaneProtocolHTTPAttestPasswordNullPath,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseChange:          schema56PostgresExternalAdminPlaneProtocolHTTPReleaseChangePath,
		schema56PostgresExternalAdminPlaneProtocolWireFailStopChange:         schema56PostgresExternalAdminPlaneProtocolHTTPFailStopChangePath,
		schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash:           schema56PostgresExternalAdminPlaneProtocolHTTPAcquireCrashPath,
		schema56PostgresExternalAdminPlaneProtocolWireTerminateCrashControls: schema56PostgresExternalAdminPlaneProtocolHTTPTerminateCrashControlsPath,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash:           schema56PostgresExternalAdminPlaneProtocolHTTPReleaseCrashPath,
	}
	if pathForOperation[request.Operation] != path {
		return nil, errors.New("wrong mutation path")
	}
	requestSHA := sha256.Sum256(raw)
	response := schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		Schema:        schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:     request.Operation,
		RequestID:     request.RequestID,
		RequestSHA256: hex.EncodeToString(requestSHA[:]),
	}
	selectorRaw, _ := hex.DecodeString(request.SelectorHex)
	selector, _ := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	switch request.Operation {
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireChange:
		evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(selector, sha256.Sum256([]byte("remote-lease")))
		if err != nil {
			return nil, err
		}
		evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
		if err != nil {
			return nil, err
		}
		response.SessionID = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("change-session")
		response.SessionKey = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("change-key")
		response.LeaseEvidenceHex = hex.EncodeToString(evidenceRaw)
	case schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials:
		evidenceRaw, _ := hex.DecodeString(request.LeaseEvidenceHex)
		evidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, evidenceRaw)
		if err != nil {
			return nil, err
		}
		receipt := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
		receipt.adminControlSession = schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector)
		receipt.adminSessionSHA256 = schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(
			receipt.adminControlSession,
		)
		receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt)
		receiptRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, receipt)
		if err != nil {
			return nil, err
		}
		response.CredentialReceiptHex = hex.EncodeToString(receiptRaw)
	case schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission:
		evidenceRaw, _ := hex.DecodeString(request.LeaseEvidenceHex)
		evidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, evidenceRaw)
		if err != nil {
			return nil, err
		}
		credentialRaw, _ := hex.DecodeString(request.CredentialReceiptHex)
		credential, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(selector, evidence, credentialRaw)
		if err != nil {
			return nil, err
		}
		receipt := schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential)
		receiptRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeHBAReceipt(evidence, credential, receipt)
		if err != nil {
			return nil, err
		}
		response.HBAReceiptHex = hex.EncodeToString(receiptRaw)
	case schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin:
		evidenceRaw, _ := hex.DecodeString(request.LeaseEvidenceHex)
		evidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, evidenceRaw)
		if err != nil {
			return nil, err
		}
		identityRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodePinnedAdminSessionCandidate(
			selector, evidence, schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector),
		)
		if err != nil {
			return nil, err
		}
		response.PinnedAdminSessionHex = hex.EncodeToString(identityRaw)
	case schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull:
		proofRaw, _ := hex.DecodeString(request.PasswordNullRequestHex)
		proofRequest, err := schema56PostgresExternalAdminPlaneProtocolWireDecodePasswordNullRequest(selector, proofRaw)
		if err != nil {
			return nil, err
		}
		attestation := schema56PostgresExternalAdminPlaneValidPasswordNullAttestationFromRequestForTest(proofRequest)
		attestationRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEncodePasswordNullAttestationCandidate(
			proofRequest, attestation,
		)
		if err != nil {
			return nil, err
		}
		response.PasswordNullAttestationHex = hex.EncodeToString(attestationRaw)
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash:
		stoppedRaw, _ := hex.DecodeString(request.StoppedReceiptSHA256)
		var stopped [sha256.Size]byte
		copy(stopped[:], stoppedRaw)
		evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			selector,
			stopped,
			sha256.Sum256([]byte("remote-crash-owner")),
			23,
			fake.identity,
		)
		if err != nil {
			return nil, err
		}
		evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashOwnerEvidence(selector, stopped, evidence)
		if err != nil {
			return nil, err
		}
		response.SessionID = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("crash-session")
		response.SessionKey = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("crash-key")
		response.CrashOwnerEvidenceHex = hex.EncodeToString(evidenceRaw)
	}
	if fake.responseMutator != nil {
		fake.responseMutator(&response)
	}
	return schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(response)
}

func (fake *schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake) resolve(
	raw []byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) ([]byte, error) {
	requestSHA := sha256.Sum256(raw)
	fake.mu.Lock()
	committed := append([]byte(nil), fake.committed[request.ResolveRequestID]...)
	disposition := fake.disposition
	if disposition == "" {
		disposition = schema56PostgresExternalAdminPlaneProtocolWireCommitted
	}
	if fake.pendingCount > 0 {
		fake.pendingCount--
		disposition = schema56PostgresExternalAdminPlaneProtocolWirePending
	}
	fake.mu.Unlock()
	response := schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		Schema:        schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:     schema56PostgresExternalAdminPlaneProtocolWireResolve,
		RequestID:     request.RequestID,
		RequestSHA256: hex.EncodeToString(requestSHA[:]),
		Disposition:   disposition,
	}
	if disposition == schema56PostgresExternalAdminPlaneProtocolWireCommitted {
		response.CommittedResponseHex = hex.EncodeToString(committed)
	}
	return schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(response)
}

func schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPTransportChangeAndCrashSessions(t *testing.T) {
	selector, _, _, crashSessions := schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	fake := &schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake{identity: selector.controllerSHA256}
	transport, err := schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(fake, time.Second, 3)
	if err != nil {
		t.Fatal(err)
	}
	leaseContext, changeInterface, err := transport.acquireChangeLease(context.Background(), selector)
	if err != nil || leaseContext == nil {
		t.Fatal(err)
	}
	change := changeInterface.(*schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate)
	evidence, err := change.leaseEvidence()
	if err != nil || !evidence.lifetime.isOpen() {
		t.Fatal(err)
	}
	credential, err := change.fenceCredentials(context.Background(), selector, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := change.closeHostAdmission(context.Background(), selector, evidence, credential); err != nil {
		t.Fatal(err)
	}
	pinned, err := change.pinnedAdminSessionIdentityCandidate(context.Background(), selector, evidence)
	if err != nil || pinned != credential.adminControlSession {
		t.Fatalf("pinned administrator transport proof=%#v/%v", pinned, err)
	}
	if err := change.releaseMaintainingClosedAdmission(context.Background()); err != nil {
		t.Fatal(err)
	}
	if evidence.lifetime.isOpen() || leaseContext.Err() == nil {
		t.Fatal("released change session remained live")
	}
	if err := change.releaseMaintainingClosedAdmission(context.Background()); err == nil {
		t.Fatal("change session release replay accepted")
	}
	failStopContext, failStopInterface, err := transport.acquireChangeLease(context.Background(), selector)
	if err != nil || failStopContext == nil {
		t.Fatal(err)
	}
	failStopSession := failStopInterface.(*schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate)
	if err := failStopSession.failStop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if failStopContext.Err() == nil {
		t.Fatal("fail-stopped change session remained live")
	}

	stopped := sha256.Sum256([]byte("stopped"))
	ownerContext, crashInterface, err := transport.acquireCrashRecoveryOwner(context.Background(), selector, stopped)
	if err != nil || ownerContext == nil {
		t.Fatal(err)
	}
	crash := crashInterface.(*schema56PostgresExternalAdminPlaneProtocolHTTPCrashSessionCandidate)
	crashEvidence, err := crash.crashOwnerEvidence()
	if err != nil {
		t.Fatal(err)
	}
	if err := crash.terminateExactCrashControlSessionsCandidate(
		context.Background(), selector, crashEvidence, crashSessions,
	); err != nil {
		t.Fatal(err)
	}
	if err := crash.terminateExactCrashControlSessionsCandidate(
		context.Background(), selector, crashEvidence, crashSessions,
	); err == nil {
		t.Fatal("crash control-session termination replay accepted")
	}
	if err := crash.releaseMaintainingClosedAdmission(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ownerContext.Err() == nil {
		t.Fatal("released crash owner context remained live")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPTransportResolvesUnknownCommit(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	fake := &schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake{
		identity:      selector.controllerSHA256,
		failOperation: schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		pendingCount:  1,
	}
	transport, err := schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(fake, time.Second, 3)
	if err != nil {
		t.Fatal(err)
	}
	_, session, err := transport.acquireChangeLease(context.Background(), selector)
	if err != nil || session == nil {
		t.Fatalf("resolved acquire err=%v session=%T", err, session)
	}
	fake.mu.Lock()
	calls := append([]schema56PostgresExternalAdminPlaneProtocolWireOperation(nil), fake.calls...)
	fake.mu.Unlock()
	if len(calls) != 3 || calls[0] != schema56PostgresExternalAdminPlaneProtocolWireAcquireChange ||
		calls[1] != schema56PostgresExternalAdminPlaneProtocolWireResolve ||
		calls[2] != schema56PostgresExternalAdminPlaneProtocolWireResolve {
		t.Fatalf("calls=%v", calls)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPTransportRejectsKnownNonCommitAndBindingMismatch(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	fake := &schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake{
		identity:      selector.controllerSHA256,
		failOperation: schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		disposition:   schema56PostgresExternalAdminPlaneProtocolWireNotCommitted,
	}
	transport, err := schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(fake, time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := transport.acquireChangeLease(context.Background(), selector); err == nil {
		t.Fatal("known non-commit accepted")
	}

	fake = &schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake{
		identity: selector.controllerSHA256,
		responseMutator: func(response *schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate) {
			response.RequestSHA256 = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("wrong-request")
		},
	}
	transport, err = schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(fake, time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := transport.acquireChangeLease(context.Background(), selector); err == nil {
		t.Fatal("response request binding mismatch accepted")
	}
}
