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

type schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake struct {
	mu           sync.Mutex
	trace        []string
	panicAcquire bool
}

func (*schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	return sha256.Sum256([]byte("pg16-controller-journal-authority"))
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) append(operation string) {
	host.mu.Lock()
	host.trace = append(host.trace, operation)
	host.mu.Unlock()
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) snapshot() []string {
	host.mu.Lock()
	defer host.mu.Unlock()
	return append([]string(nil), host.trace...)
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) acquireChangeLease(
	ctx context.Context,
	requestID [sha256.Size]byte,
	sessionID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
) ([sha256.Size]byte, error) {
	host.append("acquire-change")
	if host.panicAcquire {
		panic("ambiguous host acquire")
	}
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		sessionID == ([sha256.Size]byte{}) || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		return [sha256.Size]byte{}, errors.New("host acquire refused")
	}
	return sha256.Sum256([]byte("controller-executor-host-change-lease")), nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) fenceCredentials(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	host.append("fence-credentials")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, errors.New("host credential fence refused")
	}
	receipt := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	receipt.adminControlSession = schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector)
	receipt.adminSessionSHA256 = schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(
		receipt.adminControlSession,
	)
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt)
	return receipt, nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) attestPinnedAdminSessionCandidate(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	host.append("attest-pinned-admin")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return postgresControlSessionIdentity{}, errors.New("host pinned administrator attestation refused")
	}
	return schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector), nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) terminateExactControlSessionsCandidate(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	host.append("terminate-control-sessions")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		validateSchema56PostgresExternalAdminPlaneControlSessionTerminationRosterCandidate(
			selector, schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector), sessions,
		) != nil || schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return errors.New("host exact control-session termination refused")
	}
	return nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) closeAdmission(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	host.append("close-admission")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, credential) != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, errors.New("host admission close refused")
	}
	return schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential), nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) releaseChangeLease(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	host.append("release-change")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return errors.New("host change release refused")
	}
	return nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) failStopChangeLease(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	host.append("fail-stop-change")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return errors.New("host change fail-stop refused")
	}
	return nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) acquireCrashOwner(
	ctx context.Context,
	requestID [sha256.Size]byte,
	sessionID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
) ([sha256.Size]byte, error) {
	host.append("acquire-crash")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) || sessionID == ([sha256.Size]byte{}) ||
		stoppedReceiptSHA256 == ([sha256.Size]byte{}) || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		return [sha256.Size]byte{}, errors.New("host crash acquire refused")
	}
	return sha256.Sum256([]byte("controller-executor-host-crash-owner")), nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) releaseCrashOwner(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) error {
	host.append("release-crash")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(selector, evidence.stoppedReceiptSHA256, evidence) != nil {
		return errors.New("host crash release refused")
	}
	return nil
}

func (host *schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	host.append("terminate-crash-control-sessions")
	if ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil || schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil {
		return errors.New("host exact crash control-session termination refused")
	}
	return nil
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorPG16(t *testing.T) {
	databaseURL, _ := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()
	authority := sha256.Sum256([]byte("pg16-controller-journal-authority"))
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.active(ctx); err != nil || found {
		t.Fatalf("executor fixture active found/err=%v/%v", found, err)
	}
	host := &schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake{}
	executor, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate(store, host)
	if err != nil {
		t.Fatal(err)
	}
	selector, _, _, controlSessions :=
		schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	selectorHex := hex.EncodeToString(selectorRaw)

	acquireRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireAcquireChange, "acquire-change",
	)
	acquireRequest.SelectorHex = selectorHex
	acquireResponse, err := executor.executeControllerOperation(ctx, acquireRequest)
	if err != nil || acquireResponse.SessionID == "" || acquireResponse.SessionKey == "" || acquireResponse.LeaseEvidenceHex == "" {
		t.Fatalf("executor acquire response/err=%+v/%v", acquireResponse, err)
	}
	leaseRaw, err := hex.DecodeString(acquireResponse.LeaseEvidenceHex)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, leaseRaw)
	if err != nil {
		t.Fatal(err)
	}
	credential := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, lease)
	credentialRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, lease, credential)
	if err != nil {
		t.Fatal(err)
	}

	outOfOrder := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission, "out-of-order-close",
	)
	outOfOrder.SelectorHex = selectorHex
	outOfOrder.SessionID = acquireResponse.SessionID
	outOfOrder.SessionKey = acquireResponse.SessionKey
	outOfOrder.LeaseEvidenceHex = acquireResponse.LeaseEvidenceHex
	outOfOrder.CredentialReceiptHex = hex.EncodeToString(credentialRaw)
	if _, err := executor.executeControllerOperation(ctx, outOfOrder); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate,
	) || len(host.snapshot()) != 1 {
		t.Fatalf("out-of-order close err/trace=%v/%v", err, host.snapshot())
	}

	fenceRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials, "fence-credentials",
	)
	fenceRequest.SelectorHex = selectorHex
	fenceRequest.SessionID = acquireResponse.SessionID
	fenceRequest.SessionKey = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("wrong-executor-key")
	fenceRequest.LeaseEvidenceHex = acquireResponse.LeaseEvidenceHex
	if _, err := executor.executeControllerOperation(ctx, fenceRequest); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate,
	) || len(host.snapshot()) != 1 {
		t.Fatalf("wrong-key fence err/trace=%v/%v", err, host.snapshot())
	}
	fenceRequest.SessionKey = acquireResponse.SessionKey
	fenceResponse, err := executor.executeControllerOperation(ctx, fenceRequest)
	if err != nil || fenceResponse.CredentialReceiptHex == "" {
		t.Fatalf("credential fence response/err=%+v/%v", fenceResponse, err)
	}

	closeRequest := outOfOrder
	closeRequest.RequestID = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("executor-close-admission")
	closeRequest.CredentialReceiptHex = fenceResponse.CredentialReceiptHex
	closeResponse, err := executor.executeControllerOperation(ctx, closeRequest)
	if err != nil || closeResponse.HBAReceiptHex == "" {
		t.Fatalf("admission close response/err=%+v/%v", closeResponse, err)
	}
	pinnedRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin, "attest-pinned-admin",
	)
	pinnedRequest.SelectorHex = selectorHex
	pinnedRequest.SessionID = acquireResponse.SessionID
	pinnedRequest.SessionKey = acquireResponse.SessionKey
	pinnedRequest.LeaseEvidenceHex = acquireResponse.LeaseEvidenceHex
	pinnedResponse, err := executor.executeControllerOperation(ctx, pinnedRequest)
	if err != nil || pinnedResponse.PinnedAdminSessionHex == "" {
		t.Fatalf("pinned administrator response/err=%+v/%v", pinnedResponse, err)
	}
	pinnedRaw, err := hex.DecodeString(pinnedResponse.PinnedAdminSessionHex)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolWireDecodePinnedAdminSessionCandidate(
		selector, lease, pinnedRaw,
	); err != nil {
		t.Fatal(err)
	}
	controlsRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeControlSessionsCandidate(
		selector, lease, controlSessions,
	)
	if err != nil {
		t.Fatal(err)
	}
	terminateRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireTerminateControls, "terminate-control-sessions",
	)
	terminateRequest.SelectorHex = selectorHex
	terminateRequest.SessionID = acquireResponse.SessionID
	terminateRequest.SessionKey = acquireResponse.SessionKey
	terminateRequest.LeaseEvidenceHex = acquireResponse.LeaseEvidenceHex
	terminateRequest.ControlSessionsHex = hex.EncodeToString(controlsRaw)
	if response, err := executor.executeControllerOperation(ctx, terminateRequest); err != nil ||
		response != (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}) {
		t.Fatalf("control-session termination response/err=%+v/%v", response, err)
	}
	roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
	passwordRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleACL,
	)
	if err != nil {
		t.Fatal(err)
	}
	passwordRequestRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodePasswordNullRequest(passwordRequest)
	if err != nil {
		t.Fatal(err)
	}
	attestRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull, "attest-password-null",
	)
	attestRequest.SelectorHex = selectorHex
	attestRequest.SessionID = acquireResponse.SessionID
	attestRequest.SessionKey = acquireResponse.SessionKey
	attestRequest.LeaseEvidenceHex = acquireResponse.LeaseEvidenceHex
	attestRequest.PasswordNullRequestHex = hex.EncodeToString(passwordRequestRaw)
	attestResponse, err := executor.executeControllerOperation(ctx, attestRequest)
	if err != nil || attestResponse.PasswordNullAttestationHex == "" {
		t.Fatalf("password-null response/err=%+v/%v", attestResponse, err)
	}
	attestationRaw, err := hex.DecodeString(attestResponse.PasswordNullAttestationHex)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodePasswordNullAttestationCandidate(
		passwordRequest, attestationRaw,
	); err != nil {
		t.Fatal(err)
	}

	releaseRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireReleaseChange, "release-change",
	)
	releaseRequest.SessionID = acquireResponse.SessionID
	releaseRequest.SessionKey = acquireResponse.SessionKey
	if _, err := executor.executeControllerOperation(ctx, releaseRequest); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.executeControllerOperation(ctx, releaseRequest); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate,
	) {
		t.Fatalf("release replay=%v", err)
	}

	stopped := sha256.Sum256([]byte("controller-executor-stopped-receipt"))
	crashRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash, "acquire-crash",
	)
	crashRequest.SelectorHex = selectorHex
	crashRequest.StoppedReceiptSHA256 = hex.EncodeToString(stopped[:])
	crashResponse, err := executor.executeControllerOperation(ctx, crashRequest)
	if err != nil || crashResponse.SessionID == "" || crashResponse.SessionKey == "" ||
		crashResponse.CrashOwnerEvidenceHex == "" {
		t.Fatalf("crash acquire response/err=%+v/%v", crashResponse, err)
	}
	crashEvidenceRaw, err := hex.DecodeString(crashResponse.CrashOwnerEvidenceHex)
	if err != nil {
		t.Fatal(err)
	}
	crashEvidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashOwnerEvidence(
		selector, stopped, crashEvidenceRaw,
	)
	if err != nil {
		t.Fatal(err)
	}
	crashControlsRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashControlSessionsCandidate(
		selector, crashEvidence, controlSessions,
	)
	if err != nil {
		t.Fatal(err)
	}
	terminateCrashRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireTerminateCrashControls, "terminate-crash-control-sessions",
	)
	terminateCrashRequest.SelectorHex = selectorHex
	terminateCrashRequest.SessionID = crashResponse.SessionID
	terminateCrashRequest.SessionKey = crashResponse.SessionKey
	terminateCrashRequest.CrashOwnerEvidenceHex = crashResponse.CrashOwnerEvidenceHex
	terminateCrashRequest.ControlSessionsHex = hex.EncodeToString(crashControlsRaw)
	if response, err := executor.executeControllerOperation(ctx, terminateCrashRequest); err != nil ||
		response != (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}) {
		t.Fatalf("crash control-session termination response/err=%+v/%v", response, err)
	}
	releaseCrashRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash, "release-crash",
	)
	releaseCrashRequest.SessionID = crashResponse.SessionID
	releaseCrashRequest.SessionKey = crashResponse.SessionKey
	if _, err := executor.executeControllerOperation(ctx, releaseCrashRequest); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.active(ctx); err != nil || found {
		t.Fatalf("executor final active found/err=%v/%v", found, err)
	}
	wantTrace := []string{
		"acquire-change", "fence-credentials", "close-admission", "attest-pinned-admin", "terminate-control-sessions", "attest-password-null",
		"release-change", "acquire-crash", "terminate-crash-control-sessions", "release-crash",
	}
	gotTrace := host.snapshot()
	if len(gotTrace) != len(wantTrace) {
		t.Fatalf("host trace=%v", gotTrace)
	}
	for index := range wantTrace {
		if gotTrace[index] != wantTrace[index] {
			t.Fatalf("host trace=%v", gotTrace)
		}
	}

	panicHost := &schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake{panicAcquire: true}
	poisoned, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate(store, panicHost)
	if err != nil {
		t.Fatal(err)
	}
	panicRequest := schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
		schema56PostgresExternalAdminPlaneProtocolWireAcquireChange, "panic-acquire",
	)
	panicRequest.SelectorHex = selectorHex
	if _, err := poisoned.executeControllerOperation(ctx, panicRequest); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate,
	) {
		t.Fatalf("host panic=%v", err)
	}
	panicHost.panicAcquire = false
	panicRequest.RequestID = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("after-panic")
	if _, err := poisoned.executeControllerOperation(ctx, panicRequest); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate,
	) || len(panicHost.snapshot()) != 1 {
		t.Fatalf("poisoned executor err/trace=%v/%v", err, panicHost.snapshot())
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerExecutorPGRequest(
	operation schema56PostgresExternalAdminPlaneProtocolWireOperation,
	suffix string,
) schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate {
	return schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
		Schema:    schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation: operation,
		RequestID: schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("controller-executor-" + suffix),
	}
}
