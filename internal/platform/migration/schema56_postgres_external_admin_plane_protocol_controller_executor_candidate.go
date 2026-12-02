package migration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"sync/atomic"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller executor candidate refused",
)

// The host authority is the only component allowed to assert real lease,
// credential, HBA, admission and crash-owner effects. Each method must
// linearize globally across controller processes and return only after the
// corresponding host-side fact is durable. An error or panic is ambiguous and
// must keep admission fail stopped; the executor never compensates by opening
// admission or restoring credentials.
type schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityCandidate interface {
	acquireChangeLease(
		context.Context,
		[sha256.Size]byte,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
	) ([sha256.Size]byte, error)
	fenceCredentials(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error)
	closeAdmission(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
	) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error)
	attestRolePasswordsNullCandidate(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
	) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error)
	releaseChangeLease(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) error
	failStopChangeLease(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) error
	acquireCrashOwner(
		context.Context,
		[sha256.Size]byte,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		[sha256.Size]byte,
	) ([sha256.Size]byte, error)
	releaseCrashOwner(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	) error
}

type schema56PostgresExternalAdminPlaneProtocolControllerPinnedAdminHostAuthorityCandidate interface {
	attestPinnedAdminSessionCandidate(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) (postgresControlSessionIdentity, error)
}

type schema56PostgresExternalAdminPlaneProtocolControllerControlSessionTerminatorHostAuthorityCandidate interface {
	terminateExactControlSessionsCandidate(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		[]postgresControlSessionIdentity,
	) error
}

type schema56PostgresExternalAdminPlaneProtocolControllerCrashControlSessionTerminatorHostAuthorityCandidate interface {
	terminateExactCrashControlSessionsCandidate(
		context.Context,
		[sha256.Size]byte,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
		[]postgresControlSessionIdentity,
	) error
}

type schema56PostgresExternalAdminPlaneProtocolControllerSessionStoreCandidate interface {
	openChange(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
		[sha256.Size]byte,
	) (schema56PostgresExternalAdminPlaneLeaseEvidence, error)
	recordCredentialFence(
		context.Context,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
	) error
	recordAdmissionClose(
		context.Context,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
		schema56PostgresExternalAdminPlaneHBAFenceReceipt,
	) error
	releaseChange(
		context.Context,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	) error
	openCrash(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
		[sha256.Size]byte,
		[sha256.Size]byte,
	) (schema56PostgresExternalAdminPlaneCrashOwnerEvidence, error)
	recordCrashControlTermination(
		context.Context,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
		[]postgresControlSessionIdentity,
	) error
	releaseCrash(
		context.Context,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	) error
	active(
		context.Context,
	) (schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate, bool, error)
}

type schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate struct {
	store     schema56PostgresExternalAdminPlaneProtocolControllerSessionStoreCandidate
	host      schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityCandidate
	operation chan struct{}
	poisoned  atomic.Bool
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate(
	store schema56PostgresExternalAdminPlaneProtocolControllerSessionStoreCandidate,
	host schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(store) ||
		schema56PostgresExternalAdminPlaneNilInterface(host) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	operation := make(chan struct{}, 1)
	operation <- struct{}{}
	return &schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate{
		store: store, host: host, operation: operation,
	}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) executeControllerOperation(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (response schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, err error) {
	defer func() {
		if recover() != nil {
			if executor != nil {
				executor.poisoned.Store(true)
			}
			response = schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}
			err = errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
		}
	}()
	if executor == nil || ctx == nil || ctx.Err() != nil || executor.operation == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(executor.store) ||
		schema56PostgresExternalAdminPlaneNilInterface(executor.host) ||
		schema56PostgresExternalAdminPlaneProtocolWireValidateRequest(request) != nil ||
		request.Operation == schema56PostgresExternalAdminPlaneProtocolWireResolve {
		return response, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	select {
	case <-executor.operation:
		defer func() { executor.operation <- struct{}{} }()
	case <-ctx.Done():
		return response, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	if executor.poisoned.Load() {
		return response, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	requestID, err := schema56PostgresExternalAdminPlaneProtocolControllerExecutorDigest(request.RequestID)
	if err != nil {
		return response, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	switch request.Operation {
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireChange:
		return executor.acquireChange(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials:
		return executor.fenceCredentials(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission:
		return executor.closeAdmission(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin:
		return executor.attestPinnedAdmin(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireTerminateControls:
		return executor.terminateControls(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull:
		return executor.attestPasswordNull(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireReleaseChange:
		return executor.releaseChange(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireFailStopChange:
		return executor.failStopChange(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash:
		return executor.acquireCrash(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireTerminateCrashControls:
		return executor.terminateCrashControls(ctx, requestID, request)
	case schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash:
		return executor.releaseCrash(ctx, requestID, request)
	default:
		return response, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) acquireChange(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	selector, err := schema56PostgresExternalAdminPlaneProtocolControllerExecutorSelector(request.SelectorHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	if _, found, err := executor.store.active(ctx); err != nil || found {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	token, sessionID, err := schema56PostgresExternalAdminPlaneProtocolControllerExecutorNewToken()
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	leaseID, err := executor.host.acquireChangeLease(ctx, requestID, sessionID, selector)
	if err != nil || leaseID == ([sha256.Size]byte{}) {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	evidence, err := executor.store.openChange(ctx, selector, token, leaseID)
	if err != nil {
		// The host lease may already be live. Never compensate or retry here.
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		SessionID: token.sessionID, SessionKey: token.sessionKey,
		LeaseEvidenceHex: hex.EncodeToString(evidenceRaw),
	}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) fenceCredentials(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	snapshot, selector, evidence, token, err := executor.changeSnapshot(ctx, request, "CHANGE_OPEN", false)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	receipt, err := executor.host.fenceCredentials(ctx, requestID, selector, evidence)
	if err != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, receipt) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	if snapshot.sessionState != "CHANGE_OPEN" ||
		executor.store.recordCredentialFence(ctx, token, selector, evidence, receipt) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, receipt)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		CredentialReceiptHex: hex.EncodeToString(raw),
	}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) closeAdmission(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	_, selector, evidence, token, err := executor.changeSnapshot(ctx, request, "CREDENTIALS_FENCED", true)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	credentialRaw, err := hex.DecodeString(request.CredentialReceiptHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	credential, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(
		selector, evidence, credentialRaw,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	receipt, err := executor.host.closeAdmission(ctx, requestID, selector, evidence, credential)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, receipt) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	if executor.store.recordAdmissionClose(ctx, token, selector, evidence, credential, receipt) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeHBAReceipt(evidence, credential, receipt)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{HBAReceiptHex: hex.EncodeToString(raw)}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) attestPasswordNull(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	_, selector, evidence, _, err := executor.changeSnapshot(ctx, request, "ADMISSION_CLOSED", false)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	proofRaw, err := hex.DecodeString(request.PasswordNullRequestHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	proofRequest, err := schema56PostgresExternalAdminPlaneProtocolWireDecodePasswordNullRequest(selector, proofRaw)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	attestation, err := executor.host.attestRolePasswordsNullCandidate(
		ctx, requestID, selector, evidence, proofRequest,
	)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
		proofRequest, attestation,
	) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEncodePasswordNullAttestationCandidate(
		proofRequest, attestation,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		PasswordNullAttestationHex: hex.EncodeToString(raw),
	}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) attestPinnedAdmin(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	_, selector, evidence, _, err := executor.changeSnapshot(ctx, request, "ADMISSION_CLOSED", false)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	host, ok := executor.host.(schema56PostgresExternalAdminPlaneProtocolControllerPinnedAdminHostAuthorityCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(host) {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	identity, err := host.attestPinnedAdminSessionCandidate(
		ctx, requestID, selector, evidence,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodePinnedAdminSessionCandidate(
		selector, evidence, identity,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		PinnedAdminSessionHex: hex.EncodeToString(raw),
	}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) terminateControls(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	_, selector, evidence, _, err := executor.changeSnapshot(ctx, request, "ADMISSION_CLOSED", false)
	if err != nil || !evidence.admissionClosed {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	raw, err := hex.DecodeString(request.ControlSessionsHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	sessions, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeControlSessionsCandidate(
		selector, evidence, raw,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	host, ok := executor.host.(schema56PostgresExternalAdminPlaneProtocolControllerControlSessionTerminatorHostAuthorityCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(host) {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	if err = host.terminateExactControlSessionsCandidate(ctx, requestID, selector, evidence, sessions); err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) releaseChange(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	snapshot, token, err := executor.activeToken(ctx, request, "CHANGE")
	if err != nil || !schema56PostgresExternalAdminPlaneProtocolControllerSessionChangeState(snapshot.sessionState) ||
		snapshot.sessionState == "CHANGE_RELEASED" || snapshot.sessionState == "CHANGE_SUPERSEDED" {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	if err := executor.host.releaseChangeLease(ctx, requestID, snapshot.selector, snapshot.leaseEvidence); err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	if err := executor.store.releaseChange(ctx, token); err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) failStopChange(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	snapshot, token, err := executor.activeToken(ctx, request, "CHANGE")
	if err != nil || !schema56PostgresExternalAdminPlaneProtocolControllerSessionChangeState(snapshot.sessionState) ||
		snapshot.sessionState == "CHANGE_RELEASED" || snapshot.sessionState == "CHANGE_SUPERSEDED" {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	if err := executor.host.failStopChangeLease(ctx, requestID, snapshot.selector, snapshot.leaseEvidence); err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	if err := executor.store.releaseChange(ctx, token); err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) acquireCrash(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	selector, err := schema56PostgresExternalAdminPlaneProtocolControllerExecutorSelector(request.SelectorHex)
	stopped, stoppedErr := schema56PostgresExternalAdminPlaneProtocolControllerExecutorDigest(request.StoppedReceiptSHA256)
	if err != nil || stoppedErr != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	token, sessionID, err := schema56PostgresExternalAdminPlaneProtocolControllerExecutorNewToken()
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	ownerID, err := executor.host.acquireCrashOwner(ctx, requestID, sessionID, selector, stopped)
	if err != nil || ownerID == ([sha256.Size]byte{}) {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	evidence, err := executor.store.openCrash(ctx, selector, token, stopped, ownerID)
	if err != nil {
		// The host crash owner may already be live. Never compensate or retry.
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashOwnerEvidence(selector, stopped, evidence)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{
		SessionID: token.sessionID, SessionKey: token.sessionKey,
		CrashOwnerEvidenceHex: hex.EncodeToString(raw),
	}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) releaseCrash(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	snapshot, token, err := executor.activeToken(ctx, request, "CRASH")
	if err != nil || (snapshot.sessionState != "CRASH_OPEN" && snapshot.sessionState != "CRASH_CONTROLS_TERMINATED") {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	if err := executor.host.releaseCrashOwner(ctx, requestID, snapshot.selector, snapshot.crashEvidence); err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	if err := executor.store.releaseCrash(ctx, token); err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) terminateCrashControls(
	ctx context.Context,
	requestID [sha256.Size]byte,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	snapshot, token, err := executor.activeToken(ctx, request, "CRASH")
	if err != nil || snapshot.sessionState != "CRASH_OPEN" {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolControllerExecutorSelector(request.SelectorHex)
	if err != nil || selector != snapshot.selector {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	evidenceRaw, err := hex.DecodeString(request.CrashOwnerEvidenceHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	evidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashOwnerEvidence(
		selector, snapshot.crashEvidence.stoppedReceiptSHA256, evidenceRaw,
	)
	if err != nil || evidence.factsSHA256 != snapshot.crashEvidence.factsSHA256 {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	controlsRaw, err := hex.DecodeString(request.ControlSessionsHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	sessions, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashControlSessionsCandidate(
		selector, evidence, controlsRaw,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	host, ok := executor.host.(schema56PostgresExternalAdminPlaneProtocolControllerCrashControlSessionTerminatorHostAuthorityCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(host) ||
		host.terminateExactCrashControlSessionsCandidate(
			ctx, requestID, selector, evidence, sessions,
		) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	if executor.store.recordCrashControlTermination(
		ctx, token, selector, evidence, sessions,
	) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, executor.ambiguous()
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) changeSnapshot(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
	wantState string,
	wantCredential bool,
) (
	schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate,
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresExternalAdminPlaneLeaseEvidence,
	schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	error,
) {
	snapshot, token, err := executor.activeToken(ctx, request, "CHANGE")
	if err != nil || snapshot.sessionState != wantState {
		return snapshot, schema56PostgresExternalAdminPlaneSelector{},
			schema56PostgresExternalAdminPlaneLeaseEvidence{}, token,
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolControllerExecutorSelector(request.SelectorHex)
	if err != nil || selector != snapshot.selector {
		return snapshot, selector, schema56PostgresExternalAdminPlaneLeaseEvidence{}, token,
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	evidenceRaw, err := hex.DecodeString(request.LeaseEvidenceHex)
	if err != nil {
		return snapshot, selector, schema56PostgresExternalAdminPlaneLeaseEvidence{}, token,
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	evidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, evidenceRaw)
	if err != nil || evidence.factsSHA256 != snapshot.leaseEvidence.factsSHA256 {
		return snapshot, selector, evidence, token,
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	if wantCredential {
		credentialRaw, decodeErr := hex.DecodeString(request.CredentialReceiptHex)
		credential, credentialErr := schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(
			selector, evidence, credentialRaw,
		)
		if decodeErr != nil || credentialErr != nil ||
			credential.factsSHA256 != snapshot.credentialFence.factsSHA256 {
			return snapshot, selector, evidence, token,
				errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
		}
	}
	return snapshot, selector, evidence, token, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) activeToken(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
	wantKind string,
) (
	schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate,
	schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	error,
) {
	token := schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate{
		sessionID: request.SessionID, sessionKey: request.SessionKey,
	}
	_, sessionKeySHA, err := schema56PostgresExternalAdminPlaneProtocolControllerSessionToken(token)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionSnapshotCandidate{}, token,
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	snapshot, found, err := executor.store.active(ctx)
	if err != nil || !found || snapshot.sessionID != token.sessionID || snapshot.sessionKind != wantKind ||
		subtle.ConstantTimeCompare(snapshot.sessionKeySHA[:], sessionKeySHA[:]) != 1 {
		return snapshot, token, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	return snapshot, token, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerExecutorNewToken() (
	schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate,
	[sha256.Size]byte,
	error,
) {
	var sessionID, sessionKey [sha256.Size]byte
	if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate{}, sessionID,
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	if _, err := io.ReadFull(rand.Reader, sessionKey[:]); err != nil ||
		sessionID == ([sha256.Size]byte{}) || sessionKey == ([sha256.Size]byte{}) || sessionID == sessionKey {
		return schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate{}, sessionID,
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate{
		sessionID: hex.EncodeToString(sessionID[:]), sessionKey: hex.EncodeToString(sessionKey[:]),
	}, sessionID, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerExecutorSelector(
	rawHex string,
) (schema56PostgresExternalAdminPlaneSelector, error) {
	raw, err := hex.DecodeString(rawHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneSelector{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(raw)
	if err != nil {
		return schema56PostgresExternalAdminPlaneSelector{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	return selector, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerExecutorDigest(
	rawHex string,
) ([sha256.Size]byte, error) {
	var value [sha256.Size]byte
	raw, err := hex.DecodeString(rawHex)
	if err != nil || len(raw) != sha256.Size {
		return value, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	copy(value[:], raw)
	if value == ([sha256.Size]byte{}) {
		return value, errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
	}
	return value, nil
}

func (executor *schema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate) ambiguous() error {
	if executor != nil {
		executor.poisoned.Store(true)
	}
	return errSchema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate
}
