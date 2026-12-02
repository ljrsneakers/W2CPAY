package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller root host-authority candidate refused",
)

type schema56PostgresExternalAdminPlaneProtocolControllerRootHoldKindCandidate uint8

const (
	schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate schema56PostgresExternalAdminPlaneProtocolControllerRootHoldKindCandidate = iota + 1
	schema56PostgresExternalAdminPlaneProtocolControllerRootCrashHoldCandidate
)

type schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate struct {
	kind       schema56PostgresExternalAdminPlaneProtocolControllerRootHoldKindCandidate
	requestID  [sha256.Size]byte
	sessionID  [sha256.Size]byte
	selector   schema56PostgresExternalAdminPlaneSelector
	stopped    [sha256.Size]byte
	lease      schema56PostgresExternalAdminPlaneLeaseEvidence
	crash      schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt
	hba        schema56PostgresExternalAdminPlaneHBAFenceReceipt

	callbackEntered      bool
	credentialInFlight   bool
	credentialDone       bool
	hbaInFlight          bool
	hbaDone              bool
	pinnedAdminInFlight  bool
	controlsInFlight     bool
	controlsTerminated   bool
	passwordNullInFlight bool
	passwordNullDone     bool
	releaseRequested     bool
	ready                chan struct{}
	release              chan struct{}
	result               chan error
	cancel               context.CancelFunc
}

// This candidate bridges the existing callback-scoped external root to the
// controller executor's multi-request host contract. It does not implement a
// host lease, credential rotation, HBA mutation or crash-owner mechanism; the
// supplied root remains the sole authority for those effects.
type schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate struct {
	root     schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate
	identity [sha256.Size]byte
	lifetime context.Context
	cancel   context.CancelFunc

	mu      sync.Mutex
	active  *schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate
	closing bool
	closed  bool
	poison  atomic.Bool
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
	lifetime context.Context,
	root schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate,
	expectedIdentity [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate, error) {
	if lifetime == nil || lifetime.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(root) ||
		reflect.ValueOf(root).Kind() != reflect.Pointer ||
		expectedIdentity == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	identity := root.externalAuthorityIdentitySHA256()
	if identity == ([sha256.Size]byte{}) || subtle.ConstantTimeCompare(identity[:], expectedIdentity[:]) != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	rootLifetime, cancel := context.WithCancel(lifetime)
	return &schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate{
		root: root, identity: identity, lifetime: rootLifetime, cancel: cancel,
	}, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if authority == nil {
		return [sha256.Size]byte{}
	}
	return authority.identity
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) acquireChangeLease(
	ctx context.Context,
	requestID [sha256.Size]byte,
	sessionID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
) ([sha256.Size]byte, error) {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		sessionID == ([sha256.Size]byte{}) || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	holdContext, cancel := context.WithCancel(authority.lifetime)
	hold := &schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate{
		kind:      schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate,
		requestID: requestID, sessionID: sessionID, selector: selector,
		ready: make(chan struct{}), release: make(chan struct{}), result: make(chan error, 1), cancel: cancel,
	}
	if authority.installHold(hold) != nil {
		cancel()
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	go authority.runChangeHold(holdContext, hold)
	select {
	case <-hold.ready:
		authority.mu.Lock()
		valid := authority.active == hold && hold.callbackEntered &&
			schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, hold.lease) == nil &&
			hold.lease.lifetime != nil && hold.lease.lifetime.isOpen() && !authority.poison.Load()
		leaseID := hold.lease.leaseID
		authority.mu.Unlock()
		if !valid {
			authority.poisonHold(hold)
			return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
		return leaseID, nil
	case <-hold.result:
		authority.poisonHold(hold)
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	case <-ctx.Done():
		authority.poisonHold(hold)
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) fenceCredentials(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt, resultErr error) {
	hold, heldEvidence, err := authority.beginCredential(ctx, requestID, selector, evidence)
	if err != nil {
		return receipt, err
	}
	defer func() {
		if recover() != nil {
			authority.poisonHold(hold)
			receipt = schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}
			resultErr = errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
	}()
	receipt, err = authority.root.fenceExactCredentialSet(ctx, selector, heldEvidence)
	if err != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(
		selector, evidence, receipt,
	) != nil {
		authority.poisonHold(hold)
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	if authority.active != hold || !hold.credentialInFlight || hold.credentialDone || authority.poison.Load() {
		authority.mu.Unlock()
		authority.poisonHold(hold)
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.credentialInFlight = false
	hold.credentialDone = true
	hold.credential = receipt
	authority.mu.Unlock()
	return receipt, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) closeAdmission(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt, resultErr error) {
	hold, heldEvidence, heldCredential, err := authority.beginHBA(ctx, requestID, selector, evidence, credential)
	if err != nil {
		return receipt, err
	}
	defer func() {
		if recover() != nil {
			authority.poisonHold(hold)
			receipt = schema56PostgresExternalAdminPlaneHBAFenceReceipt{}
			resultErr = errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
	}()
	receipt, err = authority.root.closeExactHostAdmission(ctx, selector, heldEvidence, heldCredential)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(
		evidence, credential, receipt,
	) != nil {
		authority.poisonHold(hold)
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	if authority.active != hold || !hold.hbaInFlight || hold.hbaDone || authority.poison.Load() {
		authority.mu.Unlock()
		authority.poisonHold(hold)
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.hbaInFlight = false
	hold.hbaDone = true
	hold.hba = receipt
	authority.mu.Unlock()
	return receipt, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) attestPinnedAdminSessionCandidate(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (identity postgresControlSessionIdentity, resultErr error) {
	hold, heldEvidence, err := authority.beginPinnedAdmin(ctx, requestID, selector, evidence)
	if err != nil {
		return identity, err
	}
	defer func() {
		if recover() != nil {
			authority.poisonHold(hold)
			identity = postgresControlSessionIdentity{}
			resultErr = errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
	}()
	root, ok := authority.root.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminAttestorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(root) {
		authority.poisonHold(hold)
		return identity, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	identity, err = root.pinnedAdminSessionIdentityCandidate(ctx, selector, heldEvidence)
	digest := schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity)
	if err != nil || identity == (postgresControlSessionIdentity{}) ||
		identity != hold.credential.adminControlSession || digest != hold.credential.adminSessionSHA256 ||
		schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
			identity, digest, selector.clusterSystemID, selector.targetDatabaseOID, selector.targetDatabaseName,
		) != nil {
		authority.poisonHold(hold)
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	if authority.active != hold || !hold.pinnedAdminInFlight || hold.passwordNullInFlight ||
		hold.passwordNullDone || authority.poison.Load() {
		authority.mu.Unlock()
		authority.poisonHold(hold)
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.pinnedAdminInFlight = false
	authority.mu.Unlock()
	return identity, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) (resultErr error) {
	hold, heldEvidence, err := authority.beginControlSessionTermination(
		ctx, requestID, selector, evidence, sessions,
	)
	if err != nil {
		return err
	}
	defer func() {
		if recover() != nil {
			authority.poisonHold(hold)
			resultErr = errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
	}()
	root, ok := authority.root.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionTerminatorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(root) ||
		root.terminateExactControlSessionsCandidate(ctx, selector, heldEvidence, sessions) != nil {
		authority.poisonHold(hold)
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	if authority.active != hold || !hold.controlsInFlight || hold.controlsTerminated ||
		hold.passwordNullInFlight || authority.poison.Load() {
		authority.mu.Unlock()
		authority.poisonHold(hold)
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.controlsInFlight = false
	hold.controlsTerminated = true
	authority.mu.Unlock()
	return nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, resultErr error) {
	hold, heldEvidence, err := authority.beginPasswordNull(ctx, requestID, selector, evidence, request)
	if err != nil {
		return attestation, err
	}
	defer func() {
		if recover() != nil {
			authority.poisonHold(hold)
			attestation = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}
			resultErr = errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
	}()
	root, ok := authority.root.(interface {
		attestRolePasswordsNullCandidate(
			context.Context,
			schema56PostgresExternalAdminPlaneLeaseEvidence,
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
		) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error)
	})
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(root) {
		authority.poisonHold(hold)
		return attestation, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	attestation, err = root.attestRolePasswordsNullCandidate(ctx, heldEvidence, request)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
		request, attestation,
	) != nil {
		authority.poisonHold(hold)
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	if authority.active != hold || !hold.passwordNullInFlight || hold.passwordNullDone || authority.poison.Load() {
		authority.mu.Unlock()
		authority.poisonHold(hold)
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.passwordNullInFlight = false
	hold.passwordNullDone = true
	authority.mu.Unlock()
	return attestation, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) releaseChangeLease(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate ||
		hold.selector != selector || hold.lease.factsSHA256 != evidence.factsSHA256 ||
		!hold.credentialDone || !hold.hbaDone || !hold.passwordNullDone ||
		hold.credentialInFlight || hold.hbaInFlight || hold.pinnedAdminInFlight || hold.controlsInFlight ||
		hold.passwordNullInFlight || hold.releaseRequested {
		authority.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.releaseRequested = true
	close(hold.release)
	authority.mu.Unlock()
	return authority.waitReleased(ctx, hold)
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) failStopChangeLease(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate ||
		hold.selector != selector || hold.lease.factsSHA256 != evidence.factsSHA256 ||
		hold.credentialInFlight || hold.hbaInFlight || hold.pinnedAdminInFlight || hold.controlsInFlight ||
		hold.passwordNullInFlight || hold.releaseRequested {
		authority.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.releaseRequested = true
	hold.cancel()
	authority.mu.Unlock()

	select {
	case err := <-hold.result:
		authority.mu.Lock()
		valid := authority.active == hold && errors.Is(
			err,
			errSchema56PostgresExternalAdminPlaneHostRootChangeFailStoppedCandidate,
		)
		if valid {
			authority.active = nil
		}
		authority.mu.Unlock()
		if !valid {
			authority.poisonHold(hold)
			return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
		return nil
	case <-ctx.Done():
		authority.poisonHold(hold)
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) acquireCrashOwner(
	ctx context.Context,
	requestID [sha256.Size]byte,
	sessionID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	stopped [sha256.Size]byte,
) ([sha256.Size]byte, error) {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		sessionID == ([sha256.Size]byte{}) || stopped == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	holdContext, cancel := context.WithCancel(authority.lifetime)
	hold := &schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate{
		kind:      schema56PostgresExternalAdminPlaneProtocolControllerRootCrashHoldCandidate,
		requestID: requestID, sessionID: sessionID, selector: selector, stopped: stopped,
		ready: make(chan struct{}), release: make(chan struct{}), result: make(chan error, 1), cancel: cancel,
	}
	if authority.installHold(hold) != nil {
		cancel()
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	go authority.runCrashHold(holdContext, hold)
	select {
	case <-hold.ready:
		authority.mu.Lock()
		valid := authority.active == hold && hold.callbackEntered &&
			schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(selector, stopped, hold.crash) == nil &&
			subtle.ConstantTimeCompare(hold.crash.externalAuthoritySHA[:], authority.identity[:]) == 1 &&
			!authority.poison.Load()
		ownerID := hold.crash.ownerID
		authority.mu.Unlock()
		if !valid {
			authority.poisonHold(hold)
			return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
		return ownerID, nil
	case <-hold.result:
		authority.poisonHold(hold)
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	case <-ctx.Done():
		authority.poisonHold(hold)
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) releaseCrashOwner(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) error {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootCrashHoldCandidate ||
		hold.selector != selector || hold.stopped != evidence.stoppedReceiptSHA256 ||
		hold.crash.ownerID != evidence.ownerID || hold.controlsInFlight ||
		subtle.ConstantTimeCompare(evidence.externalAuthoritySHA[:], authority.identity[:]) != 1 ||
		hold.releaseRequested {
		authority.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.releaseRequested = true
	close(hold.release)
	authority.mu.Unlock()
	return authority.waitReleased(ctx, hold)
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) (resultErr error) {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil || schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootCrashHoldCandidate ||
		hold.selector != selector || hold.stopped != evidence.stoppedReceiptSHA256 ||
		hold.crash.factsSHA256 != evidence.factsSHA256 || hold.controlsInFlight ||
		hold.controlsTerminated || hold.releaseRequested {
		authority.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.controlsInFlight = true
	heldEvidence := hold.crash
	authority.mu.Unlock()
	defer func() {
		if recover() != nil {
			authority.poisonHold(hold)
			resultErr = errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
	}()
	terminator, ok := authority.root.(schema56PostgresAdminPlaneProcessDeathControlSessionTerminator)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) ||
		terminator.terminateExactCrashControlSessionsCandidate(
			ctx, selector, heldEvidence, append([]postgresControlSessionIdentity(nil), sessions...),
		) != nil {
		authority.poisonHold(hold)
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	if authority.active != hold || !hold.controlsInFlight || hold.controlsTerminated || authority.poison.Load() {
		authority.mu.Unlock()
		authority.poisonHold(hold)
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.controlsInFlight = false
	hold.controlsTerminated = true
	authority.mu.Unlock()
	return nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) shutdown(
	ctx context.Context,
) error {
	if authority == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if authority.closed {
		return nil
	}
	if authority.active != nil || authority.poison.Load() || authority.closing {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.closing = true
	authority.cancel()
	authority.closed = true
	authority.root = nil
	return nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) installHold(
	hold *schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate,
) error {
	if authority == nil || hold == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if authority.root == nil || authority.lifetime == nil || authority.lifetime.Err() != nil ||
		authority.active != nil || authority.closing || authority.closed || authority.poison.Load() {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.active = hold
	return nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) runChangeHold(
	ctx context.Context,
	hold *schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate,
) {
	err := func() (resultErr error) {
		defer func() {
			if recover() != nil {
				resultErr = errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
			}
		}()
		return authority.root.withExclusiveChangeLease(
			ctx,
			hold.selector,
			func(callbackContext context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
				return authority.enterChangeCallback(callbackContext, hold, evidence)
			},
		)
	}()
	hold.result <- err
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) enterChangeCallback(
	ctx context.Context,
	hold *schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	authority.mu.Lock()
	if authority.active != hold || hold.callbackEntered || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(hold.selector, evidence) != nil ||
		evidence.lifetime == nil || !evidence.lifetime.isOpen() {
		authority.poison.Store(true)
		if authority.active == hold && !hold.callbackEntered {
			hold.callbackEntered = true
			close(hold.ready)
		}
		authority.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.callbackEntered = true
	hold.lease = evidence
	close(hold.ready)
	release := hold.release
	authority.mu.Unlock()
	select {
	case <-release:
		return nil
	case <-ctx.Done():
		authority.mu.Lock()
		deliberateFailStop := authority.active == hold && hold.releaseRequested
		authority.mu.Unlock()
		if !deliberateFailStop {
			authority.poison.Store(true)
		}
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) runCrashHold(
	ctx context.Context,
	hold *schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate,
) {
	err := func() (resultErr error) {
		defer func() {
			if recover() != nil {
				resultErr = errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
			}
		}()
		return authority.root.withExclusiveCrashRecoveryOwner(
			ctx,
			hold.selector,
			hold.stopped,
			func(callbackContext context.Context, evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error {
				return authority.enterCrashCallback(callbackContext, hold, evidence)
			},
		)
	}()
	hold.result <- err
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) enterCrashCallback(
	ctx context.Context,
	hold *schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) error {
	authority.mu.Lock()
	if authority.active != hold || hold.callbackEntered || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(hold.selector, hold.stopped, evidence) != nil ||
		subtle.ConstantTimeCompare(evidence.externalAuthoritySHA[:], authority.identity[:]) != 1 {
		authority.poison.Store(true)
		if authority.active == hold && !hold.callbackEntered {
			hold.callbackEntered = true
			close(hold.ready)
		}
		authority.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.callbackEntered = true
	hold.crash = evidence
	close(hold.ready)
	release := hold.release
	authority.mu.Unlock()
	select {
	case <-release:
		return nil
	case <-ctx.Done():
		authority.poison.Store(true)
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) beginCredential(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate, schema56PostgresExternalAdminPlaneLeaseEvidence, error) {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate ||
		hold.selector != selector || hold.lease.factsSHA256 != evidence.factsSHA256 ||
		hold.credentialInFlight || hold.credentialDone || hold.hbaInFlight || hold.hbaDone ||
		hold.pinnedAdminInFlight || hold.controlsInFlight || hold.passwordNullInFlight || hold.passwordNullDone ||
		hold.releaseRequested || !hold.lease.lifetime.isOpen() {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.credentialInFlight = true
	return hold, hold.lease, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) beginHBA(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate, schema56PostgresExternalAdminPlaneLeaseEvidence, schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, credential) != nil {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate ||
		hold.selector != selector || hold.lease.factsSHA256 != evidence.factsSHA256 ||
		!hold.credentialDone || hold.credential.factsSHA256 != credential.factsSHA256 ||
		hold.hbaInFlight || hold.hbaDone || hold.pinnedAdminInFlight ||
		hold.passwordNullInFlight || hold.passwordNullDone ||
		hold.releaseRequested || !hold.lease.lifetime.isOpen() {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.hbaInFlight = true
	return hold, hold.lease, hold.credential, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) beginPinnedAdmin(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate, schema56PostgresExternalAdminPlaneLeaseEvidence, error) {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate ||
		hold.selector != selector || hold.lease.factsSHA256 != evidence.factsSHA256 ||
		!hold.credentialDone || !hold.hbaDone || hold.credentialInFlight || hold.hbaInFlight ||
		hold.pinnedAdminInFlight || hold.passwordNullInFlight || hold.passwordNullDone ||
		hold.releaseRequested || !hold.lease.lifetime.isOpen() {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.pinnedAdminInFlight = true
	return hold, hold.lease, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) beginControlSessionTermination(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate, schema56PostgresExternalAdminPlaneLeaseEvidence, error) {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate ||
		hold.selector != selector || hold.lease.factsSHA256 != evidence.factsSHA256 ||
		!hold.credentialDone || !hold.hbaDone || hold.credentialInFlight || hold.hbaInFlight ||
		hold.pinnedAdminInFlight || hold.controlsInFlight || hold.controlsTerminated ||
		hold.passwordNullInFlight || hold.releaseRequested ||
		!hold.lease.lifetime.isOpen() ||
		validateSchema56PostgresExternalAdminPlaneControlSessionTerminationRosterCandidate(
			selector, hold.credential.adminControlSession, sessions,
		) != nil {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.controlsInFlight = true
	return hold, hold.lease, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) beginPasswordNull(
	ctx context.Context,
	requestID [sha256.Size]byte,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate, schema56PostgresExternalAdminPlaneLeaseEvidence, error) {
	if authority == nil || ctx == nil || ctx.Err() != nil || requestID == ([sha256.Size]byte{}) ||
		request.selector != selector ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	if _, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request); err != nil {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	hold := authority.active
	if authority.poison.Load() || hold == nil ||
		hold.kind != schema56PostgresExternalAdminPlaneProtocolControllerRootChangeHoldCandidate ||
		hold.selector != selector || hold.lease.factsSHA256 != evidence.factsSHA256 ||
		!hold.credentialDone || !hold.hbaDone || hold.credentialInFlight || hold.hbaInFlight ||
		hold.pinnedAdminInFlight || hold.controlsInFlight || hold.passwordNullInFlight || hold.passwordNullDone || hold.releaseRequested ||
		!hold.lease.lifetime.isOpen() {
		return nil, schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
	hold.passwordNullInFlight = true
	return hold, hold.lease, nil
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) waitReleased(
	ctx context.Context,
	hold *schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate,
) error {
	select {
	case err := <-hold.result:
		if err != nil {
			authority.poisonHold(hold)
			return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
		authority.mu.Lock()
		if authority.active != hold || authority.poison.Load() {
			authority.mu.Unlock()
			authority.poisonHold(hold)
			return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
		}
		hold.cancel()
		authority.active = nil
		authority.mu.Unlock()
		return nil
	case <-ctx.Done():
		authority.poisonHold(hold)
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	}
}

func (authority *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) poisonHold(
	hold *schema56PostgresExternalAdminPlaneProtocolControllerRootHoldCandidate,
) {
	if authority == nil {
		return
	}
	authority.poison.Store(true)
	if hold != nil && hold.cancel != nil {
		hold.cancel()
	}
}
