package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"sync"
)

var errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane remote host coordinator candidate refused",
)

// schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate adapts the
// already authenticated, identity-pinned HTTP transport to the host-root
// coordinator boundary. The remote endpoint, rather than this adapter, owns
// cross-node exclusion, durable epochs and host mutation authority.
//
// A protocol release is a one-way fail-stop operation: it releases ownership
// while retaining closed host admission. Consequently failStop and normal
// release converge on the same remotely journaled mutation and are idempotent
// within this process.
type schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate struct {
	transport *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	identity  [sha256.Size]byte

	mu        sync.Mutex
	acquiring bool
	active    any
	poisoned  bool
}

var _ schema56PostgresExternalAdminPlaneHostCoordinatorCandidate = (*schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate(
	transport *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate,
	expectedIdentity [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate, error) {
	if transport == nil || expectedIdentity == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	identity := transport.externalAuthorityIdentitySHA256()
	if identity == ([sha256.Size]byte{}) ||
		subtle.ConstantTimeCompare(identity[:], expectedIdentity[:]) != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	return &schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate{
		transport: transport,
		identity:  identity,
	}, nil
}

func (coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if coordinator == nil {
		return [sha256.Size]byte{}
	}
	return coordinator.identity
}

func (coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) acquireExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) (result schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, resultErr error) {
	if ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		coordinator.beginAcquire() != nil {
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	committed := false
	defer func() {
		if recovered := recover(); recovered != nil {
			coordinator.finishAcquire(nil, false, true)
			result = nil
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
			return
		}
		if !committed {
			coordinator.finishAcquire(nil, false, resultErr != nil)
		}
	}()

	leaseContext, session, err := coordinator.transport.acquireChangeLease(ctx, selector)
	if err != nil || leaseContext == nil || leaseContext.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(session) {
		if !schema56PostgresExternalAdminPlaneNilInterface(session) {
			coordinator.releaseChangeAfterRejectedAcquire(session)
		}
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	remoteEvidence, err := session.leaseEvidence()
	if err != nil || remoteEvidence.lifetime == nil || !remoteEvidence.lifetime.isOpen() ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, remoteEvidence) != nil {
		coordinator.releaseChangeAfterRejectedAcquire(session)
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	publicEvidence := remoteEvidence
	publicEvidence.lifetime = nil
	lease := &schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate{
		coordinator: coordinator,
		session:     session,
		selector:    selector,
		public:      publicEvidence,
		remote:      remoteEvidence,
	}
	coordinator.finishAcquire(lease, true, false)
	committed = true
	return lease, nil
}

func (coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) acquireExclusiveCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stopped [sha256.Size]byte,
) (result schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate, resultErr error) {
	if ctx == nil || ctx.Err() != nil || stopped == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		coordinator.beginAcquire() != nil {
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	committed := false
	defer func() {
		if recovered := recover(); recovered != nil {
			coordinator.finishAcquire(nil, false, true)
			result = nil
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
			return
		}
		if !committed {
			coordinator.finishAcquire(nil, false, resultErr != nil)
		}
	}()

	ownerContext, session, err := coordinator.transport.acquireCrashRecoveryOwner(ctx, selector, stopped)
	if err != nil || ownerContext == nil || ownerContext.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(session) {
		if !schema56PostgresExternalAdminPlaneNilInterface(session) {
			coordinator.releaseCrashAfterRejectedAcquire(session)
		}
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	evidence, err := session.crashOwnerEvidence()
	if err != nil || schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(selector, stopped, evidence) != nil ||
		subtle.ConstantTimeCompare(evidence.externalAuthoritySHA[:], coordinator.identity[:]) != 1 {
		coordinator.releaseCrashAfterRejectedAcquire(session)
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease := &schema56PostgresExternalAdminPlaneRemoteHostCrashLeaseCandidate{
		coordinator: coordinator,
		session:     session,
		evidence:    evidence,
	}
	coordinator.finishAcquire(lease, true, false)
	committed = true
	return lease, nil
}

func (coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) beginAcquire() error {
	if coordinator == nil || coordinator.transport == nil || coordinator.identity == ([sha256.Size]byte{}) {
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	if coordinator.poisoned || coordinator.acquiring || coordinator.active != nil {
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	coordinator.acquiring = true
	return nil
}

func (coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) finishAcquire(
	lease any,
	success bool,
	poison bool,
) {
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	if !coordinator.acquiring {
		coordinator.poisoned = true
	}
	coordinator.acquiring = false
	if success && lease != nil && coordinator.active == nil {
		coordinator.active = lease
	} else if success {
		coordinator.poisoned = true
	}
	if poison {
		coordinator.poisoned = true
	}
}

func (coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) finishLease(
	lease any,
	success bool,
) {
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	if coordinator.active != lease {
		coordinator.poisoned = true
		return
	}
	if success {
		coordinator.active = nil
		return
	}
	coordinator.poisoned = true
}

func (coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) releaseChangeAfterRejectedAcquire(
	session schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate,
) {
	ctx, cancel := context.WithTimeout(context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout)
	defer cancel()
	defer func() { _ = recover() }()
	_ = session.releaseMaintainingClosedAdmission(ctx)
}

func (coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) releaseCrashAfterRejectedAcquire(
	session schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate,
) {
	ctx, cancel := context.WithTimeout(context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout)
	defer cancel()
	defer func() { _ = recover() }()
	_ = session.releaseMaintainingClosedAdmission(ctx)
}

type schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate struct {
	coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	session     schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate
	selector    schema56PostgresExternalAdminPlaneSelector
	public      schema56PostgresExternalAdminPlaneLeaseEvidence
	remote      schema56PostgresExternalAdminPlaneLeaseEvidence

	mu       sync.Mutex
	busy     bool
	released bool
}

var _ schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate = (*schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate)(nil)

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) leaseEvidence() schema56PostgresExternalAdminPlaneLeaseEvidence {
	if lease == nil {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{}
	}
	return lease.public
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt, resultErr error) {
	finish, err := lease.begin(ctx)
	if err != nil || selector != lease.selector || evidence.factsSHA256 != lease.public.factsSHA256 ||
		evidence.lifetime == nil || !evidence.lifetime.isOpen() {
		if finish != nil {
			finish(false)
		}
		return receipt, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			finish(false)
			receipt = schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
		}
	}()
	receipt, err = lease.session.fenceCredentials(ctx, selector, lease.remote)
	if err != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, receipt) != nil {
		finish(false)
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	finish(true)
	return receipt, nil
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt, resultErr error) {
	finish, err := lease.begin(ctx)
	if err != nil || selector != lease.selector || evidence.factsSHA256 != lease.public.factsSHA256 ||
		evidence.lifetime == nil || !evidence.lifetime.isOpen() ||
		schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, credential) != nil {
		if finish != nil {
			finish(false)
		}
		return receipt, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			finish(false)
			receipt = schema56PostgresExternalAdminPlaneHBAFenceReceipt{}
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
		}
	}()
	receipt, err = lease.session.closeHostAdmission(ctx, selector, lease.remote, credential)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, receipt) != nil {
		finish(false)
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	finish(true)
	return receipt, nil
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, resultErr error) {
	finish, err := lease.begin(ctx)
	if err != nil || request.selector != lease.selector ||
		evidence.factsSHA256 != lease.public.factsSHA256 ||
		evidence.lifetime == nil || !evidence.lifetime.isOpen() {
		if finish != nil {
			finish(false)
		}
		return attestation, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			finish(false)
			attestation = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
		}
	}()
	attestation, err = lease.session.attestRolePasswordsNullCandidate(
		ctx, request.selector, lease.remote, request,
	)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
		request, attestation,
	) != nil {
		finish(false)
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	finish(true)
	return attestation, nil
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) (resultErr error) {
	finish, err := lease.begin(ctx)
	if err != nil || selector != lease.selector || evidence.factsSHA256 != lease.public.factsSHA256 ||
		evidence.lifetime == nil || !evidence.lifetime.isOpen() ||
		len(sessions) != 5 ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(sessions) != selector.controlSessionsSHA256 {
		if finish != nil {
			finish(false)
		}
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			finish(false)
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
		}
	}()
	terminator, ok := lease.session.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionTerminatorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) ||
		terminator.terminateExactControlSessionsCandidate(ctx, selector, lease.remote, sessions) != nil {
		finish(false)
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	finish(true)
	return nil
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) releaseMaintainingClosedAdmission(ctx context.Context) error {
	return lease.finishRemote(ctx, false)
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) failStop(ctx context.Context) error {
	return lease.finishRemote(ctx, true)
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) begin(
	ctx context.Context,
) (func(bool), error) {
	if lease == nil || lease.coordinator == nil || schema56PostgresExternalAdminPlaneNilInterface(lease.session) ||
		ctx == nil || ctx.Err() != nil {
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.mu.Lock()
	if lease.busy || lease.released {
		lease.mu.Unlock()
		return nil, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.busy = true
	lease.mu.Unlock()
	var once sync.Once
	return func(success bool) {
		once.Do(func() {
			lease.mu.Lock()
			lease.busy = false
			lease.mu.Unlock()
			if !success {
				lease.coordinator.finishLease(lease, false)
			}
		})
	}, nil
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostChangeLeaseCandidate) finishRemote(
	ctx context.Context,
	failStop bool,
) (resultErr error) {
	if lease == nil || lease.coordinator == nil || schema56PostgresExternalAdminPlaneNilInterface(lease.session) ||
		ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.mu.Lock()
	if lease.released {
		lease.mu.Unlock()
		return nil
	}
	if lease.busy {
		lease.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.busy = true
	lease.mu.Unlock()
	defer func() {
		if recovered := recover(); recovered != nil {
			lease.mu.Lock()
			lease.busy = false
			lease.mu.Unlock()
			lease.coordinator.finishLease(lease, false)
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
		}
	}()
	var err error
	if failStop {
		err = lease.session.failStop(ctx)
	} else {
		err = lease.session.releaseMaintainingClosedAdmission(ctx)
	}
	lease.mu.Lock()
	lease.busy = false
	if err == nil {
		lease.released = true
	}
	lease.mu.Unlock()
	lease.coordinator.finishLease(lease, err == nil)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	return nil
}

type schema56PostgresExternalAdminPlaneRemoteHostCrashLeaseCandidate struct {
	coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	session     schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate
	evidence    schema56PostgresExternalAdminPlaneCrashOwnerEvidence

	mu           sync.Mutex
	busy         bool
	released     bool
	controlsDone bool
}

var _ schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate = (*schema56PostgresExternalAdminPlaneRemoteHostCrashLeaseCandidate)(nil)

func (lease *schema56PostgresExternalAdminPlaneRemoteHostCrashLeaseCandidate) crashOwnerEvidence() schema56PostgresExternalAdminPlaneCrashOwnerEvidence {
	if lease == nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{}
	}
	return lease.evidence
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostCrashLeaseCandidate) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) (resultErr error) {
	if lease == nil || lease.coordinator == nil || schema56PostgresExternalAdminPlaneNilInterface(lease.session) ||
		ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil || evidence.factsSHA256 != lease.evidence.factsSHA256 ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil {
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.mu.Lock()
	if lease.released || lease.busy || lease.controlsDone {
		lease.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.busy = true
	lease.mu.Unlock()
	defer func() {
		lease.mu.Lock()
		lease.busy = false
		lease.mu.Unlock()
		if recover() != nil {
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
		}
	}()
	terminator, ok := lease.session.(schema56PostgresExternalAdminPlaneProtocolCrashControlSessionTerminatorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) ||
		terminator.terminateExactCrashControlSessionsCandidate(
			ctx, selector, evidence, append([]postgresControlSessionIdentity(nil), sessions...),
		) != nil {
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.mu.Lock()
	lease.controlsDone = true
	lease.mu.Unlock()
	return nil
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostCrashLeaseCandidate) releaseMaintainingClosedAdmission(ctx context.Context) error {
	return lease.finishRemote(ctx)
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostCrashLeaseCandidate) failStop(ctx context.Context) error {
	return lease.finishRemote(ctx)
}

func (lease *schema56PostgresExternalAdminPlaneRemoteHostCrashLeaseCandidate) finishRemote(
	ctx context.Context,
) (resultErr error) {
	if lease == nil || lease.coordinator == nil || schema56PostgresExternalAdminPlaneNilInterface(lease.session) ||
		ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.mu.Lock()
	if lease.released {
		lease.mu.Unlock()
		return nil
	}
	if lease.busy {
		lease.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	lease.busy = true
	lease.mu.Unlock()
	defer func() {
		if recovered := recover(); recovered != nil {
			lease.mu.Lock()
			lease.busy = false
			lease.mu.Unlock()
			lease.coordinator.finishLease(lease, false)
			resultErr = errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
		}
	}()
	err := lease.session.releaseMaintainingClosedAdmission(ctx)
	lease.mu.Lock()
	lease.busy = false
	if err == nil {
		lease.released = true
	}
	lease.mu.Unlock()
	lease.coordinator.finishLease(lease, err == nil)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate
	}
	return nil
}
