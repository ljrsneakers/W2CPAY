package migration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"reflect"
	"sync"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller PostgreSQL host coordinator candidate refused",
)

// A host actuator performs the two irreversible host effects. The coordinator
// calls these methods only while its durable PostgreSQL fencing row is locked
// by the same transaction that validates the active token and records the
// resulting receipt.
type schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate interface {
	schema56PostgresExternalAdminPlaneCredentialFencer
	schema56PostgresExternalAdminPlaneHBAFencer
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestorCandidate
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminCloserCandidate
}

type schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate struct {
	store    *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	actuator schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate
	identity [sha256.Size]byte
}

var _ schema56PostgresExternalAdminPlaneHostCoordinatorCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate(
	store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate,
	actuator schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate,
	expectedIdentity [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate, error) {
	if store == nil || store.database == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(actuator) ||
		reflect.ValueOf(actuator).Kind() != reflect.Pointer ||
		expectedIdentity == ([sha256.Size]byte{}) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(
			store.externalAuthoritySHA256, expectedIdentity,
		) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate{
		store: store, actuator: actuator, identity: expectedIdentity,
	}, nil
}

func (coordinator *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if coordinator == nil {
		return [sha256.Size]byte{}
	}
	return coordinator.identity
}

func (coordinator *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate) acquireExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) (schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, error) {
	if !coordinator.valid(ctx) || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	token, err := schema56PostgresExternalAdminPlaneProtocolControllerNewHostTokenCandidate()
	leaseID, idErr := schema56PostgresExternalAdminPlaneProtocolControllerHostRandomIDCandidate()
	if err != nil || idErr != nil || coordinator.store.acquireChange(ctx, selector, token, leaseID) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(selector, leaseID)
	lease := &schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate{
		coordinator: coordinator, selector: selector, token: token, leaseID: leaseID, evidence: evidence,
	}
	if err != nil {
		_ = lease.failStop(context.Background())
		return lease, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	return lease, nil
}

func (coordinator *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate) acquireExclusiveCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedSHA256 [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate, error) {
	if !coordinator.valid(ctx) || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		stoppedSHA256 == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	token, err := schema56PostgresExternalAdminPlaneProtocolControllerNewHostTokenCandidate()
	ownerID, idErr := schema56PostgresExternalAdminPlaneProtocolControllerHostRandomIDCandidate()
	if err != nil || idErr != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	epoch, err := coordinator.store.acquireCrash(ctx, selector, token, ownerID, stoppedSHA256)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector, stoppedSHA256, ownerID, epoch, coordinator.identity,
	)
	lease := &schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCrashLeaseCandidate{
		coordinator: coordinator, token: token, ownerID: ownerID, evidence: evidence,
	}
	if err != nil {
		_ = lease.failStop(context.Background())
		return lease, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	return lease, nil
}

func (coordinator *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate) valid(
	ctx context.Context,
) bool {
	return coordinator != nil && coordinator.store != nil &&
		coordinator.identity != ([sha256.Size]byte{}) &&
		!schema56PostgresExternalAdminPlaneNilInterface(coordinator.actuator) &&
		ctx != nil && ctx.Err() == nil
}

type schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate struct {
	coordinator      *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	selector         schema56PostgresExternalAdminPlaneSelector
	token            schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate
	leaseID          [sha256.Size]byte
	evidence         schema56PostgresExternalAdminPlaneLeaseEvidence
	credential       schema56PostgresExternalAdminPlaneCredentialFenceReceipt
	hbaDone          bool
	passwordNullDone bool
	controlsDone     bool

	mu       sync.Mutex
	released bool
}

var _ schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate)(nil)

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) leaseEvidence() schema56PostgresExternalAdminPlaneLeaseEvidence {
	if lease == nil {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{}
	}
	return lease.evidence
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.valid(ctx, selector, evidence) || lease.released ||
		lease.credential != (schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}) {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	var receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt
	err := lease.coordinator.store.withCredentialEffect(ctx, lease.token, lease.leaseID,
		func(effectContext context.Context) ([sha256.Size]byte, error) {
			var effectErr error
			receipt, effectErr = lease.coordinator.actuator.fenceExactCredentialSet(
				effectContext, selector, evidence,
			)
			if effectErr != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(
				selector, evidence, receipt,
			) != nil {
				return [sha256.Size]byte{},
					errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
			}
			return receipt.factsSHA256, nil
		})
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.credential = receipt
	return receipt, nil
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.valid(ctx, selector, evidence) || lease.released || lease.hbaDone ||
		lease.credential != credential ||
		schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, credential) != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	var receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt
	err := lease.coordinator.store.withAdmissionEffect(
		ctx, lease.token, lease.leaseID, credential.factsSHA256,
		func(effectContext context.Context) ([sha256.Size]byte, error) {
			var effectErr error
			receipt, effectErr = lease.coordinator.actuator.closeExactHostAdmission(
				effectContext, selector, evidence, credential,
			)
			if effectErr != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(
				evidence, credential, receipt,
			) != nil {
				return [sha256.Size]byte{},
					errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
			}
			return receipt.factsSHA256, nil
		})
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.hbaDone = true
	return receipt, nil
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) pinnedAdminSessionIdentityCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.valid(ctx, selector, evidence) || lease.released || !lease.hbaDone || lease.passwordNullDone ||
		lease.credential.adminControlSession == (postgresControlSessionIdentity{}) ||
		lease.credential.adminSessionSHA256 == ([sha256.Size]byte{}) {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	attestor, ok := lease.coordinator.actuator.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminAttestorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(attestor) {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	var identity postgresControlSessionIdentity
	err := lease.coordinator.store.withPasswordNullAttestation(
		ctx, lease.token, lease.leaseID,
		func(effectContext context.Context) error {
			var effectErr error
			identity, effectErr = attestor.pinnedAdminSessionIdentityCandidate(
				effectContext, selector, evidence,
			)
			digest := schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity)
			if effectErr != nil || identity != lease.credential.adminControlSession ||
				digest != lease.credential.adminSessionSHA256 ||
				schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
					identity, digest, selector.clusterSystemID, selector.targetDatabaseOID, selector.targetDatabaseName,
				) != nil {
				return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
			}
			return nil
		},
	)
	if err != nil {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	return identity, nil
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.valid(ctx, request.selector, evidence) || lease.released || !lease.hbaDone || lease.passwordNullDone {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	var attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate
	err := lease.coordinator.store.withPasswordNullAttestation(
		ctx, lease.token, lease.leaseID,
		func(effectContext context.Context) error {
			var effectErr error
			attestation, effectErr = lease.coordinator.actuator.attestRolePasswordsNullCandidate(
				effectContext, evidence, request,
			)
			if effectErr != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
				request, attestation,
			) != nil {
				return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
			}
			return nil
		},
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.passwordNullDone = true
	return attestation, nil
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.valid(ctx, selector, evidence) || lease.released || !lease.hbaDone || lease.controlsDone ||
		validateSchema56PostgresExternalAdminPlaneControlSessionTerminationRosterCandidate(
			selector, lease.credential.adminControlSession, sessions,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	terminator, ok := lease.coordinator.actuator.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionTerminatorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) ||
		terminator.terminateExactControlSessionsCandidate(ctx, selector, evidence, sessions) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.controlsDone = true
	return nil
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) releaseMaintainingClosedAdmission(
	ctx context.Context,
) error {
	return lease.release(ctx, true)
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) failStop(
	ctx context.Context,
) error {
	return lease.release(ctx, false)
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) release(
	ctx context.Context,
	requireComplete bool,
) error {
	if lease == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.released {
		return nil
	}
	if lease.coordinator == nil || lease.coordinator.store == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	if lease.coordinator.actuator.closePinnedAdminSessionForLeaseCandidate(
		ctx, lease.selector, lease.evidence,
	) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	if lease.coordinator.store.releaseChange(ctx, lease.token, lease.leaseID, requireComplete) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.released = true
	return nil
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate) valid(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) bool {
	return lease != nil && lease.coordinator != nil && lease.coordinator.valid(ctx) &&
		selector == lease.selector && evidence.factsSHA256 == lease.evidence.factsSHA256 &&
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) == nil
}

type schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCrashLeaseCandidate struct {
	coordinator *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	token       schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate
	ownerID     [sha256.Size]byte
	evidence    schema56PostgresExternalAdminPlaneCrashOwnerEvidence

	mu           sync.Mutex
	released     bool
	controlsDone bool
}

var _ schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCrashLeaseCandidate)(nil)

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCrashLeaseCandidate) crashOwnerEvidence() schema56PostgresExternalAdminPlaneCrashOwnerEvidence {
	if lease == nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{}
	}
	return lease.evidence
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCrashLeaseCandidate) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if lease == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
			selector, sessions,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.released || lease.controlsDone || lease.coordinator == nil ||
		lease.evidence.factsSHA256 != evidence.factsSHA256 ||
		!lease.coordinator.valid(ctx) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	terminator, ok := lease.coordinator.actuator.(schema56PostgresAdminPlaneProcessDeathControlSessionTerminator)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) ||
		terminator.terminateExactCrashControlSessionsCandidate(
			ctx, selector, evidence, append([]postgresControlSessionIdentity(nil), sessions...),
		) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.controlsDone = true
	return nil
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCrashLeaseCandidate) releaseMaintainingClosedAdmission(
	ctx context.Context,
) error {
	return lease.release(ctx)
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCrashLeaseCandidate) failStop(
	ctx context.Context,
) error {
	return lease.release(ctx)
}

func (lease *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCrashLeaseCandidate) release(
	ctx context.Context,
) error {
	if lease == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.released {
		return nil
	}
	if lease.coordinator == nil || lease.coordinator.store == nil ||
		lease.coordinator.store.releaseCrash(ctx, lease.token, lease.ownerID) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	lease.released = true
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostRandomIDCandidate() (
	[sha256.Size]byte,
	error,
) {
	var identifier [sha256.Size]byte
	if _, err := rand.Read(identifier[:]); err != nil || identifier == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate
	}
	return identifier, nil
}
