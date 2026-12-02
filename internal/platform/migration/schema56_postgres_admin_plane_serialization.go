package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

const schema56PostgresAdminPlaneChangeTimeout = 3 * time.Minute

var (
	errSchema56PostgresAdminPlaneRuntimeRefused = errors.New(
		"schema56 PostgreSQL admin plane runtime authority refused",
	)
	errSchema56PostgresAdminPlaneChangeUnresolved = errors.New(
		"schema56 PostgreSQL admin plane change outcome is unresolved",
	)
	errSchema56PostgresAdminPlaneReceiptInvalid = errors.New(
		"schema56 PostgreSQL admin plane stopped receipt is invalid",
	)
)

type schema56PostgresAdminPlanePhase uint8

const (
	schema56PostgresAdminPlaneActive schema56PostgresAdminPlanePhase = iota + 1
	schema56PostgresAdminPlaneChanging
	schema56PostgresAdminPlaneStopped
)

// schema56PostgresAdminPlaneStoppedEvidence combines the independently
// validated stop-the-world facts. It is deliberately package-private and is
// not a migration, runtime, reconnect, LOGIN, GRANT, or re-admission authority.
//
// A production provider still needs an external, continuously exclusive
// authority-change lease. PostgreSQL advisory locks, event triggers, catalog
// snapshots, and this process-local candidate cannot constrain a superuser or
// another holder of CREATEROLE that does not participate in the protocol.
type schema56PostgresAdminPlaneStoppedEvidence struct {
	connectionFence      schema56DatabaseConnectionFenceReceipt
	clusterFence         schema56PostgresClusterAdmissionFenceReceipt
	clusterDrain         schema56PostgresClusterBackendDrainReceipt
	preRoleSchema55Audit schema56PostgresAdminPlanePreRoleSchema55AuditEvidence
	roleACLFence         schema56PostgresRoleACLFenceReceipt
	passwordNullRequest  schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate
	passwordNull         schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate
}

// schema56PostgresAdminPlaneStoppedReceipt proves only that one local
// generation entered the fail-stopped phase after an exact five-part evidence
// chain. It cannot authorize Schema56 or reactivate database admission.
type schema56PostgresAdminPlaneStoppedReceipt struct {
	generation             uint64
	connectionFenceSHA256  [sha256.Size]byte
	clusterFenceSHA256     [sha256.Size]byte
	clusterDrainSHA256     [sha256.Size]byte
	preRoleSchema55Audit   schema56PostgresAdminPlanePreRoleSchema55AuditEvidence
	roleACLFenceSHA256     [sha256.Size]byte
	passwordNullSHA256     [sha256.Size]byte
	evidenceSequenceSHA256 [sha256.Size]byte
	factsSHA256            [sha256.Size]byte
}

// schema56PostgresAdminPlaneSerializationCandidate is an unregistered,
// process-local contract model. ACTIVE runtime callbacks and the one-way
// CHANGING transition are serialized in one process so the lock ordering and
// fail-stopped lifecycle can be tested. It is not a substitute for the
// required external administrator/HBA/credential lease.
type schema56PostgresAdminPlaneSerializationCandidate struct {
	mu         sync.Mutex
	phase      schema56PostgresAdminPlanePhase
	generation uint64
	inFlight   uint64
	drained    chan struct{}
}

func newSchema56PostgresAdminPlaneSerializationCandidate(
	generation uint64,
) (*schema56PostgresAdminPlaneSerializationCandidate, error) {
	if generation == 0 {
		return nil, errSchema56PostgresAdminPlaneRuntimeRefused
	}
	return &schema56PostgresAdminPlaneSerializationCandidate{
		phase:      schema56PostgresAdminPlaneActive,
		generation: generation,
	}, nil
}

// withRuntimeAuthority holds one local ACTIVE-generation lease through the
// complete callback. CHANGING is published before the changer waits for prior
// callbacks, so no new runtime authority can cross the drain boundary.
func (candidate *schema56PostgresAdminPlaneSerializationCandidate) withRuntimeAuthority(
	ctx context.Context,
	expectedGeneration uint64,
	operation func(context.Context) error,
) (operationErr error) {
	if candidate == nil || ctx == nil || ctx.Err() != nil ||
		expectedGeneration == 0 || operation == nil {
		return errSchema56PostgresAdminPlaneRuntimeRefused
	}

	candidate.mu.Lock()
	if candidate.phase != schema56PostgresAdminPlaneActive ||
		candidate.generation != expectedGeneration {
		candidate.mu.Unlock()
		return errSchema56PostgresAdminPlaneRuntimeRefused
	}
	candidate.inFlight++
	candidate.mu.Unlock()

	defer func() {
		candidate.mu.Lock()
		candidate.inFlight--
		if candidate.phase == schema56PostgresAdminPlaneChanging &&
			candidate.inFlight == 0 && candidate.drained != nil {
			close(candidate.drained)
			candidate.drained = nil
		}
		candidate.mu.Unlock()
	}()
	return operation(ctx)
}

// changeToStopped publishes CHANGING, joins every prior runtime callback, and
// invokes the destructive stop chain exactly once on a detached bounded
// context. Every path after publishing CHANGING ends permanently in STOPPED.
// There is intentionally no ACTIVE transition or generation increment here.
func (candidate *schema56PostgresAdminPlaneSerializationCandidate) changeToStopped(
	ctx context.Context,
	expectedGeneration uint64,
	change func(context.Context) (schema56PostgresAdminPlaneStoppedEvidence, error),
) (receipt schema56PostgresAdminPlaneStoppedReceipt, resultErr error) {
	if candidate == nil || ctx == nil || ctx.Err() != nil ||
		expectedGeneration == 0 || change == nil {
		return receipt, errSchema56PostgresAdminPlaneChangeUnresolved
	}

	candidate.mu.Lock()
	if candidate.phase != schema56PostgresAdminPlaneActive ||
		candidate.generation != expectedGeneration {
		candidate.mu.Unlock()
		return receipt, errSchema56PostgresAdminPlaneChangeUnresolved
	}
	candidate.phase = schema56PostgresAdminPlaneChanging
	if candidate.inFlight == 0 {
		candidate.mu.Unlock()
	} else {
		candidate.drained = make(chan struct{})
		drained := candidate.drained
		candidate.mu.Unlock()
		select {
		case <-drained:
		case <-ctx.Done():
			candidate.stop()
			return receipt, errSchema56PostgresAdminPlaneChangeUnresolved
		}
	}

	defer func() {
		candidate.stop()
		if recovered := recover(); recovered != nil {
			panic(recovered)
		}
	}()
	changeContext, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56PostgresAdminPlaneChangeTimeout,
	)
	defer cancel()
	evidence, err := change(changeContext)
	if err != nil || schema56PostgresAdminPlaneValidateStoppedEvidence(evidence) != nil {
		return receipt, errSchema56PostgresAdminPlaneChangeUnresolved
	}
	receipt = schema56PostgresAdminPlaneNewStoppedReceipt(
		expectedGeneration,
		evidence,
	)
	if schema56PostgresAdminPlaneValidateStoppedReceipt(receipt) != nil {
		return schema56PostgresAdminPlaneStoppedReceipt{},
			errSchema56PostgresAdminPlaneChangeUnresolved
	}
	return receipt, nil
}

func (candidate *schema56PostgresAdminPlaneSerializationCandidate) stop() {
	if candidate == nil {
		return
	}
	candidate.mu.Lock()
	candidate.phase = schema56PostgresAdminPlaneStopped
	candidate.drained = nil
	candidate.mu.Unlock()
}

func schema56PostgresAdminPlaneValidateStoppedEvidence(
	evidence schema56PostgresAdminPlaneStoppedEvidence,
) error {
	if schema56DatabaseConnectionFenceValidateReceipt(evidence.connectionFence) != nil ||
		schema56PostgresClusterAdmissionFenceValidateReceipt(evidence.clusterFence) != nil ||
		schema56PostgresClusterBackendDrainValidateReceipt(evidence.clusterDrain) != nil ||
		schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidenceShape(evidence.preRoleSchema55Audit) != nil ||
		schema56PostgresRoleACLFenceValidateReceipt(evidence.roleACLFence) != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
			evidence.passwordNullRequest, evidence.passwordNull,
		) != nil {
		return errSchema56PostgresAdminPlaneChangeUnresolved
	}
	connectionSHA := evidence.connectionFence.factsSHA256
	if evidence.clusterFence.targetConnectionFenceReceipt.factsSHA256 != connectionSHA ||
		evidence.clusterDrain.clusterAdmissionFenceReceipt.factsSHA256 != evidence.clusterFence.factsSHA256 ||
		evidence.clusterDrain.clusterAdmissionFenceReceipt.targetConnectionFenceReceipt.factsSHA256 != connectionSHA ||
		evidence.preRoleSchema55Audit.clusterDrainSHA256 != evidence.clusterDrain.factsSHA256 ||
		evidence.preRoleSchema55Audit.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(
			evidence.passwordNullRequest.selector,
		) ||
		evidence.preRoleSchema55Audit.audit.deploymentIdentitySHA256 != evidence.passwordNullRequest.selector.deploymentRootSHA256 ||
		evidence.preRoleSchema55Audit.audit.activationGeneration != evidence.passwordNullRequest.selector.generation ||
		evidence.roleACLFence.connectionFenceReceipt.factsSHA256 != connectionSHA ||
		evidence.roleACLFence.clusterBackendDrainSHA256 != evidence.clusterDrain.factsSHA256 ||
		evidence.roleACLFence.targetDatabaseOID != evidence.connectionFence.targetDatabaseOID ||
		evidence.roleACLFence.targetDatabaseName != evidence.connectionFence.targetDatabaseName ||
		evidence.roleACLFence.targetDatabaseOwner != evidence.connectionFence.targetDatabaseOwner ||
		evidence.roleACLFence.clusterSystemIdentifier != evidence.connectionFence.clusterSystemIdentifier ||
		evidence.clusterDrain.outerOperationLock != evidence.roleACLFence.outerOperationLock ||
		evidence.clusterDrain.migrationDriver != evidence.roleACLFence.migrationDriver ||
		evidence.clusterDrain.clusterAdmissionFenceReceipt.preflightControlA != evidence.roleACLFence.preflightControlA ||
		evidence.clusterDrain.clusterAdmissionFenceReceipt.preflightControlB != evidence.roleACLFence.preflightControlB ||
		evidence.clusterDrain.clusterAdmissionFenceReceipt.clusterControl != evidence.roleACLFence.clusterControl ||
		evidence.clusterFence.preflightControlA != evidence.roleACLFence.preflightControlA ||
		evidence.clusterFence.preflightControlB != evidence.roleACLFence.preflightControlB ||
		evidence.clusterFence.clusterControl != evidence.roleACLFence.clusterControl {
		return errSchema56PostgresAdminPlaneChangeUnresolved
	}
	derivedRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		evidence.passwordNullRequest.selector,
		evidence.passwordNullRequest.expectedAdminRole,
		evidence.roleACLFence,
	)
	if err != nil || derivedRequest.roleACLFenceSHA256 != evidence.roleACLFence.factsSHA256 ||
		derivedRequest.selector != evidence.passwordNullRequest.selector ||
		derivedRequest.expectedAdminRole != evidence.passwordNullRequest.expectedAdminRole ||
		!schema56PostgresRoleACLFenceBindingsEqual(derivedRequest.roles, evidence.passwordNullRequest.roles) ||
		evidence.passwordNull.selectorSHA256 !=
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(
				evidence.passwordNullRequest.selector,
			) {
		return errSchema56PostgresAdminPlaneChangeUnresolved
	}
	return nil
}

func schema56PostgresAdminPlaneNewStoppedReceipt(
	generation uint64,
	evidence schema56PostgresAdminPlaneStoppedEvidence,
) schema56PostgresAdminPlaneStoppedReceipt {
	receipt := schema56PostgresAdminPlaneStoppedReceipt{
		generation:            generation,
		connectionFenceSHA256: evidence.connectionFence.factsSHA256,
		clusterFenceSHA256:    evidence.clusterFence.factsSHA256,
		clusterDrainSHA256:    evidence.clusterDrain.factsSHA256,
		preRoleSchema55Audit:  evidence.preRoleSchema55Audit,
		roleACLFenceSHA256:    evidence.roleACLFence.factsSHA256,
		passwordNullSHA256:    evidence.passwordNull.factsSHA256,
	}
	receipt.evidenceSequenceSHA256 = schema56PostgresAdminPlaneEvidenceSequenceSHA256(receipt)
	receipt.factsSHA256 = schema56PostgresAdminPlaneStoppedReceiptSHA256(receipt)
	return receipt
}

func schema56PostgresAdminPlaneValidateStoppedReceipt(
	receipt schema56PostgresAdminPlaneStoppedReceipt,
) error {
	if receipt.generation == 0 ||
		receipt.connectionFenceSHA256 == ([sha256.Size]byte{}) ||
		receipt.clusterFenceSHA256 == ([sha256.Size]byte{}) ||
		receipt.clusterDrainSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidenceShape(receipt.preRoleSchema55Audit) != nil ||
		receipt.preRoleSchema55Audit.clusterDrainSHA256 != receipt.clusterDrainSHA256 ||
		receipt.roleACLFenceSHA256 == ([sha256.Size]byte{}) ||
		receipt.passwordNullSHA256 == ([sha256.Size]byte{}) ||
		receipt.evidenceSequenceSHA256 != schema56PostgresAdminPlaneEvidenceSequenceSHA256(receipt) ||
		receipt.factsSHA256 != schema56PostgresAdminPlaneStoppedReceiptSHA256(receipt) {
		return errSchema56PostgresAdminPlaneReceiptInvalid
	}
	return nil
}

func schema56PostgresAdminPlaneEvidenceSequenceSHA256(
	receipt schema56PostgresAdminPlaneStoppedReceipt,
) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("w2cpay:schema56:postgres-admin-plane:evidence:v2\x00"))
	_, _ = hash.Write(receipt.connectionFenceSHA256[:])
	_, _ = hash.Write(receipt.clusterFenceSHA256[:])
	_, _ = hash.Write(receipt.clusterDrainSHA256[:])
	_, _ = hash.Write(receipt.preRoleSchema55Audit.factsSHA256[:])
	_, _ = hash.Write(receipt.roleACLFenceSHA256[:])
	_, _ = hash.Write(receipt.passwordNullSHA256[:])
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func schema56PostgresAdminPlaneStoppedReceiptSHA256(
	receipt schema56PostgresAdminPlaneStoppedReceipt,
) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("w2cpay:schema56:postgres-admin-plane:stopped:v2\x00"))
	var generation [8]byte
	binary.BigEndian.PutUint64(generation[:], receipt.generation)
	_, _ = hash.Write(generation[:])
	_, _ = hash.Write(receipt.evidenceSequenceSHA256[:])
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}
