package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
)

var errSchema56PostgresExternalAdminPlaneLease = errors.New(
	"schema56 PostgreSQL external admin-plane lease is unresolved",
)

// schema56PostgresExternalAdminPlaneSelector contains only immutable
// comparators. A production authority must independently choose the current
// deployment, cluster and generation; caller values cannot grant a lease.
type schema56PostgresExternalAdminPlaneSelector struct {
	deploymentRootSHA256  [sha256.Size]byte
	clusterSystemID       string
	targetDatabaseOID     uint32
	targetDatabaseName    string
	generation            uint64
	controllerSHA256      [sha256.Size]byte
	issuerSHA256          [sha256.Size]byte
	credentialSetSHA256   [sha256.Size]byte
	aclWriterSetSHA256    [sha256.Size]byte
	exactRosterSHA256     [sha256.Size]byte
	hbaPolicySHA256       [sha256.Size]byte
	hbaPolicyVersion      uint64
	hbaReloadSHA256       [sha256.Size]byte
	controlSessionsSHA256 [sha256.Size]byte
}

// schema56PostgresExternalAdminPlaneLeaseEvidence is returned only inside the
// authority callback while the external administrator/HBA credential fence is
// held. It is comparison evidence, not a reusable capability.
type schema56PostgresExternalAdminPlaneLeaseEvidence struct {
	deploymentRootSHA256  [sha256.Size]byte
	clusterSystemID       string
	targetDatabaseOID     uint32
	targetDatabaseName    string
	generation            uint64
	leaseID               [sha256.Size]byte
	controllerSHA256      [sha256.Size]byte
	issuerSHA256          [sha256.Size]byte
	credentialSetSHA256   [sha256.Size]byte
	aclWriterSetSHA256    [sha256.Size]byte
	exactRosterSHA256     [sha256.Size]byte
	hbaPolicySHA256       [sha256.Size]byte
	hbaPolicyVersion      uint64
	hbaReloadSHA256       [sha256.Size]byte
	controlSessionsSHA256 [sha256.Size]byte
	renewalSequence       uint64
	admissionClosed       bool
	phase                 schema56PostgresAdminPlanePhase
	factsSHA256           [sha256.Size]byte
	lifetime              *schema56PostgresExternalAdminPlaneLeaseLifetime
}

// The lifetime is deliberately excluded from the evidence digest. It is a
// process-local non-transferable liveness witness used only by operations that
// must finish before the external authority callback returns.
type schema56PostgresExternalAdminPlaneLeaseLifetime struct {
	open atomic.Bool
}

func schema56PostgresExternalAdminPlaneNewLeaseLifetime() *schema56PostgresExternalAdminPlaneLeaseLifetime {
	lifetime := &schema56PostgresExternalAdminPlaneLeaseLifetime{}
	lifetime.open.Store(true)
	return lifetime
}

func (lifetime *schema56PostgresExternalAdminPlaneLeaseLifetime) close() {
	if lifetime != nil {
		lifetime.open.Store(false)
	}
}

func (lifetime *schema56PostgresExternalAdminPlaneLeaseLifetime) isOpen() bool {
	return lifetime != nil && lifetime.open.Load()
}

// schema56PostgresExternalAdminPlaneAuthority must keep every recognized ACL
// writer and administrator credential excluded for the entire callback. The
// callback is synchronous, exactly once, non-concurrent and never retried.
// A nil return proves both acquisition and release acknowledgements. Any
// ambiguity must return an error and keep external admission fail stopped.
//
// PostgreSQL advisory locks, rows, event triggers and catalog scans cannot
// implement this interface against a superuser. A production implementation
// needs an external credential/HBA/host authority and crash owner; none is
// registered in this package.
type schema56PostgresExternalAdminPlaneAuthority interface {
	withExclusiveChangeLease(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
	) error
}

// schema56PostgresExternallyLeasedStoppedReceipt binds the local stopped
// evidence to the exact external lease callback. It cannot reactivate
// admission or authorize LOGIN, GRANT, migration, runtime or Schema56.
type schema56PostgresExternallyLeasedStoppedReceipt struct {
	localStoppedReceipt      schema56PostgresAdminPlaneStoppedReceipt
	deploymentRootSHA256     [sha256.Size]byte
	clusterSystemID          string
	externalLeaseID          [sha256.Size]byte
	externalEvidenceSHA256   [sha256.Size]byte
	credentialHBAFenceSHA256 [sha256.Size]byte
	factsSHA256              [sha256.Size]byte
}

type schema56PostgresExternalAdminPlaneCallbackGate struct {
	mu            sync.Mutex
	attempts      uint32
	inFlight      uint32
	closed        bool
	violation     bool
	done          chan struct{}
	receipt       schema56PostgresAdminPlaneStoppedReceipt
	evidence      schema56PostgresExternalAdminPlaneLeaseEvidence
	credentialHBA schema56PostgresExternalAdminPlaneCredentialHBAReceipt
	err           error
}

type schema56PostgresExternalAdminPlaneStoppedContinuation func(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresExternalAdminPlaneLeaseEvidence,
	schema56PostgresExternallyLeasedStoppedReceipt,
) error

// changeToStoppedWithExternalProvider acquires the independent external
// change lease before publishing local CHANGING. Any provider/cardinality/
// evidence/lifecycle ambiguity returns no receipt and permanently stops the
// local generation. There is intentionally no re-admission path.
func (candidate *schema56PostgresAdminPlaneSerializationCandidate) changeToStoppedWithExternalProvider(
	ctx context.Context,
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
) (schema56PostgresExternallyLeasedStoppedReceipt, error) {
	return candidate.changeToStoppedWithExternalProviderAndThen(ctx, provider, nil)
}

func (candidate *schema56PostgresAdminPlaneSerializationCandidate) changeToStoppedWithExternalProviderAndThen(
	ctx context.Context,
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	continuation schema56PostgresExternalAdminPlaneStoppedContinuation,
) (schema56PostgresExternallyLeasedStoppedReceipt, error) {
	var selector schema56PostgresExternalAdminPlaneSelector
	if provider != nil {
		selector = provider.selector
	}
	if candidate == nil || ctx == nil || ctx.Err() != nil || provider == nil ||
		provider.serialization != candidate || provider.chain == nil ||
		provider.chain.provider != provider || provider.credentialHBA == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		return schema56PostgresExternallyLeasedStoppedReceipt{},
			errSchema56PostgresExternalAdminPlaneLease
	}
	authority := provider.root
	chain := provider.chain

	defer func() {
		if recovered := recover(); recovered != nil {
			candidate.failStop(ctx, selector.generation)
			panic(recovered)
		}
	}()
	gate := &schema56PostgresExternalAdminPlaneCallbackGate{}
	providerErr := authority.withExclusiveChangeLease(
		ctx,
		selector,
		func(
			leaseContext context.Context,
			evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
		) error {
			return gate.invoke(
				leaseContext,
				selector,
				evidence,
				candidate,
				chain,
				continuation,
			)
		},
	)
	snapshot, gateErr := gate.closeAndWait(ctx)
	if providerErr != nil || gateErr != nil || snapshot.err != nil ||
		snapshot.attempts != 1 || snapshot.violation {
		candidate.failStop(ctx, selector.generation)
		return schema56PostgresExternallyLeasedStoppedReceipt{},
			errSchema56PostgresExternalAdminPlaneLease
	}
	receipt := schema56PostgresExternalAdminPlaneNewStoppedReceipt(
		snapshot.receipt,
		selector,
		snapshot.evidence,
		snapshot.credentialHBA,
	)
	if schema56PostgresExternalAdminPlaneValidateStoppedReceipt(receipt) != nil {
		candidate.failStop(ctx, selector.generation)
		return schema56PostgresExternallyLeasedStoppedReceipt{},
			errSchema56PostgresExternalAdminPlaneLease
	}
	return receipt, nil
}

type schema56PostgresExternalAdminPlaneCallbackSnapshot struct {
	attempts      uint32
	violation     bool
	receipt       schema56PostgresAdminPlaneStoppedReceipt
	evidence      schema56PostgresExternalAdminPlaneLeaseEvidence
	credentialHBA schema56PostgresExternalAdminPlaneCredentialHBAReceipt
	err           error
}

func (gate *schema56PostgresExternalAdminPlaneCallbackGate) invoke(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	candidate *schema56PostgresAdminPlaneSerializationCandidate,
	chain *schema56PostgresAdminPlaneStopChainCandidate,
	continuation schema56PostgresExternalAdminPlaneStoppedContinuation,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	gate.mu.Lock()
	gate.attempts++
	if gate.closed || gate.attempts != 1 || gate.inFlight != 0 {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneLease
	}
	gate.inFlight = 1
	gate.mu.Unlock()
	lifetime := schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	evidence.lifetime = lifetime
	defer lifetime.close()

	var (
		resultReceipt        schema56PostgresAdminPlaneStoppedReceipt
		credentialHBAReceipt schema56PostgresExternalAdminPlaneCredentialHBAReceipt
		panicValue           any
	)
	defer func() {
		if recovered := recover(); recovered != nil {
			panicValue = recovered
			resultErr = errSchema56PostgresExternalAdminPlaneLease
			candidate.failStop(ctx, selector.generation)
		}
		gate.mu.Lock()
		if panicValue != nil {
			gate.violation = true
		}
		gate.receipt = resultReceipt
		gate.evidence = evidence
		gate.credentialHBA = credentialHBAReceipt
		gate.err = resultErr
		gate.inFlight = 0
		if gate.closed && gate.done != nil {
			close(gate.done)
			gate.done = nil
		}
		gate.mu.Unlock()
		if panicValue != nil {
			panic(panicValue)
		}
	}()

	if ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		chain == nil || chain.provider == nil ||
		chain.provider.credentialHBA == nil {
		candidate.failStop(ctx, selector.generation)
		return errSchema56PostgresExternalAdminPlaneLease
	}
	credentialHBAReceipt, resultErr = chain.provider.credentialHBA.execute(ctx, selector, evidence)
	if resultErr != nil {
		candidate.failStop(ctx, selector.generation)
		return errSchema56PostgresExternalAdminPlaneLease
	}
	resultReceipt, resultErr = candidate.changeToStopped(
		ctx,
		selector.generation,
		func(changeContext context.Context) (
			schema56PostgresAdminPlaneStoppedEvidence,
			error,
		) {
			return chain.run(changeContext, evidence, credentialHBAReceipt)
		},
	)
	if resultErr != nil || continuation == nil {
		return resultErr
	}
	leasedReceipt := schema56PostgresExternalAdminPlaneNewStoppedReceipt(
		resultReceipt,
		selector,
		evidence,
		credentialHBAReceipt,
	)
	if schema56PostgresExternalAdminPlaneValidateStoppedReceipt(leasedReceipt) != nil ||
		!evidence.lifetime.isOpen() {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	if err := continuation(ctx, selector, evidence, leasedReceipt); err != nil ||
		!evidence.lifetime.isOpen() {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	return resultErr
}

func (gate *schema56PostgresExternalAdminPlaneCallbackGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresExternalAdminPlaneCallbackSnapshot, error) {
	if gate == nil {
		return schema56PostgresExternalAdminPlaneCallbackSnapshot{},
			errSchema56PostgresExternalAdminPlaneLease
	}
	gate.mu.Lock()
	gate.closed = true
	if gate.inFlight == 0 {
		snapshot := gate.snapshotLocked()
		gate.mu.Unlock()
		return snapshot, nil
	}
	gate.done = make(chan struct{})
	done := gate.done
	gate.mu.Unlock()

	waitContext, cancel := context.WithTimeout(
		context.WithoutCancel(schema56PostgresAdminPlaneNonNilContext(ctx)),
		schema56PostgresAdminPlaneChangeTimeout,
	)
	defer cancel()
	select {
	case <-done:
	case <-waitContext.Done():
		return schema56PostgresExternalAdminPlaneCallbackSnapshot{},
			errSchema56PostgresExternalAdminPlaneLease
	}
	gate.mu.Lock()
	snapshot := gate.snapshotLocked()
	gate.mu.Unlock()
	return snapshot, nil
}

func (gate *schema56PostgresExternalAdminPlaneCallbackGate) snapshotLocked() schema56PostgresExternalAdminPlaneCallbackSnapshot {
	return schema56PostgresExternalAdminPlaneCallbackSnapshot{
		attempts:      gate.attempts,
		violation:     gate.violation,
		receipt:       gate.receipt,
		evidence:      gate.evidence,
		credentialHBA: gate.credentialHBA,
		err:           gate.err,
	}
}

func (candidate *schema56PostgresAdminPlaneSerializationCandidate) failStop(
	ctx context.Context,
	expectedGeneration uint64,
) {
	if candidate == nil {
		return
	}
	candidate.mu.Lock()
	if candidate.generation != expectedGeneration ||
		candidate.phase == schema56PostgresAdminPlaneStopped {
		candidate.mu.Unlock()
		return
	}
	if candidate.phase == schema56PostgresAdminPlaneActive {
		candidate.phase = schema56PostgresAdminPlaneChanging
	}
	if candidate.inFlight == 0 {
		candidate.phase = schema56PostgresAdminPlaneStopped
		candidate.drained = nil
		candidate.mu.Unlock()
		return
	}
	if candidate.drained == nil {
		candidate.drained = make(chan struct{})
	}
	drained := candidate.drained
	candidate.mu.Unlock()

	waitContext, cancel := context.WithTimeout(
		context.WithoutCancel(schema56PostgresAdminPlaneNonNilContext(ctx)),
		schema56PostgresAdminPlaneChangeTimeout,
	)
	defer cancel()
	select {
	case <-drained:
	case <-waitContext.Done():
	}
	candidate.stop()
}

func schema56PostgresAdminPlaneNonNilContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func schema56PostgresExternalAdminPlaneNewLeaseEvidence(
	selector schema56PostgresExternalAdminPlaneSelector,
	leaseID [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneLeaseEvidence, error) {
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		leaseID == ([sha256.Size]byte{}) {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneLease
	}
	evidence := schema56PostgresExternalAdminPlaneLeaseEvidence{
		deploymentRootSHA256:  selector.deploymentRootSHA256,
		clusterSystemID:       selector.clusterSystemID,
		targetDatabaseOID:     selector.targetDatabaseOID,
		targetDatabaseName:    selector.targetDatabaseName,
		generation:            selector.generation,
		leaseID:               leaseID,
		controllerSHA256:      selector.controllerSHA256,
		issuerSHA256:          selector.issuerSHA256,
		credentialSetSHA256:   selector.credentialSetSHA256,
		aclWriterSetSHA256:    selector.aclWriterSetSHA256,
		exactRosterSHA256:     selector.exactRosterSHA256,
		hbaPolicySHA256:       selector.hbaPolicySHA256,
		hbaPolicyVersion:      selector.hbaPolicyVersion,
		hbaReloadSHA256:       selector.hbaReloadSHA256,
		controlSessionsSHA256: selector.controlSessionsSHA256,
		renewalSequence:       1,
		admissionClosed:       true,
		phase:                 schema56PostgresAdminPlaneChanging,
	}
	evidence.factsSHA256 = schema56PostgresExternalAdminPlaneLeaseEvidenceSHA256(evidence)
	return evidence, nil
}

func schema56PostgresExternalAdminPlaneValidateSelector(
	selector schema56PostgresExternalAdminPlaneSelector,
) error {
	if selector.deploymentRootSHA256 == ([sha256.Size]byte{}) ||
		selector.targetDatabaseOID == 0 || selector.targetDatabaseName == "" ||
		selector.generation == 0 || selector.controllerSHA256 == ([sha256.Size]byte{}) ||
		selector.issuerSHA256 == ([sha256.Size]byte{}) ||
		selector.credentialSetSHA256 == ([sha256.Size]byte{}) ||
		selector.aclWriterSetSHA256 == ([sha256.Size]byte{}) ||
		selector.exactRosterSHA256 == ([sha256.Size]byte{}) ||
		selector.hbaPolicySHA256 == ([sha256.Size]byte{}) ||
		selector.hbaPolicyVersion == 0 || selector.hbaReloadSHA256 == ([sha256.Size]byte{}) ||
		selector.controlSessionsSHA256 == ([sha256.Size]byte{}) ||
		!postgresSystemIdentifierPattern.MatchString(selector.clusterSystemID) {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	return nil
}

func schema56PostgresExternalAdminPlaneValidateLeaseEvidence(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		evidence.phase != schema56PostgresAdminPlaneChanging ||
		evidence.generation != selector.generation ||
		evidence.clusterSystemID != selector.clusterSystemID ||
		evidence.targetDatabaseOID != selector.targetDatabaseOID ||
		evidence.targetDatabaseName != selector.targetDatabaseName ||
		evidence.hbaPolicyVersion != selector.hbaPolicyVersion ||
		evidence.renewalSequence == 0 || !evidence.admissionClosed ||
		evidence.leaseID == ([sha256.Size]byte{}) ||
		subtle.ConstantTimeCompare(
			evidence.deploymentRootSHA256[:],
			selector.deploymentRootSHA256[:],
		) != 1 || !schema56PostgresExternalAdminPlaneDigestEqual(evidence.controllerSHA256, selector.controllerSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(evidence.issuerSHA256, selector.issuerSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(evidence.credentialSetSHA256, selector.credentialSetSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(evidence.aclWriterSetSHA256, selector.aclWriterSetSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(evidence.exactRosterSHA256, selector.exactRosterSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(evidence.hbaPolicySHA256, selector.hbaPolicySHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(evidence.hbaReloadSHA256, selector.hbaReloadSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(evidence.controlSessionsSHA256, selector.controlSessionsSHA256) ||
		evidence.factsSHA256 != schema56PostgresExternalAdminPlaneLeaseEvidenceSHA256(evidence) {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	return nil
}

func schema56PostgresExternalAdminPlaneLeaseEvidenceSHA256(
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) [sha256.Size]byte {
	hash := sha256.New()
	var number [8]byte
	_, _ = hash.Write([]byte("w2cpay:schema56:external-admin-plane-lease:v1\x00"))
	_, _ = hash.Write(evidence.deploymentRootSHA256[:])
	schema56PostgresExternalAdminPlaneWriteString(hash, evidence.clusterSystemID)
	binary.BigEndian.PutUint64(number[:], uint64(evidence.targetDatabaseOID))
	_, _ = hash.Write(number[:])
	schema56PostgresExternalAdminPlaneWriteString(hash, evidence.targetDatabaseName)
	binary.BigEndian.PutUint64(number[:], evidence.generation)
	_, _ = hash.Write(number[:])
	_, _ = hash.Write(evidence.leaseID[:])
	_, _ = hash.Write(evidence.controllerSHA256[:])
	_, _ = hash.Write(evidence.issuerSHA256[:])
	_, _ = hash.Write(evidence.credentialSetSHA256[:])
	_, _ = hash.Write(evidence.aclWriterSetSHA256[:])
	_, _ = hash.Write(evidence.exactRosterSHA256[:])
	_, _ = hash.Write(evidence.hbaPolicySHA256[:])
	binary.BigEndian.PutUint64(number[:], evidence.hbaPolicyVersion)
	_, _ = hash.Write(number[:])
	_, _ = hash.Write(evidence.hbaReloadSHA256[:])
	_, _ = hash.Write(evidence.controlSessionsSHA256[:])
	binary.BigEndian.PutUint64(number[:], evidence.renewalSequence)
	_, _ = hash.Write(number[:])
	if evidence.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	_, _ = hash.Write([]byte{byte(evidence.phase)})
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneNewStoppedReceipt(
	local schema56PostgresAdminPlaneStoppedReceipt,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credentialHBA schema56PostgresExternalAdminPlaneCredentialHBAReceipt,
) schema56PostgresExternallyLeasedStoppedReceipt {
	if schema56PostgresAdminPlaneValidateStoppedReceipt(local) != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		schema56PostgresExternalAdminPlaneValidateCredentialHBAReceipt(evidence, credentialHBA) != nil ||
		local.preRoleSchema55Audit.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		local.preRoleSchema55Audit.leaseSHA256 != evidence.factsSHA256 {
		return schema56PostgresExternallyLeasedStoppedReceipt{}
	}
	receipt := schema56PostgresExternallyLeasedStoppedReceipt{
		localStoppedReceipt:      local,
		deploymentRootSHA256:     selector.deploymentRootSHA256,
		clusterSystemID:          selector.clusterSystemID,
		externalLeaseID:          evidence.leaseID,
		externalEvidenceSHA256:   evidence.factsSHA256,
		credentialHBAFenceSHA256: credentialHBA.factsSHA256,
	}
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneStoppedReceiptSHA256(receipt)
	return receipt
}

func schema56PostgresExternalAdminPlaneValidateStoppedReceipt(
	receipt schema56PostgresExternallyLeasedStoppedReceipt,
) error {
	if schema56PostgresAdminPlaneValidateStoppedReceipt(receipt.localStoppedReceipt) != nil ||
		receipt.deploymentRootSHA256 == ([sha256.Size]byte{}) ||
		receipt.externalLeaseID == ([sha256.Size]byte{}) ||
		receipt.externalEvidenceSHA256 == ([sha256.Size]byte{}) ||
		receipt.localStoppedReceipt.preRoleSchema55Audit.leaseSHA256 != receipt.externalEvidenceSHA256 ||
		receipt.localStoppedReceipt.preRoleSchema55Audit.audit.deploymentIdentitySHA256 != receipt.deploymentRootSHA256 ||
		receipt.credentialHBAFenceSHA256 == ([sha256.Size]byte{}) ||
		!postgresSystemIdentifierPattern.MatchString(receipt.clusterSystemID) ||
		receipt.factsSHA256 != schema56PostgresExternalAdminPlaneStoppedReceiptSHA256(receipt) {
		return errSchema56PostgresExternalAdminPlaneLease
	}
	return nil
}

func schema56PostgresExternalAdminPlaneStoppedReceiptSHA256(
	receipt schema56PostgresExternallyLeasedStoppedReceipt,
) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("w2cpay:schema56:externally-leased-stopped:v2\x00"))
	_, _ = hash.Write(receipt.localStoppedReceipt.factsSHA256[:])
	_, _ = hash.Write(receipt.deploymentRootSHA256[:])
	schema56PostgresExternalAdminPlaneWriteString(hash, receipt.clusterSystemID)
	_, _ = hash.Write(receipt.externalLeaseID[:])
	_, _ = hash.Write(receipt.externalEvidenceSHA256[:])
	_, _ = hash.Write(receipt.credentialHBAFenceSHA256[:])
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

type schema56PostgresExternalAdminPlaneStringWriter interface {
	Write([]byte) (int, error)
}

func schema56PostgresExternalAdminPlaneWriteString(
	writer schema56PostgresExternalAdminPlaneStringWriter,
	value string,
) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = writer.Write(size[:])
	_, _ = writer.Write([]byte(value))
}

func schema56PostgresExternalAdminPlaneDigestEqual(left, right [sha256.Size]byte) bool {
	return subtle.ConstantTimeCompare(left[:], right[:]) == 1
}

func schema56PostgresExternalAdminPlaneNilInterface(value any) bool {
	if value == nil {
		return true
	}
	kind := reflect.ValueOf(value).Kind()
	switch kind {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflect.ValueOf(value).IsNil()
	default:
		return false
	}
}
