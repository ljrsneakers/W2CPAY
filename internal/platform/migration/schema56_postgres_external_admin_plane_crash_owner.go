package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync"
)

var errSchema56PostgresExternalAdminPlaneCrashOwner = errors.New(
	"schema56 PostgreSQL external crash-recovery owner is unresolved",
)

// schema56PostgresExternalAdminPlaneCrashOwnerEvidence is a callback-scoped
// comparison fact. It is not a reusable owner token. The external root must
// fence every older owner epoch and keep admission closed for the complete
// callback, including the fresh-current-primary resolution.
type schema56PostgresExternalAdminPlaneCrashOwnerEvidence struct {
	selectorSHA256       [sha256.Size]byte
	stoppedReceiptSHA256 [sha256.Size]byte
	ownerID              [sha256.Size]byte
	epoch                uint64
	externalAuthoritySHA [sha256.Size]byte
	admissionClosed      bool
	factsSHA256          [sha256.Size]byte
}

type schema56PostgresExternalAdminPlaneCrashOwnerAuthority interface {
	withExclusiveCrashRecoveryOwner(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		[sha256.Size]byte,
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error
}

// schema56PostgresExternalAdminPlaneCrashOwnerCandidate closes the in-process
// split-root seam only. The exact root already owned by provider acquires the
// current owner; callers cannot inject an owner, owner callback, or evidence.
// The durable Store remains a separate unimplemented authority boundary.
type schema56PostgresExternalAdminPlaneCrashOwnerCandidate struct {
	provider *schema56PostgresExternalAdminPlaneProviderCandidate
	recovery *schema56PostgresAdminPlaneCrashRecoveryCandidate
}

type schema56PostgresExternalAdminPlaneCrashOwnerOperation uint8

const (
	schema56PostgresExternalAdminPlaneCrashOwnerPersistStopped55 schema56PostgresExternalAdminPlaneCrashOwnerOperation = iota + 1
	schema56PostgresExternalAdminPlaneCrashOwnerResolveCurrent
)

type schema56PostgresExternalAdminPlaneCrashOwnerGate struct {
	mu        sync.Mutex
	attempts  uint32
	inFlight  uint32
	closed    bool
	violation bool
	done      chan struct{}
	record    schema56PostgresAdminPlaneCrashRecord
	evidence  schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	err       error
}

type schema56PostgresExternalAdminPlaneCrashOwnerSnapshot struct {
	attempts  uint32
	violation bool
	record    schema56PostgresAdminPlaneCrashRecord
	evidence  schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	err       error
}

func newSchema56PostgresExternalAdminPlaneCrashOwnerCandidate(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	recovery *schema56PostgresAdminPlaneCrashRecoveryCandidate,
) (*schema56PostgresExternalAdminPlaneCrashOwnerCandidate, error) {
	if provider == nil || recovery == nil || recovery.store == nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(provider.selector) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		provider.serialization == nil || provider.chain == nil ||
		provider.chain.provider != provider || provider.credentialHBA == nil ||
		provider.credentialHBA.credentialFencer != provider.root ||
		provider.credentialHBA.hbaFencer != provider.root ||
		schema56PostgresAdminPlaneValidateCrashManifest(recovery.manifest) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return &schema56PostgresExternalAdminPlaneCrashOwnerCandidate{
		provider: provider,
		recovery: recovery,
	}, nil
}

func (candidate *schema56PostgresExternalAdminPlaneCrashOwnerCandidate) persistStopped55(
	ctx context.Context,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if candidate.validateComposition() != nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		stopped.deploymentRootSHA256 != candidate.provider.selector.deploymentRootSHA256 ||
		stopped.clusterSystemID != candidate.provider.selector.clusterSystemID ||
		stopped.localStoppedReceipt.generation != candidate.provider.selector.generation {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return candidate.withOwner(
		ctx,
		stopped.factsSHA256,
		schema56PostgresExternalAdminPlaneCrashOwnerPersistStopped55,
		stopped,
		schema56PostgresAdminPlaneCrashKey{},
	)
}

func (candidate *schema56PostgresExternalAdminPlaneCrashOwnerCandidate) resolveCurrent(
	ctx context.Context,
	key schema56PostgresAdminPlaneCrashKey,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if candidate.validateComposition() != nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		key.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(candidate.provider.selector) ||
		key.manifestSHA256 != candidate.recovery.manifest.factsSHA256 {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return candidate.withOwner(
		ctx,
		key.stoppedReceiptSHA256,
		schema56PostgresExternalAdminPlaneCrashOwnerResolveCurrent,
		schema56PostgresExternallyLeasedStoppedReceipt{},
		key,
	)
}

func (candidate *schema56PostgresExternalAdminPlaneCrashOwnerCandidate) withOwner(
	ctx context.Context,
	stoppedReceiptSHA256 [sha256.Size]byte,
	operation schema56PostgresExternalAdminPlaneCrashOwnerOperation,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	key schema56PostgresAdminPlaneCrashKey,
) (record schema56PostgresAdminPlaneCrashRecord, resultErr error) {
	if candidate.validateComposition() != nil || stoppedReceiptSHA256 == ([sha256.Size]byte{}) {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	gate := &schema56PostgresExternalAdminPlaneCrashOwnerGate{}
	var authorityErr error
	func() {
		defer func() {
			if recover() != nil {
				authorityErr = errSchema56PostgresExternalAdminPlaneCrashOwner
			}
		}()
		authorityErr = candidate.provider.root.withExclusiveCrashRecoveryOwner(
			ctx,
			candidate.provider.selector,
			stoppedReceiptSHA256,
			func(
				ownerContext context.Context,
				evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
			) error {
				return gate.invoke(
					ownerContext,
					candidate,
					stoppedReceiptSHA256,
					operation,
					stopped,
					key,
					evidence,
				)
			},
		)
	}()
	snapshot, gateErr := gate.closeAndWait(ctx)
	if authorityErr != nil || gateErr != nil || snapshot.err != nil ||
		snapshot.attempts != 1 || snapshot.violation ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			candidate.provider.selector,
			stoppedReceiptSHA256,
			snapshot.evidence,
		) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(
			snapshot.record,
			candidate.recovery.manifest,
		) != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return snapshot.record, nil
}

func (candidate *schema56PostgresExternalAdminPlaneCrashOwnerCandidate) validateComposition() error {
	if candidate == nil || candidate.provider == nil || candidate.recovery == nil ||
		candidate.recovery.store == nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(candidate.provider.selector) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(candidate.provider.root) ||
		candidate.provider.serialization == nil || candidate.provider.chain == nil ||
		candidate.provider.chain.provider != candidate.provider ||
		candidate.provider.credentialHBA == nil ||
		candidate.provider.credentialHBA.credentialFencer != candidate.provider.root ||
		candidate.provider.credentialHBA.hbaFencer != candidate.provider.root ||
		schema56PostgresAdminPlaneValidateCrashManifest(candidate.recovery.manifest) != nil {
		return errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return nil
}

func (gate *schema56PostgresExternalAdminPlaneCrashOwnerGate) invoke(
	ctx context.Context,
	candidate *schema56PostgresExternalAdminPlaneCrashOwnerCandidate,
	stoppedReceiptSHA256 [sha256.Size]byte,
	operation schema56PostgresExternalAdminPlaneCrashOwnerOperation,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	key schema56PostgresAdminPlaneCrashKey,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	gate.mu.Lock()
	gate.attempts++
	if gate.closed || gate.attempts != 1 || gate.inFlight != 0 {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	gate.inFlight = 1
	gate.mu.Unlock()

	var (
		resultRecord schema56PostgresAdminPlaneCrashRecord
		panicValue   any
	)
	defer func() {
		if recovered := recover(); recovered != nil {
			panicValue = recovered
			resultErr = errSchema56PostgresExternalAdminPlaneCrashOwner
		}
		gate.mu.Lock()
		if panicValue != nil {
			gate.violation = true
		}
		gate.record = resultRecord
		gate.evidence = evidence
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

	if ctx == nil || ctx.Err() != nil || candidate == nil || candidate.recovery == nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			candidate.provider.selector,
			stoppedReceiptSHA256,
			evidence,
		) != nil {
		return errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	owner := schema56PostgresAdminPlaneCrashOwner{
		selectorSHA256:       evidence.selectorSHA256,
		ownerID:              evidence.ownerID,
		epoch:                evidence.epoch,
		externalAuthoritySHA: evidence.externalAuthoritySHA,
		admissionClosed:      evidence.admissionClosed,
	}
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	switch operation {
	case schema56PostgresExternalAdminPlaneCrashOwnerPersistStopped55:
		resultRecord, resultErr = candidate.recovery.persistStopped55(
			ctx,
			candidate.provider.selector,
			stopped,
			owner,
		)
	case schema56PostgresExternalAdminPlaneCrashOwnerResolveCurrent:
		resultRecord, resultErr = candidate.recovery.resolveCurrent(ctx, key, owner)
	default:
		resultErr = errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return resultErr
}

func (gate *schema56PostgresExternalAdminPlaneCrashOwnerGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresExternalAdminPlaneCrashOwnerSnapshot, error) {
	if gate == nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerSnapshot{},
			errSchema56PostgresExternalAdminPlaneCrashOwner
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
		schema56PostgresAdminPlaneCrashResolveTimeout,
	)
	defer cancel()
	select {
	case <-done:
	case <-waitContext.Done():
		return schema56PostgresExternalAdminPlaneCrashOwnerSnapshot{},
			errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	gate.mu.Lock()
	snapshot := gate.snapshotLocked()
	gate.mu.Unlock()
	return snapshot, nil
}

func (gate *schema56PostgresExternalAdminPlaneCrashOwnerGate) snapshotLocked() schema56PostgresExternalAdminPlaneCrashOwnerSnapshot {
	return schema56PostgresExternalAdminPlaneCrashOwnerSnapshot{
		attempts:  gate.attempts,
		violation: gate.violation,
		record:    gate.record,
		evidence:  gate.evidence,
		err:       gate.err,
	}
}

func schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	ownerID [sha256.Size]byte,
	epoch uint64,
	externalAuthoritySHA [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneCrashOwnerEvidence, error) {
	evidence := schema56PostgresExternalAdminPlaneCrashOwnerEvidence{
		selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		stoppedReceiptSHA256: stoppedReceiptSHA256,
		ownerID:              ownerID,
		epoch:                epoch,
		externalAuthoritySHA: externalAuthoritySHA,
		admissionClosed:      true,
	}
	evidence.factsSHA256 = schema56PostgresExternalAdminPlaneCrashOwnerEvidenceSHA256(evidence)
	if schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
		selector,
		stoppedReceiptSHA256,
		evidence,
	) != nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{},
			errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return evidence, nil
}

func schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) error {
	wantFactsSHA256 := schema56PostgresExternalAdminPlaneCrashOwnerEvidenceSHA256(evidence)
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		stoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
		evidence.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		evidence.stoppedReceiptSHA256 != stoppedReceiptSHA256 ||
		evidence.ownerID == ([sha256.Size]byte{}) || evidence.epoch == 0 ||
		evidence.externalAuthoritySHA == ([sha256.Size]byte{}) || !evidence.admissionClosed ||
		subtle.ConstantTimeCompare(
			evidence.factsSHA256[:],
			wantFactsSHA256[:],
		) != 1 {
		return errSchema56PostgresExternalAdminPlaneCrashOwner
	}
	return nil
}

func schema56PostgresExternalAdminPlaneCrashOwnerEvidenceSHA256(
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("w2cpay:schema56:external-admin-plane-crash-owner:v1\x00"))
	_, _ = hash.Write(evidence.selectorSHA256[:])
	_, _ = hash.Write(evidence.stoppedReceiptSHA256[:])
	_, _ = hash.Write(evidence.ownerID[:])
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], evidence.epoch)
	_, _ = hash.Write(number[:])
	_, _ = hash.Write(evidence.externalAuthoritySHA[:])
	if evidence.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}
