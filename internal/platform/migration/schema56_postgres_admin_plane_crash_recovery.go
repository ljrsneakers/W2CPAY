package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"time"
)

const schema56PostgresAdminPlaneCrashResolveTimeout = 10 * time.Second

var errSchema56PostgresAdminPlaneCrashRecovery = errors.New(
	"schema56 PostgreSQL admin-plane crash recovery is unresolved",
)

type schema56PostgresAdminPlaneDurablePhase uint8

const (
	schema56PostgresAdminPlaneDurableStopped55 schema56PostgresAdminPlaneDurablePhase = iota + 1
	schema56PostgresAdminPlaneDurableDirty56
	schema56PostgresAdminPlaneDurableClean56
)

type schema56PostgresAdminPlaneCrashManifest struct {
	sourceSHA256                 [sha256.Size]byte
	baseCatalogContractSHA256    [sha256.Size]byte
	baseBusinessContractSHA256   [sha256.Size]byte
	targetCatalogContractSHA256  [sha256.Size]byte
	targetBusinessContractSHA256 [sha256.Size]byte
	factsSHA256                  [sha256.Size]byte
}

type schema56PostgresAdminPlaneCrashOwner struct {
	selectorSHA256       [sha256.Size]byte
	ownerID              [sha256.Size]byte
	epoch                uint64
	externalAuthoritySHA [sha256.Size]byte
	admissionClosed      bool
	factsSHA256          [sha256.Size]byte
}

type schema56PostgresAdminPlaneCrashKey struct {
	selectorSHA256       [sha256.Size]byte
	stoppedReceiptSHA256 [sha256.Size]byte
	manifestSHA256       [sha256.Size]byte
}

type schema56PostgresAdminPlaneCrashLiveTruth struct {
	phase                 schema56PostgresAdminPlaneDurablePhase
	markerVersion         uint
	markerDirty           bool
	admissionClosed       bool
	stoppedReceiptSHA256  [sha256.Size]byte
	stopStateSHA256       [sha256.Size]byte
	authorizationSHA256   [sha256.Size]byte
	clusterDrainSHA256    [sha256.Size]byte
	controlSessionsSHA256 [sha256.Size]byte
	sourceSHA256          [sha256.Size]byte
	catalogSHA256         [sha256.Size]byte
	businessSHA256        [sha256.Size]byte
	factsSHA256           [sha256.Size]byte
}

type schema56PostgresAdminPlaneCrashRecord struct {
	key                    schema56PostgresAdminPlaneCrashKey
	phase                  schema56PostgresAdminPlaneDurablePhase
	owner                  schema56PostgresAdminPlaneCrashOwner
	markerVersion          uint
	markerDirty            bool
	admissionClosed        bool
	stopStateSHA256        [sha256.Size]byte
	authorizationSHA256    [sha256.Size]byte
	clusterDrainSHA256     [sha256.Size]byte
	controlSessionsSHA256  [sha256.Size]byte
	sourceSHA256           [sha256.Size]byte
	catalogSHA256          [sha256.Size]byte
	businessSHA256         [sha256.Size]byte
	priorRecordSHA256      [sha256.Size]byte
	commitResolutionSHA256 [sha256.Size]byte
	factsSHA256            [sha256.Size]byte
}

type schema56PostgresAdminPlaneCrashTransition struct {
	key      schema56PostgresAdminPlaneCrashKey
	phase    schema56PostgresAdminPlaneDurablePhase
	owner    schema56PostgresAdminPlaneCrashOwner
	prior    schema56PostgresAdminPlaneCrashRecord
	manifest schema56PostgresAdminPlaneCrashManifest
}

// schema56PostgresAdminPlaneCrashStore is a future authoritative store
// boundary. applyResolvedPhase must acquire the unique owner epoch, load the
// current durable row and fresh live PostgreSQL truth in one transaction, and
// monotonically insert/update the exact phase. Its return value never proves
// commit outcome. resolveFresh must use a new transaction on the current
// primary and independently reload both the durable row and live truth. Both
// methods must validate the owner against the same external root that closed
// admission; a database-local row or advisory lock is not owner authority.
type schema56PostgresAdminPlaneCrashStore interface {
	applyResolvedPhase(context.Context, schema56PostgresAdminPlaneCrashTransition) error
	resolveFresh(context.Context, schema56PostgresAdminPlaneCrashKey, schema56PostgresAdminPlaneCrashOwner) (
		[]schema56PostgresAdminPlaneCrashRecord,
		schema56PostgresAdminPlaneCrashLiveTruth,
		error,
	)
}

type schema56PostgresAdminPlaneCrashRecoveryCandidate struct {
	store    schema56PostgresAdminPlaneCrashStore
	manifest schema56PostgresAdminPlaneCrashManifest
}

func newSchema56PostgresAdminPlaneCrashRecoveryCandidate(
	store schema56PostgresAdminPlaneCrashStore,
	manifest schema56PostgresAdminPlaneCrashManifest,
) (*schema56PostgresAdminPlaneCrashRecoveryCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(store) ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil {
		return nil, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return &schema56PostgresAdminPlaneCrashRecoveryCandidate{store: store, manifest: manifest}, nil
}

func (candidate *schema56PostgresAdminPlaneCrashRecoveryCandidate) persistStopped55(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	owner schema56PostgresAdminPlaneCrashOwner,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	transition, err := candidate.stoppedTransition(selector, stopped, owner)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return candidate.persistTransition(ctx, transition)
}

func (candidate *schema56PostgresAdminPlaneCrashRecoveryCandidate) persistDirty56(
	ctx context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
	owner schema56PostgresAdminPlaneCrashOwner,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	transition, err := candidate.nextTransition(
		prior,
		owner,
		schema56PostgresAdminPlaneDurableDirty56,
	)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return candidate.persistTransition(ctx, transition)
}

func (candidate *schema56PostgresAdminPlaneCrashRecoveryCandidate) persistClean56(
	ctx context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
	owner schema56PostgresAdminPlaneCrashOwner,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	transition, err := candidate.nextTransition(
		prior,
		owner,
		schema56PostgresAdminPlaneDurableClean56,
	)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return candidate.persistTransition(ctx, transition)
}

func (candidate *schema56PostgresAdminPlaneCrashRecoveryCandidate) persistTransition(
	ctx context.Context,
	transition schema56PostgresAdminPlaneCrashTransition,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if candidate == nil || ctx == nil || ctx.Err() != nil ||
		transition.manifest != candidate.manifest {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	// A nil return is not commit evidence; an error is not rollback evidence.
	// Both paths converge through one fresh durable-truth resolution.
	_ = candidate.store.applyResolvedPhase(ctx, transition)
	return candidate.resolveTransition(ctx, transition)
}

func (candidate *schema56PostgresAdminPlaneCrashRecoveryCandidate) resolveCurrent(
	ctx context.Context,
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if candidate == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		owner.selectorSHA256 != key.selectorSHA256 {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	resolveCtx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56PostgresAdminPlaneCrashResolveTimeout,
	)
	defer cancel()
	records, truth, err := candidate.store.resolveFresh(resolveCtx, key, owner)
	if err != nil || schema56PostgresAdminPlaneValidateCrashChain(records, candidate.manifest) != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	record := records[len(records)-1]
	if owner.epoch < record.owner.epoch ||
		owner.externalAuthoritySHA != record.owner.externalAuthoritySHA ||
		schema56PostgresAdminPlaneValidateCrashTruth(record, truth) != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return record, nil
}

func (candidate *schema56PostgresAdminPlaneCrashRecoveryCandidate) stoppedTransition(
	selector schema56PostgresExternalAdminPlaneSelector,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	owner schema56PostgresAdminPlaneCrashOwner,
) (schema56PostgresAdminPlaneCrashTransition, error) {
	if candidate == nil || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		owner.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		stopped.deploymentRootSHA256 != selector.deploymentRootSHA256 ||
		stopped.clusterSystemID != selector.clusterSystemID ||
		stopped.localStoppedReceipt.generation != selector.generation {
		return schema56PostgresAdminPlaneCrashTransition{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       owner.selectorSHA256,
		stoppedReceiptSHA256: stopped.factsSHA256,
		manifestSHA256:       candidate.manifest.factsSHA256,
	}
	if schema56PostgresAdminPlaneValidateCrashKey(key) != nil {
		return schema56PostgresAdminPlaneCrashTransition{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: candidate.manifest,
	}, nil
}

func (candidate *schema56PostgresAdminPlaneCrashRecoveryCandidate) nextTransition(
	prior schema56PostgresAdminPlaneCrashRecord,
	owner schema56PostgresAdminPlaneCrashOwner,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashTransition, error) {
	if candidate == nil || schema56PostgresAdminPlaneValidateCrashManifest(candidate.manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(prior, candidate.manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		owner.selectorSHA256 != prior.key.selectorSHA256 ||
		owner.externalAuthoritySHA != prior.owner.externalAuthoritySHA ||
		owner.epoch < prior.owner.epoch {
		return schema56PostgresAdminPlaneCrashTransition{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	switch phase {
	case schema56PostgresAdminPlaneDurableDirty56:
		if prior.phase != schema56PostgresAdminPlaneDurableStopped55 {
			return schema56PostgresAdminPlaneCrashTransition{}, errSchema56PostgresAdminPlaneCrashRecovery
		}
	case schema56PostgresAdminPlaneDurableClean56:
		if prior.phase != schema56PostgresAdminPlaneDurableDirty56 {
			return schema56PostgresAdminPlaneCrashTransition{}, errSchema56PostgresAdminPlaneCrashRecovery
		}
	default:
		return schema56PostgresAdminPlaneCrashTransition{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return schema56PostgresAdminPlaneCrashTransition{
		key: prior.key, phase: phase, owner: owner, prior: prior, manifest: candidate.manifest,
	}, nil
}

func (candidate *schema56PostgresAdminPlaneCrashRecoveryCandidate) resolveTransition(
	ctx context.Context,
	transition schema56PostgresAdminPlaneCrashTransition,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	resolveCtx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56PostgresAdminPlaneCrashResolveTimeout,
	)
	defer cancel()
	records, truth, err := candidate.store.resolveFresh(resolveCtx, transition.key, transition.owner)
	if err != nil || schema56PostgresAdminPlaneValidateCrashChain(records, transition.manifest) != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	record := records[len(records)-1]
	if record.phase != transition.phase || record.key != transition.key ||
		record.owner != transition.owner || record.priorRecordSHA256 != transition.prior.factsSHA256 ||
		schema56PostgresAdminPlaneValidateCrashTruth(record, truth) != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return record, nil
}

func schema56PostgresAdminPlaneNewCrashRecord(
	transition schema56PostgresAdminPlaneCrashTransition,
	truth schema56PostgresAdminPlaneCrashLiveTruth,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if schema56PostgresAdminPlaneValidateCrashManifest(transition.manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(transition.key) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(transition.owner) != nil ||
		truth.phase != transition.phase || !truth.admissionClosed ||
		truth.stoppedReceiptSHA256 != transition.key.stoppedReceiptSHA256 ||
		truth.factsSHA256 != schema56PostgresAdminPlaneCrashTruthSHA256(truth) {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	switch transition.phase {
	case schema56PostgresAdminPlaneDurableStopped55:
		if transition.prior != (schema56PostgresAdminPlaneCrashRecord{}) {
			return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
		}
	case schema56PostgresAdminPlaneDurableDirty56:
		if schema56PostgresAdminPlaneValidateCrashRecord(transition.prior, transition.manifest) != nil ||
			transition.prior.key != transition.key ||
			transition.prior.phase != schema56PostgresAdminPlaneDurableStopped55 ||
			transition.owner.externalAuthoritySHA != transition.prior.owner.externalAuthoritySHA ||
			transition.owner.epoch < transition.prior.owner.epoch {
			return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
		}
	case schema56PostgresAdminPlaneDurableClean56:
		if schema56PostgresAdminPlaneValidateCrashRecord(transition.prior, transition.manifest) != nil ||
			transition.prior.key != transition.key ||
			transition.prior.phase != schema56PostgresAdminPlaneDurableDirty56 ||
			transition.owner.externalAuthoritySHA != transition.prior.owner.externalAuthoritySHA ||
			transition.owner.epoch < transition.prior.owner.epoch {
			return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
		}
	default:
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	record := schema56PostgresAdminPlaneCrashRecord{
		key: transition.key, phase: transition.phase, owner: transition.owner,
		markerVersion: truth.markerVersion, markerDirty: truth.markerDirty,
		admissionClosed: truth.admissionClosed, stopStateSHA256: truth.stopStateSHA256,
		authorizationSHA256: truth.authorizationSHA256, clusterDrainSHA256: truth.clusterDrainSHA256,
		controlSessionsSHA256: truth.controlSessionsSHA256, sourceSHA256: truth.sourceSHA256,
		catalogSHA256: truth.catalogSHA256, businessSHA256: truth.businessSHA256,
		priorRecordSHA256: transition.prior.factsSHA256, commitResolutionSHA256: truth.factsSHA256,
	}
	record.factsSHA256 = schema56PostgresAdminPlaneCrashRecordSHA256(record)
	if schema56PostgresAdminPlaneValidateCrashRecord(record, transition.manifest) != nil {
		return schema56PostgresAdminPlaneCrashRecord{}, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return record, nil
}

func schema56PostgresAdminPlaneValidateCrashManifest(value schema56PostgresAdminPlaneCrashManifest) error {
	if value.sourceSHA256 == ([sha256.Size]byte{}) || value.baseCatalogContractSHA256 == ([sha256.Size]byte{}) ||
		value.baseBusinessContractSHA256 == ([sha256.Size]byte{}) || value.targetCatalogContractSHA256 == ([sha256.Size]byte{}) ||
		value.targetBusinessContractSHA256 == ([sha256.Size]byte{}) ||
		value.factsSHA256 != schema56PostgresAdminPlaneCrashManifestSHA256(value) {
		return errSchema56PostgresAdminPlaneCrashRecovery
	}
	return nil
}

func schema56PostgresAdminPlaneValidateCrashOwner(value schema56PostgresAdminPlaneCrashOwner) error {
	if value.selectorSHA256 == ([sha256.Size]byte{}) || value.ownerID == ([sha256.Size]byte{}) || value.epoch == 0 ||
		value.externalAuthoritySHA == ([sha256.Size]byte{}) || !value.admissionClosed ||
		value.factsSHA256 != schema56PostgresAdminPlaneCrashOwnerSHA256(value) {
		return errSchema56PostgresAdminPlaneCrashRecovery
	}
	return nil
}

func schema56PostgresAdminPlaneValidateCrashKey(value schema56PostgresAdminPlaneCrashKey) error {
	if value.selectorSHA256 == ([sha256.Size]byte{}) || value.stoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
		value.manifestSHA256 == ([sha256.Size]byte{}) {
		return errSchema56PostgresAdminPlaneCrashRecovery
	}
	return nil
}

func schema56PostgresAdminPlaneValidateCrashRecord(
	value schema56PostgresAdminPlaneCrashRecord,
	manifest schema56PostgresAdminPlaneCrashManifest,
) error {
	if schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(value.key) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(value.owner) != nil ||
		value.key.manifestSHA256 != manifest.factsSHA256 ||
		value.owner.selectorSHA256 != value.key.selectorSHA256 || !value.admissionClosed ||
		value.stopStateSHA256 == ([sha256.Size]byte{}) || value.authorizationSHA256 == ([sha256.Size]byte{}) ||
		value.clusterDrainSHA256 == ([sha256.Size]byte{}) || value.controlSessionsSHA256 == ([sha256.Size]byte{}) ||
		value.catalogSHA256 == ([sha256.Size]byte{}) || value.businessSHA256 == ([sha256.Size]byte{}) ||
		value.commitResolutionSHA256 == ([sha256.Size]byte{}) ||
		value.factsSHA256 != schema56PostgresAdminPlaneCrashRecordSHA256(value) {
		return errSchema56PostgresAdminPlaneCrashRecovery
	}
	switch value.phase {
	case schema56PostgresAdminPlaneDurableStopped55:
		if value.markerVersion != 55 || value.markerDirty || value.sourceSHA256 != ([sha256.Size]byte{}) ||
			value.priorRecordSHA256 != ([sha256.Size]byte{}) {
			return errSchema56PostgresAdminPlaneCrashRecovery
		}
	case schema56PostgresAdminPlaneDurableDirty56:
		if value.markerVersion != 56 || !value.markerDirty || value.sourceSHA256 != manifest.sourceSHA256 ||
			value.priorRecordSHA256 == ([sha256.Size]byte{}) {
			return errSchema56PostgresAdminPlaneCrashRecovery
		}
	case schema56PostgresAdminPlaneDurableClean56:
		if value.markerVersion != 56 || value.markerDirty || value.sourceSHA256 != manifest.sourceSHA256 ||
			value.priorRecordSHA256 == ([sha256.Size]byte{}) {
			return errSchema56PostgresAdminPlaneCrashRecovery
		}
	default:
		return errSchema56PostgresAdminPlaneCrashRecovery
	}
	return nil
}

func schema56PostgresAdminPlaneValidateCrashChain(
	records []schema56PostgresAdminPlaneCrashRecord,
	manifest schema56PostgresAdminPlaneCrashManifest,
) error {
	if len(records) < 1 || len(records) > 3 || len(records) != int(records[len(records)-1].phase) {
		return errSchema56PostgresAdminPlaneCrashRecovery
	}
	for index, record := range records {
		if schema56PostgresAdminPlaneValidateCrashRecord(record, manifest) != nil ||
			record.phase != schema56PostgresAdminPlaneDurablePhase(index+1) {
			return errSchema56PostgresAdminPlaneCrashRecovery
		}
		if index == 0 {
			if record.priorRecordSHA256 != ([sha256.Size]byte{}) {
				return errSchema56PostgresAdminPlaneCrashRecovery
			}
			continue
		}
		prior := records[index-1]
		if record.key != prior.key || record.priorRecordSHA256 != prior.factsSHA256 ||
			record.owner.selectorSHA256 != prior.owner.selectorSHA256 ||
			record.owner.externalAuthoritySHA != prior.owner.externalAuthoritySHA ||
			record.owner.epoch < prior.owner.epoch {
			return errSchema56PostgresAdminPlaneCrashRecovery
		}
	}
	return nil
}

func schema56PostgresAdminPlaneValidateCrashTruth(
	record schema56PostgresAdminPlaneCrashRecord,
	truth schema56PostgresAdminPlaneCrashLiveTruth,
) error {
	if truth.factsSHA256 != schema56PostgresAdminPlaneCrashTruthSHA256(truth) ||
		truth.phase != record.phase || truth.markerVersion != record.markerVersion ||
		truth.markerDirty != record.markerDirty || !truth.admissionClosed ||
		truth.stoppedReceiptSHA256 != record.key.stoppedReceiptSHA256 ||
		truth.stopStateSHA256 != record.stopStateSHA256 ||
		truth.authorizationSHA256 != record.authorizationSHA256 ||
		truth.clusterDrainSHA256 != record.clusterDrainSHA256 ||
		truth.controlSessionsSHA256 != record.controlSessionsSHA256 ||
		truth.sourceSHA256 != record.sourceSHA256 || truth.catalogSHA256 != record.catalogSHA256 ||
		truth.businessSHA256 != record.businessSHA256 ||
		subtle.ConstantTimeCompare(truth.factsSHA256[:], record.commitResolutionSHA256[:]) != 1 {
		return errSchema56PostgresAdminPlaneCrashRecovery
	}
	return nil
}

func schema56PostgresAdminPlaneCrashSelectorSHA256(value schema56PostgresExternalAdminPlaneSelector) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/crash-selector/v1")
	_, _ = hash.Write(value.deploymentRootSHA256[:])
	schema56PostgresAdminPlaneCrashWriteString(hash, value.clusterSystemID)
	schema56PostgresAdminPlaneCrashWriteUint64(hash, uint64(value.targetDatabaseOID))
	schema56PostgresAdminPlaneCrashWriteString(hash, value.targetDatabaseName)
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.generation)
	_, _ = hash.Write(value.controllerSHA256[:])
	_, _ = hash.Write(value.issuerSHA256[:])
	_, _ = hash.Write(value.credentialSetSHA256[:])
	_, _ = hash.Write(value.aclWriterSetSHA256[:])
	_, _ = hash.Write(value.exactRosterSHA256[:])
	_, _ = hash.Write(value.hbaPolicySHA256[:])
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.hbaPolicyVersion)
	_, _ = hash.Write(value.hbaReloadSHA256[:])
	_, _ = hash.Write(value.controlSessionsSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneCrashManifestSHA256(value schema56PostgresAdminPlaneCrashManifest) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/crash-manifest/v1")
	_, _ = hash.Write(value.sourceSHA256[:])
	_, _ = hash.Write(value.baseCatalogContractSHA256[:])
	_, _ = hash.Write(value.baseBusinessContractSHA256[:])
	_, _ = hash.Write(value.targetCatalogContractSHA256[:])
	_, _ = hash.Write(value.targetBusinessContractSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneCrashOwnerSHA256(value schema56PostgresAdminPlaneCrashOwner) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/crash-owner/v1")
	_, _ = hash.Write(value.selectorSHA256[:])
	_, _ = hash.Write(value.ownerID[:])
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.epoch)
	_, _ = hash.Write(value.externalAuthoritySHA[:])
	if value.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneCrashTruthSHA256(value schema56PostgresAdminPlaneCrashLiveTruth) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/crash-live-truth/v1")
	_, _ = hash.Write([]byte{byte(value.phase)})
	schema56PostgresAdminPlaneCrashWriteUint64(hash, uint64(value.markerVersion))
	if value.markerDirty {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	if value.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	_, _ = hash.Write(value.stoppedReceiptSHA256[:])
	_, _ = hash.Write(value.stopStateSHA256[:])
	_, _ = hash.Write(value.authorizationSHA256[:])
	_, _ = hash.Write(value.clusterDrainSHA256[:])
	_, _ = hash.Write(value.controlSessionsSHA256[:])
	_, _ = hash.Write(value.sourceSHA256[:])
	_, _ = hash.Write(value.catalogSHA256[:])
	_, _ = hash.Write(value.businessSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneCrashRecordSHA256(value schema56PostgresAdminPlaneCrashRecord) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/crash-record/v1")
	_, _ = hash.Write(value.key.selectorSHA256[:])
	_, _ = hash.Write(value.key.stoppedReceiptSHA256[:])
	_, _ = hash.Write(value.key.manifestSHA256[:])
	_, _ = hash.Write([]byte{byte(value.phase)})
	_, _ = hash.Write(value.owner.factsSHA256[:])
	schema56PostgresAdminPlaneCrashWriteUint64(hash, uint64(value.markerVersion))
	if value.markerDirty {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	if value.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	_, _ = hash.Write(value.stopStateSHA256[:])
	_, _ = hash.Write(value.authorizationSHA256[:])
	_, _ = hash.Write(value.clusterDrainSHA256[:])
	_, _ = hash.Write(value.controlSessionsSHA256[:])
	_, _ = hash.Write(value.sourceSHA256[:])
	_, _ = hash.Write(value.catalogSHA256[:])
	_, _ = hash.Write(value.businessSHA256[:])
	_, _ = hash.Write(value.priorRecordSHA256[:])
	_, _ = hash.Write(value.commitResolutionSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneCrashWriteString(hash interface{ Write([]byte) (int, error) }, value string) {
	schema56PostgresAdminPlaneCrashWriteUint64(hash, uint64(len(value)))
	_, _ = hash.Write([]byte(value))
}

func schema56PostgresAdminPlaneCrashWriteUint64(hash interface{ Write([]byte) (int, error) }, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = hash.Write(encoded[:])
}

func schema56PostgresAdminPlaneCrashHashSum(hash interface{ Sum([]byte) []byte }) [sha256.Size]byte {
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}
