package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
)

var errSchema56PostgresAdminPlaneRunnerPhaseAuditor = errors.New(
	"schema56 PostgreSQL admin-plane runner phase audit refused",
)

// schema56PostgresAdminPlaneDirtyPhaseAuditor records dirty56 immediately
// after the marker commit and before golang-migrate executes 000056. At that
// point the only valid catalog/business truth is still the exact stopped55
// truth. clean56 continues to use the target-phase auditor after SQL has run.
type schema56PostgresAdminPlaneDirtyPhaseAuditor struct {
	manifest   schema56PostgresAdminPlaneCrashManifest
	provider   *schema56PostgresExternalAdminPlaneProviderCandidate
	selector   schema56PostgresExternalAdminPlaneSelector
	lease      schema56PostgresExternalAdminPlaneLeaseEvidence
	stopped    schema56PostgresExternallyLeasedStoppedReceipt
	identity   postgresControlSessionIdentity
	continuity schema56PostgresAdminPlaneTargetContinuityAuditor
}

type schema56PostgresAdminPlaneCommittedPhaseAuditor struct {
	dirty  schema56PostgresAdminPlaneCrashPhaseAuditor
	target schema56PostgresAdminPlaneCrashPhaseAuditor
}

var _ schema56PostgresAdminPlaneCrashPhaseAuditor = (*schema56PostgresAdminPlaneDirtyPhaseAuditor)(nil)
var _ schema56PostgresAdminPlaneCrashPhaseAuditor = (*schema56PostgresAdminPlaneCommittedPhaseAuditor)(nil)

func newSchema56PostgresAdminPlaneCommittedPhaseAuditor(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	manifest schema56PostgresAdminPlaneCrashManifest,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
) (*schema56PostgresAdminPlaneCommittedPhaseAuditor, error) {
	if provider == nil || provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(provider.selector, lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		!lease.lifetime.isOpen() {
		return nil, errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	target, err := newSchema56PostgresAdminPlaneTargetPhaseAuditor(manifest, provider)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	continuity, err := newSchema56PostgresAdminPlaneTargetContinuityPostgresAuditor(provider, manifest)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	c1, exists := provider.chain.controlPlane.identities.identity(
		postgresControlSessionPreflightControlA,
	)
	if !exists {
		return nil, errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	return &schema56PostgresAdminPlaneCommittedPhaseAuditor{
		dirty: &schema56PostgresAdminPlaneDirtyPhaseAuditor{
			manifest: manifest, provider: provider, selector: provider.selector,
			lease: lease, stopped: stopped,
			identity:   c1,
			continuity: continuity,
		},
		target: target,
	}, nil
}

func (auditor *schema56PostgresAdminPlaneCommittedPhaseAuditor) auditCrashPhase(
	ctx context.Context,
	transaction *sql.Tx,
	key schema56PostgresAdminPlaneCrashKey,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashPhaseObservation, error) {
	if auditor == nil {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	switch phase {
	case schema56PostgresAdminPlaneDurableDirty56:
		if schema56PostgresExternalAdminPlaneNilInterface(auditor.dirty) {
			return schema56PostgresAdminPlaneCrashPhaseObservation{},
				errSchema56PostgresAdminPlaneRunnerPhaseAuditor
		}
		return auditor.dirty.auditCrashPhase(ctx, transaction, key, phase)
	case schema56PostgresAdminPlaneDurableClean56:
		if schema56PostgresExternalAdminPlaneNilInterface(auditor.target) {
			return schema56PostgresAdminPlaneCrashPhaseObservation{},
				errSchema56PostgresAdminPlaneRunnerPhaseAuditor
		}
		return auditor.target.auditCrashPhase(ctx, transaction, key, phase)
	default:
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
}

func (auditor *schema56PostgresAdminPlaneDirtyPhaseAuditor) auditCrashPhase(
	ctx context.Context,
	transaction *sql.Tx,
	key schema56PostgresAdminPlaneCrashKey,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashPhaseObservation, error) {
	if auditor == nil || auditor.provider == nil || transaction == nil ||
		ctx == nil || ctx.Err() != nil || phase != schema56PostgresAdminPlaneDurableDirty56 ||
		auditor.provider.selector != auditor.selector ||
		schema56PostgresAdminPlaneValidateCrashManifest(auditor.manifest) != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(auditor.selector, auditor.lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(auditor.stopped) != nil ||
		!auditor.lease.lifetime.isOpen() ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		key.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(auditor.selector) ||
		key.stoppedReceiptSHA256 != auditor.stopped.factsSHA256 ||
		key.manifestSHA256 != auditor.manifest.factsSHA256 ||
		schema56PostgresExternalAdminPlaneNilInterface(auditor.continuity) {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	records, err := schema56PostgresAdminPlaneLoadCrashRecords(
		ctx, transaction, auditor.manifest, key,
	)
	if err != nil || len(records) < 1 {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	base := records[0]
	if base.phase != schema56PostgresAdminPlaneDurableStopped55 || base.key != key ||
		schema56PostgresAdminPlaneValidateCrashRecord(base, auditor.manifest) != nil {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	continuity, err := auditor.continuity.auditTargetContinuity(ctx, transaction, key, phase)
	if err != nil || continuity.stopStateSHA256 != base.stopStateSHA256 ||
		continuity.clusterDrainSHA256 != base.clusterDrainSHA256 ||
		continuity.controlSessionsSHA256 != base.controlSessionsSHA256 {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	truth, err := schema56PostgresAdminPlaneAuditStopped55AfterDirtyMarker(
		ctx, transaction, auditor.identity, auditor.selector, auditor.lease,
		auditor.stopped, auditor.manifest, key, base.owner,
	)
	if err != nil || truth.stopStateSHA256 != base.stopStateSHA256 ||
		truth.authorizationSHA256 != base.authorizationSHA256 ||
		truth.clusterDrainSHA256 != base.clusterDrainSHA256 ||
		truth.controlSessionsSHA256 != base.controlSessionsSHA256 ||
		truth.catalogSHA256 != base.catalogSHA256 ||
		truth.businessSHA256 != base.businessSHA256 ||
		truth.stopStateSHA256 == ([sha256.Size]byte{}) {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneRunnerPhaseAuditor
	}
	return schema56PostgresAdminPlaneCrashPhaseObservation{
		stopStateSHA256:       truth.stopStateSHA256,
		authorizationSHA256:   truth.authorizationSHA256,
		clusterDrainSHA256:    truth.clusterDrainSHA256,
		controlSessionsSHA256: truth.controlSessionsSHA256,
		catalogSHA256:         truth.catalogSHA256,
		businessSHA256:        truth.businessSHA256,
	}, nil
}
