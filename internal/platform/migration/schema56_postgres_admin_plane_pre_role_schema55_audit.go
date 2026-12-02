package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
)

var errSchema56PostgresAdminPlanePreRoleSchema55Audit = errors.New(
	"schema56 PostgreSQL admin-plane pre-role Schema55 audit refused",
)

// schema56PostgresAdminPlanePreRoleSchema55AuditEvidence freezes the complete
// Schema55 audit after admission is closed and the cluster is drained, but
// before the role/ACL fence removes the migration identity's read privileges.
// It is comparison evidence only; it grants no database or migration authority.
type schema56PostgresAdminPlanePreRoleSchema55AuditEvidence struct {
	selectorSHA256     [sha256.Size]byte
	leaseSHA256        [sha256.Size]byte
	clusterDrainSHA256 [sha256.Size]byte
	audit              schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence
	factsSHA256        [sha256.Size]byte
}

func schema56PostgresAdminPlaneCapturePreRoleSchema55Audit(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	drain schema56PostgresClusterBackendDrainReceipt,
) (
	evidence schema56PostgresAdminPlanePreRoleSchema55AuditEvidence,
	resultErr error,
) {
	if ctx == nil || ctx.Err() != nil || plane == nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		schema56PostgresClusterBackendDrainValidateReceipt(drain) != nil ||
		drain.clusterAdmissionFenceReceipt.targetConnectionFenceReceipt.targetDatabaseOID != selector.targetDatabaseOID ||
		drain.clusterAdmissionFenceReceipt.targetConnectionFenceReceipt.targetDatabaseName != selector.targetDatabaseName ||
		drain.clusterAdmissionFenceReceipt.targetConnectionFenceReceipt.clusterSystemIdentifier != selector.clusterSystemID ||
		!lease.lifetime.isOpen() {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	executor, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(plane)
	if err != nil {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}

	executor.plane.mu.RLock()
	defer executor.plane.mu.RUnlock()
	if executor.plane.closed || executor.plane.sessions[0] != executor.session ||
		executor.session.connection == nil || executor.session.identity != executor.identity {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	if executor.validateLiveSessionLocked(ctx) != nil || !lease.lifetime.isOpen() {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}

	transaction, err := executor.session.connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		if rollbackErr := transaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			evidence = schema56PostgresAdminPlanePreRoleSchema55AuditEvidence{}
			resultErr = errSchema56PostgresAdminPlanePreRoleSchema55Audit
		}
	}()

	queryRow := func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
		return transaction.QueryRowContext(queryCtx, statement, arguments...)
	}
	identity, err := readPostgresControlSessionIdentity(
		ctx,
		postgresControlSessionPreflightControlA,
		queryRow,
	)
	if err != nil || identity != executor.identity {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	var isolation string
	var readOnly, recovery bool
	var markerRows, markerVersion int
	var markerDirty bool
	if err := transaction.QueryRowContext(ctx, `
SELECT
	pg_catalog.current_setting('transaction_isolation')::text,
	pg_catalog.current_setting('transaction_read_only')::boolean,
	pg_catalog.pg_is_in_recovery(),
	count(*)::integer,
	min(version)::integer,
	bool_or(dirty)
FROM public.schema_migrations`).Scan(
		&isolation, &readOnly, &recovery, &markerRows, &markerVersion, &markerDirty,
	); err != nil || isolation != "repeatable read" || !readOnly || recovery ||
		markerRows != 1 || markerVersion != 55 || markerDirty {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}

	capabilityState := &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
		transitionSHA256: schema56PostgresAdminPlanePreRoleSchema55AuditCapabilitySHA256(
			selector, lease, drain,
		),
	}
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{state: capabilityState}
	adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(
		&schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		capability,
	)
	if err != nil {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	audit, err := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
		ctx, capability, selector, lease, adapter,
	)
	if err != nil || audit.deploymentIdentitySHA256 != selector.deploymentRootSHA256 ||
		audit.activationGeneration != selector.generation || !lease.lifetime.isOpen() {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	if err := transaction.Commit(); err != nil {
		return evidence, errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	finished = true
	if executor.validateLiveSessionLocked(ctx) != nil || !lease.lifetime.isOpen() {
		return schema56PostgresAdminPlanePreRoleSchema55AuditEvidence{},
			errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}

	evidence = schema56PostgresAdminPlanePreRoleSchema55AuditEvidence{
		selectorSHA256:     schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		leaseSHA256:        lease.factsSHA256,
		clusterDrainSHA256: drain.factsSHA256,
		audit:              audit,
	}
	evidence.factsSHA256 = schema56PostgresAdminPlanePreRoleSchema55AuditEvidenceSHA256(evidence)
	if schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidence(
		evidence, selector, lease, drain,
	) != nil {
		return schema56PostgresAdminPlanePreRoleSchema55AuditEvidence{},
			errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	return evidence, nil
}

func schema56PostgresAdminPlanePreRoleSchema55AuditCapabilitySHA256(
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	drain schema56PostgresClusterBackendDrainReceipt,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/pre-role-schema55-audit-capability/v1")
	selectorSHA256 := schema56PostgresAdminPlaneCrashSelectorSHA256(selector)
	_, _ = hash.Write(selectorSHA256[:])
	_, _ = hash.Write(lease.factsSHA256[:])
	_, _ = hash.Write(drain.factsSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlanePreRoleSchema55AuditEvidenceSHA256(
	evidence schema56PostgresAdminPlanePreRoleSchema55AuditEvidence,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/pre-role-schema55-audit-evidence/v1")
	_, _ = hash.Write(evidence.selectorSHA256[:])
	_, _ = hash.Write(evidence.leaseSHA256[:])
	_, _ = hash.Write(evidence.clusterDrainSHA256[:])
	_, _ = hash.Write(evidence.audit.factsSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidenceShape(
	evidence schema56PostgresAdminPlanePreRoleSchema55AuditEvidence,
) error {
	if evidence.selectorSHA256 == ([sha256.Size]byte{}) ||
		evidence.leaseSHA256 == ([sha256.Size]byte{}) ||
		evidence.clusterDrainSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresAdminPlaneValidateSchema55RestoreActivationAuditEvidence(evidence.audit) != nil ||
		evidence.factsSHA256 != schema56PostgresAdminPlanePreRoleSchema55AuditEvidenceSHA256(evidence) {
		return errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	return nil
}

func schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidence(
	evidence schema56PostgresAdminPlanePreRoleSchema55AuditEvidence,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	drain schema56PostgresClusterBackendDrainReceipt,
) error {
	if schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidenceShape(evidence) != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		schema56PostgresClusterBackendDrainValidateReceipt(drain) != nil ||
		evidence.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		evidence.leaseSHA256 != lease.factsSHA256 ||
		evidence.clusterDrainSHA256 != drain.factsSHA256 ||
		evidence.audit.deploymentIdentitySHA256 != selector.deploymentRootSHA256 ||
		evidence.audit.activationGeneration != selector.generation {
		return errSchema56PostgresAdminPlanePreRoleSchema55Audit
	}
	return nil
}
