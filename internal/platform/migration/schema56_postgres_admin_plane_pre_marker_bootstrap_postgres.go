package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
)

type schema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver struct {
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor
	selector schema56PostgresExternalAdminPlaneSelector
	lease    schema56PostgresExternalAdminPlaneLeaseEvidence
	stopped  schema56PostgresExternallyLeasedStoppedReceipt
	manifest schema56PostgresAdminPlaneCrashManifest

	mu         sync.Mutex
	transition schema56PostgresAdminPlaneCrashTransition
	attempted  bool
}

type schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction struct {
	transaction *sql.Tx
	read        *schema56PostgresAdminPlaneAuthoritySQLTransaction
	identity    postgresControlSessionIdentity
	selector    schema56PostgresExternalAdminPlaneSelector
	lease       schema56PostgresExternalAdminPlaneLeaseEvidence
	stopped     schema56PostgresExternallyLeasedStoppedReceipt
	manifest    schema56PostgresAdminPlaneCrashManifest
	transition  schema56PostgresAdminPlaneCrashTransition
	capability  *schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState
}

var (
	_ schema56PostgresAdminPlanePreMarkerBootstrapDriver      = (*schema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver)(nil)
	_ schema56PostgresAdminPlanePreMarkerBootstrapTransaction = (*schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction)(nil)
)

func newSchema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver(
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	manifest schema56PostgresAdminPlaneCrashManifest,
) (*schema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver, error) {
	if executor == nil || executor.plane == nil || executor.session == nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		!lease.lifetime.isOpen() ||
		stopped.deploymentRootSHA256 != selector.deploymentRootSHA256 ||
		stopped.clusterSystemID != selector.clusterSystemID ||
		stopped.localStoppedReceipt.generation != selector.generation ||
		stopped.localStoppedReceipt.preRoleSchema55Audit.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		stopped.localStoppedReceipt.preRoleSchema55Audit.leaseSHA256 != lease.factsSHA256 ||
		stopped.localStoppedReceipt.preRoleSchema55Audit.clusterDrainSHA256 != stopped.localStoppedReceipt.clusterDrainSHA256 ||
		schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement() != nil ||
		schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming() != nil ||
		schema56PostgresAdminPlaneRequireApprovedSchema55RestoreActivationMapping() != nil ||
		schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource() != nil {
		return nil, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return &schema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver{
		executor: executor,
		selector: selector,
		lease:    lease,
		stopped:  stopped,
		manifest: manifest,
	}, nil
}

func (driver *schema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver) withAtomicPreMarkerBootstrap(
	ctx context.Context,
	transition schema56PostgresAdminPlaneCrashTransition,
	callback func(schema56PostgresAdminPlanePreMarkerBootstrapTransaction) error,
) (resultErr error) {
	if driver == nil || driver.executor == nil || callback == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidatePreMarkerBootstrapTransition(transition) != nil ||
		transition.manifest != driver.manifest ||
		transition.key.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(driver.selector) ||
		transition.key.stoppedReceiptSHA256 != driver.stopped.factsSHA256 ||
		!driver.lease.lifetime.isOpen() {
		return fmt.Errorf("%w: invalid-driver-transition", errSchema56PostgresAdminPlanePreMarkerBootstrap)
	}

	driver.mu.Lock()
	defer driver.mu.Unlock()
	if driver.attempted {
		return fmt.Errorf("%w: already-attempted", errSchema56PostgresAdminPlanePreMarkerBootstrap)
	}
	driver.attempted = true
	driver.transition = transition

	executor := driver.executor
	executor.plane.mu.RLock()
	defer executor.plane.mu.RUnlock()
	if executor.plane.closed || executor.plane.sessions[0] != executor.session ||
		executor.session.connection == nil || executor.session.identity != executor.identity {
		return fmt.Errorf("%w: pinned-session-drift", errSchema56PostgresAdminPlanePreMarkerBootstrap)
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	if err := executor.validateStoppedLiveSessionLocked(ctx); err != nil || !driver.lease.lifetime.isOpen() {
		return fmt.Errorf("%w: live-session=%v", errSchema56PostgresAdminPlanePreMarkerBootstrap, err)
	}

	transaction, err := executor.session.connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  false,
	})
	if err != nil {
		return fmt.Errorf("%w: begin=%v", errSchema56PostgresAdminPlanePreMarkerBootstrap, err)
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		if rollbackErr := transaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			resultErr = errSchema56PostgresAdminPlanePreMarkerBootstrap
		}
	}()
	if _, err := transaction.ExecContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapSetSynchronousCommitSQL,
	); err != nil {
		return fmt.Errorf("%w: synchronous-commit=%v", errSchema56PostgresAdminPlanePreMarkerBootstrap, err)
	}
	adapter := &schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction{
		transaction: transaction,
		read:        &schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		identity:    executor.identity,
		selector:    driver.selector,
		lease:       driver.lease,
		stopped:     driver.stopped,
		manifest:    driver.manifest,
		transition:  transition,
	}
	if err := callback(adapter); err != nil || !driver.lease.lifetime.isOpen() {
		return fmt.Errorf("%w: callback=%v", errSchema56PostgresAdminPlanePreMarkerBootstrap, err)
	}
	if err := transaction.Commit(); err != nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	finished = true
	if err := executor.validateStoppedLiveSessionLocked(ctx); err != nil || !driver.lease.lifetime.isOpen() {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (driver *schema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver) resolveFreshPreMarkerBootstrap(
	ctx context.Context,
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) (
	result []schema56PostgresAdminPlaneCrashRecord,
	truth schema56PostgresAdminPlaneCrashLiveTruth,
	persistence schema56PostgresAdminPlanePreMarkerBootstrapPersistence,
	resultErr error,
) {
	if driver == nil || driver.executor == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		!driver.lease.lifetime.isOpen() {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if !driver.attempted || driver.transition.key != key || driver.transition.owner != owner {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}

	executor := driver.executor
	executor.plane.mu.RLock()
	defer executor.plane.mu.RUnlock()
	if executor.plane.closed || executor.plane.sessions[0] != executor.session ||
		executor.session.connection == nil || executor.session.identity != executor.identity {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	if err := executor.validateStoppedLiveSessionLocked(ctx); err != nil || !driver.lease.lifetime.isOpen() {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}

	transaction, err := executor.session.connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		if rollbackErr := transaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			result = nil
			truth = schema56PostgresAdminPlaneCrashLiveTruth{}
			persistence = 0
			resultErr = errSchema56PostgresAdminPlanePreMarkerBootstrap
		}
	}()
	adapter := &schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction{
		transaction: transaction,
		read:        &schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		identity:    executor.identity,
		selector:    driver.selector,
		lease:       driver.lease,
		stopped:     driver.stopped,
		manifest:    driver.manifest,
		transition:  driver.transition,
	}
	capabilityState := &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
		transitionSHA256: key.manifestSHA256,
	}
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{state: capabilityState}
	adapter.capability = capabilityState
	if err := adapter.validateReadOnlyResolution(ctx); err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	truth, err = adapter.auditCompleteSchema55(ctx, capability, driver.transition)
	if err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	result, persistence, err = adapter.loadBootstrapRecords(ctx, key)
	if err != nil || persistence != schema56PostgresAdminPlanePreMarkerBootstrapExact ||
		schema56PostgresAdminPlaneValidateCrashChain(result, driver.manifest) != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	if err := transaction.Commit(); err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	finished = true
	if err := executor.validateStoppedLiveSessionLocked(ctx); err != nil || !driver.lease.lifetime.isOpen() {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return result, truth, persistence, nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) validateSessionAndClean55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transition schema56PostgresAdminPlaneCrashTransition,
) error {
	if transaction == nil || transaction.transaction == nil || transaction.read == nil ||
		ctx == nil || ctx.Err() != nil || capability.state == nil ||
		transaction.capability != nil || transition != transaction.transition ||
		capability.state.transitionSHA256 != transition.key.manifestSHA256 ||
		!transaction.lease.lifetime.isOpen() {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	transaction.capability = capability.state
	queryRow := func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
		return transaction.transaction.QueryRowContext(queryCtx, statement, arguments...)
	}
	identity, err := readPostgresControlSessionIdentity(
		ctx,
		postgresControlSessionPreflightControlA,
		queryRow,
	)
	if err != nil || identity != transaction.identity {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	var isolation string
	var readOnly, recovery bool
	var synchronousCommit string
	var markerRows, markerVersion int
	var markerDirty bool
	if err := transaction.transaction.QueryRowContext(ctx, `
SELECT
	pg_catalog.current_setting('transaction_isolation')::text,
	pg_catalog.current_setting('transaction_read_only')::boolean,
	pg_catalog.pg_is_in_recovery(),
	pg_catalog.current_setting('synchronous_commit')::text,
	count(*)::integer,
	min(version)::integer,
	bool_or(dirty)
FROM public.schema_migrations`).Scan(
		&isolation, &readOnly, &recovery, &synchronousCommit,
		&markerRows, &markerVersion, &markerDirty,
	); err != nil || isolation != "repeatable read" || readOnly || recovery ||
		synchronousCommit != "on" || markerRows != 1 || markerVersion != 55 || markerDirty {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) validateReadOnlyResolution(
	ctx context.Context,
) error {
	if transaction == nil || transaction.transaction == nil || transaction.capability == nil ||
		ctx == nil || ctx.Err() != nil || !transaction.lease.lifetime.isOpen() {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	queryRow := func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
		return transaction.transaction.QueryRowContext(queryCtx, statement, arguments...)
	}
	identity, err := readPostgresControlSessionIdentity(
		ctx,
		postgresControlSessionPreflightControlA,
		queryRow,
	)
	if err != nil || identity != transaction.identity {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	var isolation string
	var readOnly, recovery bool
	var markerRows, markerVersion int
	var markerDirty bool
	if err := transaction.transaction.QueryRowContext(ctx, `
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
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) lockCompleteSchema55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
) error {
	if !transaction.validCapability(ctx, capability) {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	_, err := transaction.transaction.ExecContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapLockMarkerSQL,
	)
	if err != nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) auditCompleteSchema55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transition schema56PostgresAdminPlaneCrashTransition,
) (schema56PostgresAdminPlaneCrashLiveTruth, error) {
	if !transaction.validCapability(ctx, capability) || transition != transaction.transition ||
		schema56PostgresAdminPlaneRequireApprovedSchema55RestoreActivationMapping() != nil {
		return schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	evidence := transaction.stopped.localStoppedReceipt.preRoleSchema55Audit
	if schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidenceShape(evidence) != nil ||
		evidence.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(transaction.selector) ||
		evidence.leaseSHA256 != transaction.lease.factsSHA256 ||
		evidence.clusterDrainSHA256 != transaction.stopped.localStoppedReceipt.clusterDrainSHA256 ||
		evidence.audit.deploymentIdentitySHA256 != transaction.selector.deploymentRootSHA256 ||
		evidence.audit.activationGeneration != transaction.selector.generation ||
		transition.key.stoppedReceiptSHA256 != transaction.stopped.factsSHA256 ||
		!transaction.lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	truth := schema56PostgresAdminPlaneCrashLiveTruth{
		phase:                 schema56PostgresAdminPlaneDurableStopped55,
		markerVersion:         55,
		markerDirty:           false,
		admissionClosed:       true,
		stoppedReceiptSHA256:  transaction.stopped.factsSHA256,
		stopStateSHA256:       transaction.stopped.localStoppedReceipt.factsSHA256,
		authorizationSHA256:   evidence.audit.authorityFingerprint,
		clusterDrainSHA256:    transaction.stopped.localStoppedReceipt.clusterDrainSHA256,
		controlSessionsSHA256: transaction.selector.controlSessionsSHA256,
		catalogSHA256:         evidence.audit.restoreManifestSHA256,
		businessSHA256:        evidence.audit.businessFingerprint,
	}
	truth.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(truth)
	if truth.stopStateSHA256 == ([32]byte{}) || truth.clusterDrainSHA256 == ([32]byte{}) ||
		truth.controlSessionsSHA256 == ([32]byte{}) || truth.catalogSHA256 == ([32]byte{}) ||
		truth.businessSHA256 == ([32]byte{}) || truth.authorizationSHA256 == ([32]byte{}) {
		return schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return truth, nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) classifyBootstrapPersistence(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) (schema56PostgresAdminPlanePreMarkerBootstrapPersistence, error) {
	if !transaction.validCapability(ctx, capability) {
		return 0, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	records, persistence, err := transaction.loadBootstrapRecords(ctx, record.key)
	if err != nil || persistence != schema56PostgresAdminPlanePreMarkerBootstrapExact {
		return persistence, err
	}
	if len(records) != 1 || records[0] != record {
		return schema56PostgresAdminPlanePreMarkerBootstrapConflict, nil
	}
	return schema56PostgresAdminPlanePreMarkerBootstrapExact, nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) stageExactBootstrapAndStopped55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if !transaction.validCapability(ctx, capability) ||
		schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource() != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(record, transaction.manifest) != nil ||
		record.phase != schema56PostgresAdminPlaneDurableStopped55 {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	for _, statement := range []string{
		schema56PostgresAdminPlanePreMarkerBootstrapCreateSchemaSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapRevokeSchemaSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapCreateRelationSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapEnableRLSSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapForceRLSSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapCreatePolicySQL,
		schema56PostgresAdminPlanePreMarkerBootstrapRevokeRelationSQL,
	} {
		if _, err := transaction.transaction.ExecContext(ctx, statement); err != nil {
			return errSchema56PostgresAdminPlanePreMarkerBootstrap
		}
	}
	raw, err := schema56PostgresAdminPlaneMarshalCrashRecord(record, transaction.manifest)
	if err != nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	if _, err := transaction.transaction.ExecContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapInsertSQL,
		record.key.selectorSHA256[:],
		record.key.stoppedReceiptSHA256[:],
		record.key.manifestSHA256[:],
		int16(record.phase),
		raw,
		record.factsSHA256[:],
		record.priorRecordSHA256[:],
	); err != nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) verifyExactBootstrapAndStopped55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	persistence, err := transaction.classifyBootstrapPersistence(ctx, capability, record)
	if err != nil || persistence != schema56PostgresAdminPlanePreMarkerBootstrapExact {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) validCapability(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
) bool {
	return transaction != nil && transaction.transaction != nil && transaction.read != nil &&
		ctx != nil && ctx.Err() == nil && capability.state != nil &&
		capability.state == transaction.capability && transaction.lease.lifetime.isOpen()
}

func schema56PostgresAdminPlaneAuditStopped55AfterDirtyMarker(
	ctx context.Context,
	transaction *sql.Tx,
	identity postgresControlSessionIdentity,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	manifest schema56PostgresAdminPlaneCrashManifest,
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) (schema56PostgresAdminPlaneCrashLiveTruth, error) {
	if ctx == nil || ctx.Err() != nil || transaction == nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		!lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: manifest,
	}
	capabilityState := &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
		transitionSHA256: key.manifestSHA256,
	}
	adapter := &schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction{
		transaction: transaction,
		read:        &schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		identity:    identity,
		selector:    selector,
		lease:       lease,
		stopped:     stopped,
		manifest:    manifest,
		transition:  transition,
		capability:  capabilityState,
	}
	return adapter.auditCompleteSchema55(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{state: capabilityState},
		transition,
	)
}

func schema56PostgresAdminPlaneVerifyFreshStopped55(
	ctx context.Context,
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	manifest schema56PostgresAdminPlaneCrashManifest,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	driver, err := newSchema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver(
		executor, selector, lease, stopped, manifest,
	)
	if err != nil || schema56PostgresAdminPlaneValidateCrashRecord(record, manifest) != nil ||
		record.phase != schema56PostgresAdminPlaneDurableStopped55 {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	driver.transition = schema56PostgresAdminPlaneCrashTransition{
		key: record.key, phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: record.owner, manifest: manifest,
	}
	driver.attempted = true
	records, truth, persistence, err := driver.resolveFreshPreMarkerBootstrap(
		ctx, record.key, record.owner,
	)
	if err != nil || persistence != schema56PostgresAdminPlanePreMarkerBootstrapExact ||
		len(records) != 1 || records[0] != record ||
		schema56PostgresAdminPlaneValidateCrashTruth(record, truth) != nil ||
		!lease.lifetime.isOpen() {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction) loadBootstrapRecords(
	ctx context.Context,
	key schema56PostgresAdminPlaneCrashKey,
) ([]schema56PostgresAdminPlaneCrashRecord, schema56PostgresAdminPlanePreMarkerBootstrapPersistence, error) {
	if transaction == nil || transaction.transaction == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil {
		return nil, 0, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	var schemaExists, relationExists bool
	if err := transaction.transaction.QueryRowContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapExistenceSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapSchema,
		schema56PostgresAdminPlanePreMarkerBootstrapRelation,
	).Scan(&schemaExists, &relationExists); err != nil {
		return nil, 0, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	if !schemaExists && !relationExists {
		return nil, schema56PostgresAdminPlanePreMarkerBootstrapAbsent, nil
	}
	if !schemaExists || !relationExists {
		return nil, schema56PostgresAdminPlanePreMarkerBootstrapConflict, nil
	}
	var catalogExact bool
	if err := transaction.transaction.QueryRowContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapCatalogSQL,
	).Scan(&catalogExact); err != nil || !catalogExact {
		return nil, schema56PostgresAdminPlanePreMarkerBootstrapConflict, nil
	}
	rows, err := transaction.transaction.QueryContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapLoadSQL,
		key.selectorSHA256[:],
		key.stoppedReceiptSHA256[:],
		key.manifestSHA256[:],
	)
	if err != nil {
		return nil, 0, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	defer rows.Close()
	records := make([]schema56PostgresAdminPlaneCrashRecord, 0, 3)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, 0, errSchema56PostgresAdminPlanePreMarkerBootstrap
		}
		record, err := schema56PostgresAdminPlaneUnmarshalCrashRecord(raw, transaction.manifest)
		if err != nil || record.key != key {
			return nil, schema56PostgresAdminPlanePreMarkerBootstrapConflict, nil
		}
		records = append(records, record)
	}
	if rows.Err() != nil || rows.Close() != nil {
		return nil, 0, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	if len(records) == 0 || schema56PostgresAdminPlaneValidateCrashChain(records, transaction.manifest) != nil {
		return nil, schema56PostgresAdminPlanePreMarkerBootstrapConflict, nil
	}
	return records, schema56PostgresAdminPlanePreMarkerBootstrapExact, nil
}
