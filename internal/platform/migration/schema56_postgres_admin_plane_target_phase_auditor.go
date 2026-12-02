package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

var errSchema56PostgresAdminPlaneTargetPhaseAuditor = errors.New(
	"schema56 PostgreSQL admin-plane target phase auditor refused",
)

type schema56PostgresAdminPlaneTargetContinuityObservation struct {
	stopStateSHA256       [sha256.Size]byte
	clusterDrainSHA256    [sha256.Size]byte
	controlSessionsSHA256 [sha256.Size]byte
}

// The external admission/lease root supplies this verifier. It must re-read
// stop-state, authorization, cluster-drain and control-session truth through
// the same pinned transaction; stored crash-record bytes are not observations.
type schema56PostgresAdminPlaneTargetContinuityAuditor interface {
	auditTargetContinuity(
		context.Context,
		*sql.Tx,
		schema56PostgresAdminPlaneCrashKey,
		schema56PostgresAdminPlaneDurablePhase,
	) (schema56PostgresAdminPlaneTargetContinuityObservation, error)
}

// This is the production composition point for post-marker dirty56/clean56
// database truth. Catalog and business evidence are always recomputed from the
// provided RR transaction; callers cannot inject either digest.
type schema56PostgresAdminPlaneTargetPhaseAuditor struct {
	manifest   schema56PostgresAdminPlaneCrashManifest
	continuity schema56PostgresAdminPlaneTargetContinuityAuditor
}

// The production continuity verifier is bound to the same provider/root and
// five-session control plane used by the stop chain. It returns the stable
// stopped receipt digests only after fresh PostgreSQL predicates have proved
// that the stopped boundary still holds. The crash rows alone cannot satisfy
// this verifier.
type schema56PostgresAdminPlaneTargetContinuityPostgresAuditor struct {
	provider *schema56PostgresExternalAdminPlaneProviderCandidate
	selector schema56PostgresExternalAdminPlaneSelector
	plane    *schema56PostgresControlPlane
	manifest schema56PostgresAdminPlaneCrashManifest
}

type schema56PostgresAdminPlaneTargetContinuityDatabaseRow struct {
	databaseOID      uint32
	databaseName     string
	databaseOwner    string
	allowConnections bool
	isTemplate       bool
}

const schema56PostgresAdminPlaneTargetContinuityStateSQL = `
SELECT
	pg_catalog.current_setting('server_version_num')::integer,
	pg_catalog.pg_is_in_recovery(),
	pg_catalog.current_setting('transaction_isolation')::text,
	pg_catalog.current_setting('transaction_read_only')::boolean,
	pg_catalog.current_setting('synchronous_commit')::text,
	pg_catalog.current_setting('max_prepared_transactions')::integer,
	pg_catalog.current_setting('max_worker_processes')::integer,
	pg_catalog.current_setting('max_parallel_workers')::integer,
	pg_catalog.current_setting('max_parallel_maintenance_workers')::integer,
	pg_catalog.current_setting('max_parallel_workers_per_gather')::integer,
	pg_catalog.current_setting('max_wal_senders')::integer,
	pg_catalog.current_setting('max_replication_slots')::integer,
	(pg_catalog.current_setting('autovacuum') = 'on'),
	pg_catalog.current_setting('shared_preload_libraries')::text,
	pg_catalog.current_setting('session_preload_libraries')::text,
	pg_catalog.current_setting('local_preload_libraries')::text,
	pg_catalog.current_setting('archive_mode')::text,
	(pg_catalog.current_setting('track_activities') = 'on'),
	(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_prepared_xacts),
	(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_replication_slots),
	(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_subscription),
	(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_stat_activity
	 WHERE backend_type <> 'client backend'
	   AND (backend_type NOT IN ('autovacuum launcher','background writer','checkpointer','walwriter')
	        OR datid IS NOT NULL OR datname IS NOT NULL)),
	(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_stat_activity
	 WHERE backend_type = 'client backend'),
	(SELECT pg_catalog.count(*)::integer FROM public.schema_migrations),
	(SELECT pg_catalog.min(version)::integer FROM public.schema_migrations),
	(SELECT pg_catalog.bool_or(dirty) FROM public.schema_migrations)`

const schema56PostgresAdminPlaneTargetContinuityDatabaseSQL = `
SELECT d.oid::bigint, d.datname::text, owner.rolname::text,
	d.datallowconn, d.datistemplate
FROM pg_catalog.pg_database AS d
JOIN pg_catalog.pg_roles AS owner ON owner.oid = d.datdba
ORDER BY d.datname COLLATE "C", d.oid`

const schema56PostgresAdminPlaneTargetContinuitySessionsSQL = `
WITH snapshot AS MATERIALIZED (SELECT pg_catalog.pg_stat_clear_snapshot())
SELECT a.pid::bigint, a.backend_start, a.application_name::text,
	a.usename::text, a.datid::bigint, a.datname::text,
	control.system_identifier::text
FROM pg_catalog.pg_stat_activity AS a
CROSS JOIN snapshot
CROSS JOIN pg_catalog.pg_control_system() AS control
WHERE a.backend_type = 'client backend'
ORDER BY a.pid, a.backend_start, a.application_name COLLATE "C"`

var _ schema56PostgresAdminPlaneCrashPhaseAuditor = (*schema56PostgresAdminPlaneTargetPhaseAuditor)(nil)

func newSchema56PostgresAdminPlaneTargetPhaseAuditor(
	manifest schema56PostgresAdminPlaneCrashManifest,
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
) (*schema56PostgresAdminPlaneTargetPhaseAuditor, error) {
	if schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	continuity, err := newSchema56PostgresAdminPlaneTargetContinuityPostgresAuditor(provider, manifest)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return &schema56PostgresAdminPlaneTargetPhaseAuditor{
		manifest: manifest, continuity: continuity,
	}, nil
}

func newSchema56PostgresAdminPlaneTargetContinuityPostgresAuditor(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	manifest schema56PostgresAdminPlaneCrashManifest,
) (*schema56PostgresAdminPlaneTargetContinuityPostgresAuditor, error) {
	if provider == nil || provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(provider.selector) != nil {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	plane := provider.chain.controlPlane
	if plane.target.ClusterSystemIdentifier != provider.selector.clusterSystemID ||
		plane.target.DatabaseOID != provider.selector.targetDatabaseOID ||
		plane.target.DatabaseName != provider.selector.targetDatabaseName ||
		plane.expectedMigrationRole != schema56PostgresExpectedMigrationRole ||
		plane.controlDatabase != "postgres" || len(plane.identities.all()) != 5 ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(plane.identities.all()) !=
			provider.selector.controlSessionsSHA256 {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return &schema56PostgresAdminPlaneTargetContinuityPostgresAuditor{
		provider: provider, selector: provider.selector, plane: plane, manifest: manifest,
	}, nil
}

func (auditor *schema56PostgresAdminPlaneTargetContinuityPostgresAuditor) auditTargetContinuity(
	ctx context.Context,
	transaction *sql.Tx,
	key schema56PostgresAdminPlaneCrashKey,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneTargetContinuityObservation, error) {
	if auditor == nil || auditor.provider == nil || auditor.plane == nil ||
		auditor.provider.chain == nil || auditor.provider.chain.provider != auditor.provider ||
		auditor.provider.chain.controlPlane != auditor.plane ||
		auditor.provider.selector != auditor.selector ||
		schema56PostgresExternalAdminPlaneNilInterface(auditor.provider.root) ||
		ctx == nil || ctx.Err() != nil || transaction == nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		key.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(auditor.selector) ||
		key.manifestSHA256 != auditor.manifest.factsSHA256 ||
		(phase != schema56PostgresAdminPlaneDurableDirty56 &&
			phase != schema56PostgresAdminPlaneDurableClean56) {
		return schema56PostgresAdminPlaneTargetContinuityObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	records, err := schema56PostgresAdminPlaneLoadCrashRecords(
		ctx, transaction, auditor.manifest, key,
	)
	if err != nil || len(records) < 1 ||
		records[0].phase != schema56PostgresAdminPlaneDurableStopped55 ||
		records[0].key != key {
		return schema56PostgresAdminPlaneTargetContinuityObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	stopped := records[0]
	current, err := readPostgresControlSessionIdentity(
		ctx,
		postgresControlSessionPreflightControlA,
		func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
			return transaction.QueryRowContext(queryCtx, statement, arguments...)
		},
	)
	if err != nil || current.ClusterSystemIdentifier != auditor.selector.clusterSystemID ||
		current.DatabaseOID != auditor.selector.targetDatabaseOID ||
		current.DatabaseName != auditor.selector.targetDatabaseName ||
		current.SessionUser != schema56PostgresExpectedMigrationRole ||
		current.CurrentUser != schema56PostgresExpectedMigrationRole {
		return schema56PostgresAdminPlaneTargetContinuityObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	controlSessions, err := auditor.auditFreshControlSessions(ctx, transaction, current)
	if err != nil ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(controlSessions) !=
			stopped.controlSessionsSHA256 ||
		stopped.controlSessionsSHA256 != auditor.selector.controlSessionsSHA256 {
		return schema56PostgresAdminPlaneTargetContinuityObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	if auditor.auditFreshStoppedDatabaseState(ctx, transaction, phase) != nil {
		return schema56PostgresAdminPlaneTargetContinuityObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return schema56PostgresAdminPlaneTargetContinuityObservation{
		stopStateSHA256:       stopped.stopStateSHA256,
		clusterDrainSHA256:    stopped.clusterDrainSHA256,
		controlSessionsSHA256: stopped.controlSessionsSHA256,
	}, nil
}

func (auditor *schema56PostgresAdminPlaneTargetContinuityPostgresAuditor) auditFreshControlSessions(
	ctx context.Context,
	transaction *sql.Tx,
	current postgresControlSessionIdentity,
) ([]postgresControlSessionIdentity, error) {
	if auditor == nil || auditor.plane == nil || transaction == nil ||
		ctx == nil || ctx.Err() != nil {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	plane := auditor.plane
	plane.mu.RLock()
	defer plane.mu.RUnlock()
	if plane.closed || plane.sessions[0] == nil || plane.sessions[1] == nil ||
		plane.sessions[2] == nil || current != plane.sessions[0].identity {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	protectedCapabilities, err := plane.protectedCapabilitiesForContext(ctx)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	fresh := make([]postgresControlSessionIdentity, 0, 5)
	for _, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	} {
		capability, exists := protectedCapabilities.capability(name)
		if !exists {
			return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
		attestation, err := capability.freshAttestation(ctx)
		if err != nil {
			return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
		fresh = append(fresh, attestation.Identity)
	}
	fresh = append(fresh, current)
	for _, session := range plane.sessions[1:] {
		identity, attestation, err := session.reattest(ctx)
		if err != nil || identity != session.identity ||
			auditor.validateStoppedOwnedSession(identity, attestation) != nil {
			return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
		fresh = append(fresh, identity)
	}
	set, err := newPostgresControlSessionSet(fresh...)
	if err != nil || set.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	) != nil || len(set.all()) != 5 {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	if !schema56PostgresAdminPlaneTargetControlSessionsEqual(set.all(), plane.identities.all()) {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	if auditor.auditFreshActivityRoster(ctx, transaction, set.all()) != nil {
		return nil, errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return set.all(), nil
}

func (auditor *schema56PostgresAdminPlaneTargetContinuityPostgresAuditor) validateStoppedOwnedSession(
	identity postgresControlSessionIdentity,
	attestation schema56PostgresControlSessionAttestation,
) error {
	if auditor == nil || auditor.plane == nil ||
		identity.ClusterSystemIdentifier != auditor.selector.clusterSystemID ||
		identity.SessionUser != schema56PostgresExpectedMigrationRole ||
		identity.CurrentUser != schema56PostgresExpectedMigrationRole ||
		attestation.SessionUser != schema56PostgresExpectedMigrationRole ||
		attestation.CurrentUser != schema56PostgresExpectedMigrationRole ||
		attestation.DatabaseAllowsConnections || attestation.DatabaseIsTemplate ||
		attestation.CurrentDatabaseOwner != schema56PostgresExpectedMigrationRole ||
		!attestation.IsCurrentDatabaseOwner || !attestation.CanConnectCurrentDatabase ||
		attestation.TargetDatabaseOID != int64(auditor.selector.targetDatabaseOID) ||
		attestation.TargetDatabaseName != auditor.selector.targetDatabaseName ||
		attestation.TargetAllowsConnections || attestation.TargetIsTemplate ||
		attestation.TargetDatabaseOwner != schema56PostgresExpectedMigrationRole ||
		!attestation.IsTargetDatabaseOwner || !attestation.CanConnectTargetDatabase ||
		!attestation.CanCreateInTargetDatabase || !attestation.CanCreateTemporaryInTarget ||
		attestation.InRecovery || attestation.TransactionReadOnly ||
		attestation.DefaultTransactionIsolation != "read committed" ||
		attestation.TransactionIsolation != "read committed" ||
		attestation.MaxParallelWorkersPerGather != 0 ||
		attestation.SynchronousCommit != "on" ||
		attestation.ServerVersionNumber/10_000 != 16 {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	if identity.Name == postgresControlSessionPreflightControlB &&
		(identity.DatabaseOID != auditor.selector.targetDatabaseOID ||
			identity.DatabaseName != auditor.selector.targetDatabaseName) {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	if identity.Name == postgresControlSessionClusterControl &&
		(identity.DatabaseName != auditor.plane.controlDatabase ||
			identity.DatabaseOID == auditor.selector.targetDatabaseOID) {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return nil
}

func (auditor *schema56PostgresAdminPlaneTargetContinuityPostgresAuditor) auditFreshActivityRoster(
	ctx context.Context,
	transaction *sql.Tx,
	expected []postgresControlSessionIdentity,
) (resultErr error) {
	rows, err := transaction.QueryContext(ctx, schema56PostgresAdminPlaneTargetContinuitySessionsSQL)
	if err != nil {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			resultErr = errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
	}()
	seen := make(map[postgresControlSessionName]bool, len(expected))
	count := 0
	for rows.Next() {
		var pidRaw, databaseOIDRaw int64
		var backendStart time.Time
		var applicationName, roleName, databaseName, systemID string
		if rows.Scan(
			&pidRaw, &backendStart, &applicationName, &roleName,
			&databaseOIDRaw, &databaseName, &systemID,
		) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 ||
			databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 || backendStart.IsZero() {
			return errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
		matched := false
		for _, identity := range expected {
			if int64(identity.PID) == pidRaw && identity.BackendStart.Equal(backendStart) &&
				identity.ApplicationName == applicationName && identity.SessionUser == roleName &&
				int64(identity.DatabaseOID) == databaseOIDRaw && identity.DatabaseName == databaseName &&
				identity.ClusterSystemIdentifier == systemID && !seen[identity.Name] {
				seen[identity.Name] = true
				matched = true
				break
			}
		}
		if !matched {
			return errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
		count++
	}
	if rows.Err() != nil || count != len(expected) || len(seen) != len(expected) {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return nil
}

func (auditor *schema56PostgresAdminPlaneTargetContinuityPostgresAuditor) auditFreshStoppedDatabaseState(
	ctx context.Context,
	transaction *sql.Tx,
	phase schema56PostgresAdminPlaneDurablePhase,
) error {
	var (
		serverVersion                                                int
		inRecovery, transactionReadOnly, autovacuum, trackActivities bool
		transactionIsolation, synchronousCommit                      string
		sharedPreload, sessionPreload, localPreload, archiveMode     string
		maxPrepared, maxWorkers, maxParallel, maxParallelMaintenance int
		maxParallelPerGather, maxWALSenders, maxReplicationSlots     int
		preparedTransactions, replicationSlots, subscriptions        int64
		nonClientHazards, clientBackends                             int64
		markerRows, markerVersion                                    int
		markerDirty                                                  bool
	)
	if transaction.QueryRowContext(ctx, schema56PostgresAdminPlaneTargetContinuityStateSQL).Scan(
		&serverVersion, &inRecovery, &transactionIsolation, &transactionReadOnly,
		&synchronousCommit, &maxPrepared, &maxWorkers, &maxParallel,
		&maxParallelMaintenance, &maxParallelPerGather, &maxWALSenders,
		&maxReplicationSlots, &autovacuum, &sharedPreload, &sessionPreload,
		&localPreload, &archiveMode, &trackActivities, &preparedTransactions,
		&replicationSlots, &subscriptions, &nonClientHazards, &clientBackends,
		&markerRows, &markerVersion, &markerDirty,
	) != nil || serverVersion/10_000 != 16 || inRecovery ||
		transactionIsolation != "repeatable read" || synchronousCommit != "on" ||
		maxPrepared != 0 || maxWorkers != 0 || maxParallel != 0 ||
		maxParallelMaintenance != 0 || maxParallelPerGather != 0 ||
		maxWALSenders != 0 || maxReplicationSlots != 0 || autovacuum ||
		sharedPreload != "" || sessionPreload != "" || localPreload != "" ||
		archiveMode != "off" || !trackActivities || preparedTransactions != 0 ||
		replicationSlots != 0 || subscriptions != 0 || nonClientHazards != 0 ||
		clientBackends != 5 || markerRows != 1 || markerVersion != 56 ||
		markerDirty != (phase == schema56PostgresAdminPlaneDurableDirty56) {
		_ = transactionReadOnly
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	rows, err := transaction.QueryContext(ctx, schema56PostgresAdminPlaneTargetContinuityDatabaseSQL)
	if err != nil {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	databaseRows := make([]schema56PostgresAdminPlaneTargetContinuityDatabaseRow, 0, 4)
	for rows.Next() {
		var databaseOIDRaw int64
		var row schema56PostgresAdminPlaneTargetContinuityDatabaseRow
		if rows.Scan(
			&databaseOIDRaw, &row.databaseName, &row.databaseOwner,
			&row.allowConnections, &row.isTemplate,
		) != nil || databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 {
			_ = rows.Close()
			return errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
		row.databaseOID = uint32(databaseOIDRaw)
		databaseRows = append(databaseRows, row)
	}
	if rows.Err() != nil || rows.Close() != nil ||
		auditor.validateStoppedDatabaseRoster(databaseRows) != nil {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return nil
}

func (auditor *schema56PostgresAdminPlaneTargetContinuityPostgresAuditor) validateStoppedDatabaseRoster(
	rows []schema56PostgresAdminPlaneTargetContinuityDatabaseRow,
) error {
	if auditor == nil || len(rows) != 4 {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	byName := make(map[string]schema56PostgresAdminPlaneTargetContinuityDatabaseRow, len(rows))
	for _, row := range rows {
		if row.databaseOID == 0 || row.databaseName == "" || row.databaseOwner == "" ||
			row.allowConnections {
			return errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
		if _, exists := byName[row.databaseName]; exists {
			return errSchema56PostgresAdminPlaneTargetPhaseAuditor
		}
		byName[row.databaseName] = row
	}
	target, targetExists := byName[auditor.selector.targetDatabaseName]
	control, controlExists := byName["postgres"]
	template0, template0Exists := byName["template0"]
	template1, template1Exists := byName["template1"]
	if !targetExists || !controlExists || !template0Exists || !template1Exists ||
		target.databaseOID != auditor.selector.targetDatabaseOID || target.isTemplate ||
		target.databaseOwner != schema56PostgresExpectedMigrationRole || control.isTemplate ||
		control.databaseName != auditor.plane.controlDatabase ||
		control.databaseOwner != schema56PostgresExpectedMigrationRole ||
		!template0.isTemplate || !template1.isTemplate {
		return errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return nil
}

func schema56PostgresAdminPlaneTargetControlSessionsEqual(
	left []postgresControlSessionIdentity,
	right []postgresControlSessionIdentity,
) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func schema56PostgresAdminPlaneAuditTargetBusinessPostgres(
	ctx context.Context,
	transaction *sql.Tx,
	key schema56PostgresAdminPlaneCrashKey,
	stoppedBusinessSHA256 [sha256.Size]byte,
) ([sha256.Size]byte, error) {
	if transaction == nil || schema56PostgresAdminPlaneValidateCrashKey(key) != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: key.manifestSHA256,
		},
	}
	adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(
		&schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		capability,
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	return schema56PostgresAdminPlaneAuditTargetBusiness(
		ctx, capability, adapter, stoppedBusinessSHA256,
	)
}

func (auditor *schema56PostgresAdminPlaneTargetPhaseAuditor) auditCrashPhase(
	ctx context.Context,
	transaction *sql.Tx,
	key schema56PostgresAdminPlaneCrashKey,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashPhaseObservation, error) {
	if auditor == nil || ctx == nil || ctx.Err() != nil || transaction == nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(auditor.manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		key.manifestSHA256 != auditor.manifest.factsSHA256 ||
		(phase != schema56PostgresAdminPlaneDurableDirty56 &&
			phase != schema56PostgresAdminPlaneDurableClean56) ||
		schema56PostgresExternalAdminPlaneNilInterface(auditor.continuity) {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	records, err := schema56PostgresAdminPlaneLoadCrashRecords(
		ctx, transaction, auditor.manifest, key,
	)
	if err != nil || len(records) < 1 ||
		records[0].phase != schema56PostgresAdminPlaneDurableStopped55 ||
		records[0].key != key {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	stopped := records[0]
	continuity, err := auditor.continuity.auditTargetContinuity(
		ctx, transaction, key, phase,
	)
	if err != nil || continuity.stopStateSHA256 == ([sha256.Size]byte{}) ||
		continuity.clusterDrainSHA256 == ([sha256.Size]byte{}) ||
		continuity.controlSessionsSHA256 == ([sha256.Size]byte{}) ||
		continuity.stopStateSHA256 != stopped.stopStateSHA256 ||
		continuity.clusterDrainSHA256 != stopped.clusterDrainSHA256 ||
		continuity.controlSessionsSHA256 != stopped.controlSessionsSHA256 {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	catalogRows, err := schema56PostgresAdminPlaneReadTargetCatalogRows(ctx, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	catalog, err := schema56PostgresAdminPlaneAuditTargetCatalogRows(catalogRows)
	if err != nil {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	authorization, err := schema56PostgresAdminPlaneAuditTargetAuthorizationRows(catalogRows)
	if err != nil {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	business, err := schema56PostgresAdminPlaneAuditTargetBusinessPostgres(
		ctx, transaction, key, stopped.businessSHA256,
	)
	if err != nil {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneTargetPhaseAuditor
	}
	return schema56PostgresAdminPlaneCrashPhaseObservation{
		stopStateSHA256:       continuity.stopStateSHA256,
		authorizationSHA256:   authorization,
		clusterDrainSHA256:    continuity.clusterDrainSHA256,
		controlSessionsSHA256: continuity.controlSessionsSHA256,
		catalogSHA256:         catalog,
		businessSHA256:        business,
	}, nil
}
