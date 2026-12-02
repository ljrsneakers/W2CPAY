package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sync/atomic"
)

var errSchema56PostgresAdminPlaneCrashPhasePostgresStore = errors.New(
	"schema56 PostgreSQL admin-plane crash phase store refused",
)

type schema56PostgresAdminPlaneCrashPhaseObservation struct {
	stopStateSHA256       [sha256.Size]byte
	authorizationSHA256   [sha256.Size]byte
	clusterDrainSHA256    [sha256.Size]byte
	controlSessionsSHA256 [sha256.Size]byte
	catalogSHA256         [sha256.Size]byte
	businessSHA256        [sha256.Size]byte
}

type schema56PostgresAdminPlaneCrashPhaseAuditor interface {
	auditCrashPhase(
		context.Context,
		*sql.Tx,
		schema56PostgresAdminPlaneCrashKey,
		schema56PostgresAdminPlaneDurablePhase,
	) (schema56PostgresAdminPlaneCrashPhaseObservation, error)
}

// schema56PostgresAdminPlaneCrashOwnerScope is callback-scoped. The external
// root opens it only for its exclusive owner callback and closes it before the
// callback returns. It is deliberately a pointer identity, not a serializable
// token that another process or caller can replay.
type schema56PostgresAdminPlaneCrashOwnerScope struct {
	owner schema56PostgresAdminPlaneCrashOwner
	open  atomic.Bool
}

func newSchema56PostgresAdminPlaneCrashOwnerScope(
	owner schema56PostgresAdminPlaneCrashOwner,
) (*schema56PostgresAdminPlaneCrashOwnerScope, error) {
	if schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil {
		return nil, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	scope := &schema56PostgresAdminPlaneCrashOwnerScope{owner: owner}
	scope.open.Store(true)
	return scope, nil
}

func (scope *schema56PostgresAdminPlaneCrashOwnerScope) close() {
	if scope != nil {
		scope.open.Store(false)
	}
}

func (scope *schema56PostgresAdminPlaneCrashOwnerScope) valid(
	owner schema56PostgresAdminPlaneCrashOwner,
) bool {
	return scope != nil && scope.open.Load() && scope.owner == owner &&
		schema56PostgresAdminPlaneValidateCrashOwner(owner) == nil
}

// This store owns only post-marker dirty56/clean56 appends. stopped55 remains
// the pre-marker bootstrap's responsibility because the relation must be
// created and its first row committed while the marker is still clean55.
type schema56PostgresAdminPlaneCrashPhasePostgresStore struct {
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor
	manifest schema56PostgresAdminPlaneCrashManifest
	auditor  schema56PostgresAdminPlaneCrashPhaseAuditor
	scope    *schema56PostgresAdminPlaneCrashOwnerScope
}

var _ schema56PostgresAdminPlaneCrashStore = (*schema56PostgresAdminPlaneCrashPhasePostgresStore)(nil)

func newSchema56PostgresAdminPlaneCrashPhasePostgresStore(
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor,
	manifest schema56PostgresAdminPlaneCrashManifest,
	auditor schema56PostgresAdminPlaneCrashPhaseAuditor,
	scope *schema56PostgresAdminPlaneCrashOwnerScope,
) (*schema56PostgresAdminPlaneCrashPhasePostgresStore, error) {
	if executor == nil || executor.plane == nil || executor.session == nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(auditor) ||
		scope == nil || !scope.valid(scope.owner) ||
		schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource() != nil {
		return nil, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	return &schema56PostgresAdminPlaneCrashPhasePostgresStore{
		executor: executor, manifest: manifest, auditor: auditor, scope: scope,
	}, nil
}

func (store *schema56PostgresAdminPlaneCrashPhasePostgresStore) applyResolvedPhase(
	ctx context.Context,
	transition schema56PostgresAdminPlaneCrashTransition,
) error {
	if store == nil || ctx == nil || ctx.Err() != nil ||
		transition.manifest != store.manifest || !store.scope.valid(transition.owner) ||
		(transition.phase != schema56PostgresAdminPlaneDurableDirty56 &&
			transition.phase != schema56PostgresAdminPlaneDurableClean56) ||
		schema56PostgresAdminPlaneValidateCrashRecord(transition.prior, store.manifest) != nil ||
		transition.prior.key != transition.key ||
		int(transition.phase) != int(transition.prior.phase)+1 {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	return store.withTransaction(ctx, false, func(transaction *sql.Tx) error {
		if _, err := transaction.ExecContext(
			ctx,
			schema56PostgresAdminPlanePreMarkerBootstrapSetSynchronousCommitSQL,
		); err != nil {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		if _, err := transaction.ExecContext(
			ctx,
			schema56PostgresAdminPlanePreMarkerBootstrapLockMarkerSQL,
		); err != nil {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		records, err := schema56PostgresAdminPlaneLoadCrashRecords(
			ctx, transaction, store.manifest, transition.key,
		)
		if err != nil {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		if len(records) != int(transition.phase)-1 && len(records) != int(transition.phase) {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		if len(records) < 1 || records[int(transition.phase)-2] != transition.prior {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		truth, err := store.auditTruth(ctx, transaction, transition.key, transition.phase)
		if err != nil {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		record, err := schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
		if err != nil {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		if len(records) == int(transition.phase) {
			if records[len(records)-1] != record {
				return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
			}
			return nil
		}
		if err := schema56PostgresAdminPlaneInsertCrashRecord(
			ctx, transaction, store.manifest, record,
		); err != nil {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		resolved, err := schema56PostgresAdminPlaneLoadCrashRecords(
			ctx, transaction, store.manifest, transition.key,
		)
		if err != nil || len(resolved) != int(transition.phase) ||
			resolved[len(resolved)-1] != record {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		return nil
	})
}

func (store *schema56PostgresAdminPlaneCrashPhasePostgresStore) resolveFresh(
	ctx context.Context,
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) (
	records []schema56PostgresAdminPlaneCrashRecord,
	truth schema56PostgresAdminPlaneCrashLiveTruth,
	resultErr error,
) {
	if store == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		key.manifestSHA256 != store.manifest.factsSHA256 || !store.scope.valid(owner) {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	resultErr = store.withTransaction(ctx, true, func(transaction *sql.Tx) error {
		var err error
		records, err = schema56PostgresAdminPlaneLoadCrashRecords(
			ctx, transaction, store.manifest, key,
		)
		if err != nil || len(records) < 2 {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		phase := records[len(records)-1].phase
		truth, err = store.auditTruth(ctx, transaction, key, phase)
		if err != nil || schema56PostgresAdminPlaneValidateCrashTruth(records[len(records)-1], truth) != nil {
			return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		return nil
	})
	if resultErr != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	return records, truth, nil
}

func (store *schema56PostgresAdminPlaneCrashPhasePostgresStore) auditTruth(
	ctx context.Context,
	transaction *sql.Tx,
	key schema56PostgresAdminPlaneCrashKey,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashLiveTruth, error) {
	if !store.scope.valid(store.scope.owner) {
		return schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	markerVersion, markerDirty, err := schema56PostgresAdminPlaneCrashMarkerTruth(ctx, transaction, phase)
	if err != nil {
		return schema56PostgresAdminPlaneCrashLiveTruth{}, err
	}
	observation, err := store.auditor.auditCrashPhase(ctx, transaction, key, phase)
	if err != nil || observation.stopStateSHA256 == ([sha256.Size]byte{}) ||
		observation.authorizationSHA256 == ([sha256.Size]byte{}) ||
		observation.clusterDrainSHA256 == ([sha256.Size]byte{}) ||
		observation.controlSessionsSHA256 == ([sha256.Size]byte{}) ||
		observation.catalogSHA256 == ([sha256.Size]byte{}) ||
		observation.businessSHA256 == ([sha256.Size]byte{}) {
		return schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	truth := schema56PostgresAdminPlaneCrashLiveTruth{
		phase: phase, markerVersion: markerVersion, markerDirty: markerDirty,
		admissionClosed: true, stoppedReceiptSHA256: key.stoppedReceiptSHA256,
		stopStateSHA256:       observation.stopStateSHA256,
		authorizationSHA256:   observation.authorizationSHA256,
		clusterDrainSHA256:    observation.clusterDrainSHA256,
		controlSessionsSHA256: observation.controlSessionsSHA256,
		sourceSHA256:          store.manifest.sourceSHA256,
		catalogSHA256:         observation.catalogSHA256,
		businessSHA256:        observation.businessSHA256,
	}
	truth.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(truth)
	return truth, nil
}

func (store *schema56PostgresAdminPlaneCrashPhasePostgresStore) withTransaction(
	ctx context.Context,
	readOnly bool,
	callback func(*sql.Tx) error,
) (resultErr error) {
	if store == nil || store.executor == nil || callback == nil ||
		ctx == nil || ctx.Err() != nil || !store.scope.valid(store.scope.owner) {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	executor := store.executor
	executor.plane.mu.RLock()
	defer executor.plane.mu.RUnlock()
	if executor.plane.closed || executor.plane.sessions[0] != executor.session ||
		executor.session.connection == nil || executor.session.identity != executor.identity {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	if executor.validateStoppedLiveSessionLocked(ctx) != nil || !store.scope.valid(store.scope.owner) {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	transaction, err := executor.session.connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  readOnly,
	})
	if err != nil {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		if rollbackErr := transaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			resultErr = errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
	}()
	if err := callback(transaction); err != nil || !store.scope.valid(store.scope.owner) {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	if err := transaction.Commit(); err != nil {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	finished = true
	if executor.validateStoppedLiveSessionLocked(ctx) != nil || !store.scope.valid(store.scope.owner) {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	return nil
}

func schema56PostgresAdminPlaneCrashMarkerTruth(
	ctx context.Context,
	transaction *sql.Tx,
	phase schema56PostgresAdminPlaneDurablePhase,
) (uint, bool, error) {
	var rowCount, version int
	var dirty, recovery bool
	var isolation string
	if transaction == nil || ctx == nil || ctx.Err() != nil || transaction.QueryRowContext(ctx, `
SELECT pg_catalog.current_setting('transaction_isolation')::text,
	pg_catalog.pg_is_in_recovery(), count(*)::integer,
	min(version)::integer, bool_or(dirty)
FROM public.schema_migrations`).Scan(
		&isolation, &recovery, &rowCount, &version, &dirty,
	) != nil || isolation != "repeatable read" || recovery || rowCount != 1 {
		return 0, false, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	if version != 56 ||
		(phase == schema56PostgresAdminPlaneDurableDirty56 && !dirty) ||
		(phase == schema56PostgresAdminPlaneDurableClean56 && dirty) ||
		(phase != schema56PostgresAdminPlaneDurableDirty56 &&
			phase != schema56PostgresAdminPlaneDurableClean56) {
		return 0, false, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	return uint(version), dirty, nil
}

func schema56PostgresAdminPlaneInsertCrashRecord(
	ctx context.Context,
	transaction *sql.Tx,
	manifest schema56PostgresAdminPlaneCrashManifest,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if transaction == nil || schema56PostgresAdminPlaneValidateCrashRecord(record, manifest) != nil {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	raw, err := schema56PostgresAdminPlaneMarshalCrashRecord(record, manifest)
	if err != nil {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	_, err = transaction.ExecContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapInsertSQL,
		record.key.selectorSHA256[:], record.key.stoppedReceiptSHA256[:],
		record.key.manifestSHA256[:], int16(record.phase), raw,
		record.factsSHA256[:], record.priorRecordSHA256[:],
	)
	if err != nil {
		return errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	return nil
}

func schema56PostgresAdminPlaneLoadCrashRecords(
	ctx context.Context,
	transaction *sql.Tx,
	manifest schema56PostgresAdminPlaneCrashManifest,
	key schema56PostgresAdminPlaneCrashKey,
) ([]schema56PostgresAdminPlaneCrashRecord, error) {
	if transaction == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil {
		return nil, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	var schemaExists, relationExists, catalogExact bool
	if transaction.QueryRowContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapExistenceSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapSchema,
		schema56PostgresAdminPlanePreMarkerBootstrapRelation,
	).Scan(&schemaExists, &relationExists) != nil || !schemaExists || !relationExists ||
		transaction.QueryRowContext(
			ctx, schema56PostgresAdminPlanePreMarkerBootstrapCatalogSQL,
		).Scan(&catalogExact) != nil || !catalogExact {
		return nil, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	rows, err := transaction.QueryContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapLoadSQL,
		key.selectorSHA256[:], key.stoppedReceiptSHA256[:], key.manifestSHA256[:],
	)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	defer rows.Close()
	records := make([]schema56PostgresAdminPlaneCrashRecord, 0, 3)
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil {
			return nil, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		record, decodeErr := schema56PostgresAdminPlaneUnmarshalCrashRecord(raw, manifest)
		if decodeErr != nil || record.key != key {
			return nil, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
		}
		records = append(records, record)
	}
	if rows.Err() != nil || rows.Close() != nil ||
		schema56PostgresAdminPlaneValidateCrashChain(records, manifest) != nil {
		return nil, errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	return records, nil
}
