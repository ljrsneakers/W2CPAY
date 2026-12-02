package migration

import (
	"context"
	"database/sql"
	"errors"
)

var errSchema56PostgresAdminPlaneProcessDeathPostgresSource = errors.New(
	"schema56 PostgreSQL admin-plane process-death read source refused",
)

const schema56PostgresAdminPlaneProcessDeathUniqueChainSQL = `
SELECT count(DISTINCT stopped_receipt_sha256)::integer
FROM w2cpay_migration_admin.admin_plane_crash_records_v1
WHERE selector_sha256 = $1::bytea
	AND manifest_sha256 = $2::bytea`

const schema56PostgresAdminPlaneProcessDeathMarkerSQL = `
SELECT pg_catalog.current_setting('transaction_isolation')::text,
	pg_catalog.pg_is_in_recovery(), count(*)::integer,
	min(version)::integer, bool_or(dirty)
FROM public.schema_migrations`

// This adapter assumes a separately reconstructed, pinned C1 session. It does
// not reconnect, restore credentials, change HBA, replay SQL or alter marker
// state. Every observation uses one REPEATABLE READ, READ ONLY transaction.
type schema56PostgresAdminPlaneProcessDeathPostgresSource struct {
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor
	manifest schema56PostgresAdminPlaneCrashManifest
}

var _ schema56PostgresAdminPlaneProcessDeathSource = (*schema56PostgresAdminPlaneProcessDeathPostgresSource)(nil)

func newSchema56PostgresAdminPlaneProcessDeathPostgresSource(
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor,
	manifest schema56PostgresAdminPlaneCrashManifest,
) (*schema56PostgresAdminPlaneProcessDeathPostgresSource, error) {
	if executor == nil || executor.plane == nil || executor.session == nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource() != nil {
		return nil, errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	return &schema56PostgresAdminPlaneProcessDeathPostgresSource{
		executor: executor, manifest: manifest,
	}, nil
}

func (source *schema56PostgresAdminPlaneProcessDeathPostgresSource) readProcessDeathState(
	ctx context.Context,
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) (snapshot schema56PostgresAdminPlaneProcessDeathReadSnapshot, resultErr error) {
	if source == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(key) != nil ||
		key.manifestSHA256 != source.manifest.factsSHA256 ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		owner.selectorSHA256 != key.selectorSHA256 {
		return schema56PostgresAdminPlaneProcessDeathReadSnapshot{}, errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	scope, err := newSchema56PostgresAdminPlaneCrashOwnerScope(owner)
	if err != nil {
		return schema56PostgresAdminPlaneProcessDeathReadSnapshot{}, errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	defer scope.close()
	resultErr = source.withReadOnlyTransaction(ctx, scope, func(transaction *sql.Tx) error {
		var err error
		snapshot.records, err = schema56PostgresAdminPlaneLoadCrashRecords(
			ctx, transaction, source.manifest, key,
		)
		if err != nil || len(snapshot.records) == 0 {
			return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
		}
		var uniqueChains int
		if transaction.QueryRowContext(
			ctx,
			schema56PostgresAdminPlaneProcessDeathUniqueChainSQL,
			key.selectorSHA256[:],
			key.manifestSHA256[:],
		).Scan(&uniqueChains) != nil || uniqueChains != 1 {
			return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
		}
		var (
			isolation string
			recovery  bool
			rowCount  int
			version   int
			dirty     bool
		)
		if transaction.QueryRowContext(
			ctx, schema56PostgresAdminPlaneProcessDeathMarkerSQL,
		).Scan(&isolation, &recovery, &rowCount, &version, &dirty) != nil ||
			isolation != "repeatable read" || recovery || rowCount != 1 || version < 0 {
			return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
		}
		if _, markerErr := schema56PostgresAdminPlaneProcessDeathHoldForMarker(
			snapshot.records[len(snapshot.records)-1].phase, uint(version), dirty,
		); markerErr != nil {
			return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
		}
		snapshot.markerVersion, snapshot.markerDirty = uint(version), dirty
		snapshot.targetSQLState,
			snapshot.targetCatalogSHA256,
			snapshot.targetAuthorizationSHA256,
			snapshot.targetBusinessSHA256 =
			schema56PostgresAdminPlaneClassifyProcessDeathTargetSQL(
				ctx, transaction, key, snapshot.records[0].businessSHA256,
			)
		return nil
	})
	if resultErr != nil {
		return schema56PostgresAdminPlaneProcessDeathReadSnapshot{}, errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	return snapshot, nil
}

func schema56PostgresAdminPlaneClassifyProcessDeathTargetSQL(
	ctx context.Context,
	transaction *sql.Tx,
	key schema56PostgresAdminPlaneCrashKey,
	stoppedBusinessSHA256 [32]byte,
) (
	schema56PostgresAdminPlaneProcessDeathTargetSQLState,
	[32]byte,
	[32]byte,
	[32]byte,
) {
	rows, err := schema56PostgresAdminPlaneReadTargetCatalogRows(ctx, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent,
			[32]byte{}, [32]byte{}, [32]byte{}
	}
	business, businessErr := schema56PostgresAdminPlaneAuditTargetBusinessPostgres(
		ctx, transaction, key, stoppedBusinessSHA256,
	)
	if len(rows) == 0 && businessErr == nil {
		return schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent,
			[32]byte{}, [32]byte{}, [32]byte{}
	}
	catalog, catalogErr := schema56PostgresAdminPlaneAuditTargetCatalogRows(rows)
	authorization, authorizationErr := schema56PostgresAdminPlaneAuditTargetAuthorizationRows(rows)
	if catalogErr == nil && authorizationErr == nil && businessErr == nil {
		return schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
			catalog, authorization, business
	}
	return schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent,
		[32]byte{}, [32]byte{}, [32]byte{}
}

func (source *schema56PostgresAdminPlaneProcessDeathPostgresSource) withReadOnlyTransaction(
	ctx context.Context,
	scope *schema56PostgresAdminPlaneCrashOwnerScope,
	callback func(*sql.Tx) error,
) (resultErr error) {
	if source == nil || source.executor == nil || callback == nil ||
		ctx == nil || ctx.Err() != nil || scope == nil || !scope.valid(scope.owner) {
		return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	executor := source.executor
	executor.plane.mu.RLock()
	defer executor.plane.mu.RUnlock()
	if executor.plane.closed || executor.plane.sessions[0] != executor.session ||
		executor.session.connection == nil || executor.session.identity != executor.identity {
		return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	if executor.validateStoppedLiveSessionLocked(ctx) != nil || !scope.valid(scope.owner) {
		return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	transaction, err := executor.session.connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		if rollbackErr := transaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			resultErr = errSchema56PostgresAdminPlaneProcessDeathPostgresSource
		}
	}()
	if callback(transaction) != nil || !scope.valid(scope.owner) {
		return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	if transaction.Commit() != nil {
		return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	finished = true
	if executor.validateStoppedLiveSessionLocked(ctx) != nil || !scope.valid(scope.owner) {
		return errSchema56PostgresAdminPlaneProcessDeathPostgresSource
	}
	return nil
}
