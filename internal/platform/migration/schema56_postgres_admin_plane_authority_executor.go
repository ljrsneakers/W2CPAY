package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const schema56PostgresAdminPlaneAuthorityTransactionStateSQL = `
SELECT
	pg_catalog.current_setting('transaction_isolation')::text,
	pg_catalog.current_setting('transaction_read_only')::boolean`

type schema56PostgresAdminPlaneAuthorityRows interface {
	Columns() ([]string, error)
	Next() bool
	Scan(...any) error
	Err() error
	Close() error
}

type schema56PostgresAdminPlaneAuthorityReadTransaction interface {
	QueryRowContext(context.Context, string, ...any) postgresIdentityRow
	QueryContext(context.Context, string, ...any) (schema56PostgresAdminPlaneAuthorityRows, error)
	Commit() error
	Rollback() error
}

type schema56PostgresAdminPlaneAuthorityBeginTransaction func(
	context.Context,
	*sql.Conn,
) (schema56PostgresAdminPlaneAuthorityReadTransaction, error)

type schema56PostgresAdminPlaneAuthoritySQLTransaction struct {
	transaction *sql.Tx
}

func (transaction *schema56PostgresAdminPlaneAuthoritySQLTransaction) QueryRowContext(
	ctx context.Context,
	statement string,
	arguments ...any,
) postgresIdentityRow {
	return transaction.transaction.QueryRowContext(ctx, statement, arguments...)
}

func (transaction *schema56PostgresAdminPlaneAuthoritySQLTransaction) QueryContext(
	ctx context.Context,
	statement string,
	arguments ...any,
) (schema56PostgresAdminPlaneAuthorityRows, error) {
	return transaction.transaction.QueryContext(ctx, statement, arguments...)
}

func (transaction *schema56PostgresAdminPlaneAuthoritySQLTransaction) Commit() error {
	return transaction.transaction.Commit()
}

func (transaction *schema56PostgresAdminPlaneAuthoritySQLTransaction) Rollback() error {
	return transaction.transaction.Rollback()
}

// schema56PostgresAdminPlaneAuthorityPinnedExecutor owns no pool, DSN or
// connection. It can use only the control plane's already reserved C1 physical
// session. The control plane read lock keeps that session alive; the session
// operation lock prevents re-attestation or another snapshot from sharing it.
type schema56PostgresAdminPlaneAuthorityPinnedExecutor struct {
	plane         *schema56PostgresControlPlane
	session       *schema56OwnedPostgresControlSession
	identity      postgresControlSessionIdentity
	beginReadOnly schema56PostgresAdminPlaneAuthorityBeginTransaction
}

func newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(
	plane *schema56PostgresControlPlane,
) (*schema56PostgresAdminPlaneAuthorityPinnedExecutor, error) {
	if plane == nil {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	plane.mu.RLock()
	defer plane.mu.RUnlock()
	if plane.closed || plane.sessions[0] == nil || plane.sessions[0].connection == nil {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	session := plane.sessions[0]
	identity, exists := plane.identities.identity(postgresControlSessionPreflightControlA)
	if !exists || session.name != postgresControlSessionPreflightControlA ||
		session.identity != identity ||
		identity.DatabaseOID != plane.target.DatabaseOID ||
		identity.DatabaseName != plane.target.DatabaseName ||
		identity.ClusterSystemIdentifier != plane.target.ClusterSystemIdentifier ||
		identity.DatabaseName != session.targetDatabaseName ||
		identity.SessionUser != plane.expectedMigrationRole ||
		identity.CurrentUser != plane.expectedMigrationRole {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return &schema56PostgresAdminPlaneAuthorityPinnedExecutor{
		plane:    plane,
		session:  session,
		identity: identity,
		beginReadOnly: func(
			ctx context.Context,
			connection *sql.Conn,
		) (schema56PostgresAdminPlaneAuthorityReadTransaction, error) {
			transaction, err := connection.BeginTx(ctx, &sql.TxOptions{
				Isolation: sql.LevelRepeatableRead,
				ReadOnly:  true,
			})
			if err != nil {
				return nil, err
			}
			return &schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction}, nil
		},
	}, nil
}

func (executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor) DiscoverFreshAuthority(
	ctx context.Context,
	plan schema56PostgresAdminPlaneAuthorityClassifierPlan,
) (
	observation schema56PostgresAdminPlaneAuthorityObservation,
	resultErr error,
) {
	if executor == nil || executor.plane == nil || executor.session == nil ||
		executor.beginReadOnly == nil || ctx == nil || ctx.Err() != nil ||
		plan.queryVersion != schema56PostgresAdminPlaneAuthorityClassifierQueryVersion ||
		plan.policyVersion != schema56PostgresAdminPlaneAuthorityClassifierPolicyVersion ||
		plan.queryManifestSHA256 != schema56PostgresAdminPlaneAuthorityQueryManifestSHA256() ||
		plan.policyManifestSHA256 != schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256() ||
		plan.factsSHA256 != schema56PostgresAdminPlaneAuthorityClassifierPlanSHA256(plan) {
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}

	executor.plane.mu.RLock()
	defer executor.plane.mu.RUnlock()
	if executor.plane.closed || executor.plane.sessions[0] != executor.session ||
		executor.session.connection == nil || executor.session.identity != executor.identity {
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}

	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	beforeAttestation, err := executor.liveSessionAttestationLocked(ctx)
	if err != nil {
		return schema56PostgresAdminPlaneAuthorityObservation{}, err
	}
	transaction, err := executor.beginReadOnly(ctx, executor.session.connection)
	if err != nil || transaction == nil {
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		if rollbackErr := transaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			observation = schema56PostgresAdminPlaneAuthorityObservation{}
			resultErr = errSchema56PostgresAdminPlaneAuthorityClassifier
		}
	}()

	queryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return transaction.QueryRowContext(queryCtx, statement, arguments...)
	}
	identity, err := readPostgresControlSessionIdentity(
		ctx,
		postgresControlSessionPreflightControlA,
		queryRow,
	)
	if err != nil || identity != executor.identity {
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	var isolation string
	var readOnly bool
	if err := transaction.QueryRowContext(
		ctx,
		schema56PostgresAdminPlaneAuthorityTransactionStateSQL,
	).Scan(&isolation, &readOnly); err != nil || isolation != "repeatable read" || !readOnly {
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}

	observation = schema56PostgresAdminPlaneAuthorityObservation{QueryVersion: plan.queryVersion}
	for _, query := range schema56PostgresAdminPlaneAuthorityQueries() {
		rows, queryErr := schema56PostgresAdminPlaneAuthorityReadCanonicalRows(
			ctx,
			transaction,
			query[0],
			query[1],
		)
		if queryErr != nil || ctx.Err() != nil {
			return schema56PostgresAdminPlaneAuthorityObservation{},
				errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		observation.LiveRows = append(observation.LiveRows, rows...)
	}
	if len(observation.LiveRows) == 0 || ctx.Err() != nil {
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	if err := transaction.Commit(); err != nil {
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	finished = true
	afterAttestation, err := executor.liveSessionAttestationLocked(ctx)
	if err != nil || afterAttestation != beforeAttestation {
		if err != nil {
			return schema56PostgresAdminPlaneAuthorityObservation{}, err
		}
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return observation, nil
}

func (executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor) liveSessionAttestationLocked(
	ctx context.Context,
) (schema56PostgresControlSessionAttestation, error) {
	identity, attestation, err := executor.session.reattestLocked(ctx)
	if err != nil || identity != executor.identity {
		return schema56PostgresControlSessionAttestation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	baseline := executor.session.attestation
	targetFenced := baseline
	targetFenced.DatabaseAllowsConnections = false
	targetFenced.TargetAllowsConnections = false
	if attestation != baseline && attestation != targetFenced {
		return schema56PostgresControlSessionAttestation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return attestation, nil
}

func (executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor) validateLiveSessionLocked(
	ctx context.Context,
) error {
	if _, err := executor.liveSessionAttestationLocked(ctx); err != nil {
		return err
	}
	return nil
}

// validateStoppedLiveSessionLocked reattests the exact pinned backend after
// the role/ACL fence. The fence can only change the four database privilege
// projections below; every identity, owner, database, server and transaction
// setting remains byte-for-byte bound to the original session attestation.
func (executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor) validateStoppedLiveSessionLocked(
	ctx context.Context,
) error {
	if executor == nil || executor.session == nil {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	identity, attestation, err := executor.session.reattestLocked(ctx)
	if err != nil || identity != executor.identity {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	baseline := executor.session.attestation
	expected := baseline
	expected.DatabaseAllowsConnections = false
	expected.TargetAllowsConnections = false
	attestation.CanConnectCurrentDatabase = expected.CanConnectCurrentDatabase
	attestation.CanConnectTargetDatabase = expected.CanConnectTargetDatabase
	attestation.CanCreateInTargetDatabase = expected.CanCreateInTargetDatabase
	attestation.CanCreateTemporaryInTarget = expected.CanCreateTemporaryInTarget
	if attestation != expected {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityReadCanonicalRows(
	ctx context.Context,
	transaction schema56PostgresAdminPlaneAuthorityReadTransaction,
	name string,
	query string,
) ([][]string, error) {
	rows, err := transaction.QueryContext(ctx, query)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil || len(columns) == 0 {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	var result [][]string
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for index := range values {
			pointers[index] = &values[index]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		row := make([]string, 1, len(values)+1)
		row[0] = name
		for _, value := range values {
			encoded := ""
			switch typed := value.(type) {
			case nil:
				encoded = "<NULL>"
			case []byte:
				encoded = string(typed)
			case time.Time:
				encoded = typed.UTC().Format(time.RFC3339Nano)
			default:
				encoded = fmt.Sprint(typed)
			}
			if encoded == "" {
				encoded = "<EMPTY>"
			}
			row = append(row, encoded)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	if err := rows.Close(); err != nil {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return result, nil
}
