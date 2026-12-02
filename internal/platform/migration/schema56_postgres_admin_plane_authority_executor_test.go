package migration

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneAuthorityFakeRow struct {
	values []any
	err    error
}

func (row schema56PostgresAdminPlaneAuthorityFakeRow) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != len(row.values) {
		return errors.New("fake row width")
	}
	for index, destination := range destinations {
		target := reflect.ValueOf(destination)
		if target.Kind() != reflect.Pointer || target.IsNil() {
			return errors.New("fake row destination")
		}
		value := reflect.ValueOf(row.values[index])
		if !value.IsValid() {
			target.Elem().Set(reflect.Zero(target.Elem().Type()))
			continue
		}
		if value.Type().AssignableTo(target.Elem().Type()) {
			target.Elem().Set(value)
			continue
		}
		if value.Type().ConvertibleTo(target.Elem().Type()) {
			target.Elem().Set(value.Convert(target.Elem().Type()))
			continue
		}
		if target.Elem().Kind() == reflect.Interface {
			target.Elem().Set(value)
			continue
		}
		return errors.New("fake row type")
	}
	return nil
}

type schema56PostgresAdminPlaneAuthorityFakeRows struct {
	columns  []string
	rows     [][]any
	index    int
	scanErr  error
	err      error
	closeErr error
	closed   int
}

func (rows *schema56PostgresAdminPlaneAuthorityFakeRows) Columns() ([]string, error) {
	if rows.columns == nil {
		return nil, errors.New("fake columns")
	}
	return append([]string(nil), rows.columns...), nil
}

func (rows *schema56PostgresAdminPlaneAuthorityFakeRows) Next() bool {
	return rows.index < len(rows.rows)
}

func (rows *schema56PostgresAdminPlaneAuthorityFakeRows) Scan(destinations ...any) error {
	if rows.scanErr != nil {
		return rows.scanErr
	}
	if rows.index >= len(rows.rows) {
		return errors.New("fake rows exhausted")
	}
	row := schema56PostgresAdminPlaneAuthorityFakeRow{values: rows.rows[rows.index]}
	rows.index++
	return row.Scan(destinations...)
}

func (rows *schema56PostgresAdminPlaneAuthorityFakeRows) Err() error { return rows.err }

func (rows *schema56PostgresAdminPlaneAuthorityFakeRows) Close() error {
	rows.closed++
	return rows.closeErr
}

type schema56PostgresAdminPlaneAuthorityFakeTransaction struct {
	identity      postgresControlSessionIdentity
	isolation     string
	readOnly      bool
	identityErr   error
	stateErr      error
	queryErrAt    int
	rowsFactory   func(int) *schema56PostgresAdminPlaneAuthorityFakeRows
	queries       []string
	commitErr     error
	rollbackErr   error
	commitCalls   int
	rollbackCalls int
}

func (transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) QueryRowContext(
	_ context.Context,
	statement string,
	_ ...any,
) postgresIdentityRow {
	if statement == postgresControlSessionIdentitySQL {
		identity := transaction.identity
		return schema56PostgresAdminPlaneAuthorityFakeRow{
			values: []any{
				int64(identity.PID), identity.BackendStart, identity.ApplicationName,
				identity.SessionUser, identity.CurrentUser, int64(identity.DatabaseOID),
				identity.DatabaseName, identity.ClusterSystemIdentifier,
			},
			err: transaction.identityErr,
		}
	}
	return schema56PostgresAdminPlaneAuthorityFakeRow{
		values: []any{transaction.isolation, transaction.readOnly},
		err:    transaction.stateErr,
	}
}

func (transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) QueryContext(
	_ context.Context,
	statement string,
	_ ...any,
) (schema56PostgresAdminPlaneAuthorityRows, error) {
	transaction.queries = append(transaction.queries, statement)
	index := len(transaction.queries)
	if transaction.queryErrAt == index {
		return nil, errors.New("fake query")
	}
	if transaction.rowsFactory != nil {
		return transaction.rowsFactory(index), nil
	}
	return &schema56PostgresAdminPlaneAuthorityFakeRows{
		columns: []string{"value"},
		rows:    [][]any{{"ok"}},
	}, nil
}

func (transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) Commit() error {
	transaction.commitCalls++
	return transaction.commitErr
}

func (transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) Rollback() error {
	transaction.rollbackCalls++
	return transaction.rollbackErr
}

func TestSchema56PostgresAdminPlaneAuthorityPinnedExecutorReadsOneExactSnapshot(t *testing.T) {
	t.Parallel()
	executor, transaction := schema56PostgresAdminPlaneAuthorityValidPinnedExecutor(t)
	stamp := time.Date(2026, 8, 18, 1, 2, 3, 400, time.FixedZone("test", 3600))
	transaction.rowsFactory = func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
		return &schema56PostgresAdminPlaneAuthorityFakeRows{
			columns: []string{"null", "bytes", "empty", "time", "bool"},
			rows:    [][]any{{nil, []byte("bytes"), "", stamp, true}},
		}
	}

	observation, err := executor.DiscoverFreshAuthority(
		context.Background(),
		executor.planeClassifierPlanForTest(),
	)
	if err != nil {
		t.Fatal(err)
	}
	queries := schema56PostgresAdminPlaneAuthorityQueries()
	if len(transaction.queries) != len(queries) || transaction.commitCalls != 1 ||
		transaction.rollbackCalls != 0 || len(observation.LiveRows) != len(queries) {
		t.Fatalf(
			"queries=%d commit=%d rollback=%d rows=%d",
			len(transaction.queries), transaction.commitCalls,
			transaction.rollbackCalls, len(observation.LiveRows),
		)
	}
	for index, query := range queries {
		if transaction.queries[index] != query[1] {
			t.Fatalf("query %d drifted", index)
		}
		want := []string{
			query[0], "<NULL>", "bytes", "<EMPTY>",
			stamp.UTC().Format(time.RFC3339Nano), "true",
		}
		if !reflect.DeepEqual(observation.LiveRows[index], want) {
			t.Fatalf("row %d = %#v, want %#v", index, observation.LiveRows[index], want)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityPinnedExecutorFailsClosed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresAdminPlaneAuthorityPinnedExecutor, *schema56PostgresAdminPlaneAuthorityFakeTransaction)
	}{
		{name: "closed plane", mutate: func(executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor, _ *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			executor.plane.closed = true
		}},
		{name: "session drift", mutate: func(executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor, _ *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			executor.session.identity.PID++
		}},
		{name: "begin", mutate: func(executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor, _ *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			executor.beginReadOnly = func(context.Context, *sql.Conn) (schema56PostgresAdminPlaneAuthorityReadTransaction, error) {
				return nil, errors.New("begin")
			}
		}},
		{name: "identity", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.identity.PID++
		}},
		{name: "identity query", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.identityErr = errors.New("identity")
		}},
		{name: "isolation", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.isolation = "read committed"
		}},
		{name: "read write", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.readOnly = false
		}},
		{name: "state query", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.stateErr = errors.New("state")
		}},
		{name: "query", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.queryErrAt = 4
		}},
		{name: "scan", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.rowsFactory = func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
				return &schema56PostgresAdminPlaneAuthorityFakeRows{columns: []string{"x"}, rows: [][]any{{"x"}}, scanErr: errors.New("scan")}
			}
		}},
		{name: "rows error", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.rowsFactory = func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
				return &schema56PostgresAdminPlaneAuthorityFakeRows{columns: []string{"x"}, rows: [][]any{{"x"}}, err: errors.New("rows")}
			}
		}},
		{name: "close rows", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.rowsFactory = func(int) *schema56PostgresAdminPlaneAuthorityFakeRows {
				return &schema56PostgresAdminPlaneAuthorityFakeRows{columns: []string{"x"}, rows: [][]any{{"x"}}, closeErr: errors.New("close")}
			}
		}},
		{name: "commit", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.commitErr = errors.New("commit")
		}},
		{name: "rollback", mutate: func(_ *schema56PostgresAdminPlaneAuthorityPinnedExecutor, transaction *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
			transaction.queryErrAt = 1
			transaction.rollbackErr = errors.New("rollback")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			executor, transaction := schema56PostgresAdminPlaneAuthorityValidPinnedExecutor(t)
			test.mutate(executor, transaction)
			observation, err := executor.DiscoverFreshAuthority(
				context.Background(), executor.planeClassifierPlanForTest(),
			)
			if !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) ||
				observation.QueryVersion != "" || len(observation.LiveRows) != 0 {
				t.Fatalf("observation=%#v error=%v", observation, err)
			}
			if test.name != "closed plane" && test.name != "session drift" &&
				test.name != "begin" && transaction.commitCalls == 0 && transaction.rollbackCalls != 1 {
				t.Fatalf("rollback calls=%d", transaction.rollbackCalls)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityPinnedExecutorRejectsPlanAndLiveDrift(t *testing.T) {
	t.Parallel()
	executor, transaction := schema56PostgresAdminPlaneAuthorityValidPinnedExecutor(t)
	plan := executor.planeClassifierPlanForTest()
	plan.queryVersion = "old"
	if observation, err := executor.DiscoverFreshAuthority(context.Background(), plan); !errors.Is(
		err, errSchema56PostgresAdminPlaneAuthorityClassifier,
	) || observation.QueryVersion != "" || len(observation.LiveRows) != 0 {
		t.Fatalf("plan drift observation=%#v error=%v", observation, err)
	}
	calls := 0
	executor.session.reattestFn = func(context.Context) (
		postgresControlSessionIdentity,
		schema56PostgresControlSessionAttestation,
		error,
	) {
		calls++
		identity := executor.identity
		if calls == 2 {
			identity.PID++
		}
		return identity, executor.session.attestation, nil
	}
	if observation, err := executor.DiscoverFreshAuthority(
		context.Background(), executor.planeClassifierPlanForTest(),
	); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) ||
		observation.QueryVersion != "" || len(observation.LiveRows) != 0 || transaction.commitCalls != 1 {
		t.Fatalf("live drift observation=%#v error=%v commit=%d", observation, err, transaction.commitCalls)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityPinnedExecutorAcceptsStableTargetFence(
	t *testing.T,
) {
	t.Parallel()
	executor, _ := schema56PostgresAdminPlaneAuthorityValidPinnedExecutor(t)
	attestation := executor.session.attestation
	attestation.DatabaseAllowsConnections = false
	attestation.TargetAllowsConnections = false
	executor.session.reattestFn = func(context.Context) (
		postgresControlSessionIdentity,
		schema56PostgresControlSessionAttestation,
		error,
	) {
		return executor.identity, attestation, nil
	}
	observation, err := executor.DiscoverFreshAuthority(
		context.Background(), executor.planeClassifierPlanForTest(),
	)
	if err != nil || observation.QueryVersion == "" || len(observation.LiveRows) == 0 {
		t.Fatalf("target-fenced observation=%#v error=%v", observation, err)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityPinnedExecutorAcceptsExactStoppedPrivilegeProjection(
	t *testing.T,
) {
	t.Parallel()
	executor, _ := schema56PostgresAdminPlaneAuthorityValidPinnedExecutor(t)
	attestation := executor.session.attestation
	attestation.DatabaseAllowsConnections = false
	attestation.TargetAllowsConnections = false
	attestation.CanConnectCurrentDatabase = false
	attestation.CanConnectTargetDatabase = false
	attestation.CanCreateInTargetDatabase = false
	attestation.CanCreateTemporaryInTarget = false
	executor.session.reattestFn = func(context.Context) (
		postgresControlSessionIdentity,
		schema56PostgresControlSessionAttestation,
		error,
	) {
		return executor.identity, attestation, nil
	}
	if err := executor.validateStoppedLiveSessionLocked(context.Background()); err != nil {
		t.Fatalf("exact stopped privilege projection rejected: %v", err)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityPinnedExecutorRejectsStoppedSessionDrift(
	t *testing.T,
) {
	t.Parallel()
	tests := []struct {
		name           string
		mutateIdentity func(*postgresControlSessionIdentity)
		mutate         func(*schema56PostgresControlSessionAttestation)
	}{
		{name: "backend identity", mutateIdentity: func(identity *postgresControlSessionIdentity) { identity.PID++ }},
		{name: "current user", mutate: func(attestation *schema56PostgresControlSessionAttestation) { attestation.CurrentUser = "postgres" }},
		{name: "database owner", mutate: func(attestation *schema56PostgresControlSessionAttestation) {
			attestation.CurrentDatabaseOwner = "postgres"
		}},
		{name: "target template", mutate: func(attestation *schema56PostgresControlSessionAttestation) {
			attestation.TargetIsTemplate = !attestation.TargetIsTemplate
		}},
		{name: "transaction read only", mutate: func(attestation *schema56PostgresControlSessionAttestation) {
			attestation.TransactionReadOnly = !attestation.TransactionReadOnly
		}},
		{name: "synchronous commit", mutate: func(attestation *schema56PostgresControlSessionAttestation) { attestation.SynchronousCommit = "off" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			executor, _ := schema56PostgresAdminPlaneAuthorityValidPinnedExecutor(t)
			identity := executor.identity
			attestation := executor.session.attestation
			attestation.DatabaseAllowsConnections = false
			attestation.TargetAllowsConnections = false
			if test.mutateIdentity != nil {
				test.mutateIdentity(&identity)
			}
			if test.mutate != nil {
				test.mutate(&attestation)
			}
			executor.session.reattestFn = func(context.Context) (
				postgresControlSessionIdentity,
				schema56PostgresControlSessionAttestation,
				error,
			) {
				return identity, attestation, nil
			}
			if err := executor.validateStoppedLiveSessionLocked(context.Background()); !errors.Is(
				err, errSchema56PostgresAdminPlaneAuthorityClassifier,
			) {
				t.Fatalf("stopped session drift error = %v", err)
			}
		})
	}
}

func schema56PostgresAdminPlaneAuthorityValidPinnedExecutor(
	t *testing.T,
) (*schema56PostgresAdminPlaneAuthorityPinnedExecutor, *schema56PostgresAdminPlaneAuthorityFakeTransaction) {
	t.Helper()
	target := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock, 1001, 42, "w2cpay",
	)
	driver := validPostgresControlSessionIdentity(
		postgresControlSessionMigrationDriver, 1002, 42, "w2cpay",
	)
	identities := schema56ControlPlaneTestOwnedIdentities(target)
	all := []postgresControlSessionIdentity{target, driver}
	for _, name := range []postgresControlSessionName{
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	} {
		all = append(all, identities[name])
	}
	set, err := newPostgresControlSessionSet(all...)
	if err != nil {
		t.Fatal(err)
	}
	session := schema56ControlPlaneTestOwnedSession(
		identities[postgresControlSessionPreflightControlA], target, nil,
	)
	session.connection = &sql.Conn{}
	plane := &schema56PostgresControlPlane{
		identities:            set,
		target:                target,
		controlDatabase:       "postgres",
		expectedMigrationRole: schema56PostgresExpectedMigrationRole,
	}
	plane.sessions[0] = session
	executor, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(plane)
	if err != nil {
		t.Fatal(err)
	}
	transaction := &schema56PostgresAdminPlaneAuthorityFakeTransaction{
		identity:  executor.identity,
		isolation: "repeatable read",
		readOnly:  true,
	}
	executor.beginReadOnly = func(context.Context, *sql.Conn) (
		schema56PostgresAdminPlaneAuthorityReadTransaction,
		error,
	) {
		return transaction, nil
	}
	return executor, transaction
}

func (executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor) planeClassifierPlanForTest() schema56PostgresAdminPlaneAuthorityClassifierPlan {
	plan := schema56PostgresAdminPlaneAuthorityClassifierPlan{
		queryVersion:         schema56PostgresAdminPlaneAuthorityClassifierQueryVersion,
		policyVersion:        schema56PostgresAdminPlaneAuthorityClassifierPolicyVersion,
		queryManifestSHA256:  schema56PostgresAdminPlaneAuthorityQueryManifestSHA256(),
		policyManifestSHA256: schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256(),
	}
	plan.factsSHA256 = schema56PostgresAdminPlaneAuthorityClassifierPlanSHA256(plan)
	return plan
}
