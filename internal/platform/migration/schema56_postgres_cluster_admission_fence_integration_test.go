package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// This opt-in PostgreSQL 16 test is destructive only to an exact, dedicated
// four-database clean-v55 fixture. It never emits ALLOW_CONNECTIONS true and
// deliberately leaves every database fenced. The fixture must be discarded
// after the test; this evidence is not production activation authority.
func TestSchema56PostgresClusterAdmissionFencePG16Integration(t *testing.T) {
	targetURL := os.Getenv("W2CPAY_SCHEMA56_CLUSTER_ADMISSION_TARGET_DATABASE_URL")
	controlURL := os.Getenv("W2CPAY_SCHEMA56_CLUSTER_ADMISSION_CONTROL_DATABASE_URL")
	if targetURL == "" || controlURL == "" {
		t.Skip("Schema56 cluster-admission target/control PostgreSQL URLs are not configured")
	}
	expectedDatabaseName := os.Getenv(
		"W2CPAY_SCHEMA56_CLUSTER_ADMISSION_EXPECTED_DATABASE_NAME",
	)
	expectedDatabaseOIDRaw := os.Getenv(
		"W2CPAY_SCHEMA56_CLUSTER_ADMISSION_EXPECTED_DATABASE_OID",
	)
	expectedDatabaseOID64, err := strconv.ParseUint(expectedDatabaseOIDRaw, 10, 32)
	if err != nil || expectedDatabaseOID64 == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(expectedDatabaseName) ||
		len(expectedDatabaseName) < len("w2cpay_m56_clusteradmission_") ||
		expectedDatabaseName[:len("w2cpay_m56_clusteradmission_")] !=
			"w2cpay_m56_clusteradmission_" {
		t.Fatal("invalid expected dedicated cluster-admission fixture identity")
	}
	expectedDatabaseOID := uint32(expectedDatabaseOID64)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	targetPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, targetURL, 2)
	defer targetPool.Close()
	controlPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, controlURL, 1)
	defer controlPool.Close()

	controlAConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer controlAConn.Close()
	controlBConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer controlBConn.Close()
	clusterControlConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, controlPool)
	defer clusterControlConn.Close()

	controlA := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, controlAConn, postgresControlSessionPreflightControlA,
	)
	controlB := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, controlBConn, postgresControlSessionPreflightControlB,
	)
	clusterControl := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, clusterControlConn, postgresControlSessionClusterControl,
	)
	if controlA.DatabaseName != expectedDatabaseName ||
		controlA.DatabaseOID != expectedDatabaseOID ||
		controlB.DatabaseName != expectedDatabaseName ||
		controlB.DatabaseOID != expectedDatabaseOID ||
		clusterControl.DatabaseName != "postgres" ||
		controlA.ClusterSystemIdentifier != controlB.ClusterSystemIdentifier ||
		controlA.ClusterSystemIdentifier != clusterControl.ClusterSystemIdentifier {
		t.Fatalf("fixture control identity mismatch: A=%+v B=%+v K=%+v", controlA, controlB, clusterControl)
	}

	baselineMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlAConn)
	if err != nil {
		t.Fatal(err)
	}
	if baselineMarker.Version != 55 || baselineMarker.Dirty {
		t.Fatalf("fixture marker = %+v, want clean55", baselineMarker)
	}
	initialRoster, err := schema56PostgresClusterAdmissionFenceReadFixtureRoster(
		ctx,
		clusterControlConn,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresClusterAdmissionFenceValidateInitialFixtureRoster(
		initialRoster,
		expectedDatabaseName,
		expectedDatabaseOID,
		clusterControl.DatabaseOID,
	); err != nil {
		t.Fatal(err)
	}

	targetInput := schema56DatabaseConnectionFenceInput{
		TargetDatabaseName:      expectedDatabaseName,
		TargetDatabaseOID:       expectedDatabaseOID,
		TargetDatabaseOwner:     "w2cpay_owner",
		ClusterSystemIdentifier: clusterControl.ClusterSystemIdentifier,
		PreflightControlA:       controlA,
		PreflightControlB:       controlB,
		ClusterControlIdentity:  clusterControl,
	}
	targetReceipt, err := schema56DatabaseConnectionFenceApply(
		ctx,
		targetInput,
		&schema56DatabaseConnectionFencePGExecutor{connection: clusterControlConn},
		&schema56DatabaseConnectionFencePGResolver{
			queryer: controlAConn,
			name:    postgresControlSessionPreflightControlA,
		},
		&schema56DatabaseConnectionFencePGResolver{
			queryer: controlBConn,
			name:    postgresControlSessionPreflightControlB,
		},
	)
	if err != nil {
		t.Fatalf("target admission fence: %v", err)
	}
	if outcome, outcomeErr := targetReceipt.outcome(); outcomeErr != nil ||
		outcome != schema56DatabaseConnectionFenceKnownCommitted {
		t.Fatalf("target fence outcome = %v, %v", outcome, outcomeErr)
	}

	executor := &schema56PostgresClusterAdmissionFencePGExecutor{
		connection: controlBConn,
		name:       postgresControlSessionPreflightControlB,
		postCommitError: errors.New(
			"simulated cluster-admission response loss secret=must-not-leak",
		),
	}
	resolverA := &schema56PostgresClusterAdmissionFencePGResolver{
		queryer: controlAConn,
		name:    postgresControlSessionPreflightControlA,
	}
	resolverK := &schema56PostgresClusterAdmissionFencePGResolver{
		queryer: clusterControlConn,
		name:    postgresControlSessionClusterControl,
	}
	clusterReceipt, err := schema56PostgresClusterAdmissionFenceApply(
		ctx,
		schema56PostgresClusterAdmissionFenceInput{
			TargetConnectionFenceReceipt: targetReceipt,
		},
		executor,
		resolverA,
		resolverK,
	)
	if err != nil {
		t.Fatalf("cluster admission fence: %v", err)
	}
	if clusterReceipt.executionReport !=
		schema56PostgresClusterAdmissionFenceExecutionReportedError {
		t.Fatalf("execution report = %d, want reported error", clusterReceipt.executionReport)
	}
	if outcome, outcomeErr := clusterReceipt.outcome(); outcomeErr != nil ||
		outcome != schema56PostgresClusterAdmissionFenceKnownCommitted {
		t.Fatalf("cluster admission outcome = %v, %v", outcome, outcomeErr)
	}
	if err := schema56PostgresClusterAdmissionFenceValidateReceipt(clusterReceipt); err != nil {
		t.Fatalf("cluster admission receipt: %v", err)
	}

	finalMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlAConn)
	if err != nil {
		t.Fatal(err)
	}
	if finalMarker != baselineMarker {
		t.Fatalf("schema marker changed: before=%+v after=%+v", baselineMarker, finalMarker)
	}
	finalObservation, err := resolverA.ResolveFreshClusterAdmissionFenceTruth(
		ctx,
		schema56PostgresClusterAdmissionFenceBuildTruthPlan(
			targetReceipt,
			clusterReceipt.preMutationRoster,
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !schema56PostgresClusterAdmissionFenceSameRows(
		finalObservation.Rows,
		clusterReceipt.finalRoster,
	) {
		t.Fatalf("final roster = %+v", finalObservation.Rows)
	}
	for _, row := range finalObservation.Rows {
		if row.AllowConnections {
			t.Fatalf("database %q remains open to new connections", row.DatabaseName)
		}
	}
	candidateExecutor, err := newSchema56PostgresClusterAdmissionFencePostgresExecutorCandidate(
		&schema56OwnedPostgresControlSession{
			identity: controlB, connection: controlBConn,
		},
		targetReceipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	candidateResolverA, err := newSchema56PostgresClusterAdmissionFencePostgresResolverCandidate(
		&schema56OwnedPostgresControlSession{
			identity: controlA, connection: controlAConn,
		},
		targetReceipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	candidateResolverK, err := newSchema56PostgresClusterAdmissionFencePostgresResolverCandidate(
		&schema56OwnedPostgresControlSession{
			identity: clusterControl, connection: clusterControlConn,
		},
		targetReceipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	candidateReceipt, err := schema56PostgresClusterAdmissionFenceApply(
		ctx,
		schema56PostgresClusterAdmissionFenceInput{
			TargetConnectionFenceReceipt: targetReceipt,
		},
		candidateExecutor,
		candidateResolverA,
		candidateResolverK,
	)
	if err != nil || schema56PostgresClusterAdmissionFenceValidateReceipt(candidateReceipt) != nil {
		t.Fatalf("promoted cluster-admission adapter receipt/error = %#v/%v", candidateReceipt, err)
	}
	t.Log("SCHEMA56_CLUSTER_ADMISSION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1")

	for _, databaseName := range []string{
		expectedDatabaseName,
		"postgres",
		"template0",
		"template1",
	} {
		baseURL := controlURL
		if databaseName == expectedDatabaseName {
			baseURL = targetURL
		}
		probeURL, err := schema56PostgresClusterAdmissionFenceDatabaseURL(
			baseURL,
			databaseName,
		)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := sql.Open("pgx", probeURL)
		if err != nil {
			t.Fatal(err)
		}
		probe.SetMaxOpenConns(1)
		probe.SetMaxIdleConns(0)
		probeCtx, cancelProbe := context.WithTimeout(context.Background(), 2*time.Second)
		pingErr := probe.PingContext(probeCtx)
		cancelProbe()
		closeErr := probe.Close()
		if closeErr != nil {
			t.Errorf("close %s connection probe: %v", databaseName, closeErr)
		}
		if pingErr == nil {
			t.Fatalf("new connection to %q succeeded after cluster admission fence", databaseName)
		}
	}
}

type schema56PostgresClusterAdmissionFencePGExecutor struct {
	connection      *sql.Conn
	name            postgresControlSessionName
	postCommitError error
}

func (executor *schema56PostgresClusterAdmissionFencePGExecutor) ObserveClusterAdmissionFenceReadiness(
	ctx context.Context,
	query string,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	return schema56PostgresClusterAdmissionFenceScanObservation(
		ctx,
		executor.connection,
		executor.name,
		query,
	)
}

func (executor *schema56PostgresClusterAdmissionFencePGExecutor) ExecuteAtomicClusterAdmissionFence(
	ctx context.Context,
	mutation schema56PostgresClusterAdmissionFenceAtomicMutation,
) error {
	expectedStatements := []string{
		`ALTER DATABASE "postgres" ALLOW_CONNECTIONS false`,
		`ALTER DATABASE "template0" ALLOW_CONNECTIONS false`,
		`ALTER DATABASE "template1" ALLOW_CONNECTIONS false`,
	}
	if !mutation.requireSingleTransaction || !mutation.requireSynchronousCommit ||
		mutation.factsSHA256 == ([sha256.Size]byte{}) ||
		!reflect.DeepEqual(mutation.statements, expectedStatements) {
		return errors.New("unsafe cluster-admission mutation plan")
	}
	transaction, err := executor.connection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: false},
	)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = transaction.Rollback()
		}
	}()
	var (
		transactionReadOnly string
		synchronousCommit   string
	)
	if err := transaction.QueryRowContext(
		ctx,
		`SELECT current_setting('transaction_read_only')::text,
		        current_setting('synchronous_commit')::text`,
	).Scan(&transactionReadOnly, &synchronousCommit); err != nil {
		return err
	}
	if transactionReadOnly != "off" || synchronousCommit != "on" {
		return errors.New("unsafe cluster-admission transaction settings")
	}
	for _, statement := range mutation.statements {
		if _, err := transaction.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if err := transaction.Commit(); err != nil {
		return err
	}
	committed = true
	return executor.postCommitError
}

type schema56PostgresClusterAdmissionFencePGResolver struct {
	queryer schema56DatabaseConnectionFencePGQueryer
	name    postgresControlSessionName
}

func (resolver *schema56PostgresClusterAdmissionFencePGResolver) ResolveFreshClusterAdmissionFenceTruth(
	ctx context.Context,
	plan schema56PostgresClusterAdmissionFenceTruthPlan,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	if plan.query != schema56PostgresClusterAdmissionFenceRosterSQL ||
		plan.factsSHA256 == ([sha256.Size]byte{}) || len(plan.expected) != 4 {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errors.New("unsafe cluster-admission truth plan")
	}
	return schema56PostgresClusterAdmissionFenceScanObservation(
		ctx,
		resolver.queryer,
		resolver.name,
		plan.query,
	)
}

func schema56PostgresClusterAdmissionFenceScanObservation(
	ctx context.Context,
	queryer schema56DatabaseConnectionFencePGQueryer,
	name postgresControlSessionName,
	query string,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	if query != schema56PostgresClusterAdmissionFenceRosterSQL {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errors.New("unexpected cluster-admission roster query")
	}
	result, err := queryer.QueryContext(ctx, query)
	if err != nil {
		return schema56PostgresClusterAdmissionFenceObservation{}, err
	}
	defer result.Close()
	var observation schema56PostgresClusterAdmissionFenceObservation
	for result.Next() {
		var (
			pidRaw                int64
			backendStart          time.Time
			applicationName       string
			sessionUser           string
			currentUser           string
			controlDatabaseOIDRaw int64
			controlDatabaseName   string
			clusterSystemID       string
			serverVersionRaw      int64
			inRecovery            bool
			transactionIsolation  string
			transactionReadOnly   bool
			synchronousCommit     string
			observedAt            time.Time
			databaseOIDRaw        int64
			databaseName          string
			databaseOwner         string
			allowConnections      bool
			isTemplate            bool
		)
		if err := result.Scan(
			&pidRaw,
			&backendStart,
			&applicationName,
			&sessionUser,
			&currentUser,
			&controlDatabaseOIDRaw,
			&controlDatabaseName,
			&clusterSystemID,
			&serverVersionRaw,
			&inRecovery,
			&transactionIsolation,
			&transactionReadOnly,
			&synchronousCommit,
			&observedAt,
			&databaseOIDRaw,
			&databaseName,
			&databaseOwner,
			&allowConnections,
			&isTemplate,
		); err != nil {
			return schema56PostgresClusterAdmissionFenceObservation{}, err
		}
		if pidRaw <= 0 || pidRaw > 1<<31-1 || controlDatabaseOIDRaw <= 0 ||
			controlDatabaseOIDRaw > 1<<32-1 || databaseOIDRaw <= 0 ||
			databaseOIDRaw > 1<<32-1 || serverVersionRaw <= 0 ||
			serverVersionRaw > 1<<32-1 {
			return schema56PostgresClusterAdmissionFenceObservation{},
				errors.New("invalid cluster-admission PostgreSQL catalog identity")
		}
		identity := postgresControlSessionIdentity{
			Name:                    name,
			PID:                     int32(pidRaw),
			BackendStart:            backendStart,
			ApplicationName:         applicationName,
			SessionUser:             sessionUser,
			CurrentUser:             currentUser,
			DatabaseOID:             uint32(controlDatabaseOIDRaw),
			DatabaseName:            controlDatabaseName,
			ClusterSystemIdentifier: clusterSystemID,
		}
		readiness := schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber:  uint32(serverVersionRaw),
			InRecovery:           inRecovery,
			TransactionIsolation: transactionIsolation,
			TransactionReadOnly:  transactionReadOnly,
			SynchronousCommit:    synchronousCommit,
		}
		if len(observation.Rows) == 0 {
			observation.ControlIdentity = identity
			observation.Readiness = readiness
			observation.ObservedAt = observedAt
			observation.ClusterSystemIdentifier = clusterSystemID
		} else if !schema56DatabaseConnectionFenceSameIdentity(
			observation.ControlIdentity,
			identity,
		) || observation.Readiness != readiness ||
			!observation.ObservedAt.Equal(observedAt) ||
			observation.ClusterSystemIdentifier != clusterSystemID {
			return schema56PostgresClusterAdmissionFenceObservation{},
				errors.New("cluster-admission observation changed within statement")
		}
		observation.Rows = append(
			observation.Rows,
			schema56PostgresClusterAdmissionFenceDatabaseRow{
				DatabaseOID:      uint32(databaseOIDRaw),
				DatabaseName:     databaseName,
				DatabaseOwner:    databaseOwner,
				AllowConnections: allowConnections,
				IsTemplate:       isTemplate,
			},
		)
	}
	if err := result.Err(); err != nil {
		return schema56PostgresClusterAdmissionFenceObservation{}, err
	}
	if len(observation.Rows) == 0 {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errors.New("empty cluster-admission observation")
	}
	return observation, nil
}

func schema56PostgresClusterAdmissionFenceReadFixtureRoster(
	ctx context.Context,
	queryer schema56DatabaseConnectionFencePGQueryer,
) ([]schema56PostgresClusterAdmissionFenceDatabaseRow, error) {
	rows, err := queryer.QueryContext(
		ctx,
		`SELECT database.oid::bigint, database.datname::text,
		        owner.rolname::text, database.datallowconn, database.datistemplate
		 FROM pg_catalog.pg_database AS database
		 JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba
		 ORDER BY database.datname COLLATE "C", database.oid`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var roster []schema56PostgresClusterAdmissionFenceDatabaseRow
	for rows.Next() {
		var (
			row    schema56PostgresClusterAdmissionFenceDatabaseRow
			oidRaw int64
		)
		if err := rows.Scan(
			&oidRaw,
			&row.DatabaseName,
			&row.DatabaseOwner,
			&row.AllowConnections,
			&row.IsTemplate,
		); err != nil {
			return nil, err
		}
		if oidRaw <= 0 || oidRaw > 1<<32-1 {
			return nil, errors.New("invalid fixture database OID")
		}
		row.DatabaseOID = uint32(oidRaw)
		roster = append(roster, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return roster, nil
}

func schema56PostgresClusterAdmissionFenceValidateInitialFixtureRoster(
	roster []schema56PostgresClusterAdmissionFenceDatabaseRow,
	targetName string,
	targetOID uint32,
	controlOID uint32,
) error {
	if len(roster) != 4 {
		return fmt.Errorf("fixture database count = %d, want 4", len(roster))
	}
	byName := make(map[string]schema56PostgresClusterAdmissionFenceDatabaseRow, 4)
	for _, row := range roster {
		if row.DatabaseOwner != "w2cpay_owner" {
			return fmt.Errorf("database %q owner = %q", row.DatabaseName, row.DatabaseOwner)
		}
		byName[row.DatabaseName] = row
	}
	target, targetExists := byName[targetName]
	control, controlExists := byName["postgres"]
	template0, template0Exists := byName["template0"]
	template1, template1Exists := byName["template1"]
	if len(byName) != 4 || !targetExists || !controlExists || !template0Exists ||
		!template1Exists || target.DatabaseOID != targetOID ||
		control.DatabaseOID != controlOID || !target.AllowConnections ||
		!control.AllowConnections || template0.AllowConnections ||
		!template1.AllowConnections || target.IsTemplate || control.IsTemplate ||
		!template0.IsTemplate || !template1.IsTemplate {
		return fmt.Errorf("unsafe initial fixture roster: %+v", roster)
	}
	return nil
}

func schema56PostgresClusterAdmissionFenceDatabaseURL(
	baseURL string,
	databaseName string,
) (string, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return "", errors.New("unexpected PostgreSQL URL scheme")
	}
	if !schema56DatabaseConnectionFenceIdentifierPattern.MatchString(databaseName) {
		return "", errors.New("invalid PostgreSQL database name")
	}
	parsed.Path = "/" + databaseName
	parsed.RawPath = ""
	return parsed.String(), nil
}
