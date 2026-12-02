package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// This opt-in PostgreSQL 16 test is intentionally destructive only to its
// dedicated disposable clean-v55 clone. It never emits ALLOW_CONNECTIONS true
// and leaves the clone fenced after the test.
func TestSchema56DatabaseConnectionFencePG16Integration(t *testing.T) {
	targetURL := os.Getenv("W2CPAY_SCHEMA56_FENCE_TARGET_DATABASE_URL")
	controlURL := os.Getenv("W2CPAY_SCHEMA56_FENCE_CONTROL_DATABASE_URL")
	if targetURL == "" || controlURL == "" {
		t.Skip("Schema56 fence target/control PostgreSQL URLs are not configured")
	}
	expectedDatabaseName := os.Getenv(
		"W2CPAY_SCHEMA56_FENCE_EXPECTED_DATABASE_NAME",
	)
	expectedDatabaseOIDRaw := os.Getenv(
		"W2CPAY_SCHEMA56_FENCE_EXPECTED_DATABASE_OID",
	)
	if expectedDatabaseName == "" || expectedDatabaseOIDRaw == "" {
		t.Skip("Schema56 fence expected disposable database name/OID are not configured")
	}
	expectedDatabaseOID64, err := strconv.ParseUint(
		expectedDatabaseOIDRaw,
		10,
		32,
	)
	if err != nil || expectedDatabaseOID64 == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(
			expectedDatabaseName,
		) {
		t.Fatalf("invalid expected disposable database identity")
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
		t,
		ctx,
		controlAConn,
		postgresControlSessionPreflightControlA,
	)
	controlB := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t,
		ctx,
		controlBConn,
		postgresControlSessionPreflightControlB,
	)
	clusterControl := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t,
		ctx,
		clusterControlConn,
		postgresControlSessionClusterControl,
	)
	if controlA.DatabaseName != expectedDatabaseName ||
		controlA.DatabaseOID != expectedDatabaseOID ||
		controlB.DatabaseName != controlA.DatabaseName ||
		controlB.DatabaseOID != controlA.DatabaseOID {
		t.Fatalf(
			"disposable target identity A=%+v B=%+v, want %s OID %d",
			controlA,
			controlB,
			expectedDatabaseName,
			expectedDatabaseOID,
		)
	}
	if clusterControl.DatabaseName == controlA.DatabaseName ||
		clusterControl.DatabaseOID == controlA.DatabaseOID {
		t.Fatalf("K is connected to target database: %+v", clusterControl)
	}

	var (
		targetOwner       string
		allowBefore       bool
		templateBefore    bool
		serverVersion     int
		inRecovery        bool
		controlReadOnly   string
		controlSyncCommit string
	)
	if err := clusterControlConn.QueryRowContext(
		ctx,
		`SELECT owner.rolname::text, database.datallowconn, database.datistemplate,
		        current_setting('server_version_num')::integer,
		        pg_catalog.pg_is_in_recovery(),
		        current_setting('transaction_read_only')::text,
		        current_setting('synchronous_commit')::text
		 FROM pg_catalog.pg_database AS database
		 JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba
		 WHERE database.oid = $1::oid AND database.datname = $2::text`,
		int64(controlA.DatabaseOID),
		controlA.DatabaseName,
	).Scan(
		&targetOwner,
		&allowBefore,
		&templateBefore,
		&serverVersion,
		&inRecovery,
		&controlReadOnly,
		&controlSyncCommit,
	); err != nil {
		t.Fatal(err)
	}
	if serverVersion/10_000 != 16 || targetOwner != "w2cpay_owner" ||
		!allowBefore || templateBefore || inRecovery ||
		controlReadOnly != "off" || controlSyncCommit != "on" {
		t.Fatalf(
			"fixture facts version=%d owner=%q allow=%t template=%t recovery=%t read_only=%q sync_commit=%q",
			serverVersion,
			targetOwner,
			allowBefore,
			templateBefore,
			inRecovery,
			controlReadOnly,
			controlSyncCommit,
		)
	}
	if controlA.ClusterSystemIdentifier != clusterControl.ClusterSystemIdentifier ||
		controlB.ClusterSystemIdentifier != clusterControl.ClusterSystemIdentifier {
		t.Fatal("target/control sessions do not share one PostgreSQL system_identifier")
	}
	for label, connection := range map[string]*sql.Conn{
		"C1": controlAConn,
		"C2": controlBConn,
	} {
		var (
			targetReadOnly   string
			targetSyncCommit string
		)
		if err := connection.QueryRowContext(
			ctx,
			`SELECT current_setting('transaction_read_only')::text,
			        current_setting('synchronous_commit')::text`,
		).Scan(&targetReadOnly, &targetSyncCommit); err != nil {
			t.Fatal(err)
		}
		if targetReadOnly != "off" || targetSyncCommit != "on" {
			t.Fatalf(
				"%s target session read_only=%q sync_commit=%q",
				label,
				targetReadOnly,
				targetSyncCommit,
			)
		}
	}
	baselineMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlAConn)
	if err != nil {
		t.Fatal(err)
	}
	if baselineMarker.Version != 55 || baselineMarker.Dirty {
		t.Fatalf("fixture marker = %+v, want clean55", baselineMarker)
	}
	repeatableReadTransaction, err := controlAConn.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelRepeatableRead},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if rollbackErr := repeatableReadTransaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			t.Errorf("rollback C1 repeatable-read probe: %v", rollbackErr)
		}
	}()
	controlBTransaction, err := controlBConn.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if rollbackErr := controlBTransaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			t.Errorf("rollback C2: %v", rollbackErr)
		}
	}()
	// Manufacture a cached pg_stat snapshot in each still-live target control
	// transaction. The resolver statement must clear this snapshot before both
	// its self identity and target catalog reads.
	for label, transaction := range map[string]*sql.Tx{
		"C1-RR": repeatableReadTransaction,
		"C2":    controlBTransaction,
	} {
		var activityCount int64
		if err := transaction.QueryRowContext(
			ctx,
			`SELECT pg_catalog.count(*) FROM pg_catalog.pg_stat_activity`,
		).Scan(&activityCount); err != nil {
			t.Fatalf("prime %s stats snapshot: %v", label, err)
		}
		if activityCount <= 0 {
			t.Fatalf("%s cached an empty stats snapshot", label)
		}
	}

	input := schema56DatabaseConnectionFenceInput{
		TargetDatabaseName:      controlA.DatabaseName,
		TargetDatabaseOID:       controlA.DatabaseOID,
		TargetDatabaseOwner:     targetOwner,
		ClusterSystemIdentifier: clusterControl.ClusterSystemIdentifier,
		PreflightControlA:       controlA,
		PreflightControlB:       controlB,
		ClusterControlIdentity:  clusterControl,
	}
	executor := &schema56DatabaseConnectionFencePGExecutor{
		connection: clusterControlConn,
	}
	repeatableReadResolver := &schema56DatabaseConnectionFencePGResolver{
		queryer: repeatableReadTransaction,
		name:    postgresControlSessionPreflightControlA,
	}
	resolverB := &schema56DatabaseConnectionFencePGResolver{
		queryer: controlBTransaction,
		name:    postgresControlSessionPreflightControlB,
	}
	kReadinessDrifts := []struct {
		name   string
		mutate func(*schema56DatabaseConnectionFenceControlObservation)
	}{
		{name: "PostgreSQL 15", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.ServerVersionNumber = 150014
		}},
		{name: "PostgreSQL 17", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.ServerVersionNumber = 170001
		}},
		{name: "standby", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.InRecovery = true
		}},
		{name: "repeatable read", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.TransactionIsolation = "repeatable read"
		}},
		{name: "read only", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.TransactionReadOnly = true
		}},
		{name: "async commit", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.SynchronousCommit = "off"
		}},
		{name: "identity drift", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) { observation.Identity.PID++ }},
		{name: "missing time", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.ObservedAt = time.Time{}
		}},
	}
	for _, drift := range kReadinessDrifts {
		var executeCalls atomic.Int32
		tamperedExecutor := &schema56DatabaseConnectionFencePGTamperExecutor{
			delegate:     executor,
			mutate:       drift.mutate,
			executeCalls: &executeCalls,
		}
		if _, err := schema56DatabaseConnectionFenceApply(
			ctx,
			input,
			tamperedExecutor,
			repeatableReadResolver,
			resolverB,
		); !errors.Is(err, ErrSchema56DatabaseConnectionFencePreMutationRefused) {
			t.Fatalf("K readiness drift %q error = %v", drift.name, err)
		}
		if executeCalls.Load() != 0 {
			t.Fatalf("K readiness drift %q reached ALTER", drift.name)
		}
	}
	var allowAfterKRefusals bool
	if err := clusterControlConn.QueryRowContext(
		ctx,
		`SELECT datallowconn FROM pg_catalog.pg_database
		 WHERE oid = $1::oid AND datname = $2::text`,
		int64(input.TargetDatabaseOID),
		input.TargetDatabaseName,
	).Scan(&allowAfterKRefusals); err != nil {
		t.Fatal(err)
	}
	if !allowAfterKRefusals {
		t.Fatal("K readiness refusal mutated target admission")
	}
	if _, err := schema56DatabaseConnectionFenceApply(
		ctx,
		input,
		executor,
		repeatableReadResolver,
		resolverB,
	); !errors.Is(err, ErrSchema56DatabaseConnectionFenceOutcomeUnresolved) {
		t.Fatalf("repeatable-read C1 error = %v", err)
	}
	if err := repeatableReadTransaction.Rollback(); err != nil {
		t.Fatalf("finish C1 repeatable-read probe: %v", err)
	}
	controlATransaction, err := controlAConn.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if rollbackErr := controlATransaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			t.Errorf("rollback C1: %v", rollbackErr)
		}
	}()
	var controlAActivityCount int64
	if err := controlATransaction.QueryRowContext(
		ctx,
		`SELECT pg_catalog.count(*) FROM pg_catalog.pg_stat_activity`,
	).Scan(&controlAActivityCount); err != nil {
		t.Fatalf("prime C1 read-committed stats snapshot: %v", err)
	}
	if controlAActivityCount <= 0 {
		t.Fatal("C1 read-committed cached an empty stats snapshot")
	}
	resolverA := &schema56DatabaseConnectionFencePGResolver{
		queryer: controlATransaction,
		name:    postgresControlSessionPreflightControlA,
	}

	first, err := schema56DatabaseConnectionFenceApply(
		ctx,
		input,
		executor,
		resolverA,
		resolverB,
	)
	if err != nil {
		t.Fatal(err)
	}
	if first.executionReport != schema56DatabaseConnectionFenceExecutionReportedSuccess {
		t.Fatalf("first execution report = %d", first.executionReport)
	}
	second, err := schema56DatabaseConnectionFenceApply(
		ctx,
		input,
		executor,
		resolverA,
		resolverB,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56DatabaseConnectionFenceValidateReceipt(second); err != nil {
		t.Fatalf("repeated committed fence receipt: %v", err)
	}
	if first.targetDatabaseOID != second.targetDatabaseOID ||
		first.targetDatabaseName != second.targetDatabaseName {
		t.Fatal("repeated committed fence changed target identity")
	}

	unknownExecutor := &schema56DatabaseConnectionFencePGUnknownExecutor{
		delegate: executor,
	}
	unknownResolved, err := schema56DatabaseConnectionFenceApply(
		ctx,
		input,
		unknownExecutor,
		resolverA,
		resolverB,
	)
	if err != nil {
		t.Fatal(err)
	}
	if unknownResolved.executionReport != schema56DatabaseConnectionFenceExecutionReportedError ||
		unknownResolved.factsSHA256 == first.factsSHA256 {
		t.Fatal("unknown-commit resolution path was not bound into receipt")
	}

	truthTrueResolver := &schema56DatabaseConnectionFencePGTamperResolver{
		delegate: resolverA,
		mutate: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Rows[0].AllowConnections = true
		},
	}
	if _, err := schema56DatabaseConnectionFenceApply(
		ctx,
		input,
		executor,
		truthTrueResolver,
		resolverB,
	); !errors.Is(err, ErrSchema56DatabaseConnectionFenceOutcomeUnresolved) {
		t.Fatalf("truth=true error = %v", err)
	}

	driftResolver := &schema56DatabaseConnectionFencePGTamperResolver{
		delegate: resolverA,
		mutate: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.ControlIdentity.PID++
		},
	}
	if _, err := schema56DatabaseConnectionFenceApply(
		ctx,
		input,
		executor,
		driftResolver,
		resolverB,
	); !errors.Is(err, ErrSchema56DatabaseConnectionFenceOutcomeUnresolved) {
		t.Fatalf("identity-drift error = %v", err)
	}

	finalMarker, err := schema56DatabaseConnectionFenceReadMarker(
		ctx,
		controlBTransaction,
	)
	if err != nil {
		t.Fatal(err)
	}
	if finalMarker != baselineMarker {
		t.Fatalf("schema marker changed: before=%+v after=%+v", baselineMarker, finalMarker)
	}
	if err := controlATransaction.Rollback(); err != nil {
		t.Fatalf("finish C1 transaction: %v", err)
	}
	if err := controlBTransaction.Rollback(); err != nil {
		t.Fatalf("finish C2 transaction: %v", err)
	}
	candidateExecutor, err := newSchema56DatabaseConnectionFencePostgresExecutorCandidate(
		&schema56OwnedPostgresControlSession{
			identity: clusterControl, connection: clusterControlConn,
		},
		input.TargetDatabaseName,
	)
	if err != nil {
		t.Fatal(err)
	}
	candidateResolverA, err := newSchema56DatabaseConnectionFencePostgresResolverCandidate(
		&schema56OwnedPostgresControlSession{identity: controlA, connection: controlAConn},
		input.TargetDatabaseOID,
		input.TargetDatabaseName,
	)
	if err != nil {
		t.Fatal(err)
	}
	candidateResolverB, err := newSchema56DatabaseConnectionFencePostgresResolverCandidate(
		&schema56OwnedPostgresControlSession{identity: controlB, connection: controlBConn},
		input.TargetDatabaseOID,
		input.TargetDatabaseName,
	)
	if err != nil {
		t.Fatal(err)
	}
	candidateReceipt, err := schema56DatabaseConnectionFenceApply(
		ctx,
		input,
		candidateExecutor,
		candidateResolverA,
		candidateResolverB,
	)
	if err != nil || schema56DatabaseConnectionFenceValidateReceipt(candidateReceipt) != nil {
		t.Fatalf("promoted candidate adapter receipt/error = %#v/%v", candidateReceipt, err)
	}
	var allowAfter bool
	if err := clusterControlConn.QueryRowContext(
		ctx,
		`SELECT database.datallowconn
		 FROM pg_catalog.pg_database AS database
		 WHERE database.oid = $1::oid AND database.datname = $2::text`,
		int64(input.TargetDatabaseOID),
		input.TargetDatabaseName,
	).Scan(&allowAfter); err != nil {
		t.Fatal(err)
	}
	if allowAfter {
		t.Fatal("target database was not durably fenced")
	}

	newTargetPool, err := sql.Open("pgx", targetURL)
	if err != nil {
		t.Fatal(err)
	}
	newTargetPool.SetMaxIdleConns(0)
	defer newTargetPool.Close()
	newCtx, cancelNew := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelNew()
	if err := newTargetPool.PingContext(newCtx); err == nil {
		t.Fatal("new target connection succeeded after durable fence")
	}
	t.Log("SCHEMA56_DATABASE_CONNECTION_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1")
}

type schema56DatabaseConnectionFencePGExecutor struct {
	connection *sql.Conn
}

func (executor *schema56DatabaseConnectionFencePGExecutor) ObserveClusterControlReadiness(
	ctx context.Context,
	query string,
) (schema56DatabaseConnectionFenceControlObservation, error) {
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
	)
	if err := executor.connection.QueryRowContext(ctx, query).Scan(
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
	); err != nil {
		return schema56DatabaseConnectionFenceControlObservation{}, err
	}
	if pidRaw <= 0 || pidRaw > 1<<31-1 ||
		controlDatabaseOIDRaw <= 0 || controlDatabaseOIDRaw > 1<<32-1 ||
		serverVersionRaw <= 0 || serverVersionRaw > 1<<32-1 {
		return schema56DatabaseConnectionFenceControlObservation{},
			fmt.Errorf("invalid PostgreSQL cluster-control readiness")
	}
	return schema56DatabaseConnectionFenceControlObservation{
		Identity: postgresControlSessionIdentity{
			Name:                    postgresControlSessionClusterControl,
			PID:                     int32(pidRaw),
			BackendStart:            backendStart,
			ApplicationName:         applicationName,
			SessionUser:             sessionUser,
			CurrentUser:             currentUser,
			DatabaseOID:             uint32(controlDatabaseOIDRaw),
			DatabaseName:            controlDatabaseName,
			ClusterSystemIdentifier: clusterSystemID,
		},
		Readiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber:  uint32(serverVersionRaw),
			InRecovery:           inRecovery,
			TransactionIsolation: transactionIsolation,
			TransactionReadOnly:  transactionReadOnly,
			SynchronousCommit:    synchronousCommit,
		},
		ObservedAt: observedAt,
	}, nil
}

func (executor *schema56DatabaseConnectionFencePGExecutor) ExecuteDatabaseConnectionFence(
	ctx context.Context,
	statement string,
) error {
	_, err := executor.connection.ExecContext(ctx, statement)
	return err
}

type schema56DatabaseConnectionFencePGUnknownExecutor struct {
	delegate *schema56DatabaseConnectionFencePGExecutor
}

type schema56DatabaseConnectionFencePGTamperExecutor struct {
	delegate     *schema56DatabaseConnectionFencePGExecutor
	mutate       func(*schema56DatabaseConnectionFenceControlObservation)
	executeCalls *atomic.Int32
}

func (executor *schema56DatabaseConnectionFencePGTamperExecutor) ObserveClusterControlReadiness(
	ctx context.Context,
	query string,
) (schema56DatabaseConnectionFenceControlObservation, error) {
	observation, err := executor.delegate.ObserveClusterControlReadiness(ctx, query)
	if err == nil && executor.mutate != nil {
		executor.mutate(&observation)
	}
	return observation, err
}

func (executor *schema56DatabaseConnectionFencePGTamperExecutor) ExecuteDatabaseConnectionFence(
	context.Context,
	string,
) error {
	if executor.executeCalls != nil {
		executor.executeCalls.Add(1)
	}
	return errors.New("unexpected ALTER after unsafe K readiness")
}

func (executor *schema56DatabaseConnectionFencePGUnknownExecutor) ObserveClusterControlReadiness(
	ctx context.Context,
	query string,
) (schema56DatabaseConnectionFenceControlObservation, error) {
	return executor.delegate.ObserveClusterControlReadiness(ctx, query)
}

func (executor *schema56DatabaseConnectionFencePGUnknownExecutor) ExecuteDatabaseConnectionFence(
	ctx context.Context,
	statement string,
) error {
	if err := executor.delegate.ExecuteDatabaseConnectionFence(ctx, statement); err != nil {
		return err
	}
	return errors.New("simulated transport loss after commit secret=must-not-leak")
}

type schema56DatabaseConnectionFencePGQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type schema56DatabaseConnectionFencePGResolver struct {
	queryer schema56DatabaseConnectionFencePGQueryer
	name    postgresControlSessionName
}

func (resolver *schema56DatabaseConnectionFencePGResolver) ResolveFreshDatabaseConnectionTruth(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56DatabaseConnectionFenceTruthObservation, error) {
	liveIdentity, err := readPostgresControlSessionIdentity(
		ctx,
		resolver.name,
		schema56DatabaseConnectionFenceIdentityQueryRow(resolver.queryer),
	)
	if err != nil {
		return schema56DatabaseConnectionFenceTruthObservation{}, err
	}
	result, err := resolver.queryer.QueryContext(ctx, query, arguments...)
	if err != nil {
		return schema56DatabaseConnectionFenceTruthObservation{}, err
	}
	defer result.Close()
	observation := schema56DatabaseConnectionFenceTruthObservation{
		ControlIdentity: liveIdentity,
	}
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
			targetDatabaseOIDRaw  int64
			targetDatabaseName    string
			targetDatabaseOwner   string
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
			&targetDatabaseOIDRaw,
			&targetDatabaseName,
			&targetDatabaseOwner,
			&allowConnections,
			&isTemplate,
		); err != nil {
			return schema56DatabaseConnectionFenceTruthObservation{}, err
		}
		if pidRaw <= 0 || pidRaw > 1<<31-1 ||
			controlDatabaseOIDRaw <= 0 || controlDatabaseOIDRaw > 1<<32-1 ||
			serverVersionRaw <= 0 || serverVersionRaw > 1<<32-1 ||
			targetDatabaseOIDRaw <= 0 || targetDatabaseOIDRaw > 1<<32-1 {
			return schema56DatabaseConnectionFenceTruthObservation{},
				fmt.Errorf("invalid PostgreSQL fence catalog identity")
		}
		rowIdentity := postgresControlSessionIdentity{
			Name:                    resolver.name,
			PID:                     int32(pidRaw),
			BackendStart:            backendStart,
			ApplicationName:         applicationName,
			SessionUser:             sessionUser,
			CurrentUser:             currentUser,
			DatabaseOID:             uint32(controlDatabaseOIDRaw),
			DatabaseName:            controlDatabaseName,
			ClusterSystemIdentifier: clusterSystemID,
		}
		if !schema56DatabaseConnectionFenceSameIdentity(rowIdentity, liveIdentity) {
			return schema56DatabaseConnectionFenceTruthObservation{},
				fmt.Errorf("PostgreSQL fence resolver identity changed within statement")
		}
		rowReadiness := schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber:  uint32(serverVersionRaw),
			InRecovery:           inRecovery,
			TransactionIsolation: transactionIsolation,
			TransactionReadOnly:  transactionReadOnly,
			SynchronousCommit:    synchronousCommit,
		}
		if len(observation.Rows) == 0 {
			observation.Readiness = rowReadiness
			observation.ObservedAt = observedAt
		} else if observation.Readiness != rowReadiness ||
			!observation.ObservedAt.Equal(observedAt) {
			return schema56DatabaseConnectionFenceTruthObservation{},
				fmt.Errorf("PostgreSQL fence readiness changed within statement")
		}
		observation.Rows = append(
			observation.Rows,
			schema56DatabaseConnectionFenceTruthRow{
				DatabaseOID:             uint32(targetDatabaseOIDRaw),
				DatabaseName:            targetDatabaseName,
				DatabaseOwner:           targetDatabaseOwner,
				AllowConnections:        allowConnections,
				IsTemplate:              isTemplate,
				ClusterSystemIdentifier: clusterSystemID,
			},
		)
	}
	if err := result.Err(); err != nil {
		return schema56DatabaseConnectionFenceTruthObservation{}, err
	}
	return observation, nil
}

type schema56DatabaseConnectionFencePGTamperResolver struct {
	delegate schema56DatabaseConnectionFenceFreshTruthResolver
	mutate   func(*schema56DatabaseConnectionFenceTruthObservation)
}

func (resolver *schema56DatabaseConnectionFencePGTamperResolver) ResolveFreshDatabaseConnectionTruth(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56DatabaseConnectionFenceTruthObservation, error) {
	observation, err := resolver.delegate.ResolveFreshDatabaseConnectionTruth(
		ctx,
		query,
		arguments...,
	)
	if err == nil && resolver.mutate != nil {
		resolver.mutate(&observation)
	}
	return observation, err
}

func schema56DatabaseConnectionFenceOpenPG16Pool(
	t *testing.T,
	ctx context.Context,
	databaseURL string,
	maxConnections int,
) *sql.DB {
	t.Helper()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(maxConnections)
	database.SetMaxIdleConns(maxConnections)
	if err := database.PingContext(ctx); err != nil {
		_ = database.Close()
		t.Fatal(err)
	}
	return database
}

func schema56DatabaseConnectionFencePinnedConn(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) *sql.Conn {
	t.Helper()
	connection, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return connection
}

func schema56DatabaseConnectionFenceConfigureAndReadIdentity(
	t *testing.T,
	ctx context.Context,
	connection *sql.Conn,
	name postgresControlSessionName,
) postgresControlSessionIdentity {
	t.Helper()
	if err := configurePostgresControlSessionApplicationName(
		ctx,
		name,
		false,
		schema56DatabaseConnectionFenceIdentityQueryRow(connection),
	); err != nil {
		t.Fatal(err)
	}
	identity, err := readPostgresControlSessionIdentity(
		ctx,
		name,
		schema56DatabaseConnectionFenceIdentityQueryRow(connection),
	)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func schema56DatabaseConnectionFenceIdentityQueryRow(
	queryer schema56DatabaseConnectionFencePGQueryer,
) postgresIdentityQueryRow {
	return func(
		ctx context.Context,
		query string,
		arguments ...any,
	) postgresIdentityRow {
		return queryer.QueryRowContext(ctx, query, arguments...)
	}
}

func schema56DatabaseConnectionFenceReadMarker(
	ctx context.Context,
	queryer schema56DatabaseConnectionFencePGQueryer,
) (schemaMigrationMarker, error) {
	var marker schemaMigrationMarker
	err := queryer.QueryRowContext(
		ctx,
		`SELECT version::bigint, dirty FROM public.schema_migrations`,
	).Scan(&marker.Version, &marker.Dirty)
	return marker, err
}
