package migration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestSchema56PostgresClusterBackendDrainPG16Integration is destructive only
// to a disposable, exact-four-database clean-v55 PostgreSQL 16 cluster. The
// test leaves all four databases with ALLOW_CONNECTIONS=false and never owns a
// re-admission path. Destroy the complete fixture after this test.
func TestSchema56PostgresClusterBackendDrainPG16Integration(t *testing.T) {
	targetURL := os.Getenv("W2CPAY_SCHEMA56_CLUSTER_DRAIN_TARGET_DATABASE_URL")
	controlURL := os.Getenv("W2CPAY_SCHEMA56_CLUSTER_DRAIN_CONTROL_DATABASE_URL")
	if targetURL == "" || controlURL == "" {
		t.Skip("Schema56 cluster-drain target/control PostgreSQL URLs are not configured")
	}
	targetName := os.Getenv("W2CPAY_SCHEMA56_CLUSTER_DRAIN_EXPECTED_DATABASE_NAME")
	targetOIDRaw := os.Getenv("W2CPAY_SCHEMA56_CLUSTER_DRAIN_EXPECTED_DATABASE_OID")
	targetOID64, err := strconv.ParseUint(targetOIDRaw, 10, 32)
	if err != nil || targetOID64 == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(targetName) ||
		len(targetName) < len("w2cpay_m56_clusterdrain_") ||
		targetName[:len("w2cpay_m56_clusterdrain_")] != "w2cpay_m56_clusterdrain_" {
		t.Fatal("invalid dedicated cluster-drain fixture identity")
	}
	targetOID := uint32(targetOID64)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	targetPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, targetURL, 6)
	defer targetPool.Close()
	controlPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, controlURL, 3)
	defer controlPool.Close()

	outerConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer outerConn.Close()
	migrationConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer migrationConn.Close()
	controlAConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer controlAConn.Close()
	controlBConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer controlBConn.Close()
	hostAdminConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer hostAdminConn.Close()
	clusterControlConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, controlPool)
	defer clusterControlConn.Close()

	outer := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, outerConn, postgresControlSessionOuterOperationLock,
	)
	migrationDriver := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, migrationConn, postgresControlSessionMigrationDriver,
	)
	controlA := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, controlAConn, postgresControlSessionPreflightControlA,
	)
	controlB := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, controlBConn, postgresControlSessionPreflightControlB,
	)
	clusterControl := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, clusterControlConn, postgresControlSessionClusterControl,
	)
	if _, err := hostAdminConn.ExecContext(ctx, `SET application_name = 'w2cpay/schema56-host-agent-credential-candidate'`); err != nil {
		t.Fatal(err)
	}
	hostAdmin := schema56PostgresClusterBackendDrainReadHostAdminIdentity(t, ctx, hostAdminConn)
	for _, connection := range []*sql.Conn{
		outerConn,
		migrationConn,
		controlAConn,
		controlBConn,
		hostAdminConn,
		clusterControlConn,
	} {
		schema56PostgresClusterBackendDrainConfigureStrictSession(t, ctx, connection)
	}
	if outer.DatabaseName != targetName || outer.DatabaseOID != targetOID ||
		migrationDriver.DatabaseName != targetName || migrationDriver.DatabaseOID != targetOID ||
		controlA.DatabaseName != targetName || controlA.DatabaseOID != targetOID ||
		controlB.DatabaseName != targetName || controlB.DatabaseOID != targetOID ||
		clusterControl.DatabaseName != "postgres" ||
		outer.ClusterSystemIdentifier != migrationDriver.ClusterSystemIdentifier ||
		outer.ClusterSystemIdentifier != controlA.ClusterSystemIdentifier ||
		outer.ClusterSystemIdentifier != controlB.ClusterSystemIdentifier ||
		outer.ClusterSystemIdentifier != clusterControl.ClusterSystemIdentifier ||
		outer.ClusterSystemIdentifier != hostAdmin.ClusterSystemIdentifier ||
		hostAdmin.DatabaseName != targetName || hostAdmin.DatabaseOID != targetOID {
		t.Fatal("fixture control identities do not form the exact six-session cluster")
	}

	baselineMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlAConn)
	if err != nil {
		t.Fatal(err)
	}
	if baselineMarker != (schemaMigrationMarker{Version: 55, Dirty: false}) {
		t.Fatalf("fixture marker = %+v, want clean55", baselineMarker)
	}

	// Pin one non-allowlisted client in every database before admission is
	// closed. template0 starts closed, so K opens it only long enough to reserve
	// the test client and immediately closes it again before either fence runs.
	if _, err := clusterControlConn.ExecContext(
		ctx,
		`ALTER DATABASE "template0" ALLOW_CONNECTIONS true`,
	); err != nil {
		t.Fatal(err)
	}
	template0URL, err := schema56PostgresClusterAdmissionFenceDatabaseURL(controlURL, "template0")
	if err != nil {
		t.Fatal(err)
	}
	template0Pool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, template0URL, 1)
	defer template0Pool.Close()
	template0Extra := schema56DatabaseConnectionFencePinnedConn(t, ctx, template0Pool)
	defer template0Extra.Close()
	schema56PostgresClusterBackendDrainSetExtraApplication(t, ctx, template0Extra, "w2cpay/m56/extra/template0")
	if _, err := clusterControlConn.ExecContext(
		ctx,
		`ALTER DATABASE "template0" ALLOW_CONNECTIONS false`,
	); err != nil {
		t.Fatal(err)
	}

	template1URL, err := schema56PostgresClusterAdmissionFenceDatabaseURL(controlURL, "template1")
	if err != nil {
		t.Fatal(err)
	}
	template1Pool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, template1URL, 1)
	defer template1Pool.Close()
	template1Extra := schema56DatabaseConnectionFencePinnedConn(t, ctx, template1Pool)
	defer template1Extra.Close()
	schema56PostgresClusterBackendDrainSetExtraApplication(t, ctx, template1Extra, "w2cpay/m56/extra/template1")

	targetExtra := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer targetExtra.Close()
	schema56PostgresClusterBackendDrainSetExtraApplication(t, ctx, targetExtra, "w2cpay/m56/extra/target")
	postgresExtra := schema56DatabaseConnectionFencePinnedConn(t, ctx, controlPool)
	defer postgresExtra.Close()
	schema56PostgresClusterBackendDrainSetExtraApplication(t, ctx, postgresExtra, "w2cpay/m56/extra/postgres")

	extras := []*sql.Conn{targetExtra, postgresExtra, template0Extra, template1Extra}
	extraPIDs := make(map[int32]struct{}, len(extras))
	for _, connection := range extras {
		pid := schema56PostgresClusterBackendDrainReadPID(t, ctx, connection)
		if _, duplicate := extraPIDs[pid]; duplicate {
			t.Fatal("fixture reused a physical extra-client PID")
		}
		extraPIDs[pid] = struct{}{}
	}

	initialRoster, err := schema56PostgresClusterAdmissionFenceReadFixtureRoster(ctx, clusterControlConn)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresClusterAdmissionFenceValidateInitialFixtureRoster(
		initialRoster,
		targetName,
		targetOID,
		clusterControl.DatabaseOID,
	); err != nil {
		t.Fatal(err)
	}

	targetReceipt, err := schema56DatabaseConnectionFenceApply(
		ctx,
		schema56DatabaseConnectionFenceInput{
			TargetDatabaseName:      targetName,
			TargetDatabaseOID:       targetOID,
			TargetDatabaseOwner:     "w2cpay_owner",
			ClusterSystemIdentifier: clusterControl.ClusterSystemIdentifier,
			PreflightControlA:       controlA,
			PreflightControlB:       controlB,
			ClusterControlIdentity:  clusterControl,
		},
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

	clusterReceipt, err := schema56PostgresClusterAdmissionFenceApply(
		ctx,
		schema56PostgresClusterAdmissionFenceInput{
			TargetConnectionFenceReceipt: targetReceipt,
		},
		&schema56PostgresClusterAdmissionFencePGExecutor{
			connection: controlBConn,
			name:       postgresControlSessionPreflightControlB,
			postCommitError: errors.New(
				"simulated cluster-admission response loss secret=must-not-leak",
			),
		},
		&schema56PostgresClusterAdmissionFencePGResolver{
			queryer: controlAConn,
			name:    postgresControlSessionPreflightControlA,
		},
		&schema56PostgresClusterAdmissionFencePGResolver{
			queryer: clusterControlConn,
			name:    postgresControlSessionClusterControl,
		},
	)
	if err != nil {
		t.Fatalf("cluster admission fence: %v", err)
	}
	if clusterReceipt.executionReport != schema56PostgresClusterAdmissionFenceExecutionReportedError {
		t.Fatal("cluster-admission fixture did not exercise unknown commit resolution")
	}

	outerCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		outer,
		migrationOperationLockKey,
		true,
		func(context.Context) (schema56ProtectedPostgresControlSessionAttestation, error) {
			return schema56ProtectedTestAttestation(outer), nil
		},
		nil,
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	outerCapability.heldAttestationFn = func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		func(),
		error,
	) {
		return schema56ProtectedTestAttestation(outer), func() {}, nil
	}
	outerCapability.clusterBackendDrainLiveFn = func(
		liveCtx context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error) {
		return executeSchema56PostgresClusterBackendDrainLiveCandidate(
			liveCtx,
			postgresControlSessionOuterOperationLock,
			func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
				return outerConn.QueryRowContext(queryCtx, statement, arguments...)
			},
		)
	}
	migrationCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		migrationDriver,
		migrationOperationLockKey,
		true,
		func(context.Context) (schema56ProtectedPostgresControlSessionAttestation, error) {
			return schema56ProtectedTestAttestation(migrationDriver), nil
		},
		func(context.Context, []any) (schema56PostgresTargetBackendDrainObservation, error) {
			return schema56PostgresTargetBackendDrainObservation{}, nil
		},
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	migrationQueryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return migrationConn.QueryRowContext(queryCtx, statement, arguments...)
	}
	migrationCapability.clusterBackendDrainLiveFn = func(
		liveCtx context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error) {
		return executeSchema56PostgresClusterBackendDrainLiveCandidate(
			liveCtx,
			postgresControlSessionMigrationDriver,
			migrationQueryRow,
		)
	}
	observeCalls := 0
	migrationCapability.clusterBackendDrainObservationFn = func(
		observeCtx context.Context,
		arguments []any,
	) (schema56PostgresClusterBackendDrainObservation, error) {
		observeCalls++
		return executeSchema56PostgresClusterBackendDrainObservationCandidate(
			observeCtx,
			migrationQueryRow,
			arguments,
		)
	}
	signalCalls := 0
	injectedPostSignalError := false
	signalObservations := make([]schema56PostgresClusterBackendDrainSignalObservation, 0, len(extras))
	migrationCapability.clusterBackendDrainSignallingFn = func(
		signalCtx context.Context,
		arguments []any,
	) (schema56PostgresClusterBackendDrainSignalObservation, error) {
		signalCalls++
		observation, signalErr := executeSchema56PostgresClusterBackendDrainSignalCandidate(
			signalCtx,
			migrationQueryRow,
			arguments,
		)
		if signalErr != nil {
			return schema56PostgresClusterBackendDrainSignalObservation{}, signalErr
		}
		signalObservations = append(signalObservations, observation)
		if !injectedPostSignalError {
			injectedPostSignalError = true
			return schema56PostgresClusterBackendDrainSignalObservation{},
				errors.New("simulated candidate signal response loss secret=must-not-leak")
		}
		return observation, nil
	}
	baseCapabilityCtx, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		ctx,
		outerCapability,
		migrationCapability,
	)
	if err != nil {
		t.Fatal(err)
	}
	phaseCtx, revokePhase, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(baseCapabilityCtx)
	if err != nil {
		t.Fatal(err)
	}
	defer revokePhase()
	hostAdminSHA256 := schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(hostAdmin)
	phaseCtx = context.WithValue(
		phaseCtx,
		schema56PostgresClusterBackendDrainHostAdminContextKeyCandidate{},
		schema56PostgresClusterBackendDrainHostAdminContextCandidate{
			identity: hostAdmin,
			digest:   hostAdminSHA256,
			attest: func(attestContext context.Context) (postgresControlSessionIdentity, error) {
				identity := schema56PostgresClusterBackendDrainReadHostAdminIdentity(t, attestContext, hostAdminConn)
				if identity != hostAdmin {
					return postgresControlSessionIdentity{}, errors.New("host administrator identity drift")
				}
				return identity, nil
			},
		},
	)
	identitySet, err := newPostgresControlSessionSet(
		outer,
		migrationDriver,
		controlA,
		controlB,
		clusterControl,
	)
	if err != nil {
		t.Fatal(err)
	}
	plane := &schema56PostgresControlPlane{
		sessions: [3]*schema56OwnedPostgresControlSession{
			{
				name:       postgresControlSessionPreflightControlA,
				identity:   controlA,
				connection: controlAConn,
			},
			{
				name:       postgresControlSessionPreflightControlB,
				identity:   controlB,
				connection: controlBConn,
			},
			{
				name:       postgresControlSessionClusterControl,
				identity:   clusterControl,
				connection: clusterControlConn,
			},
		},
		identities:            identitySet,
		target:                outer,
		controlDatabase:       "postgres",
		expectedMigrationRole: schema56PostgresExpectedMigrationRole,
	}
	dependencies, err := newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate(
		phaseCtx,
		plane,
		clusterReceipt,
	)
	if err != nil {
		t.Fatalf("construct production-source cluster backend drain candidate: %v", err)
	}
	probeArguments := schema56PostgresClusterBackendDrainArguments(dependencies.input)
	rawProbe, rawProbeErr := schema56PostgresClusterBackendDrainScanObservation(
		phaseCtx,
		migrationConn,
		schema56PostgresClusterBackendDrainObserveSQL,
		probeArguments...,
	)
	if rawProbeErr != nil {
		t.Fatalf("raw probe exact-six observation SQL: %v", rawProbeErr)
	}
	if factsErr := schema56PostgresClusterBackendDrainValidateObservationFacts(dependencies.input, rawProbe); factsErr != nil {
		t.Fatalf("raw probe exact-six observation facts: %v", factsErr)
	}
	probeObservation, probeErr := dependencies.executor.ObserveFreshClusterBackendDrainRound(
		phaseCtx,
		schema56PostgresClusterBackendDrainObserveSQL,
		probeArguments...,
	)
	if probeErr != nil {
		t.Fatalf("probe exact-six observation SQL: %v", probeErr)
	}
	if factsErr := schema56PostgresClusterBackendDrainValidateObservationFacts(dependencies.input, probeObservation); factsErr != nil {
		t.Fatalf(
			"probe exact-six observation facts: %v allowlisted=%d clients=%d candidates=%d safe=%v exact_six=%v",
			factsErr,
			len(probeObservation.AllowlistedSessions),
			probeObservation.ClientBackendCount,
			probeObservation.CandidateBackends,
			probeObservation.SafeToSignal,
			probeObservation.ActivityExactSix,
		)
	}
	receipt, err := schema56PostgresClusterBackendDrainApply(
		phaseCtx,
		dependencies.input,
		dependencies.executor,
	)
	if err != nil {
		t.Fatalf("cluster backend drain candidate: %v (observe_calls=%d signal_calls=%d)", err, observeCalls, signalCalls)
	}
	if err := schema56PostgresClusterBackendDrainValidateReceipt(receipt); err != nil {
		t.Fatalf("cluster backend drain receipt: %v", err)
	}
	if !injectedPostSignalError || signalCalls != len(extras) {
		t.Fatalf(
			"signal evidence injected=%v calls=%d, want true/%d",
			injectedPostSignalError,
			signalCalls,
			len(extras),
		)
	}
	if len(signalObservations) != len(extras) {
		t.Fatalf(
			"decoded signal observations = %d, want %d",
			len(signalObservations),
			len(extras),
		)
	}
	observedSignalPIDs := make(map[int32]struct{}, len(signalObservations))
	for _, signal := range signalObservations {
		if _, expected := extraPIDs[signal.Candidate.PID]; !expected ||
			signal.Matched != 1 || signal.TerminationAttempts != 1 ||
			signal.TerminationFailures != 0 || !signal.SafeToSignal {
			t.Fatal("signal evidence did not bind and terminate one exact extra client")
		}
		if _, duplicate := observedSignalPIDs[signal.Candidate.PID]; duplicate {
			t.Fatal("an extra client was represented by duplicate signal evidence")
		}
		observedSignalPIDs[signal.Candidate.PID] = struct{}{}
	}
	if observeCalls < 6 {
		t.Fatalf("fresh cluster observations = %d, want at least 6", observeCalls)
	}
	t.Log("SCHEMA56_CLUSTER_BACKEND_DRAIN_POSTGRES_ADAPTER_PG16_RACE_OK|1")

	finalMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlAConn)
	if err != nil {
		t.Fatal(err)
	}
	if finalMarker != baselineMarker {
		t.Fatalf("schema marker changed: before=%+v after=%+v", baselineMarker, finalMarker)
	}
	finalRoster, err := schema56PostgresClusterAdmissionFenceReadFixtureRoster(ctx, clusterControlConn)
	if err != nil {
		t.Fatal(err)
	}
	if len(finalRoster) != 4 {
		t.Fatalf("final database roster has %d rows, want 4", len(finalRoster))
	}
	for _, row := range finalRoster {
		if row.AllowConnections {
			t.Fatalf("database %q was re-admitted", row.DatabaseName)
		}
	}

	for _, connection := range extras {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		var one int
		probeErr := connection.QueryRowContext(probeCtx, `SELECT 1`).Scan(&one)
		probeCancel()
		if probeErr == nil {
			t.Fatal("a non-allowlisted pinned client survived the cluster drain")
		}
	}
	for _, connection := range []*sql.Conn{
		outerConn,
		migrationConn,
		controlAConn,
		controlBConn,
		clusterControlConn,
	} {
		var one int
		if err := connection.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
			t.Fatal("an exact allowlisted control session did not survive")
		}
	}

	for _, databaseName := range []string{targetName, "postgres", "template0", "template1"} {
		baseURL := controlURL
		if databaseName == targetName {
			baseURL = targetURL
		}
		probeURL, err := schema56PostgresClusterAdmissionFenceDatabaseURL(baseURL, databaseName)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := sql.Open("pgx", probeURL)
		if err != nil {
			t.Fatal(err)
		}
		probe.SetMaxOpenConns(1)
		probe.SetMaxIdleConns(0)
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		pingErr := probe.PingContext(probeCtx)
		probeCancel()
		closeErr := probe.Close()
		if closeErr != nil {
			t.Errorf("close refused connection probe: %v", closeErr)
		}
		if pingErr == nil {
			t.Fatalf("new connection to %q succeeded after cluster drain", databaseName)
		}
	}

	// The test deliberately never executes ALLOW_CONNECTIONS true after either
	// fence. The disposable fixture is now single-use and must be destroyed.
}

type schema56PostgresClusterBackendDrainPGExecutor struct {
	migrationConnection        *sql.Conn
	connections                map[postgresControlSessionName]*sql.Conn
	injectFirstPostSignalError bool
	injectedPostSignalError    bool
	observeCalls               int
	signalCalls                int
	signalObservations         []schema56PostgresClusterBackendDrainSignalObservation
	lastObserveError           string
	lastSignalError            string
}

func (executor *schema56PostgresClusterBackendDrainPGExecutor) ReadFreshAllowlistedSessions(
	ctx context.Context,
) ([]schema56PostgresClusterBackendDrainLiveSession, error) {
	names := []postgresControlSessionName{
		postgresControlSessionClusterControl,
		postgresControlSessionMigrationDriver,
		postgresControlSessionOuterOperationLock,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
	}
	live := make([]schema56PostgresClusterBackendDrainLiveSession, 0, len(names))
	for _, name := range names {
		connection := executor.connections[name]
		if connection == nil {
			return nil, errors.New("missing pinned cluster-drain test connection")
		}
		observation, err := schema56PostgresClusterBackendDrainReadLiveSession(
			ctx,
			connection,
			name,
		)
		if err != nil {
			return nil, err
		}
		live = append(live, observation)
	}
	return live, nil
}

func (executor *schema56PostgresClusterBackendDrainPGExecutor) ObserveFreshClusterBackendDrainRound(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainObservation, error) {
	if query != schema56PostgresClusterBackendDrainObserveSQL || len(arguments) != 59 {
		return schema56PostgresClusterBackendDrainObservation{},
			errors.New("unexpected cluster-drain observe plan")
	}
	executor.observeCalls++
	observation, err := schema56PostgresClusterBackendDrainScanObservation(
		ctx,
		executor.migrationConnection,
		query,
		arguments...,
	)
	if err != nil {
		executor.lastObserveError = err.Error()
	}
	return observation, err
}

func (executor *schema56PostgresClusterBackendDrainPGExecutor) SignalExactClusterBackendCandidate(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainSignalObservation, error) {
	if query != schema56PostgresClusterBackendDrainSignalSQL || len(arguments) != 66 {
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errors.New("unexpected cluster-drain signal plan")
	}
	executor.signalCalls++
	observation, err := schema56PostgresClusterBackendDrainScanSignal(
		ctx,
		executor.migrationConnection,
		query,
		arguments...,
	)
	if err != nil {
		executor.lastSignalError = err.Error()
		return schema56PostgresClusterBackendDrainSignalObservation{}, err
	}
	executor.signalObservations = append(executor.signalObservations, observation)
	if executor.injectFirstPostSignalError && !executor.injectedPostSignalError {
		executor.injectedPostSignalError = true
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errors.New("simulated signal response loss secret=must-not-leak")
	}
	return observation, nil
}

func (executor *schema56PostgresClusterBackendDrainPGExecutor) WaitForNextClusterBackendDrainRound(
	ctx context.Context,
	delay time.Duration,
) error {
	if delay != schema56PostgresClusterBackendDrainPollInterval {
		return errors.New("unexpected cluster-drain poll interval")
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

const schema56PostgresClusterBackendDrainLiveSQL = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
)
SELECT a.pid::bigint,a.backend_start,a.application_name::text,
	session_user::text,current_user::text,a.datid::bigint,a.datname::text,
	control.system_identifier,
	pg_catalog.current_setting('server_version_num')::integer,
	pg_catalog.pg_is_in_recovery(),
	pg_catalog.current_setting('transaction_isolation')::text,
	(pg_catalog.current_setting('transaction_read_only')='on'),
	pg_catalog.current_setting('synchronous_commit')::text,
	pg_catalog.clock_timestamp(),
	pg_catalog.current_setting('max_parallel_workers_per_gather')::integer
FROM pg_catalog.pg_stat_activity AS a
CROSS JOIN snapshot
CROSS JOIN control
WHERE a.pid=pg_catalog.pg_backend_pid()
  AND a.backend_type='client backend'`

func schema56PostgresClusterBackendDrainReadLiveSession(
	ctx context.Context,
	connection *sql.Conn,
	name postgresControlSessionName,
) (schema56PostgresClusterBackendDrainLiveSession, error) {
	var (
		pidRaw          int64
		backendStart    time.Time
		applicationName string
		sessionUser     string
		currentUser     string
		databaseOIDRaw  int64
		databaseName    string
		systemID        string
		serverRaw       int64
		inRecovery      bool
		isolation       string
		readOnly        bool
		synchronous     string
		observedAt      time.Time
		maxParallelRaw  int64
	)
	if err := connection.QueryRowContext(ctx, schema56PostgresClusterBackendDrainLiveSQL).Scan(
		&pidRaw,
		&backendStart,
		&applicationName,
		&sessionUser,
		&currentUser,
		&databaseOIDRaw,
		&databaseName,
		&systemID,
		&serverRaw,
		&inRecovery,
		&isolation,
		&readOnly,
		&synchronous,
		&observedAt,
		&maxParallelRaw,
	); err != nil {
		return schema56PostgresClusterBackendDrainLiveSession{}, err
	}
	if pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 ||
		serverRaw <= 0 || serverRaw > 1<<32-1 || maxParallelRaw < 0 || maxParallelRaw > 1<<31-1 {
		return schema56PostgresClusterBackendDrainLiveSession{},
			errors.New("invalid live cluster-drain identity")
	}
	return schema56PostgresClusterBackendDrainLiveSession{
		Identity: postgresControlSessionIdentity{
			Name:                    name,
			PID:                     int32(pidRaw),
			BackendStart:            backendStart,
			ApplicationName:         applicationName,
			SessionUser:             sessionUser,
			CurrentUser:             currentUser,
			DatabaseOID:             uint32(databaseOIDRaw),
			DatabaseName:            databaseName,
			ClusterSystemIdentifier: systemID,
		},
		Readiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber:  uint32(serverRaw),
			InRecovery:           inRecovery,
			TransactionIsolation: isolation,
			TransactionReadOnly:  readOnly,
			SynchronousCommit:    synchronous,
		},
		ObservedAt:                  observedAt,
		MaxParallelWorkersPerGather: int32(maxParallelRaw),
	}, nil
}

func schema56PostgresClusterBackendDrainScanObservation(
	ctx context.Context,
	connection *sql.Conn,
	query string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainObservation, error) {
	var (
		databaseRosterJSON []byte
		allowlistJSON      []byte
		candidateJSON      []byte
		pidRaw             int64
		backendStart       time.Time
		applicationName    string
		sessionUser        string
		currentUser        string
		databaseOIDRaw     int64
		databaseName       string
		systemID           string
		serverRaw          int64
		inRecovery         bool
		isolation          string
		readOnly           bool
		synchronous        string
		observedAt         time.Time
		maxPrepared        int64
		maxWorkers         int64
		maxParallel        int64
		maxParallelMaint   int64
		maxParallelGather  int64
		maxWALSenders      int64
		maxSlots           int64
		autovacuum         bool
		autovacuumWorkers  int64
		sharedPreload      string
		sessionPreload     string
		localPreload       string
		archiveMode        string
		trackActivities    bool
		markerRows         int64
		markerVersion      int64
		markerDirty        bool
		prepared           int64
		slots              int64
		subscriptions      int64
		nonClientHazards   int64
		clientBackends     int64
		candidateBackends  int64
		safeToSignal       bool
		activityExactSix   bool
	)
	if err := connection.QueryRowContext(ctx, query, arguments...).Scan(
		&databaseRosterJSON,
		&allowlistJSON,
		&pidRaw,
		&backendStart,
		&applicationName,
		&sessionUser,
		&currentUser,
		&databaseOIDRaw,
		&databaseName,
		&systemID,
		&serverRaw,
		&inRecovery,
		&isolation,
		&readOnly,
		&synchronous,
		&observedAt,
		&maxPrepared,
		&maxWorkers,
		&maxParallel,
		&maxParallelMaint,
		&maxParallelGather,
		&maxWALSenders,
		&maxSlots,
		&autovacuum,
		&autovacuumWorkers,
		&sharedPreload,
		&sessionPreload,
		&localPreload,
		&archiveMode,
		&trackActivities,
		&markerRows,
		&markerVersion,
		&markerDirty,
		&prepared,
		&slots,
		&subscriptions,
		&nonClientHazards,
		&clientBackends,
		&candidateBackends,
		&candidateJSON,
		&safeToSignal,
		&activityExactSix,
	); err != nil {
		return schema56PostgresClusterBackendDrainObservation{}, err
	}
	if pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 ||
		serverRaw <= 0 || serverRaw > 1<<32-1 ||
		!schema56PostgresClusterBackendDrainInt32sFit(
			maxPrepared,
			maxWorkers,
			maxParallel,
			maxParallelMaint,
			maxParallelGather,
			maxWALSenders,
			maxSlots,
			autovacuumWorkers,
		) {
		return schema56PostgresClusterBackendDrainObservation{},
			errors.New("invalid cluster-drain observation")
	}
	roster, err := schema56PostgresClusterBackendDrainDecodeRoster(databaseRosterJSON)
	if err != nil {
		return schema56PostgresClusterBackendDrainObservation{}, err
	}
	allowlist, err := schema56PostgresClusterBackendDrainDecodeAllowlist(allowlistJSON)
	if err != nil {
		return schema56PostgresClusterBackendDrainObservation{}, err
	}
	candidates, err := schema56PostgresClusterBackendDrainDecodeCandidates(candidateJSON)
	if err != nil {
		return schema56PostgresClusterBackendDrainObservation{}, err
	}
	return schema56PostgresClusterBackendDrainObservation{
		DatabaseRoster:      roster,
		AllowlistedSessions: allowlist,
		SignalIdentity: postgresControlSessionIdentity{
			Name:                    postgresControlSessionMigrationDriver,
			PID:                     int32(pidRaw),
			BackendStart:            backendStart,
			ApplicationName:         applicationName,
			SessionUser:             sessionUser,
			CurrentUser:             currentUser,
			DatabaseOID:             uint32(databaseOIDRaw),
			DatabaseName:            databaseName,
			ClusterSystemIdentifier: systemID,
		},
		SignalReadiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber:  uint32(serverRaw),
			InRecovery:           inRecovery,
			TransactionIsolation: isolation,
			TransactionReadOnly:  readOnly,
			SynchronousCommit:    synchronous,
		},
		SignalObservedAt:        observedAt,
		ClusterSystemIdentifier: systemID,
		Profile: schema56PostgresClusterBackendDrainServerProfile{
			MaxPreparedTransactions:       int32(maxPrepared),
			MaxWorkerProcesses:            int32(maxWorkers),
			MaxParallelWorkers:            int32(maxParallel),
			MaxParallelMaintenanceWorkers: int32(maxParallelMaint),
			MaxParallelWorkersPerGather:   int32(maxParallelGather),
			MaxWALSenders:                 int32(maxWALSenders),
			MaxReplicationSlots:           int32(maxSlots),
			Autovacuum:                    autovacuum,
			AutovacuumMaxWorkers:          int32(autovacuumWorkers),
			SharedPreloadLibraries:        sharedPreload,
			SessionPreloadLibraries:       sessionPreload,
			LocalPreloadLibraries:         localPreload,
			ArchiveMode:                   archiveMode,
			TrackActivities:               trackActivities,
		},
		MarkerRowCount:       markerRows,
		MarkerVersion:        markerVersion,
		MarkerDirty:          markerDirty,
		PreparedTransactions: prepared,
		ReplicationSlots:     slots,
		Subscriptions:        subscriptions,
		NonClientHazards:     nonClientHazards,
		ClientBackendCount:   clientBackends,
		CandidateBackends:    candidateBackends,
		Candidates:           candidates,
		SafeToSignal:         safeToSignal,
		ActivityExactSix:     activityExactSix,
	}, nil
}

func schema56PostgresClusterBackendDrainScanSignal(
	ctx context.Context,
	connection *sql.Conn,
	query string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainSignalObservation, error) {
	var (
		candidatePIDRaw       int64
		candidateBackendStart time.Time
		candidateApplication  string
		candidateRoleOIDRaw   int64
		candidateRoleName     string
		candidateDatabaseOID  int64
		candidateDatabaseName string
		pidRaw                int64
		backendStart          time.Time
		applicationName       string
		sessionUser           string
		currentUser           string
		databaseOIDRaw        int64
		databaseName          string
		systemID              string
		serverRaw             int64
		inRecovery            bool
		isolation             string
		readOnly              bool
		synchronous           string
		observedAt            time.Time
		matched               int64
		terminationAttempts   int64
		terminationFailures   int64
		safeToSignal          bool
	)
	if err := connection.QueryRowContext(ctx, query, arguments...).Scan(
		&candidatePIDRaw,
		&candidateBackendStart,
		&candidateApplication,
		&candidateRoleOIDRaw,
		&candidateRoleName,
		&candidateDatabaseOID,
		&candidateDatabaseName,
		&pidRaw,
		&backendStart,
		&applicationName,
		&sessionUser,
		&currentUser,
		&databaseOIDRaw,
		&databaseName,
		&systemID,
		&serverRaw,
		&inRecovery,
		&isolation,
		&readOnly,
		&synchronous,
		&observedAt,
		&matched,
		&terminationAttempts,
		&terminationFailures,
		&safeToSignal,
	); err != nil {
		return schema56PostgresClusterBackendDrainSignalObservation{}, err
	}
	if candidatePIDRaw <= 0 || candidatePIDRaw > 1<<31-1 || candidateRoleOIDRaw <= 0 || candidateRoleOIDRaw > 1<<32-1 ||
		candidateDatabaseOID <= 0 || candidateDatabaseOID > 1<<32-1 || pidRaw <= 0 || pidRaw > 1<<31-1 ||
		databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 || serverRaw <= 0 || serverRaw > 1<<32-1 {
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errors.New("invalid cluster-drain signal observation")
	}
	return schema56PostgresClusterBackendDrainSignalObservation{
		Candidate: schema56PostgresClusterBackendDrainCandidate{
			PID:             int32(candidatePIDRaw),
			BackendStart:    candidateBackendStart,
			ApplicationName: candidateApplication,
			RoleOID:         uint32(candidateRoleOIDRaw),
			RoleName:        candidateRoleName,
			DatabaseOID:     uint32(candidateDatabaseOID),
			DatabaseName:    candidateDatabaseName,
		},
		SignalIdentity: postgresControlSessionIdentity{
			Name:                    postgresControlSessionMigrationDriver,
			PID:                     int32(pidRaw),
			BackendStart:            backendStart,
			ApplicationName:         applicationName,
			SessionUser:             sessionUser,
			CurrentUser:             currentUser,
			DatabaseOID:             uint32(databaseOIDRaw),
			DatabaseName:            databaseName,
			ClusterSystemIdentifier: systemID,
		},
		SignalReadiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber:  uint32(serverRaw),
			InRecovery:           inRecovery,
			TransactionIsolation: isolation,
			TransactionReadOnly:  readOnly,
			SynchronousCommit:    synchronous,
		},
		SignalObservedAt:        observedAt,
		ClusterSystemIdentifier: systemID,
		Matched:                 matched,
		TerminationAttempts:     terminationAttempts,
		TerminationFailures:     terminationFailures,
		SafeToSignal:            safeToSignal,
	}, nil
}

func schema56PostgresClusterBackendDrainDecodeRoster(
	encoded []byte,
) ([]schema56PostgresClusterAdmissionFenceDatabaseRow, error) {
	var rows []struct {
		DatabaseOID      *uint32 `json:"database_oid"`
		DatabaseName     *string `json:"database_name"`
		DatabaseOwner    *string `json:"database_owner"`
		AllowConnections *bool   `json:"allow_connections"`
		IsTemplate       *bool   `json:"is_template"`
	}
	if len(encoded) == 0 {
		return nil, errors.New("empty cluster-drain database roster JSON")
	}
	if err := json.Unmarshal(encoded, &rows); err != nil {
		return nil, fmt.Errorf("decode cluster-drain database roster JSON: %w", err)
	}
	if len(rows) > 4 {
		return nil, fmt.Errorf("cluster-drain database roster has %d rows", len(rows))
	}
	decoded := make([]schema56PostgresClusterAdmissionFenceDatabaseRow, 0, len(rows))
	for _, row := range rows {
		if row.DatabaseOID == nil || row.DatabaseName == nil || row.DatabaseOwner == nil ||
			row.AllowConnections == nil || row.IsTemplate == nil {
			return nil, errors.New("null cluster-drain database roster field")
		}
		decoded = append(decoded, schema56PostgresClusterAdmissionFenceDatabaseRow{
			DatabaseOID:      *row.DatabaseOID,
			DatabaseName:     *row.DatabaseName,
			DatabaseOwner:    *row.DatabaseOwner,
			AllowConnections: *row.AllowConnections,
			IsTemplate:       *row.IsTemplate,
		})
	}
	return decoded, nil
}

func schema56PostgresClusterBackendDrainDecodeAllowlist(
	encoded []byte,
) ([]schema56PostgresClusterBackendDrainSessionObservation, error) {
	var rows []struct {
		Name            *string    `json:"name"`
		PID             *int32     `json:"pid"`
		BackendStart    *time.Time `json:"backend_start"`
		ApplicationName *string    `json:"application_name"`
		RoleName        *string    `json:"role_name"`
		DatabaseOID     *uint32    `json:"database_oid"`
		DatabaseName    *string    `json:"database_name"`
	}
	if len(encoded) == 0 || json.Unmarshal(encoded, &rows) != nil || len(rows) != 6 {
		return nil, errors.New("invalid cluster-drain allowlist JSON")
	}
	decoded := make([]schema56PostgresClusterBackendDrainSessionObservation, 0, len(rows))
	for _, row := range rows {
		if row.Name == nil || row.PID == nil || row.BackendStart == nil || row.ApplicationName == nil ||
			row.RoleName == nil || row.DatabaseOID == nil || row.DatabaseName == nil {
			return nil, errors.New("null cluster-drain allowlist field")
		}
		decoded = append(decoded, schema56PostgresClusterBackendDrainSessionObservation{
			Name:            postgresControlSessionName(*row.Name),
			PID:             *row.PID,
			BackendStart:    *row.BackendStart,
			ApplicationName: *row.ApplicationName,
			RoleName:        *row.RoleName,
			DatabaseOID:     *row.DatabaseOID,
			DatabaseName:    *row.DatabaseName,
		})
	}
	return decoded, nil
}

func schema56PostgresClusterBackendDrainDecodeCandidates(
	encoded []byte,
) ([]schema56PostgresClusterBackendDrainCandidate, error) {
	if len(encoded) == 0 || string(encoded) == "null" {
		return nil, nil
	}
	var rows []struct {
		PID             *int32     `json:"pid"`
		BackendStart    *time.Time `json:"backend_start"`
		ApplicationName *string    `json:"application_name"`
		RoleOID         *uint32    `json:"role_oid"`
		RoleName        *string    `json:"role_name"`
		DatabaseOID     *uint32    `json:"database_oid"`
		DatabaseName    *string    `json:"database_name"`
	}
	if json.Unmarshal(encoded, &rows) != nil {
		return nil, errors.New("invalid cluster-drain candidate JSON")
	}
	decoded := make([]schema56PostgresClusterBackendDrainCandidate, 0, len(rows))
	for _, row := range rows {
		if row.PID == nil || row.BackendStart == nil || row.ApplicationName == nil || row.RoleOID == nil ||
			row.RoleName == nil || row.DatabaseOID == nil || row.DatabaseName == nil {
			return nil, errors.New("null cluster-drain candidate field")
		}
		decoded = append(decoded, schema56PostgresClusterBackendDrainCandidate{
			PID:             *row.PID,
			BackendStart:    *row.BackendStart,
			ApplicationName: *row.ApplicationName,
			RoleOID:         *row.RoleOID,
			RoleName:        *row.RoleName,
			DatabaseOID:     *row.DatabaseOID,
			DatabaseName:    *row.DatabaseName,
		})
	}
	return decoded, nil
}

func schema56PostgresClusterBackendDrainInt32sFit(values ...int64) bool {
	for _, value := range values {
		if value < 0 || value > 1<<31-1 {
			return false
		}
	}
	return true
}

func schema56PostgresClusterBackendDrainSetExtraApplication(
	t *testing.T,
	ctx context.Context,
	connection *sql.Conn,
	applicationName string,
) {
	t.Helper()
	var configured string
	if err := connection.QueryRowContext(
		ctx,
		`SELECT pg_catalog.set_config('application_name',$1,false)::text`,
		applicationName,
	).Scan(&configured); err != nil {
		t.Fatal(err)
	}
	if configured != applicationName {
		t.Fatal("extra-client application_name did not persist")
	}
}

func schema56PostgresClusterBackendDrainConfigureStrictSession(
	t *testing.T,
	ctx context.Context,
	connection *sql.Conn,
) {
	t.Helper()
	var configured string
	if err := connection.QueryRowContext(
		ctx,
		`SELECT pg_catalog.set_config('max_parallel_workers_per_gather','0',false)::text`,
	).Scan(&configured); err != nil {
		t.Fatal(err)
	}
	if configured != "0" {
		t.Fatal("control-session parallelism was not disabled")
	}
}

func schema56PostgresClusterBackendDrainReadHostAdminIdentity(
	t *testing.T,
	ctx context.Context,
	connection *sql.Conn,
) postgresControlSessionIdentity {
	t.Helper()
	var (
		pidRaw, databaseOIDRaw                    int64
		backendStart                              time.Time
		applicationName, sessionUser, currentUser string
		databaseName, clusterSystemIdentifier     string
	)
	if err := connection.QueryRowContext(ctx, postgresControlSessionIdentitySQL).Scan(
		&pidRaw,
		&backendStart,
		&applicationName,
		&sessionUser,
		&currentUser,
		&databaseOIDRaw,
		&databaseName,
		&clusterSystemIdentifier,
	); err != nil || pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 {
		t.Fatalf("read host-admin identity: %v", err)
	}
	identity := postgresControlSessionIdentity{
		Name:                    schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
		PID:                     int32(pidRaw),
		BackendStart:            backendStart,
		ApplicationName:         applicationName,
		SessionUser:             sessionUser,
		CurrentUser:             currentUser,
		DatabaseOID:             uint32(databaseOIDRaw),
		DatabaseName:            databaseName,
		ClusterSystemIdentifier: clusterSystemIdentifier,
	}
	digest := schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity)
	if schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
		identity,
		digest,
		clusterSystemIdentifier,
		uint32(databaseOIDRaw),
		databaseName,
	) != nil {
		t.Fatal("host-admin identity did not satisfy the exact retained-session contract")
	}
	return identity
}

func schema56PostgresClusterBackendDrainReadPID(
	t *testing.T,
	ctx context.Context,
	connection *sql.Conn,
) int32 {
	t.Helper()
	var pidRaw int64
	if err := connection.QueryRowContext(
		ctx,
		`SELECT pg_catalog.pg_backend_pid()::bigint`,
	).Scan(&pidRaw); err != nil {
		t.Fatal(err)
	}
	if pidRaw <= 0 || pidRaw > 1<<31-1 {
		t.Fatal(fmt.Errorf("invalid fixture backend PID"))
	}
	return int32(pidRaw)
}
