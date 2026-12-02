package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const schema56RoleACLPG16UnsafePassword = "schema56-integration-fixture-only"

// TestSchema56PostgresRoleACLFencePG16Integration is destructive and opt-in.
// It is only for a dedicated disposable clean-v55 PostgreSQL 16 clone. The
// test deliberately leaves datallowconn=false, every classified role NOLOGIN,
// and credentials/settings erased. It never creates Schema56 or re-admits the
// database.
//
// The expected authorization digest below is produced by executing the frozen
// mutation inside C1 and rolling that transaction back. That is a mechanics
// oracle for this isolated adapter test, not a production authorization
// classifier and not evidence that the resulting graph is safe for Schema56.
func TestSchema56PostgresRoleACLFencePG16Integration(t *testing.T) {
	targetURL := os.Getenv("W2CPAY_SCHEMA56_ROLE_ACL_TARGET_DATABASE_URL")
	controlURL := os.Getenv("W2CPAY_SCHEMA56_ROLE_ACL_CONTROL_DATABASE_URL")
	if targetURL == "" || controlURL == "" {
		t.Skip("Schema56 role/ACL target/control PostgreSQL URLs are not configured")
	}
	expectedDatabaseName := os.Getenv(
		"W2CPAY_SCHEMA56_ROLE_ACL_EXPECTED_DATABASE_NAME",
	)
	expectedDatabaseOIDRaw := os.Getenv(
		"W2CPAY_SCHEMA56_ROLE_ACL_EXPECTED_DATABASE_OID",
	)
	if expectedDatabaseName == "" || expectedDatabaseOIDRaw == "" {
		t.Skip("Schema56 role/ACL expected disposable database name/OID are not configured")
	}
	expectedDatabaseOID64, err := strconv.ParseUint(expectedDatabaseOIDRaw, 10, 32)
	if err != nil || expectedDatabaseOID64 == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(expectedDatabaseName) ||
		!strings.HasPrefix(expectedDatabaseName, "w2cpay_m56_roleacl_") {
		t.Fatal("invalid expected dedicated Schema56 role/ACL database identity")
	}
	expectedDatabaseOID := uint32(expectedDatabaseOID64)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Fixture mutation uses one temporary administrator connection before any
	// protected session is pinned. It is closed completely so the later
	// authority scans can prove that exactly outer/driver/C1/C2/K survive.
	fixture := schema56RoleACLPG16PrepareFixture(
		t,
		ctx,
		targetURL,
		expectedDatabaseName,
		expectedDatabaseOID,
		true,
	)
	unsafeTargetURL := schema56RoleACLPG16URLWithPassword(
		t,
		targetURL,
		schema56RoleACLPG16UnsafePassword,
	)
	unsafeControlURL := schema56RoleACLPG16URLWithPassword(
		t,
		controlURL,
		schema56RoleACLPG16UnsafePassword,
	)

	targetPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, unsafeTargetURL, 4)
	defer targetPool.Close()
	controlPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, unsafeControlURL, 1)
	defer controlPool.Close()

	outerConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer outerConn.Close()
	driverConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer driverConn.Close()
	controlAConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer controlAConn.Close()
	controlBConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, targetPool)
	defer controlBConn.Close()
	clusterControlConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, controlPool)
	defer clusterControlConn.Close()

	outer := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, outerConn, postgresControlSessionOuterOperationLock,
	)
	driver := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t, ctx, driverConn, postgresControlSessionMigrationDriver,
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
	for _, connection := range []*sql.Conn{
		outerConn,
		driverConn,
		controlAConn,
		controlBConn,
		clusterControlConn,
	} {
		schema56PostgresClusterBackendDrainConfigureStrictSession(t, ctx, connection)
	}

	for label, identity := range map[string]postgresControlSessionIdentity{
		"outer": outer, "driver": driver, "C1": controlA, "C2": controlB,
	} {
		if identity.DatabaseName != expectedDatabaseName ||
			identity.DatabaseOID != expectedDatabaseOID ||
			identity.SessionUser != schema56PostgresExpectedMigrationRole ||
			identity.CurrentUser != schema56PostgresExpectedMigrationRole ||
			identity.ClusterSystemIdentifier != fixture.clusterSystemIdentifier {
			t.Fatalf("%s target control identity is not the dedicated fixture", label)
		}
	}
	if clusterControl.DatabaseName == expectedDatabaseName ||
		clusterControl.DatabaseOID == expectedDatabaseOID ||
		clusterControl.SessionUser != schema56PostgresExpectedMigrationRole ||
		clusterControl.CurrentUser != schema56PostgresExpectedMigrationRole ||
		clusterControl.ClusterSystemIdentifier != fixture.clusterSystemIdentifier {
		t.Fatal("K is not an exact cross-database control session on the fixture cluster")
	}

	baselineMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlAConn)
	if err != nil {
		t.Fatal(err)
	}
	if baselineMarker.Version != 55 || baselineMarker.Dirty || baselineMarker != fixture.marker {
		t.Fatalf("fixture marker = %+v, want clean v55", baselineMarker)
	}

	connectionInput := schema56DatabaseConnectionFenceInput{
		TargetDatabaseName:      expectedDatabaseName,
		TargetDatabaseOID:       expectedDatabaseOID,
		TargetDatabaseOwner:     schema56PostgresExpectedMigrationRole,
		ClusterSystemIdentifier: fixture.clusterSystemIdentifier,
		PreflightControlA:       controlA,
		PreflightControlB:       controlB,
		ClusterControlIdentity:  clusterControl,
	}
	connectionReceipt, err := schema56DatabaseConnectionFenceApply(
		ctx,
		connectionInput,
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
		t.Fatalf("apply durable connection fence: %v", err)
	}
	if err := schema56DatabaseConnectionFenceValidateReceipt(connectionReceipt); err != nil {
		t.Fatalf("connection-fence receipt: %v", err)
	}

	input := schema56PostgresRoleACLFenceInput{
		ConnectionFenceReceipt:    connectionReceipt,
		ClusterBackendDrainSHA256: sha256.Sum256([]byte("integration-cluster-backend-drain-comparator")),
		TargetDatabaseOID:         expectedDatabaseOID,
		TargetDatabaseName:        expectedDatabaseName,
		TargetDatabaseOwner:       schema56PostgresExpectedMigrationRole,
		ClusterSystemIdentifier:   fixture.clusterSystemIdentifier,
		PreflightControlA:         controlA,
		PreflightControlB:         controlB,
		OuterOperationLock:        outer,
		MigrationDriver:           driver,
		ClusterControl:            clusterControl,
		MigrationOwner: schema56PostgresRoleACLFenceRoleBinding{
			Name: schema56PostgresExpectedMigrationRole,
			OID:  fixture.roleOIDs[schema56PostgresExpectedMigrationRole],
		},
		IsolatedObjectOwners: schema56RoleACLPG16Bindings(
			fixture.roleOIDs,
			[]string{"w2cpay_state_owner", "w2cpay_table_owner"},
		),
		WriterCapabilities: schema56RoleACLPG16Bindings(
			fixture.roleOIDs,
			schema56RoleACLPG16CapabilityNames(),
		),
		WriterLogins: schema56RoleACLPG16Bindings(
			fixture.roleOIDs,
			schema56FixedWriterLoginInventory(),
		),
		// This test has no caller-asserted extra ACL grantee. The frozen minimum
		// revoke set still covers PUBLIC, every capability, and every fixed LOGIN.
		DirectACLGrantees:        nil,
		ClassifierManifestSHA256: sha256.Sum256([]byte("test-only-mechanics-oracle-not-a-production-classifier-v1")),
		ClassifierReceiptSHA256:  sha256.Sum256([]byte("test-only-classifier-receipt-not-production-authority-v1")),
		// Non-zero placeholders permit construction of the frozen statements.
		// They are replaced with the rolled-back C1 post-state observation below.
		ExpectedStoppedAuthorizationGraphRows:   1,
		ExpectedStoppedAuthorizationGraphSHA256: sha256.Sum256([]byte("test-only-placeholder")),
	}
	oracleInput, err := schema56PostgresRoleACLFenceCanonicalizeInput(input)
	if err != nil {
		t.Fatalf("canonicalize mechanics oracle input: %v", err)
	}
	oracleMutation, err := schema56PostgresRoleACLFenceBuildMutation(oracleInput)
	if err != nil {
		t.Fatalf("build mechanics oracle mutation: %v", err)
	}
	oraclePlan, err := schema56PostgresRoleACLFenceBuildTruthPlan(oracleInput)
	if err != nil {
		t.Fatalf("build mechanics oracle truth plan: %v", err)
	}
	graphRows, graphSHA256 := schema56RoleACLPG16RolledBackPostGraph(
		t,
		ctx,
		controlAConn,
		oracleMutation,
		oraclePlan.authorizationSQL,
	)
	if graphRows == 0 || graphSHA256 == ([sha256.Size]byte{}) {
		t.Fatal("mechanics oracle returned an empty authorization graph")
	}
	input.ExpectedStoppedAuthorizationGraphRows = graphRows
	input.ExpectedStoppedAuthorizationGraphSHA256 = graphSHA256
	input, err = schema56PostgresRoleACLFenceCanonicalizeInput(input)
	if err != nil {
		t.Fatalf("canonicalize final role/ACL input: %v", err)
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
		driver,
		migrationOperationLockKey,
		true,
		func(context.Context) (schema56ProtectedPostgresControlSessionAttestation, error) {
			return schema56ProtectedTestAttestation(driver), nil
		},
		func(context.Context, []any) (schema56PostgresTargetBackendDrainObservation, error) {
			return schema56PostgresTargetBackendDrainObservation{}, nil
		},
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	migrationCapability.clusterBackendDrainLiveFn = func(
		liveCtx context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error) {
		return executeSchema56PostgresClusterBackendDrainLiveCandidate(
			liveCtx,
			postgresControlSessionMigrationDriver,
			func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
				return driverConn.QueryRowContext(queryCtx, statement, arguments...)
			},
		)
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
	phaseCapabilities, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(phaseCtx)
	if err != nil {
		t.Fatal(err)
	}
	guard := &schema56PostgresRoleACLFencePostgresAuthorityGuardCandidate{
		capabilities: phaseCapabilities,
		cluster: &schema56OwnedPostgresControlSession{
			name:       postgresControlSessionClusterControl,
			identity:   clusterControl,
			connection: clusterControlConn,
		},
		expected: [3]postgresControlSessionIdentity{outer, driver, clusterControl},
	}
	productionExecutor := &schema56PostgresRoleACLFencePostgresExecutorCandidate{
		session: &schema56OwnedPostgresControlSession{
			name:       postgresControlSessionPreflightControlB,
			identity:   controlB,
			connection: controlBConn,
		},
		input: input,
		guard: guard,
	}
	executor := &schema56RoleACLPG16UnknownCommitCandidateExecutor{
		delegate: productionExecutor,
	}
	resolverA := &schema56PostgresRoleACLFencePostgresResolverCandidate{
		session: &schema56OwnedPostgresControlSession{
			name:       postgresControlSessionPreflightControlA,
			identity:   controlA,
			connection: controlAConn,
		},
		input: input,
		guard: guard,
	}
	resolverB := &schema56PostgresRoleACLFencePostgresResolverCandidate{
		session: &schema56OwnedPostgresControlSession{
			name:       postgresControlSessionPreflightControlB,
			identity:   controlB,
			connection: controlBConn,
		},
		input: input,
		guard: guard,
	}
	receipt, err := schema56PostgresRoleACLFenceApply(
		phaseCtx,
		input,
		executor,
		resolverA,
		resolverB,
	)
	if err != nil {
		t.Fatalf("resolve role/ACL unknown commit: %v", err)
	}
	if receipt.executionReport != schema56PostgresRoleACLFenceExecutionReportedError {
		t.Fatalf("execution report = %d, want reported error", receipt.executionReport)
	}
	if outcome, outcomeErr := receipt.outcome(); outcomeErr != nil ||
		outcome != schema56PostgresRoleACLFenceKnownCommitted {
		t.Fatalf("role/ACL receipt outcome=%d error=%v", outcome, outcomeErr)
	}
	if err := schema56PostgresRoleACLFenceValidateReceipt(receipt); err != nil {
		t.Fatalf("role/ACL receipt: %v", err)
	}

	finalMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlAConn)
	if err != nil {
		t.Fatal(err)
	}
	if finalMarker != baselineMarker || finalMarker.Version != 55 || finalMarker.Dirty {
		t.Fatalf("schema marker changed: before=%+v after=%+v", baselineMarker, finalMarker)
	}
	schema56RoleACLPG16AssertDurableFence(
		t,
		ctx,
		clusterControlConn,
		input,
	)

	newTargetPool, err := sql.Open("pgx", targetURL)
	if err != nil {
		t.Fatal(err)
	}
	newTargetPool.SetMaxIdleConns(0)
	defer newTargetPool.Close()
	newConnectionCtx, cancelNewConnection := context.WithTimeout(
		context.Background(),
		2*time.Second,
	)
	defer cancelNewConnection()
	if err := newTargetPool.PingContext(newConnectionCtx); err == nil {
		t.Fatal("new target connection succeeded after durable role/ACL fence")
	}
	t.Log("SCHEMA56_ROLE_ACL_FENCE_POSTGRES_ADAPTER_PG16_RACE_OK|1")
}

func schema56RoleACLPG16URLWithPassword(
	t *testing.T,
	rawURL string,
	password string,
) string {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "postgres" || parsed.User == nil ||
		parsed.User.Username() != schema56PostgresExpectedMigrationRole || password == "" {
		t.Fatal("invalid dedicated Schema56 role/ACL PostgreSQL URL")
	}
	parsed.User = url.UserPassword(parsed.User.Username(), password)
	return parsed.String()
}

type schema56RoleACLPG16UnknownCommitCandidateExecutor struct {
	delegate *schema56PostgresRoleACLFencePostgresExecutorCandidate
}

func (executor *schema56RoleACLPG16UnknownCommitCandidateExecutor) ObserveRoleACLControlReadiness(
	ctx context.Context,
	query string,
) (schema56PostgresRoleACLFenceControlObservation, error) {
	return executor.delegate.ObserveRoleACLControlReadiness(ctx, query)
}

func (executor *schema56RoleACLPG16UnknownCommitCandidateExecutor) ExecuteAtomicRoleACLFence(
	ctx context.Context,
	mutation schema56PostgresRoleACLFenceAtomicMutation,
) error {
	if err := executor.delegate.ExecuteAtomicRoleACLFence(ctx, mutation); err != nil {
		return err
	}
	return errors.New("simulated production-candidate response loss secret=must-not-leak")
}

type schema56RoleACLPG16Fixture struct {
	clusterSystemIdentifier string
	marker                  schemaMigrationMarker
	roleOIDs                map[string]uint32
}

func schema56RoleACLPG16PrepareFixture(
	t *testing.T,
	ctx context.Context,
	targetURL string,
	expectedDatabaseName string,
	expectedDatabaseOID uint32,
	installUnsafeRoles bool,
) schema56RoleACLPG16Fixture {
	t.Helper()
	database, err := sql.Open("pgx", targetURL)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(0)
	defer database.Close()
	connection, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()

	var (
		databaseName        string
		databaseOIDRaw      int64
		databaseOwner       string
		allowConnections    bool
		isTemplate          bool
		serverVersion       int
		inRecovery          bool
		transactionReadOnly string
		synchronousCommit   string
		clusterSystemID     string
	)
	if err := connection.QueryRowContext(
		ctx,
		`SELECT database.datname::text,
		        database.oid::bigint,
		        owner.rolname::text,
		        database.datallowconn,
		        database.datistemplate,
		        pg_catalog.current_setting('server_version_num')::integer,
		        pg_catalog.pg_is_in_recovery(),
		        pg_catalog.current_setting('transaction_read_only')::text,
		        pg_catalog.current_setting('synchronous_commit')::text,
		        control.system_identifier::text
		 FROM pg_catalog.pg_database AS database
		 JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba
		 CROSS JOIN pg_catalog.pg_control_system() AS control
		 WHERE database.datname = pg_catalog.current_database()`,
	).Scan(
		&databaseName,
		&databaseOIDRaw,
		&databaseOwner,
		&allowConnections,
		&isTemplate,
		&serverVersion,
		&inRecovery,
		&transactionReadOnly,
		&synchronousCommit,
		&clusterSystemID,
	); err != nil {
		t.Fatal(err)
	}
	if databaseName != expectedDatabaseName ||
		databaseOIDRaw != int64(expectedDatabaseOID) ||
		databaseOwner != schema56PostgresExpectedMigrationRole ||
		!allowConnections || isTemplate || serverVersion/10_000 != 16 ||
		inRecovery || transactionReadOnly != "off" || synchronousCommit != "on" ||
		!validPostgresSystemIdentifier(clusterSystemID) {
		t.Fatal("refusing destructive role/ACL test on a non-exact PG16 fixture")
	}
	marker, err := schema56DatabaseConnectionFenceReadMarker(ctx, connection)
	if err != nil {
		t.Fatal(err)
	}
	if marker.Version != 55 || marker.Dirty {
		t.Fatalf("fixture marker = %+v, want clean v55", marker)
	}

	roleOIDs := schema56RoleACLPG16PrepareRoles(
		t,
		ctx,
		connection,
		expectedDatabaseName,
		expectedDatabaseOID,
		installUnsafeRoles,
	)
	return schema56RoleACLPG16Fixture{
		clusterSystemIdentifier: clusterSystemID,
		marker:                  marker,
		roleOIDs:                roleOIDs,
	}
}

func schema56RoleACLPG16PrepareRoles(
	t *testing.T,
	ctx context.Context,
	connection *sql.Conn,
	targetDatabaseName string,
	targetDatabaseOID uint32,
	installUnsafeRoles bool,
) map[string]uint32 {
	t.Helper()
	capabilityNames := schema56RoleACLPG16CapabilityNames()
	if len(capabilityNames) != 19 || len(schema56FixedWriterLoginInventory()) != 5 {
		t.Fatal("frozen Schema56 role inventory changed")
	}
	requiredExisting := append(
		[]string{schema56PostgresExpectedMigrationRole, "w2cpay_state_owner", "w2cpay_table_owner"},
		capabilityNames...,
	)
	for _, roleName := range requiredExisting {
		var count int64
		if err := connection.QueryRowContext(
			ctx,
			`SELECT pg_catalog.count(*)::bigint
			 FROM pg_catalog.pg_roles WHERE rolname = $1::name`,
			roleName,
		).Scan(&count); err != nil {
			t.Fatalf("verify required role %q: %v", roleName, err)
		}
		if count != 1 {
			t.Fatalf("required fixture role %q count=%d", roleName, count)
		}
	}
	for _, loginName := range schema56FixedWriterLoginInventory() {
		var exists bool
		if err := connection.QueryRowContext(
			ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1::name)`,
			loginName,
		).Scan(&exists); err != nil {
			t.Fatalf("verify fixed LOGIN %q: %v", loginName, err)
		}
		if !exists {
			quoted, quoteErr := schema56QuoteIdentifier(loginName)
			if quoteErr != nil {
				t.Fatal(quoteErr)
			}
			createStatement := "CREATE ROLE " + quoted
			if !installUnsafeRoles {
				createStatement += " LOGIN"
			}
			if _, err := connection.ExecContext(ctx, createStatement); err != nil {
				t.Fatalf("create fixed LOGIN %q: %v", loginName, err)
			}
		}
	}

	allNames := append(append([]string(nil), requiredExisting...), schema56FixedWriterLoginInventory()...)
	quotedDatabase, err := schema56QuoteIdentifier(targetDatabaseName)
	if err != nil {
		t.Fatal(err)
	}
	for _, roleName := range allNames {
		if !installUnsafeRoles {
			continue
		}
		quotedRole, quoteErr := schema56QuoteIdentifier(roleName)
		if quoteErr != nil {
			t.Fatal(quoteErr)
		}
		// The literal credential is deliberately test-only. Failures report the
		// role name, never this SQL text or credential.
		if _, err := connection.ExecContext(
			ctx,
			"ALTER ROLE "+quotedRole+
				" LOGIN INHERIT SUPERUSER CREATEDB CREATEROLE REPLICATION"+
				" BYPASSRLS CONNECTION LIMIT 7 VALID UNTIL '2038-01-19 03:14:07+00'"+
				" PASSWORD '"+schema56RoleACLPG16UnsafePassword+"'",
		); err != nil {
			t.Fatalf("install unsafe fixture attributes for %q: %v", roleName, err)
		}
		if _, err := connection.ExecContext(
			ctx,
			"ALTER ROLE "+quotedRole+" SET statement_timeout = '9s'",
		); err != nil {
			t.Fatalf("install global fixture setting for %q: %v", roleName, err)
		}
		if _, err := connection.ExecContext(
			ctx,
			"ALTER ROLE "+quotedRole+" IN DATABASE "+quotedDatabase+
				" SET lock_timeout = '3s'",
		); err != nil {
			t.Fatalf("install target fixture setting for %q: %v", roleName, err)
		}
	}

	if installUnsafeRoles {
		memberships := map[string]string{
			"w2cpay_api_login":        "w2cpay_api",
			"w2cpay_worker_login":     "w2cpay_worker",
			"w2cpay_watcher_login":    "w2cpay_watcher",
			"w2cpay_matcher_login":    "w2cpay_matcher",
			"w2cpay_reconciler_login": "w2cpay_reconciler",
		}
		for loginName, capabilityName := range memberships {
			quotedLogin, loginErr := schema56QuoteIdentifier(loginName)
			quotedCapability, capabilityErr := schema56QuoteIdentifier(capabilityName)
			if loginErr != nil || capabilityErr != nil {
				t.Fatal("invalid fixed role membership")
			}
			if _, err := connection.ExecContext(
				ctx,
				"GRANT "+quotedCapability+" TO "+quotedLogin,
			); err != nil {
				t.Fatalf("install fixed membership for %q: %v", loginName, err)
			}
		}
	}

	roleOIDs := make(map[string]uint32, len(allNames))
	for _, roleName := range allNames {
		if !installUnsafeRoles {
			var roleOIDRaw int64
			if err := connection.QueryRowContext(
				ctx,
				`SELECT role.oid::bigint
				 FROM pg_catalog.pg_roles AS role
				 WHERE role.rolname = $1::name`,
				roleName,
			).Scan(&roleOIDRaw); err != nil {
				t.Fatalf("read safe fixture role %q: %v", roleName, err)
			}
			if roleOIDRaw <= 0 || roleOIDRaw > 1<<32-1 {
				t.Fatalf("fixture role identity is invalid for %q", roleName)
			}
			roleOIDs[roleName] = uint32(roleOIDRaw)
			continue
		}
		var (
			roleOIDRaw       int64
			canLogin         bool
			isSuperuser      bool
			canCreateRole    bool
			canCreateDB      bool
			canReplicate     bool
			canBypassRLS     bool
			inherit          bool
			connectionLimit  int32
			validUntilUnsafe bool
			passwordPresent  bool
			globalSettings   int64
			targetSettings   int64
			otherSettings    int64
		)
		if err := connection.QueryRowContext(
			ctx,
			`SELECT role.oid::bigint,
			        role.rolcanlogin, role.rolsuper, role.rolcreaterole,
			        role.rolcreatedb, role.rolreplication, role.rolbypassrls,
			        role.rolinherit, role.rolconnlimit,
			        role.rolvaliduntil IS NOT NULL
			          AND role.rolvaliduntil <> 'infinity'::timestamptz,
			        role.rolpassword IS NOT NULL,
			        (SELECT pg_catalog.count(*) FROM pg_catalog.pg_db_role_setting AS setting
			          WHERE setting.setrole = role.oid AND setting.setdatabase = 0),
			        (SELECT pg_catalog.count(*) FROM pg_catalog.pg_db_role_setting AS setting
			          WHERE setting.setrole = role.oid AND setting.setdatabase = $2::oid),
			        (SELECT pg_catalog.count(*) FROM pg_catalog.pg_db_role_setting AS setting
			          WHERE setting.setrole = role.oid AND setting.setdatabase <> 0
			            AND setting.setdatabase <> $2::oid)
			 FROM pg_catalog.pg_roles AS role
			 WHERE role.rolname = $1::name`,
			roleName,
			int64(targetDatabaseOID),
		).Scan(
			&roleOIDRaw,
			&canLogin,
			&isSuperuser,
			&canCreateRole,
			&canCreateDB,
			&canReplicate,
			&canBypassRLS,
			&inherit,
			&connectionLimit,
			&validUntilUnsafe,
			&passwordPresent,
			&globalSettings,
			&targetSettings,
			&otherSettings,
		); err != nil {
			t.Fatalf("read unsafe fixture role %q: %v", roleName, err)
		}
		if roleOIDRaw <= 0 || roleOIDRaw > 1<<32-1 {
			t.Fatalf("fixture role identity is invalid for %q", roleName)
		}
		if !canLogin || !isSuperuser || !canCreateRole || !canCreateDB ||
			!canReplicate || !canBypassRLS || !inherit || connectionLimit != 7 ||
			!validUntilUnsafe || !passwordPresent || globalSettings != 1 ||
			targetSettings != 1 || otherSettings != 0 {
			t.Fatalf("unsafe role fixture was not installed exactly for %q", roleName)
		}
		roleOIDs[roleName] = uint32(roleOIDRaw)
	}
	return roleOIDs
}

func schema56RoleACLPG16CapabilityNames() []string {
	capabilities := schema56WriterCapabilitiesInventory()
	result := make([]string, 0, len(capabilities))
	for _, capability := range capabilities {
		result = append(result, capability.Role)
	}
	return result
}

func schema56RoleACLPG16Bindings(
	roleOIDs map[string]uint32,
	names []string,
) []schema56PostgresRoleACLFenceRoleBinding {
	result := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(names))
	for _, name := range names {
		result = append(result, schema56PostgresRoleACLFenceRoleBinding{
			Name: name,
			OID:  roleOIDs[name],
		})
	}
	return result
}

func schema56RoleACLPG16RolledBackPostGraph(
	t *testing.T,
	ctx context.Context,
	connection *sql.Conn,
	mutation schema56PostgresRoleACLFenceAtomicMutation,
	authorizationSQL string,
) (uint64, [sha256.Size]byte) {
	t.Helper()
	if !mutation.requireSingleTransaction || !mutation.requireSynchronousCommit ||
		len(mutation.statements) == 0 || mutation.factsSHA256 == ([sha256.Size]byte{}) {
		t.Fatal("incomplete frozen mechanics-oracle mutation")
	}
	transaction, err := connection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if rollbackErr := transaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			t.Errorf("rollback mechanics oracle: %v", rollbackErr)
		}
	}()
	for _, statement := range mutation.statements {
		if _, err := transaction.ExecContext(ctx, statement); err != nil {
			t.Fatalf("execute frozen mechanics-oracle statement: %v", err)
		}
	}
	rowCount, digest, err := schema56RoleACLPG16ReadAuthorizationGraph(
		ctx,
		transaction,
		authorizationSQL,
	)
	if err != nil {
		t.Fatalf("read rolled-back post graph: %v", err)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatalf("rollback mechanics oracle: %v", err)
	}
	return rowCount, digest
}

type schema56RoleACLPG16Executor struct {
	connection              *sql.Conn
	name                    postgresControlSessionName
	returnPostCommitFailure bool
}

func (executor *schema56RoleACLPG16Executor) ObserveRoleACLControlReadiness(
	ctx context.Context,
	query string,
) (schema56PostgresRoleACLFenceControlObservation, error) {
	if executor == nil || executor.connection == nil ||
		executor.name != postgresControlSessionPreflightControlB {
		return schema56PostgresRoleACLFenceControlObservation{},
			errors.New("invalid role ACL executor control slot")
	}
	observation, err := (&schema56DatabaseConnectionFencePGExecutor{
		connection: executor.connection,
	}).ObserveClusterControlReadiness(ctx, query)
	if err != nil {
		return schema56PostgresRoleACLFenceControlObservation{}, err
	}
	// The reused scanner belongs to the connection-fence K adapter and therefore
	// labels every observation as cluster-control. This executor is pinned to C2;
	// bind the locally observed identity to that reviewed slot before comparison.
	observation.Identity.Name = executor.name
	return schema56PostgresRoleACLFenceControlObservation{
		Identity:   observation.Identity,
		Readiness:  observation.Readiness,
		ObservedAt: observation.ObservedAt,
	}, nil
}

func (executor *schema56RoleACLPG16Executor) ExecuteAtomicRoleACLFence(
	ctx context.Context,
	mutation schema56PostgresRoleACLFenceAtomicMutation,
) error {
	if executor == nil || executor.connection == nil ||
		!mutation.requireSingleTransaction || !mutation.requireSynchronousCommit ||
		len(mutation.statements) == 0 || mutation.factsSHA256 == ([sha256.Size]byte{}) {
		return errors.New("invalid atomic role ACL mutation")
	}
	transaction, err := executor.connection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted},
	)
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	var (
		isolation         string
		readOnly          string
		synchronousCommit string
	)
	if err := transaction.QueryRowContext(
		ctx,
		`SELECT pg_catalog.current_setting('transaction_isolation')::text,
		        pg_catalog.current_setting('transaction_read_only')::text,
		        pg_catalog.current_setting('synchronous_commit')::text`,
	).Scan(&isolation, &readOnly, &synchronousCommit); err != nil {
		return err
	}
	if isolation != "read committed" || readOnly != "off" || synchronousCommit != "on" {
		return errors.New("unsafe atomic role ACL transaction readiness")
	}
	for _, statement := range mutation.statements {
		if _, err := transaction.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if err := transaction.Commit(); err != nil {
		return err
	}
	if executor.returnPostCommitFailure {
		return errors.New("simulated transport loss after role ACL commit")
	}
	return nil
}

type schema56RoleACLPG16Resolver struct {
	connection *sql.Conn
	name       postgresControlSessionName
}

func (resolver *schema56RoleACLPG16Resolver) ResolveFreshRoleACLFenceTruth(
	ctx context.Context,
	plan schema56PostgresRoleACLFenceTruthPlan,
) (schema56PostgresRoleACLFenceTruthObservation, error) {
	if resolver == nil || resolver.connection == nil || plan.snapshotSQL == "" ||
		plan.targetTruthSQL == "" || plan.roleTruthSQL == "" ||
		plan.authorizationSQL == "" || plan.authoritySessionSQL == "" ||
		plan.factsSHA256 == ([sha256.Size]byte{}) {
		return schema56PostgresRoleACLFenceTruthObservation{},
			errors.New("incomplete role ACL truth plan")
	}
	transaction, err := resolver.connection.BeginTx(
		ctx,
		&sql.TxOptions{
			Isolation: sql.LevelRepeatableRead,
			ReadOnly:  true,
		},
	)
	if err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	defer transaction.Rollback()

	var snapshotBefore string
	if err := transaction.QueryRowContext(ctx, plan.snapshotSQL).Scan(&snapshotBefore); err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	authorityBefore, err := schema56RoleACLPG16ReadAuthority(
		ctx,
		transaction,
		plan.authoritySessionSQL,
	)
	if err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	targetObservation, err := (&schema56DatabaseConnectionFencePGResolver{
		queryer: transaction,
		name:    resolver.name,
	}).ResolveFreshDatabaseConnectionTruth(
		ctx,
		plan.targetTruthSQL,
		int64(plan.targetDatabaseOID),
		plan.targetDatabaseName,
	)
	if err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	roleRows, err := schema56RoleACLPG16ReadRoles(ctx, transaction, plan.roleTruthSQL)
	if err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	graphRows, graphSHA256, err := schema56RoleACLPG16ReadAuthorizationGraph(
		ctx,
		transaction,
		plan.authorizationSQL,
	)
	if err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	authorityAfter, err := schema56RoleACLPG16ReadAuthority(
		ctx,
		transaction,
		plan.authoritySessionSQL,
	)
	if err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	var snapshotAfter string
	if err := transaction.QueryRowContext(ctx, plan.snapshotSQL).Scan(&snapshotAfter); err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	if err := transaction.Commit(); err != nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, err
	}
	return schema56PostgresRoleACLFenceTruthObservation{
		ControlIdentity:                  targetObservation.ControlIdentity,
		Readiness:                        targetObservation.Readiness,
		ObservedAt:                       targetObservation.ObservedAt,
		SnapshotBefore:                   snapshotBefore,
		SnapshotAfter:                    snapshotAfter,
		TargetRows:                       targetObservation.Rows,
		Roles:                            roleRows,
		MigrationAuthoritySessionsBefore: authorityBefore,
		MigrationAuthoritySessionsAfter:  authorityAfter,
		AuthorizationGraphCanonical:      true,
		AuthorizationGraphRows:           graphRows,
		AuthorizationGraphSHA256:         graphSHA256,
	}, nil
}

func schema56RoleACLPG16ReadRoles(
	ctx context.Context,
	queryer schema56DatabaseConnectionFencePGQueryer,
	query string,
) ([]schema56PostgresRoleACLFenceRoleTruthRow, error) {
	rows, err := queryer.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]schema56PostgresRoleACLFenceRoleTruthRow, 0, 32)
	for rows.Next() {
		var (
			classRaw       int64
			expectedOIDRaw int64
			roleOIDRaw     int64
			connectionRaw  int64
			row            schema56PostgresRoleACLFenceRoleTruthRow
		)
		if err := rows.Scan(
			&classRaw,
			&row.ExpectedName,
			&expectedOIDRaw,
			&row.MatchCount,
			&row.RoleName,
			&roleOIDRaw,
			&row.CanLogin,
			&row.IsSuperuser,
			&row.CanCreateRole,
			&row.CanCreateDB,
			&row.CanReplicate,
			&row.CanBypassRLS,
			&row.Inherit,
			&connectionRaw,
			&row.ValidUntilInfinity,
			&row.GlobalSettingCount,
			&row.TargetDatabaseSettingCount,
			&row.OtherDatabaseSettingCount,
		); err != nil {
			return nil, err
		}
		if classRaw <= 0 || classRaw > int64(schema56PostgresRoleACLFenceDirectACLGrantee) ||
			expectedOIDRaw <= 0 || expectedOIDRaw > 1<<32-1 ||
			roleOIDRaw < 0 || roleOIDRaw > 1<<32-1 ||
			connectionRaw < -1<<31 || connectionRaw > 1<<31-1 {
			return nil, errors.New("invalid role ACL catalog row")
		}
		row.Class = schema56PostgresRoleACLFenceRoleClass(classRaw)
		row.ExpectedOID = uint32(expectedOIDRaw)
		row.RoleOID = uint32(roleOIDRaw)
		row.ConnectionLimit = int32(connectionRaw)
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func schema56RoleACLPG16ReadAuthorizationGraph(
	ctx context.Context,
	queryer schema56DatabaseConnectionFencePGQueryer,
	query string,
) (uint64, [sha256.Size]byte, error) {
	rows, err := queryer.QueryContext(ctx, query)
	if err != nil {
		return 0, [sha256.Size]byte{}, err
	}
	defer rows.Close()
	canonicalRows := make([][]string, 0, 4096)
	for rows.Next() {
		var canonicalRow string
		if err := rows.Scan(&canonicalRow); err != nil {
			return 0, [sha256.Size]byte{}, err
		}
		if canonicalRow == "" || !utf8.ValidString(canonicalRow) {
			return 0, [sha256.Size]byte{}, errors.New("invalid canonical authorization row")
		}
		canonicalRows = append(canonicalRows, []string{canonicalRow})
	}
	if err := rows.Err(); err != nil {
		return 0, [sha256.Size]byte{}, err
	}
	return uint64(len(canonicalRows)), schema56CanonicalRowsSHA256(canonicalRows), nil
}

func schema56RoleACLPG16ReadAuthority(
	ctx context.Context,
	queryer schema56DatabaseConnectionFencePGQueryer,
	query string,
) ([]schema56PostgresRoleACLFenceAuthoritySessionTruthRow, error) {
	rows, err := queryer.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]schema56PostgresRoleACLFenceAuthoritySessionTruthRow, 0, 5)
	for rows.Next() {
		var (
			pidRaw         int64
			databaseOIDRaw int64
			row            schema56PostgresRoleACLFenceAuthoritySessionTruthRow
		)
		if err := rows.Scan(
			&row.SlotName,
			&row.Matched,
			&pidRaw,
			&row.BackendStart,
			&row.ApplicationName,
			&row.SessionUser,
			&databaseOIDRaw,
			&row.DatabaseName,
			&row.ClusterSystemIdentifier,
		); err != nil {
			return nil, err
		}
		if pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 ||
			databaseOIDRaw > 1<<32-1 || row.BackendStart.IsZero() ||
			!validPostgresSystemIdentifier(row.ClusterSystemIdentifier) {
			return nil, errors.New("invalid authority session catalog row")
		}
		row.PID = int32(pidRaw)
		row.DatabaseOID = uint32(databaseOIDRaw)
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].SlotName != result[j].SlotName {
			return result[i].SlotName < result[j].SlotName
		}
		if result[i].PID != result[j].PID {
			return result[i].PID < result[j].PID
		}
		return result[i].BackendStart.Before(result[j].BackendStart)
	})
	return result, nil
}

func schema56RoleACLPG16AssertDurableFence(
	t *testing.T,
	ctx context.Context,
	clusterControl *sql.Conn,
	input schema56PostgresRoleACLFenceInput,
) {
	t.Helper()
	var allowConnections bool
	if err := clusterControl.QueryRowContext(
		ctx,
		`SELECT datallowconn FROM pg_catalog.pg_database
		 WHERE oid = $1::oid AND datname = $2::name`,
		int64(input.TargetDatabaseOID),
		input.TargetDatabaseName,
	).Scan(&allowConnections); err != nil {
		t.Fatal(err)
	}
	if allowConnections {
		t.Fatal("target database connection fence was lifted")
	}
	for _, expected := range schema56PostgresRoleACLFenceExpectedRoles(input) {
		var (
			roleOIDRaw      int64
			canLogin        bool
			isSuperuser     bool
			canCreateRole   bool
			canCreateDB     bool
			canReplicate    bool
			canBypassRLS    bool
			inherit         bool
			connectionLimit int32
			validInfinity   bool
			globalSettings  int64
			targetSettings  int64
			otherSettings   int64
		)
		if err := clusterControl.QueryRowContext(
			ctx,
			`SELECT role.oid::bigint,
			        role.rolcanlogin,
			        role.rolsuper, role.rolcreaterole, role.rolcreatedb,
			        role.rolreplication, role.rolbypassrls, role.rolinherit,
			        role.rolconnlimit,
			        role.rolvaliduntil IS NOT DISTINCT FROM 'infinity'::timestamptz,
			        (SELECT pg_catalog.count(*) FROM pg_catalog.pg_db_role_setting AS setting
			          WHERE setting.setrole = role.oid AND setting.setdatabase = 0),
			        (SELECT pg_catalog.count(*) FROM pg_catalog.pg_db_role_setting AS setting
			          WHERE setting.setrole = role.oid AND setting.setdatabase = $3::oid),
			        (SELECT pg_catalog.count(*) FROM pg_catalog.pg_db_role_setting AS setting
			          WHERE setting.setrole = role.oid AND setting.setdatabase <> 0
			            AND setting.setdatabase <> $3::oid)
			 FROM pg_catalog.pg_roles AS role
			 WHERE role.oid = $1::oid OR role.rolname = $2::name`,
			int64(expected.ExpectedOID),
			expected.ExpectedName,
			int64(input.TargetDatabaseOID),
		).Scan(
			&roleOIDRaw,
			&canLogin,
			&isSuperuser,
			&canCreateRole,
			&canCreateDB,
			&canReplicate,
			&canBypassRLS,
			&inherit,
			&connectionLimit,
			&validInfinity,
			&globalSettings,
			&targetSettings,
			&otherSettings,
		); err != nil {
			t.Fatalf("read durable role %q: %v", expected.ExpectedName, err)
		}
		if roleOIDRaw != int64(expected.ExpectedOID) || canLogin ||
			!validInfinity || globalSettings != 0 || targetSettings != 0 ||
			otherSettings != 0 {
			t.Fatalf("durable role fence mismatch for %q", expected.ExpectedName)
		}
		if isSuperuser || canCreateRole || canCreateDB || canReplicate ||
			canBypassRLS || inherit || connectionLimit != -1 {
			t.Fatalf("unsafe attributes survived durable role fence for %q", expected.ExpectedName)
		}
	}
}
