package migration

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentReloadHBAObservePG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 controller journal PG16 admin URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	observation, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
	if err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = observation.clusterSystemID
	selector.targetDatabaseOID = observation.targetDatabaseOID
	selector.targetDatabaseName = observation.targetDatabaseName
	selector.hbaPolicySHA256 = sha256.Sum256([]byte("fixture-current-hba-policy"))
	selector.hbaPolicyVersion = 1
	selector.hbaReloadSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAReloadSHA256Candidate(
		observation, selector.hbaPolicySHA256, selector.hbaPolicyVersion,
	)
	if err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReloadHBAAndObservePostgresCandidate(
		ctx, connection, selector, selector.hbaPolicySHA256, observation.hbaFile,
	); err != nil {
		t.Fatal(err)
	}
	drift := selector
	drift.clusterSystemID = "1"
	if err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReloadHBAAndObservePostgresCandidate(
		ctx, connection, drift, drift.hbaPolicySHA256, observation.hbaFile,
	); err == nil {
		t.Fatal("accepted cluster identity drift")
	}
	if err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReloadHBAAndObservePostgresCandidate(
		ctx, connection, selector, sha256.Sum256([]byte("different policy")), observation.hbaFile,
	); err == nil {
		t.Fatal("accepted replaced policy digest drift")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 controller journal PG16 admin URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())

	observation, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
	if err != nil {
		t.Fatal(err)
	}
	var adminRole string
	if err := connection.QueryRow(ctx, `SELECT session_user::text`).Scan(&adminRole); err != nil {
		t.Fatal(err)
	}
	roleNames := []string{schema56PostgresExpectedMigrationRole}
	for index := 1; index < 27; index++ {
		roleNames = append(roleNames, fmt.Sprintf("w2cpay_m56_password_null_%02d", index))
	}
	roles := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(roleNames))
	for _, roleName := range roleNames {
		var exists bool
		if err := connection.QueryRow(
			ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1::name)`,
			roleName,
		).Scan(&exists); err != nil || exists {
			t.Fatalf("refusing non-isolated role fixture %q: exists=%t error=%v", roleName, exists, err)
		}
		quoted, err := schema56QuoteIdentifier(roleName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := connection.Exec(ctx, "CREATE ROLE "+quoted+" NOLOGIN PASSWORD NULL"); err != nil {
			t.Fatalf("create password-null fixture role %q: %v", roleName, err)
		}
		defer func(name string) {
			quotedName, quoteErr := schema56QuoteIdentifier(name)
			if quoteErr != nil {
				t.Errorf("quote cleanup role %q: %v", name, quoteErr)
				return
			}
			if _, dropErr := connection.Exec(context.Background(), "DROP ROLE "+quotedName); dropErr != nil {
				t.Errorf("drop password-null fixture role %q: %v", name, dropErr)
			}
		}(roleName)
		var oid int64
		if err := connection.QueryRow(
			ctx,
			`SELECT oid::bigint FROM pg_catalog.pg_roles WHERE rolname = $1::name`,
			roleName,
		).Scan(&oid); err != nil || oid <= 0 || oid > int64(^uint32(0)) {
			t.Fatalf("read password-null fixture role %q OID: %v", roleName, err)
		}
		roles = append(roles, schema56PostgresRoleACLFenceRoleBinding{Name: roleName, OID: uint32(oid)})
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = observation.clusterSystemID
	selector.targetDatabaseOID = observation.targetDatabaseOID
	selector.targetDatabaseName = observation.targetDatabaseName
	request := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate{
		selector:           selector,
		expectedAdminRole:  adminRole,
		roleACLFenceSHA256: sha256.Sum256([]byte("pg16-role-acl-fence-receipt")),
		roles:              roles,
	}
	attestation, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestRolePasswordsNullPostgresCandidate(
		ctx, connection, request,
	)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
		request, attestation,
	) != nil {
		t.Fatalf("attest exact PG16 password-null role set: %v", err)
	}
	driftRole, err := schema56QuoteIdentifier(roleNames[len(roleNames)-1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(ctx, "ALTER ROLE "+driftRole+" PASSWORD 'fixture-drift-only'"); err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestRolePasswordsNullPostgresCandidate(
		ctx, connection, request,
	); err == nil {
		t.Fatal("accepted one non-null PG16 role password")
	}
	t.Log("SCHEMA56_CONTROLLER_HOST_AGENT_ROLE_PASSWORD_NULL_ATTESTATION_PG16_OK|1")
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentTerminatesExactControlSessionsPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 controller journal PG16 admin URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminConfig, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.ConnectConfig(ctx, adminConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	if _, err := admin.Exec(
		ctx,
		`SELECT pg_catalog.set_config('application_name', $1, false)`,
		"w2cpay/schema56-host-agent-credential-candidate",
	); err != nil {
		t.Fatal(err)
	}

	adminIdentity, err := schema56PostgresExternalAdminPlaneControlSessionTerminationReadHostAdminIdentityPG16Candidate(
		ctx, admin,
	)
	if err != nil {
		t.Fatal(err)
	}
	names := [...]postgresControlSessionName{
		postgresControlSessionClusterControl,
		postgresControlSessionMigrationDriver,
		postgresControlSessionOuterOperationLock,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
	}
	victims := make([]*pgx.Conn, 0, len(names))
	sessions := make([]postgresControlSessionIdentity, 0, len(names))
	defer func() {
		for _, victim := range victims {
			_ = victim.Close(context.Background())
		}
	}()
	for _, name := range names {
		config := adminConfig.Copy()
		if name == postgresControlSessionClusterControl {
			config.Database = "postgres"
		}
		victim, connectErr := pgx.ConnectConfig(ctx, config)
		if connectErr != nil {
			t.Fatal(connectErr)
		}
		victims = append(victims, victim)
		application, applicationErr := postgresControlSessionApplicationName(name)
		if applicationErr != nil {
			t.Fatal(applicationErr)
		}
		if _, configureErr := victim.Exec(
			ctx,
			`SELECT pg_catalog.set_config('application_name', $1, false)`,
			application,
		); configureErr != nil {
			t.Fatal(configureErr)
		}
		identity, identityErr := readPostgresControlSessionIdentity(
			ctx,
			name,
			func(queryCtx context.Context, query string, args ...any) postgresIdentityRow {
				return victim.QueryRow(queryCtx, query, args...)
			},
		)
		if identityErr != nil {
			t.Fatal(identityErr)
		}
		sessions = append(sessions, identity)
	}

	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = adminIdentity.ClusterSystemIdentifier
	selector.targetDatabaseOID = adminIdentity.DatabaseOID
	selector.targetDatabaseName = adminIdentity.DatabaseName
	selector.controlSessionsSHA256 =
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(sessions)
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector,
		sha256.Sum256([]byte("pg16-exact-control-session-termination-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresExternalAdminPlaneTerminateExactControlSessionsPostgresCandidate(
		ctx, admin, selector, evidence, adminIdentity, sessions,
	); err != nil {
		t.Fatal(err)
	}
	for index, victim := range victims {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
		probeErr := victim.Ping(probeCtx)
		probeCancel()
		if probeErr == nil {
			t.Fatalf("control session %d survived exact termination", index)
		}
	}
	if err := admin.Ping(ctx); err != nil {
		t.Fatalf("retained host admin was terminated: %v", err)
	}
	t.Log("SCHEMA56_CONTROLLER_HOST_AGENT_EXACT_CONTROL_SESSION_TERMINATION_PG16_OK|1")
}

func schema56PostgresExternalAdminPlaneControlSessionTerminationReadHostAdminIdentityPG16Candidate(
	ctx context.Context,
	connection *pgx.Conn,
) (postgresControlSessionIdentity, error) {
	identity := postgresControlSessionIdentity{
		Name: schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
	}
	var pid int64
	var databaseOID int64
	if err := connection.QueryRow(ctx, `
SELECT pg_catalog.pg_backend_pid()::bigint,
       activity.backend_start,
       activity.application_name::text,
       session_user::text,
       current_user::text,
       activity.datid::bigint,
       activity.datname::text,
       control.system_identifier::text
FROM pg_catalog.pg_stat_activity AS activity
CROSS JOIN pg_catalog.pg_control_system() AS control
WHERE activity.pid = pg_catalog.pg_backend_pid()
  AND activity.backend_type = 'client backend'
`).Scan(
		&pid,
		&identity.BackendStart,
		&identity.ApplicationName,
		&identity.SessionUser,
		&identity.CurrentUser,
		&databaseOID,
		&identity.DatabaseName,
		&identity.ClusterSystemIdentifier,
	); err != nil || pid <= 0 || pid > 1<<31-1 || databaseOID <= 0 ||
		databaseOID > 1<<32-1 {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	identity.PID = int32(pid)
	identity.DatabaseOID = uint32(databaseOID)
	identity.BackendStart = identity.BackendStart.UTC()
	return identity, nil
}
