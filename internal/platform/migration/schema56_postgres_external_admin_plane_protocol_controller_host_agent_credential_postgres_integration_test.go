package migration

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSourceTestCandidate struct {
	credentials []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate
}

func (source *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSourceTestCandidate) loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialsCandidate(
	context.Context,
) ([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate, error) {
	result := make([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate, len(source.credentials))
	for index := range source.credentials {
		result[index] = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate{
			role:     source.credentials[index].role,
			password: append([]byte(nil), source.credentials[index].password...),
		}
	}
	return result, nil
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencePG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 controller journal PG16 admin URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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
	roles := []string{"w2cpay_s56_host_agent_credential_a", "w2cpay_s56_host_agent_credential_b"}
	oldPasswords := []string{"old-host-agent-a-0123456789abcdef", "old-host-agent-b-0123456789abcdef"}
	newPasswords := []string{"new-host-agent-a-0123456789abcdef", "new-host-agent-b-0123456789abcdef"}
	for _, role := range roles {
		_, _ = admin.Exec(ctx, "DROP ROLE IF EXISTS "+pgx.Identifier{role}.Sanitize())
	}
	defer func() {
		for _, role := range roles {
			_, _ = admin.Exec(
				context.Background(),
				"REVOKE CONNECT ON DATABASE "+pgx.Identifier{adminConfig.Database}.Sanitize()+" FROM "+pgx.Identifier{role}.Sanitize(),
			)
			_, _ = admin.Exec(context.Background(), "DROP ROLE IF EXISTS "+pgx.Identifier{role}.Sanitize())
		}
	}()
	for index, role := range roles {
		var statement string
		if admin.QueryRow(
			ctx,
			`SELECT pg_catalog.format('CREATE ROLE %I LOGIN PASSWORD %L', $1::text, $2::text)`,
			role,
			oldPasswords[index],
		).Scan(&statement) != nil || statement == "" {
			t.Fatal("failed to format fixture role")
		}
		if _, err := admin.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(
			ctx,
			"GRANT CONNECT ON DATABASE "+pgx.Identifier{adminConfig.Database}.Sanitize()+" TO "+pgx.Identifier{role}.Sanitize(),
		); err != nil {
			t.Fatal(err)
		}
	}
	oldSessions := make([]*pgx.Conn, len(roles))
	for index, role := range roles {
		config := adminConfig.Copy()
		config.User = role
		config.Password = oldPasswords[index]
		oldSessions[index], err = pgx.ConnectConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		defer oldSessions[index].Close(context.Background())
	}
	var observation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate
	observation, err = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	credentials := []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate{
		{role: roles[1], password: []byte(newPasswords[1])},
		{role: roles[0], password: []byte(newPasswords[0])},
	}
	canonical, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(credentials)
	if err != nil {
		t.Fatal(err)
	}
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(canonical)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = observation.clusterSystemID
	selector.targetDatabaseOID = observation.targetDatabaseOID
	selector.targetDatabaseName = observation.targetDatabaseName
	selector.credentialSetSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(canonical)
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector, sha256.Sum256([]byte("pg16-host-agent-credential-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	source := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSourceTestCandidate{credentials: credentials}
	fencer, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate(adminConfig, source)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := fencer.fenceExactCredentialSet(ctx, selector, evidence)
	if err != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, receipt) != nil {
		t.Fatalf("credential fence failed: %v", err)
	}
	for index, session := range oldSessions {
		if _, err := session.Exec(ctx, `SELECT 1`); err == nil {
			t.Fatalf("old session %d survived", index)
		}
		for label, password := range map[string]string{"old": oldPasswords[index], "new": newPasswords[index]} {
			config := adminConfig.Copy()
			config.User = roles[index]
			config.Password = password
			probe, connectErr := pgx.ConnectConfig(ctx, config)
			if connectErr == nil {
				_ = probe.Close(context.Background())
				t.Fatalf("%s password remained usable for %s", label, roles[index])
			}
		}
	}
	var verifierCount, distinctCount int
	if admin.QueryRow(ctx, `
SELECT count(*), count(DISTINCT auth.rolpassword)
FROM pg_catalog.pg_roles AS roles
JOIN pg_catalog.pg_authid AS auth ON auth.oid = roles.oid
WHERE roles.rolname = ANY($1::text[])
  AND NOT roles.rolcanlogin
  AND auth.rolpassword LIKE 'SCRAM-SHA-256$%'
`, roles).Scan(&verifierCount, &distinctCount) != nil || verifierCount != 2 || distinctCount != 2 {
		t.Fatalf("SCRAM verifier posture = %d/%d", verifierCount, distinctCount)
	}
	actuator := &schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate{
		credential: fencer, expectedAdmin: adminConfig.User,
	}
	controlConfig := adminConfig.Copy()
	controlConfig.Database = "postgres"
	control, err := pgx.ConnectConfig(ctx, controlConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close(context.Background())
	defer func() {
		_, _ = control.Exec(
			context.Background(),
			"ALTER DATABASE "+pgx.Identifier{adminConfig.Database}.Sanitize()+" ALLOW_CONNECTIONS true",
		)
		_ = actuator.closePinnedAdminSessionCandidate()
	}()
	pinnedReceipt, err := actuator.fenceExactCredentialSet(ctx, selector, evidence)
	if err != nil ||
		actuator.adminConnection == nil || actuator.adminConnection.IsClosed() {
		t.Fatalf("root actuator did not retain its pre-fence administrator session: %v", err)
	}
	if _, err := control.Exec(
		ctx,
		"ALTER DATABASE "+pgx.Identifier{adminConfig.Database}.Sanitize()+" ALLOW_CONNECTIONS false",
	); err != nil {
		t.Fatal(err)
	}
	freshConfig := adminConfig.Copy()
	freshConfig.ConnectTimeout = time.Second
	if fresh, connectErr := pgx.ConnectConfig(ctx, freshConfig); connectErr == nil {
		_ = fresh.Close(context.Background())
		t.Fatal("fresh administrator connection was admitted after database closure")
	}
	var privilegedRows int64
	if actuator.adminConnection.QueryRow(
		ctx,
		`SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_authid`,
	).Scan(&privilegedRows) != nil || privilegedRows == 0 {
		t.Fatal("retained administrator session lost privileged catalog access after database closure")
	}
	server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate(actuator)
	if err != nil {
		t.Fatal(err)
	}
	serverResult := make(chan error, 1)
	client, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate(
		func(requestContext context.Context) (net.Conn, error) {
			controller, host := net.Pipe()
			go func() { serverResult <- server.serveConnectionCandidate(requestContext, host) }()
			return controller, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	adminIdentity, err := client.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence)
	if err != nil ||
		adminIdentity.Name != schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate ||
		adminIdentity.PID <= 0 || adminIdentity.BackendStart.IsZero() ||
		adminIdentity.SessionUser != adminConfig.User || adminIdentity.CurrentUser != adminConfig.User ||
		adminIdentity.DatabaseOID != selector.targetDatabaseOID ||
		adminIdentity.DatabaseName != selector.targetDatabaseName ||
		adminIdentity.ClusterSystemIdentifier != selector.clusterSystemID {
		t.Fatalf("retained administrator identity refused: %+v/%v", adminIdentity, err)
	}
	if serverErr := <-serverResult; serverErr != nil {
		t.Fatalf("host-agent pinned administrator protocol failed: %v", serverErr)
	}
	if pinnedReceipt.adminControlSession != adminIdentity ||
		pinnedReceipt.adminSessionSHA256 != schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(adminIdentity) ||
		schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, pinnedReceipt) != nil {
		t.Fatal("credential receipt did not bind the retained administrator identity")
	}
	if _, err := control.Exec(
		ctx,
		"ALTER DATABASE "+pgx.Identifier{adminConfig.Database}.Sanitize()+" ALLOW_CONNECTIONS true",
	); err != nil {
		t.Fatal(err)
	}
	wrongCloseEvidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector, sha256.Sum256([]byte("pg16-host-agent-wrong-close-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := actuator.closePinnedAdminSessionForLeaseCandidate(
		ctx, selector, wrongCloseEvidence,
	); err == nil || actuator.adminConnection == nil || actuator.adminConnection.IsClosed() {
		t.Fatalf("retained administrator accepted wrong close lease: %v", err)
	}
	if err := actuator.closePinnedAdminSessionForLeaseCandidate(
		ctx, selector, evidence,
	); err != nil || actuator.adminConnection != nil {
		t.Fatalf("retained administrator session close failed: %v", err)
	}
	fmt.Println("SCHEMA56_ROOT_HOST_AGENT_PINNED_ADMIN_SESSION_CLOSED_DATABASE_PG16_OK|1")
	drift := selector
	drift.credentialSetSHA256 = sha256.Sum256([]byte("wrong credential set"))
	driftEvidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		drift, sha256.Sum256([]byte("pg16-host-agent-credential-drift-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fencer.fenceExactCredentialSet(ctx, drift, driftEvidence); err == nil {
		t.Fatal("accepted credential set digest drift")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetCanonicalCandidate(t *testing.T) {
	left := []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate{
		{role: "role_b", password: []byte(strings.Repeat("b", 32))},
		{role: "role_a", password: []byte(strings.Repeat("a", 32))},
	}
	right := []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate{left[1], left[0]}
	leftCanonical, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(left)
	if err != nil {
		t.Fatal(err)
	}
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(leftCanonical)
	rightCanonical, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(right)
	if err != nil {
		t.Fatal(err)
	}
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(rightCanonical)
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(leftCanonical) !=
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(rightCanonical) {
		t.Fatal("credential set digest depends on input order")
	}
	invalid := append([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate(nil), left...)
	invalid[0].password = []byte(fmt.Sprintf("short-%d", time.Now().UnixNano()))
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(invalid); err == nil {
		t.Fatal("accepted short credential")
	}
}
