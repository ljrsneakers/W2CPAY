package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate struct {
	value bool
	err   error
}

func (row schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate) Scan(
	destinations ...any,
) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != 1 {
		return errors.New("unexpected destination count")
	}
	value, ok := destinations[0].(*bool)
	if !ok || value == nil {
		return errors.New("unexpected destination")
	}
	*value = row.value
	return nil
}

type schema56PostgresExternalAdminPlaneControlSessionTerminationQueryTestCandidate struct {
	rows    []schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate
	queries []string
	args    [][]any
}

func (queryer *schema56PostgresExternalAdminPlaneControlSessionTerminationQueryTestCandidate) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) pgx.Row {
	queryer.queries = append(queryer.queries, query)
	queryer.args = append(queryer.args, append([]any(nil), args...))
	if len(queryer.rows) == 0 {
		return schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{
			err: errors.New("unexpected query"),
		}
	}
	row := queryer.rows[0]
	queryer.rows = queryer.rows[1:]
	return row
}

func TestSchema56PostgresExternalAdminPlaneTerminatesExactControlSessionsWithFreshResolution(
	t *testing.T,
) {
	selector, evidence, admin, sessions :=
		schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	queryer := &schema56PostgresExternalAdminPlaneControlSessionTerminationQueryTestCandidate{}
	for index := range sessions {
		signal := schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{value: true}
		if index == 0 {
			signal = schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{
				err: errors.New("lost signal response"),
			}
		}
		queryer.rows = append(
			queryer.rows,
			signal,
			schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{value: true},
		)
	}

	if err := schema56PostgresExternalAdminPlaneTerminateExactControlSessionsPostgresCandidate(
		context.Background(), queryer, selector, evidence, admin, sessions,
	); err != nil {
		t.Fatal(err)
	}
	if len(queryer.rows) != 0 || len(queryer.queries) != len(sessions)*2 {
		t.Fatalf("remaining rows/queries = %d/%d", len(queryer.rows), len(queryer.queries))
	}
	for index, query := range queryer.queries {
		if index%2 == 0 {
			if query != schema56PostgresExternalAdminPlaneTerminateExactControlSessionSQLCandidate ||
				!strings.Contains(query, "pg_terminate_backend(candidate.pid, 5000)") {
				t.Fatalf("signal query %d drifted", index)
			}
		} else if query != schema56PostgresExternalAdminPlaneObserveExactControlSessionGoneSQLCandidate ||
			!strings.Contains(query, "SELECT NOT EXISTS") {
			t.Fatalf("observation query %d drifted", index)
		}
		if len(queryer.args[index]) != 7 {
			t.Fatalf("query %d args = %d", index, len(queryer.args[index]))
		}
		want := sessions[index/2]
		if queryer.args[index][0] != want.PID ||
			queryer.args[index][2] != want.ApplicationName ||
			queryer.args[index][3] != want.SessionUser ||
			queryer.args[index][5] != want.DatabaseName ||
			queryer.args[index][6] != want.ClusterSystemIdentifier {
			t.Fatalf("query %d fingerprint drifted", index)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneControlSessionTerminationAcceptsAlreadyGone(
	t *testing.T,
) {
	selector, evidence, admin, sessions :=
		schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	queryer := &schema56PostgresExternalAdminPlaneControlSessionTerminationQueryTestCandidate{}
	queryer.rows = append(
		queryer.rows,
		schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{err: pgx.ErrNoRows},
	)
	for range sessions[1:] {
		queryer.rows = append(
			queryer.rows,
			schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{value: true},
			schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{value: true},
		)
	}
	if err := schema56PostgresExternalAdminPlaneTerminateExactControlSessionsPostgresCandidate(
		context.Background(), queryer, selector, evidence, admin, sessions,
	); err != nil {
		t.Fatal(err)
	}
	if len(queryer.queries) != 1+(len(sessions)-1)*2 {
		t.Fatalf("queries = %d", len(queryer.queries))
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerTerminatesExactControlSessions(
	t *testing.T,
) {
	selector, _, admin, sessions :=
		schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	stopped := sha256.Sum256([]byte("crash-termination-stopped-receipt"))
	evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector,
		stopped,
		sha256.Sum256([]byte("crash-termination-owner")),
		7,
		sha256.Sum256([]byte("crash-termination-root")),
	)
	if err != nil {
		t.Fatal(err)
	}
	queryer := &schema56PostgresExternalAdminPlaneControlSessionTerminationQueryTestCandidate{}
	for range sessions {
		queryer.rows = append(
			queryer.rows,
			schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{value: true},
			schema56PostgresExternalAdminPlaneControlSessionTerminationRowTestCandidate{value: true},
		)
	}
	if err := schema56PostgresExternalAdminPlaneTerminateExactCrashControlSessionsPostgresCandidate(
		context.Background(), queryer, selector, evidence, admin, sessions,
	); err != nil {
		t.Fatal(err)
	}
	if len(queryer.rows) != 0 || len(queryer.queries) != len(sessions)*2 {
		t.Fatalf("remaining rows/queries = %d/%d", len(queryer.rows), len(queryer.queries))
	}

	drifted := evidence
	drifted.epoch++
	queryer = &schema56PostgresExternalAdminPlaneControlSessionTerminationQueryTestCandidate{}
	if err := schema56PostgresExternalAdminPlaneTerminateExactCrashControlSessionsPostgresCandidate(
		context.Background(), queryer, selector, drifted, admin, sessions,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("drifted crash evidence error = %v", err)
	}
	if len(queryer.queries) != 0 {
		t.Fatalf("drifted crash evidence queries = %d", len(queryer.queries))
	}
}

func TestSchema56PostgresExternalAdminPlaneControlSessionTerminationRefusesDrift(
	t *testing.T,
) {
	selector, evidence, admin, sessions :=
		schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	tests := []struct {
		name   string
		mutate func(*schema56PostgresExternalAdminPlaneSelector, *schema56PostgresExternalAdminPlaneLeaseEvidence, *postgresControlSessionIdentity, []postgresControlSessionIdentity)
	}{
		{name: "open admission", mutate: func(_ *schema56PostgresExternalAdminPlaneSelector, evidence *schema56PostgresExternalAdminPlaneLeaseEvidence, _ *postgresControlSessionIdentity, _ []postgresControlSessionIdentity) {
			evidence.admissionClosed = false
			evidence.factsSHA256 = schema56PostgresExternalAdminPlaneLeaseEvidenceSHA256(*evidence)
		}},
		{name: "roster digest", mutate: func(selector *schema56PostgresExternalAdminPlaneSelector, _ *schema56PostgresExternalAdminPlaneLeaseEvidence, _ *postgresControlSessionIdentity, _ []postgresControlSessionIdentity) {
			selector.controlSessionsSHA256 = sha256.Sum256([]byte("drift"))
		}},
		{name: "order", mutate: func(_ *schema56PostgresExternalAdminPlaneSelector, _ *schema56PostgresExternalAdminPlaneLeaseEvidence, _ *postgresControlSessionIdentity, sessions []postgresControlSessionIdentity) {
			sessions[0], sessions[1] = sessions[1], sessions[0]
		}},
		{name: "host admin included", mutate: func(_ *schema56PostgresExternalAdminPlaneSelector, _ *schema56PostgresExternalAdminPlaneLeaseEvidence, admin *postgresControlSessionIdentity, sessions []postgresControlSessionIdentity) {
			sessions[0].PID = admin.PID
			sessions[0].BackendStart = admin.BackendStart
		}},
		{name: "cluster control target", mutate: func(selector *schema56PostgresExternalAdminPlaneSelector, _ *schema56PostgresExternalAdminPlaneLeaseEvidence, _ *postgresControlSessionIdentity, sessions []postgresControlSessionIdentity) {
			sessions[0].DatabaseOID = selector.targetDatabaseOID
			sessions[0].DatabaseName = selector.targetDatabaseName
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actualSelector := selector
			actualEvidence := evidence
			actualAdmin := admin
			actualSessions := append([]postgresControlSessionIdentity(nil), sessions...)
			test.mutate(&actualSelector, &actualEvidence, &actualAdmin, actualSessions)
			queryer := &schema56PostgresExternalAdminPlaneControlSessionTerminationQueryTestCandidate{}
			if err := schema56PostgresExternalAdminPlaneTerminateExactControlSessionsPostgresCandidate(
				context.Background(), queryer, actualSelector, actualEvidence, actualAdmin, actualSessions,
			); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
				t.Fatalf("error = %v", err)
			}
			if len(queryer.queries) != 0 {
				t.Fatalf("queries = %d", len(queryer.queries))
			}
		})
	}
}

func schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(
	t *testing.T,
) (
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresExternalAdminPlaneLeaseEvidence,
	postgresControlSessionIdentity,
	[]postgresControlSessionIdentity,
) {
	t.Helper()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	sessions := []postgresControlSessionIdentity{
		validPostgresControlSessionIdentity(
			postgresControlSessionClusterControl, 2105, 5, "postgres",
		),
		validPostgresControlSessionIdentity(
			postgresControlSessionMigrationDriver, 2102,
			selector.targetDatabaseOID, selector.targetDatabaseName,
		),
		validPostgresControlSessionIdentity(
			postgresControlSessionOuterOperationLock, 2101,
			selector.targetDatabaseOID, selector.targetDatabaseName,
		),
		validPostgresControlSessionIdentity(
			postgresControlSessionPreflightControlA, 2103,
			selector.targetDatabaseOID, selector.targetDatabaseName,
		),
		validPostgresControlSessionIdentity(
			postgresControlSessionPreflightControlB, 2104,
			selector.targetDatabaseOID, selector.targetDatabaseName,
		),
	}
	for index := range sessions {
		sessions[index].ClusterSystemIdentifier = selector.clusterSystemID
	}
	selector.controlSessionsSHA256 =
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(sessions)
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector,
		sha256.Sum256([]byte("termination-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	admin := postgresControlSessionIdentity{
		Name:                    schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
		PID:                     2199,
		BackendStart:            time.Unix(1_700_000_000, 0).UTC(),
		ApplicationName:         "w2cpay/schema56-host-agent-credential-candidate",
		SessionUser:             "postgres",
		CurrentUser:             "postgres",
		DatabaseOID:             selector.targetDatabaseOID,
		DatabaseName:            selector.targetDatabaseName,
		ClusterSystemIdentifier: selector.clusterSystemID,
	}
	return selector, evidence, admin, sessions
}
