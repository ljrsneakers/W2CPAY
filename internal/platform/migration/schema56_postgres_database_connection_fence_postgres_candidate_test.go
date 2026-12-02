package migration

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchema56DatabaseConnectionFencePostgresDependenciesCandidateDerivesOnlyFromControlPlane(
	t *testing.T,
) {
	plane := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorTestPlane(t)
	defer func() { _ = plane.Close() }()
	for _, session := range plane.sessions {
		session.connection = &sql.Conn{}
	}
	dependencies, err := newSchema56DatabaseConnectionFencePostgresDependenciesCandidate(
		context.Background(), plane,
	)
	if err != nil {
		t.Fatal(err)
	}
	if dependencies.input.TargetDatabaseOID != plane.target.DatabaseOID ||
		dependencies.input.TargetDatabaseName != plane.target.DatabaseName ||
		dependencies.input.ClusterSystemIdentifier != plane.target.ClusterSystemIdentifier ||
		dependencies.input.TargetDatabaseOwner == "" || dependencies.executor == nil ||
		dependencies.resolverA == nil || dependencies.resolverB == nil {
		t.Fatalf("derived dependencies = %#v", dependencies)
	}
	executor, ok := dependencies.executor.(*schema56DatabaseConnectionFencePostgresExecutorCandidate)
	if !ok || executor.session.identity.Name != postgresControlSessionClusterControl {
		t.Fatalf("executor = %#v", dependencies.executor)
	}
	resolverA, ok := dependencies.resolverA.(*schema56DatabaseConnectionFencePostgresResolverCandidate)
	if !ok || resolverA.session.identity != dependencies.input.PreflightControlA {
		t.Fatalf("resolver A = %#v", dependencies.resolverA)
	}
	resolverB, ok := dependencies.resolverB.(*schema56DatabaseConnectionFencePostgresResolverCandidate)
	if !ok || resolverB.session.identity != dependencies.input.PreflightControlB {
		t.Fatalf("resolver B = %#v", dependencies.resolverB)
	}
}

func TestSchema56DatabaseConnectionFencePostgresCandidatePinsCompiledSQLAndTarget(t *testing.T) {
	session := &schema56OwnedPostgresControlSession{
		identity:   postgresControlSessionIdentity{Name: postgresControlSessionClusterControl},
		connection: &sql.Conn{},
	}
	executor, err := newSchema56DatabaseConnectionFencePostgresExecutorCandidate(session, "w2cpay")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executor.ObserveClusterControlReadiness(context.Background(), "SELECT 1"); !errors.Is(err, errSchema56DatabaseConnectionFencePostgresCandidate) {
		t.Fatalf("unapproved readiness SQL error = %v", err)
	}
	if err := executor.ExecuteDatabaseConnectionFence(context.Background(), "ALTER DATABASE other ALLOW_CONNECTIONS true"); !errors.Is(err, errSchema56DatabaseConnectionFencePostgresCandidate) {
		t.Fatalf("unapproved mutation SQL error = %v", err)
	}
	resolverSession := &schema56OwnedPostgresControlSession{
		identity:   postgresControlSessionIdentity{Name: postgresControlSessionPreflightControlA},
		connection: &sql.Conn{},
	}
	resolver, err := newSchema56DatabaseConnectionFencePostgresResolverCandidate(
		resolverSession, 16384, "w2cpay",
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		query     string
		arguments []any
	}{
		{query: "SELECT 1", arguments: []any{int64(16384), "w2cpay"}},
		{query: schema56DatabaseConnectionFenceTruthSQL, arguments: []any{int64(16385), "w2cpay"}},
		{query: schema56DatabaseConnectionFenceTruthSQL, arguments: []any{int64(16384), "other"}},
	} {
		if _, err := resolver.ResolveFreshDatabaseConnectionTruth(
			context.Background(), test.query, test.arguments...,
		); !errors.Is(err, errSchema56DatabaseConnectionFencePostgresCandidate) {
			t.Fatalf("unapproved resolver input error = %v", err)
		}
	}
}

func TestSchema56DatabaseConnectionFencePostgresDependenciesCandidateRejectsClosedOrIncompletePlane(
	t *testing.T,
) {
	if _, err := newSchema56DatabaseConnectionFencePostgresDependenciesCandidate(
		context.Background(), nil,
	); !errors.Is(err, errSchema56DatabaseConnectionFencePostgresCandidate) {
		t.Fatalf("nil plane error = %v", err)
	}
	plane := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorTestPlane(t)
	for _, session := range plane.sessions {
		session.connection = &sql.Conn{}
	}
	plane.sessions[0].connection = nil
	if _, err := newSchema56DatabaseConnectionFencePostgresDependenciesCandidate(
		context.Background(), plane,
	); !errors.Is(err, errSchema56DatabaseConnectionFencePostgresCandidate) {
		t.Fatalf("missing connection error = %v", err)
	}
	if err := plane.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := newSchema56DatabaseConnectionFencePostgresDependenciesCandidate(
		context.Background(), plane,
	); !errors.Is(err, errSchema56DatabaseConnectionFencePostgresCandidate) {
		t.Fatalf("closed plane error = %v", err)
	}
}

func TestSchema56DatabaseConnectionFencePostgresDependenciesCandidateHasOnlyFixedStopChainComposer(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	const constructor = "newSchema56DatabaseConnectionFencePostgresDependenciesCandidate"
	composerCount := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" ||
			strings.HasSuffix(entry.Name(), "_test.go") ||
			entry.Name() == "schema56_postgres_database_connection_fence_postgres_candidate.go" {
			continue
		}
		source, readErr := os.ReadFile(entry.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		count := strings.Count(string(source), constructor)
		if entry.Name() == "schema56_postgres_admin_plane_stop_chain.go" {
			composerCount += count
			continue
		}
		if count != 0 {
			t.Fatalf("unexpected production-source connection-fence composer in %s", entry.Name())
		}
	}
	if composerCount != 1 {
		t.Fatalf("fixed stop-chain connection composer count = %d, want 1", composerCount)
	}
}
