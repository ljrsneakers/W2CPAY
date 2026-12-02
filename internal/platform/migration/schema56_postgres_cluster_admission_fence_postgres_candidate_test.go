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

func TestSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidateDerivesOnlyFromPlaneAndReceipt(
	t *testing.T,
) {
	plane := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorTestPlane(t)
	defer func() { _ = plane.Close() }()
	for _, session := range plane.sessions {
		session.connection = &sql.Conn{}
	}
	connectionDependencies, err := newSchema56DatabaseConnectionFencePostgresDependenciesCandidate(
		context.Background(),
		plane,
	)
	if err != nil {
		t.Fatal(err)
	}
	targetReceipt := schema56DatabaseConnectionFenceValidReceiptForTest(
		connectionDependencies.input,
		schema56DatabaseConnectionFenceExecutionReportedSuccess,
	)
	if _, err := newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate(
		context.Background(),
		plane,
		targetReceipt,
	); !errors.Is(err, errSchema56PostgresClusterAdmissionFencePostgresCandidate) {
		t.Fatalf("pre-fence control-plane attestation error = %v", err)
	}
	schema56PostgresClusterAdmissionFencePostgresTestMarkTargetFenced(plane)
	dependencies, err := newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate(
		context.Background(),
		plane,
		targetReceipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	if dependencies.input.TargetConnectionFenceReceipt.factsSHA256 != targetReceipt.factsSHA256 ||
		dependencies.executor == nil || dependencies.resolverA == nil || dependencies.resolverK == nil {
		t.Fatalf("derived dependencies = %#v", dependencies)
	}
	executor, ok := dependencies.executor.(*schema56PostgresClusterAdmissionFencePostgresExecutorCandidate)
	if !ok || executor.session.identity.Name != postgresControlSessionPreflightControlB {
		t.Fatalf("executor = %#v", dependencies.executor)
	}
	resolverA, ok := dependencies.resolverA.(*schema56PostgresClusterAdmissionFencePostgresResolverCandidate)
	if !ok || resolverA.session.identity.Name != postgresControlSessionPreflightControlA {
		t.Fatalf("resolver A = %#v", dependencies.resolverA)
	}
	resolverK, ok := dependencies.resolverK.(*schema56PostgresClusterAdmissionFencePostgresResolverCandidate)
	if !ok || resolverK.session.identity.Name != postgresControlSessionClusterControl {
		t.Fatalf("resolver K = %#v", dependencies.resolverK)
	}
}

func schema56PostgresClusterAdmissionFencePostgresTestMarkTargetFenced(
	plane *schema56PostgresControlPlane,
) {
	for _, session := range plane.sessions {
		identity := session.identity
		attestation := session.attestation
		attestation.TargetAllowsConnections = false
		if identity.DatabaseOID == plane.target.DatabaseOID {
			attestation.DatabaseAllowsConnections = false
		}
		session.reattestFn = func(context.Context) (
			postgresControlSessionIdentity,
			schema56PostgresControlSessionAttestation,
			error,
		) {
			return identity, attestation, nil
		}
	}
}

func TestSchema56PostgresClusterAdmissionFencePostgresCandidatePinsCompiledPlans(t *testing.T) {
	input := schema56PostgresClusterAdmissionFenceUnitInput()
	receipt := input.TargetConnectionFenceReceipt
	executorSession := &schema56OwnedPostgresControlSession{
		identity: receipt.preflightControlB, connection: &sql.Conn{},
	}
	executor, err := newSchema56PostgresClusterAdmissionFencePostgresExecutorCandidate(
		executorSession,
		receipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executor.ObserveClusterAdmissionFenceReadiness(
		context.Background(),
		"SELECT 1",
	); !errors.Is(err, errSchema56PostgresClusterAdmissionFencePostgresCandidate) {
		t.Fatalf("unapproved roster SQL error = %v", err)
	}
	executor.observed = true
	executor.preRoster = schema56PostgresClusterAdmissionFenceUnitPreRoster(receipt)
	badMutation := schema56PostgresClusterAdmissionFenceBuildMutation(receipt, executor.preRoster)
	badMutation.statements[0] = `ALTER DATABASE "postgres" ALLOW_CONNECTIONS true`
	if err := executor.ExecuteAtomicClusterAdmissionFence(
		context.Background(),
		badMutation,
	); !errors.Is(err, errSchema56PostgresClusterAdmissionFencePostgresCandidate) {
		t.Fatalf("unapproved mutation error = %v", err)
	}

	resolverSession := &schema56OwnedPostgresControlSession{
		identity: receipt.preflightControlA, connection: &sql.Conn{},
	}
	resolver, err := newSchema56PostgresClusterAdmissionFencePostgresResolverCandidate(
		resolverSession,
		receipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	plan := schema56PostgresClusterAdmissionFenceBuildTruthPlan(
		receipt,
		schema56PostgresClusterAdmissionFenceUnitPreRoster(receipt),
	)
	plan.query = "SELECT 1"
	if _, err := resolver.ResolveFreshClusterAdmissionFenceTruth(
		context.Background(),
		plan,
	); !errors.Is(err, errSchema56PostgresClusterAdmissionFencePostgresCandidate) {
		t.Fatalf("unapproved truth plan error = %v", err)
	}
}

func TestSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidateRejectsIncompletePlaneOrReceipt(
	t *testing.T,
) {
	input := schema56PostgresClusterAdmissionFenceUnitInput()
	if _, err := newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate(
		context.Background(),
		nil,
		input.TargetConnectionFenceReceipt,
	); !errors.Is(err, errSchema56PostgresClusterAdmissionFencePostgresCandidate) {
		t.Fatalf("nil plane error = %v", err)
	}
	plane := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorTestPlane(t)
	defer func() { _ = plane.Close() }()
	for _, session := range plane.sessions {
		session.connection = &sql.Conn{}
	}
	if _, err := newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate(
		context.Background(),
		plane,
		input.TargetConnectionFenceReceipt,
	); !errors.Is(err, errSchema56PostgresClusterAdmissionFencePostgresCandidate) {
		t.Fatalf("foreign receipt error = %v", err)
	}
}

func TestSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidateHasOnlyFixedStopChainComposer(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	const constructor = "newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate"
	composerCount := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" ||
			strings.HasSuffix(entry.Name(), "_test.go") ||
			entry.Name() == "schema56_postgres_cluster_admission_fence_postgres_candidate.go" {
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
			t.Fatalf("unexpected production-source cluster-admission composer in %s", entry.Name())
		}
	}
	if composerCount != 1 {
		t.Fatalf("fixed stop-chain cluster-admission composer count = %d, want 1", composerCount)
	}
}
