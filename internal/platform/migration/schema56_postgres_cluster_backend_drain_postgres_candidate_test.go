package migration

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSchema56PostgresClusterBackendDrainPostgresDependenciesCandidateRequiresPhaseScopedPlaneAndReceipt(
	t *testing.T,
) {
	input := schema56PostgresClusterBackendDrainValidInput(t)
	plane := &schema56PostgresControlPlane{
		sessions: [3]*schema56OwnedPostgresControlSession{
			{
				name:       postgresControlSessionPreflightControlA,
				identity:   input.ClusterAdmissionFenceReceipt.preflightControlA,
				connection: &sql.Conn{},
			},
			{
				name:       postgresControlSessionPreflightControlB,
				identity:   input.ClusterAdmissionFenceReceipt.preflightControlB,
				connection: &sql.Conn{},
			},
			{
				name:       postgresControlSessionClusterControl,
				identity:   input.ClusterAdmissionFenceReceipt.clusterControl,
				connection: &sql.Conn{},
			},
		},
		target: input.OuterOperationLock,
	}
	outer, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.OuterOperationLock,
		migrationOperationLockKey,
		true,
		func(context.Context) (schema56ProtectedPostgresControlSessionAttestation, error) {
			return schema56ProtectedTestAttestation(input.OuterOperationLock), nil
		},
		nil,
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	outer.heldAttestationFn = func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		func(),
		error,
	) {
		return schema56ProtectedTestAttestation(input.OuterOperationLock), func() {}, nil
	}
	outer.clusterBackendDrainLiveFn = func(context.Context) (
		schema56PostgresClusterBackendDrainLiveSession,
		error,
	) {
		return schema56PostgresClusterBackendDrainLiveSession{}, nil
	}
	migration, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.MigrationDriver,
		migrationOperationLockKey,
		true,
		func(context.Context) (schema56ProtectedPostgresControlSessionAttestation, error) {
			return schema56ProtectedTestAttestation(input.MigrationDriver), nil
		},
		func(context.Context, []any) (schema56PostgresTargetBackendDrainObservation, error) {
			return schema56PostgresTargetBackendDrainObservation{}, nil
		},
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	migration.clusterBackendDrainLiveFn = func(context.Context) (
		schema56PostgresClusterBackendDrainLiveSession,
		error,
	) {
		return schema56PostgresClusterBackendDrainLiveSession{}, nil
	}
	migration.clusterBackendDrainObservationFn = func(context.Context, []any) (
		schema56PostgresClusterBackendDrainObservation,
		error,
	) {
		return schema56PostgresClusterBackendDrainObservation{}, nil
	}
	migration.clusterBackendDrainSignallingFn = func(context.Context, []any) (
		schema56PostgresClusterBackendDrainSignalObservation,
		error,
	) {
		return schema56PostgresClusterBackendDrainSignalObservation{}, nil
	}
	baseCtx, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		context.Background(),
		outer,
		migration,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate(
		baseCtx,
		plane,
		input.ClusterAdmissionFenceReceipt,
	); !errors.Is(err, errSchema56PostgresClusterBackendDrainPostgresCandidate) {
		t.Fatalf("base capability context error = %v", err)
	}
	phaseCtx, revoke, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(baseCtx)
	if err != nil {
		t.Fatal(err)
	}
	phaseCtx = context.WithValue(
		phaseCtx,
		schema56PostgresClusterBackendDrainHostAdminContextKeyCandidate{},
		schema56PostgresClusterBackendDrainHostAdminContextCandidate{
			identity: input.HostAdminSession,
			digest:   input.HostAdminSessionSHA256,
			attest: func(context.Context) (postgresControlSessionIdentity, error) {
				return input.HostAdminSession, nil
			},
		},
	)
	dependencies, err := newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate(
		phaseCtx,
		plane,
		input.ClusterAdmissionFenceReceipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	if dependencies.executor == nil ||
		!reflect.DeepEqual(dependencies.input, input) {
		t.Fatalf("derived dependencies = %#v", dependencies)
	}
	revoke()
	if _, err := newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate(
		phaseCtx,
		plane,
		input.ClusterAdmissionFenceReceipt,
	); !errors.Is(err, errSchema56PostgresClusterBackendDrainPostgresCandidate) {
		t.Fatalf("revoked phase error = %v", err)
	}
}

func TestSchema56PostgresClusterBackendDrainPostgresCandidatePinsCompiledPlans(t *testing.T) {
	input := schema56PostgresClusterBackendDrainValidInput(t)
	executor := &schema56PostgresClusterBackendDrainPostgresExecutorCandidate{input: input}
	if _, err := executor.ObserveFreshClusterBackendDrainRound(
		context.Background(),
		"SELECT 1",
	); !errors.Is(err, errSchema56PostgresClusterBackendDrainPostgresCandidate) {
		t.Fatalf("unapproved observe SQL error = %v", err)
	}
	candidate := schema56PostgresClusterBackendDrainValidCandidate(input, 999)
	arguments := schema56PostgresClusterBackendDrainSignalArguments(
		schema56PostgresClusterBackendDrainArguments(input),
		candidate,
	)
	arguments[0] = "9999999999999999999"
	if _, err := executor.SignalExactClusterBackendCandidate(
		context.Background(),
		schema56PostgresClusterBackendDrainSignalSQL,
		arguments...,
	); !errors.Is(err, errSchema56PostgresClusterBackendDrainPostgresCandidate) {
		t.Fatalf("mutated signal fingerprint error = %v", err)
	}
	if strings.Contains(
		errSchema56PostgresClusterBackendDrainPostgresCandidate.Error(),
		"SELECT",
	) {
		t.Fatal("candidate refusal exposed SQL")
	}
}

func TestSchema56PostgresClusterBackendDrainPostgresCandidateWaitIsBounded(t *testing.T) {
	executor := &schema56PostgresClusterBackendDrainPostgresExecutorCandidate{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if err := executor.WaitForNextClusterBackendDrainRound(
		ctx,
		schema56PostgresClusterBackendDrainPollInterval,
	); !errors.Is(err, errSchema56PostgresClusterBackendDrainPostgresCandidate) {
		t.Fatalf("cancelled wait error = %v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("cancelled candidate wait was not bounded")
	}
}

func TestSchema56PostgresClusterBackendDrainPostgresDependenciesCandidateHasOnlyFixedStopChainComposer(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	const constructor = "newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate"
	composerCount := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" ||
			strings.HasSuffix(entry.Name(), "_test.go") ||
			entry.Name() == "schema56_postgres_cluster_backend_drain_postgres_candidate.go" {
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
			t.Fatalf("unexpected production-source cluster-backend composer in %s", entry.Name())
		}
	}
	if composerCount != 1 {
		t.Fatalf("fixed stop-chain cluster-backend composer count = %d, want 1", composerCount)
	}
}
