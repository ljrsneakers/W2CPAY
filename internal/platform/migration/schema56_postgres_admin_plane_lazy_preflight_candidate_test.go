package migration

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSchema56PostgresAdminPlaneLazyPreflightBuildsInsidePrepareAndDelegatesCandidate(
	t *testing.T,
) {
	plane, selector := schema56PostgresAdminPlaneLazyPreflightTestPlaneCandidate(t)
	root := &schema56PostgresExternalAdminPlaneRootFake{}
	held := &schema56PostgresAdminPlaneLeaseHeldInnerFakeCandidate{}
	var (
		buildCalls int
		scopeCalls int
		heldCalls  int
	)
	preflight := &schema56PostgresAdminPlaneLazyPreflightCandidate{
		runContext:        context.Background(),
		targetDatabaseDSN: "postgres://w2cpay_owner:01234567890123456789012345678901@database.example:5432/w2cpay",
		selector:          selector,
		root:              root,
		buildPlane: func(
			ctx context.Context,
			config schema56PostgresControlPlaneConfig,
		) (*schema56PostgresControlPlane, error) {
			buildCalls++
			if ctx == nil || ctx.Err() != nil ||
				config.TargetDatabaseDSN == "" ||
				config.ClusterControlDatabase != "postgres" ||
				config.ExpectedMigrationRole != schema56PostgresExpectedMigrationRole {
				return nil, errSchema56PostgresAdminPlaneLazyPreflightCandidate
			}
			return plane, nil
		},
		runAttestorScope: func(
			ctx context.Context,
			gotPlane *schema56PostgresControlPlane,
			gotSelector schema56PostgresExternalAdminPlaneSelector,
			operation func(context.Context) error,
		) error {
			scopeCalls++
			if gotPlane != plane || gotSelector != selector || operation == nil {
				return errSchema56PostgresAdminPlaneLazyPreflightCandidate
			}
			return operation(ctx)
		},
		buildHeld: func(
			ctx context.Context,
			provider *schema56PostgresExternalAdminPlaneProviderCandidate,
		) (schema56PostgresAdminPlaneLazyHeldPreflightCandidate, error) {
			heldCalls++
			if ctx == nil || ctx.Err() != nil || provider == nil ||
				provider.selector != selector || provider.chain == nil ||
				provider.chain.controlPlane != plane || provider.root != root {
				return nil, errSchema56PostgresAdminPlaneLazyPreflightCandidate
			}
			return held, nil
		},
	}
	input := forwardPreflightInput{
		Current: 55, Target: 56, Authorized: 56, Candidate: true,
	}
	receipt, err := preflight.Prepare(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if buildCalls != 1 || scopeCalls != 1 || heldCalls != 1 {
		t.Fatalf("build/scope/held calls = %d/%d/%d", buildCalls, scopeCalls, heldCalls)
	}
	if _, err := preflight.Prepare(context.Background(), input); !errors.Is(
		err,
		errSchema56PostgresAdminPlaneLazyPreflightCandidate,
	) {
		t.Fatalf("duplicate Prepare error = %v", err)
	}
	if err := preflight.VerifyCommittedStop(
		context.Background(), receipt, forwardPreflightBeforeDirtyMarker,
	); err != nil {
		t.Fatal(err)
	}
	if err := preflight.ResolveCommittedMarker(
		context.Background(), receipt, forwardCommittedMarkerDirty,
	); err != nil {
		t.Fatal(err)
	}
	if err := preflight.VerifyCommittedStop(
		context.Background(), receipt, forwardPreflightBeforeCleanMarker,
	); err != nil {
		t.Fatal(err)
	}
	if err := preflight.ResolveCommittedMarker(
		context.Background(), receipt, forwardCommittedMarkerClean,
	); err != nil {
		t.Fatal(err)
	}
	record, err := preflight.currentRecord()
	if err != nil || record.phase != schema56PostgresAdminPlaneDurableClean56 {
		t.Fatalf("final record = %#v/%v", record, err)
	}
	if err := preflight.Close(); err != nil {
		t.Fatal(err)
	}
	if err := preflight.Close(); err != nil {
		t.Fatalf("idempotent Close error = %v", err)
	}
	plane.mu.RLock()
	closed := plane.closed
	plane.mu.RUnlock()
	if !closed {
		t.Fatal("lazy preflight did not close its control plane")
	}
}

func TestSchema56PostgresAdminPlaneLazyPreflightRejectsRosterSpliceCandidate(
	t *testing.T,
) {
	plane, selector := schema56PostgresAdminPlaneLazyPreflightTestPlaneCandidate(t)
	selector.controlSessionsSHA256[0] ^= 0xff
	if err := validateSchema56PostgresAdminPlaneLazyControlPlaneCandidate(
		plane,
		selector,
	); !errors.Is(err, errSchema56PostgresAdminPlaneLazyPreflightCandidate) {
		t.Fatalf("roster splice error = %v", err)
	}
	if err := plane.Close(); err != nil {
		t.Fatal(err)
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func schema56PostgresAdminPlaneLazyPreflightTestPlaneCandidate(
	t *testing.T,
) (*schema56PostgresControlPlane, schema56PostgresExternalAdminPlaneSelector) {
	t.Helper()
	pair, target := schema56ControlPlaneTestPair(t)
	identities := schema56ControlPlaneTestOwnedIdentities(target)
	plane, err := newSchema56PostgresControlPlaneWithOpener(
		context.Background(),
		pair,
		target,
		schema56ControlPlaneTestProtectedCapabilities(t, pair),
		"postgres",
		schema56PostgresExpectedMigrationRole,
		schema56ControlPlaneTestConfigs(t),
		func(
			_ context.Context,
			_ *pgx.ConnConfig,
			name postgresControlSessionName,
			_ string,
		) (*schema56OwnedPostgresControlSession, error) {
			return schema56ControlPlaneTestOwnedSession(
				identities[name], target, func() error { return nil },
			), nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	plane.sessions[0].connection = &sql.Conn{}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = target.ClusterSystemIdentifier
	selector.targetDatabaseOID = target.DatabaseOID
	selector.targetDatabaseName = target.DatabaseName
	selector.controlSessionsSHA256 =
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(plane.identities.all())
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		t.Fatal("lazy test selector is invalid")
	}
	return plane, selector
}
