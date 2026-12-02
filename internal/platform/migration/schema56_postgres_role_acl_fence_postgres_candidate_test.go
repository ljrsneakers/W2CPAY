package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchema56PostgresRoleACLFencePostgresDependenciesCandidateDerivesClassifierReceiptChain(
	t *testing.T,
) {
	roleInput := schema56PostgresRoleACLFenceValidInput(t)
	connection, cluster, drain := schema56PostgresAdminPlaneAuthorityValidChainReceipts(t, roleInput)
	roleInput.ConnectionFenceReceipt = connection
	roleInput.ClusterBackendDrainSHA256 = drain.factsSHA256
	roleInput.TargetDatabaseOID = connection.targetDatabaseOID
	roleInput.TargetDatabaseName = connection.targetDatabaseName
	roleInput.TargetDatabaseOwner = connection.targetDatabaseOwner
	roleInput.ClusterSystemIdentifier = connection.clusterSystemIdentifier
	roleInput.PreflightControlA = connection.preflightControlA
	roleInput.PreflightControlB = connection.preflightControlB
	roleInput.ClusterControl = connection.clusterControlIdentity
	roleInput.OuterOperationLock = drain.outerOperationLock
	roleInput.MigrationDriver = drain.migrationDriver
	roleInput, err := schema56PostgresRoleACLFenceCanonicalizeInput(roleInput)
	if err != nil {
		t.Fatal(err)
	}
	classifier := schema56PostgresRoleACLFencePostgresClassifierReceiptForTest(
		t,
		roleInput,
		cluster,
		drain,
	)

	outer, migration, phaseCtx := schema56PostgresRoleACLFencePostgresPhaseCapabilitiesForTest(
		t,
		roleInput,
	)
	defer func() {
		outer.phaseLease.revoke()
	}()
	plane := &schema56PostgresControlPlane{
		sessions: [3]*schema56OwnedPostgresControlSession{
			{name: postgresControlSessionPreflightControlA, identity: roleInput.PreflightControlA, connection: &sql.Conn{}},
			{name: postgresControlSessionPreflightControlB, identity: roleInput.PreflightControlB, connection: &sql.Conn{}},
			{name: postgresControlSessionClusterControl, identity: roleInput.ClusterControl, connection: &sql.Conn{}},
		},
		target: roleInput.OuterOperationLock,
	}
	dependencies, err := newSchema56PostgresRoleACLFencePostgresDependenciesCandidate(
		phaseCtx,
		plane,
		connection,
		cluster,
		drain,
		classifier,
	)
	if err != nil {
		t.Fatal(err)
	}
	if dependencies.executor == nil || dependencies.resolverA == nil ||
		dependencies.resolverB == nil ||
		dependencies.input.ClassifierReceiptSHA256 != classifier.factsSHA256 ||
		dependencies.input.ClusterBackendDrainSHA256 != drain.factsSHA256 {
		t.Fatalf("derived role ACL dependencies = %#v", dependencies)
	}

	baseCtx, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		context.Background(),
		func() *schema56ProtectedPostgresControlSessionCapability {
			base := *outer
			base.phaseLease = nil
			return &base
		}(),
		func() *schema56ProtectedPostgresControlSessionCapability {
			base := *migration
			base.phaseLease = nil
			return &base
		}(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newSchema56PostgresRoleACLFencePostgresDependenciesCandidate(
		baseCtx,
		plane,
		connection,
		cluster,
		drain,
		classifier,
	); !errors.Is(err, errSchema56PostgresRoleACLFencePostgresCandidate) {
		t.Fatalf("non-phase constructor error = %v", err)
	}
}

func TestSchema56PostgresRoleACLFencePostgresCandidatePinsMutationAndTruthPlans(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	executor := &schema56PostgresRoleACLFencePostgresExecutorCandidate{
		session: &schema56OwnedPostgresControlSession{
			identity:   input.PreflightControlB,
			connection: &sql.Conn{},
		},
		input: input,
		guard: &schema56PostgresRoleACLFencePostgresAuthorityGuardCandidate{},
	}
	mutation, err := schema56PostgresRoleACLFenceBuildMutation(input)
	if err != nil {
		t.Fatal(err)
	}
	mutation.statements[0] = `ALTER ROLE "w2cpay_owner" LOGIN`
	if err := executor.ExecuteAtomicRoleACLFence(context.Background(), mutation); !errors.Is(
		err,
		errSchema56PostgresRoleACLFencePostgresCandidate,
	) {
		t.Fatalf("mutated role plan error = %v", err)
	}
	resolver := &schema56PostgresRoleACLFencePostgresResolverCandidate{
		session: &schema56OwnedPostgresControlSession{
			identity:   input.PreflightControlA,
			connection: &sql.Conn{},
		},
		input: input,
		guard: &schema56PostgresRoleACLFencePostgresAuthorityGuardCandidate{},
	}
	plan, err := schema56PostgresRoleACLFenceBuildTruthPlan(input)
	if err != nil {
		t.Fatal(err)
	}
	plan.authorizationSQL = "SELECT 'forged'"
	if _, err := resolver.ResolveFreshRoleACLFenceTruth(
		context.Background(),
		plan,
	); !errors.Is(err, errSchema56PostgresRoleACLFencePostgresCandidate) {
		t.Fatalf("mutated truth plan error = %v", err)
	}
}

func TestSchema56PostgresRoleACLFencePostgresDependenciesCandidateHasOnlyFixedStopChainComposer(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	const constructor = "newSchema56PostgresRoleACLFencePostgresDependenciesCandidate"
	composerCount := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" ||
			strings.HasSuffix(entry.Name(), "_test.go") ||
			entry.Name() == "schema56_postgres_role_acl_fence_postgres_candidate.go" {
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
			t.Fatalf("unexpected production-source role ACL composer in %s", entry.Name())
		}
	}
	if composerCount != 1 {
		t.Fatalf("fixed stop-chain role ACL composer count = %d, want 1", composerCount)
	}
}

func schema56PostgresRoleACLFencePostgresClassifierReceiptForTest(
	t *testing.T,
	input schema56PostgresRoleACLFenceInput,
	cluster schema56PostgresClusterAdmissionFenceReceipt,
	drain schema56PostgresClusterBackendDrainReceipt,
) schema56PostgresAdminPlaneAuthorityClassifierReceipt {
	t.Helper()
	writerSet := schema56PostgresAdminPlaneAuthorityWriterSetSHA256(input)
	receipt := schema56PostgresAdminPlaneAuthorityCanonicalizeReceipt(
		schema56PostgresAdminPlaneAuthorityClassifierReceipt{
			targetDatabaseOID:                       input.TargetDatabaseOID,
			targetDatabaseName:                      input.TargetDatabaseName,
			clusterSystemIdentifier:                 input.ClusterSystemIdentifier,
			exactRosterSHA256:                       schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster),
			controlSessionsSHA256:                   schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(drain.allowlistedSessions),
			clusterDrainSHA256:                      drain.factsSHA256,
			aclWriterSetSHA256:                      writerSet,
			queryVersion:                            schema56PostgresAdminPlaneAuthorityClassifierQueryVersion,
			policyVersion:                           schema56PostgresAdminPlaneAuthorityClassifierPolicyVersion,
			queryManifestSHA256:                     schema56PostgresAdminPlaneAuthorityQueryManifestSHA256(),
			policyManifestSHA256:                    schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256(),
			liveRowsSHA256:                          sha256.Sum256([]byte("test-live-authority-rows")),
			decisionsSHA256:                         sha256.Sum256([]byte("test-code-owned-decisions")),
			unknownRowsSHA256:                       schema56CanonicalRowsSHA256(nil),
			refusalRowsSHA256:                       schema56CanonicalRowsSHA256(nil),
			outputFenceSHA256:                       writerSet,
			migrationOwner:                          input.MigrationOwner,
			isolatedObjectOwners:                    input.IsolatedObjectOwners,
			writerCapabilities:                      input.WriterCapabilities,
			writerLogins:                            input.WriterLogins,
			directACLGrantees:                       input.DirectACLGrantees,
			expectedStoppedAuthorizationGraphRows:   input.ExpectedStoppedAuthorizationGraphRows,
			expectedStoppedAuthorizationGraphSHA256: input.ExpectedStoppedAuthorizationGraphSHA256,
		},
	)
	receipt.factsSHA256 = schema56PostgresAdminPlaneAuthorityClassifierReceiptSHA256(receipt)
	if err := schema56PostgresAdminPlaneAuthorityClassifierValidateReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func schema56PostgresRoleACLFencePostgresPhaseCapabilitiesForTest(
	t *testing.T,
	input schema56PostgresRoleACLFenceInput,
) (
	*schema56ProtectedPostgresControlSessionCapability,
	*schema56ProtectedPostgresControlSessionCapability,
	context.Context,
) {
	t.Helper()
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
	outer.heldAttestationFn = func(context.Context) (schema56ProtectedPostgresControlSessionAttestation, func(), error) {
		return schema56ProtectedTestAttestation(input.OuterOperationLock), func() {}, nil
	}
	outer.clusterBackendDrainLiveFn = func(context.Context) (schema56PostgresClusterBackendDrainLiveSession, error) {
		return schema56PostgresClusterBackendDrainLiveSession{Identity: input.OuterOperationLock}, nil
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
	migration.clusterBackendDrainLiveFn = func(context.Context) (schema56PostgresClusterBackendDrainLiveSession, error) {
		return schema56PostgresClusterBackendDrainLiveSession{Identity: input.MigrationDriver}, nil
	}
	base, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		context.Background(), outer, migration,
	)
	if err != nil {
		t.Fatal(err)
	}
	phase, revoke, err := contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(revoke)
	capabilities, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(phase)
	if err != nil {
		t.Fatal(err)
	}
	phaseOuter, _ := capabilities.capability(postgresControlSessionOuterOperationLock)
	phaseMigration, _ := capabilities.capability(postgresControlSessionMigrationDriver)
	return phaseOuter, phaseMigration, phase
}
