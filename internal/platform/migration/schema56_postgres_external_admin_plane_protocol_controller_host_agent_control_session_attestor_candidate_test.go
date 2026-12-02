package migration

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate(
	t *testing.T,
) {
	plane := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorTestPlane(t)
	defer func() { _ = plane.Close() }()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = plane.target.ClusterSystemIdentifier
	selector.targetDatabaseOID = plane.target.DatabaseOID
	selector.targetDatabaseName = plane.target.DatabaseName
	selector.controlSessionsSHA256 = schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(
		plane.identities.all(),
	)

	attestor, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate(
		context.Background(), plane, selector,
	)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := attestor.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		context.Background(), selector,
	)
	if err != nil || digest != selector.controlSessionsSHA256 {
		t.Fatalf("cooperative control-session digest = %x, err = %v", digest, err)
	}

	identity := plane.sessions[0].identity
	attestation := plane.sessions[0].attestation
	identity.CurrentUser = "spliced_effective_role"
	attestation.CurrentUser = identity.CurrentUser
	plane.sessions[0].reattestFn = func(context.Context) (
		postgresControlSessionIdentity,
		schema56PostgresControlSessionAttestation,
		error,
	) {
		return identity, attestation, nil
	}
	if _, err := attestor.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		context.Background(), selector,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("effective-role drift error = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorRejectsBindingDriftCandidate(
	t *testing.T,
) {
	plane := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorTestPlane(t)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = plane.target.ClusterSystemIdentifier
	selector.targetDatabaseOID = plane.target.DatabaseOID
	selector.targetDatabaseName = plane.target.DatabaseName
	selector.controlSessionsSHA256 = schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(
		plane.identities.all(),
	)
	drifted := selector
	drifted.controlSessionsSHA256[0] ^= 0xff
	if _, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate(
		context.Background(), plane, drifted,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("constructor binding drift error = %v", err)
	}
	attestor, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate(
		context.Background(), plane, selector,
	)
	if err != nil {
		t.Fatal(err)
	}
	wrongSelector := selector
	wrongSelector.generation++
	if _, err := attestor.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		context.Background(), wrongSelector,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("selector drift error = %v", err)
	}
	if err := plane.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := attestor.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		context.Background(), selector,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("closed-plane error = %v", err)
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorTestPlane(
	t *testing.T,
) *schema56PostgresControlPlane {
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
	return plane
}
