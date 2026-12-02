package migration

import (
	"context"
	"crypto/sha256"
)

// schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate
// is the cooperative truth source behind a future authenticated cross-process
// channel. Each call makes all five already-pinned sessions reattest through
// their own connection/capability; cached identities and pg_stat_activity
// alone cannot satisfy it.
type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate struct {
	plane    *schema56PostgresControlPlane
	selector schema56PostgresExternalAdminPlaneSelector
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	selector schema56PostgresExternalAdminPlaneSelector,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate, error) {
	if ctx == nil || ctx.Err() != nil || plane == nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		plane.target.ClusterSystemIdentifier != selector.clusterSystemID ||
		plane.target.DatabaseOID != selector.targetDatabaseOID ||
		plane.target.DatabaseName != selector.targetDatabaseName {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	snapshot, err := plane.identitySnapshot(ctx)
	if err != nil ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(snapshot.all()) != selector.controlSessionsSHA256 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate{
		plane: plane, selector: selector,
	}, nil
}

func (attestor *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate) attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) ([sha256.Size]byte, error) {
	if attestor == nil || attestor.plane == nil || ctx == nil || ctx.Err() != nil ||
		selector != attestor.selector {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	snapshot, err := attestor.plane.identitySnapshot(ctx)
	if err != nil {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	digest := schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(snapshot.all())
	if digest != selector.controlSessionsSHA256 {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return digest, nil
}
