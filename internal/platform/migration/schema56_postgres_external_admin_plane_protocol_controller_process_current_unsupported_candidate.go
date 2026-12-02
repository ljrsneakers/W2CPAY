//go:build !linux

package migration

import "context"

func newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessCandidate(
	context.Context,
	schema56PostgresExternalAdminPlaneHostCoordinatorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate, error) {
	return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
}
