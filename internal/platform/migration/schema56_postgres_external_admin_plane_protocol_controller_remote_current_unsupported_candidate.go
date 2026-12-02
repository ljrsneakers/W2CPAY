//go:build !linux

package migration

import "context"

func newSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCurrentProcessCandidate(
	context.Context,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate, error) {
	return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
}
