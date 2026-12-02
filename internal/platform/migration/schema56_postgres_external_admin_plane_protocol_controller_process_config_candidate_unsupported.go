//go:build !linux

package migration

func schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
	string,
	uint32,
	int64,
) ([]byte, error) {
	return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
}
