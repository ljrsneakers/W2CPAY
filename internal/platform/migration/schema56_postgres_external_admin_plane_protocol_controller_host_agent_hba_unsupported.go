//go:build !linux

package migration

import "crypto/sha256"

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReplaceHBALinuxCandidate(
	string,
	[]byte,
	uint32,
) ([sha256.Size]byte, error) {
	return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
}
