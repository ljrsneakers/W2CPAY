//go:build linux

package migration

import (
	"net"
	"os"
)

const schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdNameCandidate = "schema56-control-session-attestor"

// claimSchema56PostgresExternalAdminPlaneProtocolControllerCurrentControlSessionAttestorSystemdListenerCandidate
// is intentionally package-private. A future reviewed Schema 56 migration
// process may claim this descriptor only after it owns the exact five physical
// control sessions. This helper does not construct that control plane.
func claimSchema56PostgresExternalAdminPlaneProtocolControllerCurrentControlSessionAttestorSystemdListenerCandidate() (
	*net.UnixListener,
	error,
) {
	effectiveUID := os.Geteuid()
	file := os.NewFile(
		uintptr(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdFileDescriptorCandidate),
		schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdNameCandidate,
	)
	if file == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return claimSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdListenerCandidate(
		file,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSocketCandidate,
		effectiveUID,
		os.Getpid(),
		os.LookupEnv,
		os.Unsetenv,
	)
}

func claimSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdListenerCandidate(
	file *os.File,
	expectedPath string,
	effectiveUID int,
	processID int,
	lookup schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentLookupCandidate,
	unset schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate,
) (*net.UnixListener, error) {
	if effectiveUID <= 0 || uint64(effectiveUID) > uint64(^uint32(0)) {
		if file != nil {
			_ = file.Close()
		}
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return claimSchema56PostgresExternalAdminPlaneProtocolControllerSystemdUnixListenerCandidate(
		file,
		expectedPath,
		schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdNameCandidate,
		uint32(effectiveUID),
		0o600,
		processID,
		lookup,
		unset,
	)
}
