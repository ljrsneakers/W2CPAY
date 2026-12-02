//go:build linux

package migration

import (
	"context"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketCandidate = "/run/w2cpay/schema56-controller-host-agent.sock"

// The non-root controller trusts only a root-owned peer on the fixed local
// Unix socket. Socket creation and permissions belong to the service manager;
// this code never removes or replaces a path.
func newSchema56PostgresExternalAdminPlaneProtocolControllerLinuxHostAgentActuatorCandidate() (
	*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate,
	error,
) {
	if os.Geteuid() <= 0 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	dial := func(ctx context.Context) (net.Conn, error) {
		connection, err := (&net.Dialer{}).DialContext(
			ctx, "unix", schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketCandidate,
		)
		if err != nil {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		unixConnection, ok := connection.(*net.UnixConn)
		if !ok || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPeerUIDCandidate(unixConnection) != 0 {
			_ = connection.Close()
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		return connection, nil
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate(dial)
}

// A root host-agent calls this only after accepting a stream from its
// service-manager-owned listener. The controller UID is an explicit deployment
// input and root is never accepted as a controller identity.
func (server *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate) serveLinuxConnectionCandidate(
	ctx context.Context,
	connection *net.UnixConn,
	expectedControllerUID uint32,
) error {
	if server == nil || connection == nil || os.Geteuid() != 0 || expectedControllerUID == 0 ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPeerUIDCandidate(connection) != expectedControllerUID {
		if connection != nil {
			_ = connection.Close()
		}
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return server.serveConnectionCandidate(ctx, connection)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPeerUIDCandidate(
	connection *net.UnixConn,
) uint32 {
	if connection == nil {
		return ^uint32(0)
	}
	raw, err := connection.SyscallConn()
	if err != nil {
		return ^uint32(0)
	}
	uid := ^uint32(0)
	controlErr := raw.Control(func(descriptor uintptr) {
		credentials, credentialErr := unix.GetsockoptUcred(int(descriptor), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if credentialErr == nil && credentials != nil {
			uid = credentials.Uid
		}
	})
	if controlErr != nil {
		return ^uint32(0)
	}
	return uid
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidSocketPathCandidate(path string) bool {
	return path == schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketCandidate &&
		filepath.IsAbs(path) && filepath.Clean(path) == path
}
