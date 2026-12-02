//go:build linux

package migration

import (
	"context"
	"net"
	"os"
	"path/filepath"
)

const schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSocketCandidate = "/run/w2cpay/schema56-control-session-attestor.sock"

// The root host-agent trusts only the configured non-root control-plane UID.
// Socket creation and ownership remain service-manager responsibilities.
func newSchema56PostgresExternalAdminPlaneProtocolControllerLinuxHostAgentControlSessionChannelClientCandidate(
	expectedControllerUID uint32,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate, error) {
	if os.Geteuid() != 0 || expectedControllerUID == 0 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	dial := func(ctx context.Context) (net.Conn, error) {
		connection, err := (&net.Dialer{}).DialContext(
			ctx, "unix",
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSocketCandidate,
		)
		if err != nil {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		unixConnection, ok := connection.(*net.UnixConn)
		if !ok || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPeerUIDCandidate(unixConnection) != expectedControllerUID {
			_ = connection.Close()
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		return connection, nil
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate(dial)
}

// The non-root control-plane service accepts only UID 0 and proves that its
// own effective UID matches the deployment's explicit controller UID.
func (server *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate) serveLinuxConnectionCandidate(
	ctx context.Context,
	connection *net.UnixConn,
	expectedControllerUID uint32,
) error {
	if server == nil || connection == nil || expectedControllerUID == 0 ||
		uint32(os.Geteuid()) != expectedControllerUID ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPeerUIDCandidate(connection) != 0 {
		if connection != nil {
			_ = connection.Close()
		}
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return server.serveConnectionCandidate(ctx, connection)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidSocketPathCandidate(
	path string,
) bool {
	return path == schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSocketCandidate &&
		filepath.IsAbs(path) && filepath.Clean(path) == path
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentRootHostActuatorCandidate(
	config schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate, error) {
	attestor, err := newSchema56PostgresExternalAdminPlaneProtocolControllerLinuxHostAgentControlSessionChannelClientCandidate(
		config.manifest.ControllerUID,
	)
	if err != nil {
		return nil, err
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate(config, attestor)
}
