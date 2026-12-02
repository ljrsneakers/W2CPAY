//go:build linux

package migration

import (
	"context"
	"net"
	"os"
)

func newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentRootHostAgentServiceCandidate(
	listener *net.UnixListener,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate, error) {
	if os.Geteuid() != 0 || listener == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerCurrentHostAgentConfigCandidate()
	if err != nil {
		return nil, err
	}
	defer config.closeCandidate()
	actuator, err := newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentRootHostActuatorCandidate(config)
	if err != nil {
		return nil, err
	}
	server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerWithPasswordNullCandidate(
		actuator, actuator,
	)
	if err != nil {
		return nil, err
	}
	expectedControllerUID := config.manifest.ControllerUID
	return newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
		listener,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketCandidate,
		func(ctx context.Context, connection *net.UnixConn) error {
			return server.serveLinuxConnectionCandidate(ctx, connection, expectedControllerUID)
		},
	)
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorServiceCandidate(
	ctx context.Context,
	listener *net.UnixListener,
	plane *schema56PostgresControlPlane,
	selector schema56PostgresExternalAdminPlaneSelector,
	expectedControllerUID uint32,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate, error) {
	if ctx == nil || ctx.Err() != nil || listener == nil || expectedControllerUID == 0 ||
		uint32(os.Geteuid()) != expectedControllerUID {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerFromPlaneCandidate(
		ctx, plane, selector,
	)
	if err != nil {
		return nil, err
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
		listener,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSocketCandidate,
		func(connectionContext context.Context, connection *net.UnixConn) error {
			return server.serveLinuxConnectionCandidate(connectionContext, connection, expectedControllerUID)
		},
	)
}
