//go:build linux

package migration

import (
	"context"
	"os"
)

// newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessCandidate
// is the Linux deployment seam. It derives the expected protected-file owner
// from the non-root effective UID and accepts no path, DSN, address, target or
// secret as an argument.
func newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessCandidate(
	ctx context.Context,
	coordinator schema56PostgresExternalAdminPlaneHostCoordinatorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate, error) {
	effectiveUID := os.Geteuid()
	if effectiveUID <= 0 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigFromEnvironmentCandidate(
		uint32(effectiveUID),
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(ctx, config, coordinator)
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessWithPostgresHostActuatorCandidate(
	ctx context.Context,
	actuator schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate, error) {
	effectiveUID := os.Geteuid()
	if effectiveUID <= 0 || schema56PostgresExternalAdminPlaneNilInterface(actuator) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigFromEnvironmentCandidate(
		uint32(effectiveUID),
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerProcessWithPostgresHostActuatorCandidate(
		ctx, config, actuator,
	)
}

// This is the first current-process seam that selects the fixed local
// privileged host-agent boundary itself. The controller remains non-root; the
// dialer independently requires the Unix peer to be UID 0 before sending an
// irreversible effect request.
func newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessWithLinuxHostAgentCandidate(
	ctx context.Context,
) (*schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate, error) {
	actuator, err := newSchema56PostgresExternalAdminPlaneProtocolControllerLinuxHostAgentActuatorCandidate()
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessWithPostgresHostActuatorCandidate(
		ctx, actuator,
	)
}
