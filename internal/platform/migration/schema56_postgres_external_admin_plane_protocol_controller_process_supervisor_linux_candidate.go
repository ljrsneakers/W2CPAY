//go:build linux

package migration

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// RunSchema56PostgresExternalAdminPlaneProtocolControllerHostCoordinatorCandidate
// runs the candidate remote host-coordinator endpoint backed by the fixed
// peer-UID-authenticated local root host-agent. It accepts no caller-supplied
// address, socket, SQL, identity or credential and registers no migration.
func RunSchema56PostgresExternalAdminPlaneProtocolControllerHostCoordinatorCandidate(
	ctx context.Context,
) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() <= 0 {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessWithLinuxHostAgentCandidate(ctx)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	termination := make(chan os.Signal, 1)
	signal.Notify(termination, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(termination)
	return superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
		ctx, process, termination,
	)
}

// runSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessCandidate
// is the final package-private Linux supervisor seam. It still requires a real
// caller-supplied coordinator and is not referenced by a command or registry.
func runSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessCandidate(
	ctx context.Context,
	coordinator schema56PostgresExternalAdminPlaneHostCoordinatorCandidate,
) error {
	process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessCandidate(ctx, coordinator)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	termination := make(chan os.Signal, 1)
	signal.Notify(termination, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(termination)
	return superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
		ctx, process, termination,
	)
}

func runSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessWithPostgresHostActuatorCandidate(
	ctx context.Context,
	actuator schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate,
) error {
	process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessWithPostgresHostActuatorCandidate(
		ctx, actuator,
	)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	termination := make(chan os.Signal, 1)
	signal.Notify(termination, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(termination)
	return superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
		ctx, process, termination,
	)
}
