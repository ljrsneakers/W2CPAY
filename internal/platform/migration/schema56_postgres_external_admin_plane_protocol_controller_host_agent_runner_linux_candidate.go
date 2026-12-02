//go:build linux

package migration

import (
	"context"
	"net"
	"os"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentListenerClaimCandidate func() (
	*net.UnixListener,
	error,
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceBuildCandidate func(
	*net.UnixListener,
) (schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate, error)

// RunSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentCandidate
// runs only the explicitly candidate root host-agent service from one strict
// systemd socket-activation descriptor. It registers no migration descriptor,
// grants no Schema 56 authority and cannot re-open PostgreSQL admission.
func RunSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentCandidate(
	ctx context.Context,
) error {
	return runSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentCandidate(
		ctx,
		os.Geteuid(),
		claimSchema56PostgresExternalAdminPlaneProtocolControllerCurrentHostAgentSystemdListenerCandidate,
		func(listener *net.UnixListener) (
			schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate,
			error,
		) {
			return newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentRootHostAgentServiceCandidate(listener)
		},
	)
}

func runSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentCandidate(
	ctx context.Context,
	effectiveUID int,
	claim schema56PostgresExternalAdminPlaneProtocolControllerHostAgentListenerClaimCandidate,
	build schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceBuildCandidate,
) error {
	if ctx == nil || ctx.Err() != nil || effectiveUID != 0 || claim == nil || build == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	listener, err := claim()
	if err != nil || listener == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	service, err := build(listener)
	if err != nil || schema56PostgresExternalAdminPlaneNilInterface(service) {
		_ = listener.Close()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	// Signal handling belongs to the command's context. Keeping this channel
	// open makes parent cancellation the sole termination authority here.
	termination := make(chan os.Signal)
	if superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
		ctx, service, termination,
	) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}
