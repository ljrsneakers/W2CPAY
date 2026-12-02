//go:build linux

package migration

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// RunSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCandidate owns
// the candidate controller's inbound mTLS endpoint, PostgreSQL journal/session
// state, and outbound reciprocal-mTLS remote host-coordinator client. All
// addresses, identities and credentials still come only from the fixed
// protected-file manifests. This entry point does not register Schema 56.
func RunSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCandidate(
	ctx context.Context,
) error {
	return runSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCurrentProcessCandidate(ctx)
}

// runSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCurrentProcessCandidate
// owns the fixed remote coordinator client and uses the reviewed generic
// signal supervisor. It remains unregistered.
func runSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCurrentProcessCandidate(
	ctx context.Context,
) error {
	process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRemoteCurrentProcessCandidate(ctx)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	termination := make(chan os.Signal, 1)
	signal.Notify(termination, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(termination)
	return superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
		ctx, process, termination,
	)
}
