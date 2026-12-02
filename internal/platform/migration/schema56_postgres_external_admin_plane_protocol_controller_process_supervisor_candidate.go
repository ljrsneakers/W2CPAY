package migration

import (
	"context"
	"os"
	"time"
)

const schema56PostgresExternalAdminPlaneProtocolControllerProcessShutdownTimeoutCandidate = 30 * time.Second

type schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate interface {
	serve() error
	shutdown(context.Context) error
}

// superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
// runs exactly one process lifecycle. Parent cancellation and an explicitly
// supplied termination signal both use a detached bounded shutdown context so
// cancellation cannot skip HTTP/bridge/listener/database cleanup.
func superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
	ctx context.Context,
	process schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate,
	termination <-chan os.Signal,
) error {
	if ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(process) || termination == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- process.serve() }()

	var serveErr error
	select {
	case serveErr = <-serveResult:
	case <-ctx.Done():
	case _, open := <-termination:
		if !open {
			serveErr = errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
		}
	}
	shutdownContext, cancel := context.WithTimeout(
		context.Background(),
		schema56PostgresExternalAdminPlaneProtocolControllerProcessShutdownTimeoutCandidate,
	)
	defer cancel()
	if err := process.shutdown(shutdownContext); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	if serveErr == nil {
		select {
		case serveErr = <-serveResult:
		case <-shutdownContext.Done():
			return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
		}
	}
	if serveErr != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	return nil
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate)(nil)
