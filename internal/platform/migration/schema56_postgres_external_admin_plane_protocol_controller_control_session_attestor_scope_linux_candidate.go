//go:build linux

package migration

import (
	"context"
	"os"
)

type schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorOperationCandidate func(
	context.Context,
) error

// withCurrentControlSessionAttestorCandidate keeps the attestor inside the
// lifetime of the control plane that owns C1/C2/K and the two protected
// external-session capabilities. The caller still owns and closes the plane,
// but only after this scope has drained the Unix service.
//
// No production caller exists until a reviewed Schema 56 descriptor constructs
// the five-session plane and supplies the stopped-chain operation.
func (plane *schema56PostgresControlPlane) withCurrentControlSessionAttestorCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	operation schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorOperationCandidate,
) error {
	if plane == nil || ctx == nil || ctx.Err() != nil || operation == nil || os.Geteuid() <= 0 {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	listener, err := claimSchema56PostgresExternalAdminPlaneProtocolControllerCurrentControlSessionAttestorSystemdListenerCandidate()
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	service, err := newSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorServiceCandidate(
		ctx,
		listener,
		plane,
		selector,
		uint32(os.Geteuid()),
	)
	if err != nil {
		_ = listener.Close()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return runSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeCandidate(
		ctx,
		service,
		operation,
	)
}

func runSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeCandidate(
	ctx context.Context,
	service schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate,
	operation schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorOperationCandidate,
) error {
	if ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(service) || operation == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- service.serve() }()
	operationErr := invokeSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorOperationCandidate(
		ctx,
		operation,
	)
	shutdownContext, cancel := context.WithTimeout(
		context.Background(),
		schema56PostgresExternalAdminPlaneProtocolControllerProcessShutdownTimeoutCandidate,
	)
	defer cancel()
	shutdownErr := service.shutdown(shutdownContext)
	var serveErr error
	select {
	case serveErr = <-serveResult:
	case <-shutdownContext.Done():
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if operationErr != nil || shutdownErr != nil || serveErr != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func invokeSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorOperationCandidate(
	ctx context.Context,
	operation schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorOperationCandidate,
) (err error) {
	defer func() {
		if recover() != nil {
			err = errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}()
	return operation(ctx)
}
