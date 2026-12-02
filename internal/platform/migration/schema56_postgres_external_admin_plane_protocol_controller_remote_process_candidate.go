package migration

import (
	"context"
	"errors"
	"sync"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller remote process candidate refused",
)

// schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
// owns the outbound authenticated client in addition to the inbound controller
// process. Shutdown drains inbound handlers and host-root ownership first, then
// closes the outbound client. It registers no command or migration descriptor.
type schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate struct {
	process     schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate
	client      *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	coordinator *schema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate

	shutdownMu sync.Mutex
	closed     bool
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate(
	ctx context.Context,
	processConfig schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate,
	remoteConfig schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate, error) {
	if ctx == nil || ctx.Err() != nil ||
		processConfig.runtimeConfig.externalAuthoritySHA256 == ([32]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(remoteConfig.clientConfig)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	closeClient := true
	defer func() {
		if closeClient {
			schema56PostgresExternalAdminPlaneProtocolControllerCloseRemoteClientCandidate(client)
		}
	}()
	transport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(
		client, remoteConfig.resolveTimeout, remoteConfig.resolveAttempts,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	coordinator, err := newSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate(
		transport, processConfig.runtimeConfig.externalAuthoritySHA256,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
		ctx, processConfig, coordinator,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	closeClient = false
	return &schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate{
		process: process, client: client, coordinator: coordinator,
	}, nil
}

func (process *schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate) serve() error {
	if process == nil || schema56PostgresExternalAdminPlaneNilInterface(process.process) ||
		process.client == nil || process.coordinator == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	if err := process.process.serve(); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	return nil
}

func (process *schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate) shutdown(
	ctx context.Context,
) error {
	if process == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	process.shutdownMu.Lock()
	defer process.shutdownMu.Unlock()
	if process.closed {
		return nil
	}
	if schema56PostgresExternalAdminPlaneNilInterface(process.process) || process.client == nil ||
		process.coordinator == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	processErr := process.process.shutdown(ctx)
	clientErr := process.client.close(ctx)
	if processErr != nil || clientErr != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate
	}
	process.closed = true
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerCloseRemoteClientCandidate(
	client *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate,
) {
	if client == nil {
		return
	}
	ctx, cancel := context.WithTimeout(
		context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout,
	)
	defer cancel()
	_ = client.close(ctx)
}
