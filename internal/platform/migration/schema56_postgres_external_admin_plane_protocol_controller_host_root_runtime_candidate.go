package migration

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"sync"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller host-root runtime candidate refused",
)

// schema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
// closes the in-package composition seam from one external coordinator through
// the host root and callback bridge to the controller runtime. It owns only the
// derived process lifetime, bridge and HTTP runtime. The caller still owns the
// database, listener and coordinator backend.
//
// Construction does not prove that the supplied coordinator implements real
// cross-process or cross-node ownership. No coordinator implementation is
// registered here, and this candidate has no configuration, command, secret,
// SQL provisioning, listener binding, descriptor or activation path.
type schema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate struct {
	runtime *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	host    *schema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate
	root    *schema56PostgresExternalAdminPlaneHostRootCandidate
	cancel  context.CancelFunc

	shutdownMu sync.Mutex
	closed     bool
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate(
	lifetime context.Context,
	database *sql.DB,
	coordinator schema56PostgresExternalAdminPlaneHostCoordinatorCandidate,
	config schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate, error) {
	if lifetime == nil || lifetime.Err() != nil || database == nil ||
		!schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(config) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	root, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(
		coordinator, config.externalAuthoritySHA256,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	processLifetime, cancel := context.WithCancel(lifetime)
	host, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
		processLifetime, root, config.externalAuthoritySHA256,
	)
	if err != nil {
		cancel()
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	runtime, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate(
		database, host, config,
	)
	if err != nil {
		_ = host.shutdown(context.Background())
		cancel()
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate{
		runtime: runtime,
		host:    host,
		root:    root,
		cancel:  cancel,
	}, nil
}

func (candidate *schema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate) serve(
	listener net.Listener,
) error {
	if candidate == nil || candidate.runtime == nil || candidate.host == nil ||
		candidate.root == nil || candidate.cancel == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	return candidate.runtime.serve(listener)
}

// shutdown first refuses/drains HTTP work, then proves the bridge has no live
// callback-scoped ownership, and only then cancels the derived process
// lifetime. A failed stage remains retryable and never closes the caller-owned
// database or coordinator.
func (candidate *schema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate) shutdown(
	ctx context.Context,
) error {
	if candidate == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	candidate.shutdownMu.Lock()
	defer candidate.shutdownMu.Unlock()
	if candidate.closed {
		return nil
	}
	if candidate.runtime == nil || candidate.host == nil || candidate.root == nil || candidate.cancel == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	if err := candidate.runtime.shutdown(ctx); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	if err := candidate.host.shutdown(ctx); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate
	}
	candidate.cancel()
	candidate.closed = true
	return nil
}
