package migration

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"sync"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller process candidate refused",
)

// schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate is the
// first candidate that owns the controller database pool and TCP listener. The
// coordinator remains caller-owned and must already represent the real
// cross-process/cross-node authority. This value registers no command or
// migration descriptor.
type schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate struct {
	database    *sql.DB
	listener    net.Listener
	composition *schema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate

	shutdownMu sync.Mutex
	closed     bool
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
	ctx context.Context,
	config schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate,
	coordinator schema56PostgresExternalAdminPlaneHostCoordinatorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate, error) {
	if ctx == nil || ctx.Err() != nil || config.listenAddress == "" ||
		!schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(config.runtimeConfig) ||
		!schema56PostgresExternalAdminPlaneProtocolControllerDatabaseConfigValidCandidate(config.databaseConfig) ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	database, err := openSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate(
		ctx, config.databaseConfig,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerProcessFromOwnedDatabaseCandidate(
		ctx, config, database, coordinator,
	)
}

// This is the owned service-side composition seam. The same attested database
// pool backs the operation journal, session ledger and durable host fencing
// store; the caller supplies only the deployment-specific host actuator.
func newSchema56PostgresExternalAdminPlaneProtocolControllerProcessWithPostgresHostActuatorCandidate(
	ctx context.Context,
	config schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate,
	actuator schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate, error) {
	if ctx == nil || ctx.Err() != nil || config.listenAddress == "" ||
		!schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(config.runtimeConfig) ||
		!schema56PostgresExternalAdminPlaneProtocolControllerDatabaseConfigValidCandidate(config.databaseConfig) ||
		schema56PostgresExternalAdminPlaneNilInterface(actuator) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	database, err := openSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate(
		ctx, config.databaseConfig,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate(
		database, config.runtimeConfig.externalAuthoritySHA256,
	)
	if err != nil {
		_ = database.Close()
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	coordinator, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate(
		store, actuator, config.runtimeConfig.externalAuthoritySHA256,
	)
	if err != nil {
		_ = database.Close()
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerProcessFromOwnedDatabaseCandidate(
		ctx, config, database, coordinator,
	)
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerProcessFromOwnedDatabaseCandidate(
	ctx context.Context,
	config schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate,
	database *sql.DB,
	coordinator schema56PostgresExternalAdminPlaneHostCoordinatorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate, error) {
	if ctx == nil || ctx.Err() != nil || database == nil || config.listenAddress == "" ||
		!schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(config.runtimeConfig) ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator) {
		if database != nil {
			_ = database.Close()
		}
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	closeDatabase := true
	defer func() {
		if closeDatabase {
			_ = database.Close()
		}
	}()
	listenConfig := net.ListenConfig{}
	listener, err := listenConfig.Listen(ctx, "tcp", config.listenAddress)
	if err != nil || listener == nil || listener.Addr() == nil ||
		listener.Addr().Network() != "tcp" || listener.Addr().String() != config.listenAddress {
		if listener != nil {
			_ = listener.Close()
		}
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	closeListener := true
	defer func() {
		if closeListener {
			_ = listener.Close()
		}
	}()
	composition, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate(
		ctx, database, coordinator, config.runtimeConfig,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	closeListener = false
	closeDatabase = false
	return &schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate{
		database: database, listener: listener, composition: composition,
	}, nil
}

// serve is deliberately blocking and one-shot. Process supervisors must run it
// in their main execution path and call shutdown when their own signal policy
// requires termination.
func (process *schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate) serve() error {
	if process == nil || process.database == nil || process.listener == nil || process.composition == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	if err := process.composition.serve(process.listener); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	return nil
}

// shutdown is retryable. It first refuses and drains HTTP work and proves the
// root-host bridge clean, then closes the owned listener, and closes the
// attested database pool only after no handler can still use it.
func (process *schema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate) shutdown(
	ctx context.Context,
) error {
	if process == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	process.shutdownMu.Lock()
	defer process.shutdownMu.Unlock()
	if process.closed {
		return nil
	}
	if process.database == nil || process.listener == nil || process.composition == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	if err := process.composition.shutdown(ctx); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	if err := process.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	if err := process.database.Close(); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate
	}
	process.closed = true
	return nil
}
