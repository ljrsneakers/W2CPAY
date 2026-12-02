package migration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	migratedatabase "github.com/golang-migrate/migrate/v4/database"
)

var ErrPostgresControlSessionIdentity = errors.New(
	"protected migration requires exact PostgreSQL control-session identities",
)

var ErrSchema56ProtectedPostgresControlSession = errors.New(
	"schema56 protected PostgreSQL control-session capability is unavailable",
)

// postgresControlSessionName is deliberately closed over reviewed control
// functions. A future preflight may add the already-reserved control sessions
// to a set, but configuration and callers cannot invent an untyped exemption.
type postgresControlSessionName string

const (
	postgresControlSessionOuterOperationLock postgresControlSessionName = "outer_operation_lock"
	postgresControlSessionMigrationDriver    postgresControlSessionName = "migration_driver"
	postgresControlSessionPreflightControlA  postgresControlSessionName = "preflight_control_a"
	postgresControlSessionPreflightControlB  postgresControlSessionName = "preflight_control_b"
	postgresControlSessionClusterControl     postgresControlSessionName = "cluster_control"
)

const postgresControlSessionIdentitySQL = `
WITH control AS MATERIALIZED (
	SELECT system_identifier
	FROM pg_catalog.pg_control_system()
), self AS MATERIALIZED (
	SELECT
		activity.pid,
		activity.backend_start,
		activity.application_name,
		session_user::text AS session_user,
		current_user::text AS current_user,
		activity.datid,
		activity.datname
	FROM pg_catalog.pg_stat_activity AS activity
	WHERE activity.pid = pg_catalog.pg_backend_pid()
	  AND activity.backend_type = 'client backend'
)
SELECT
	self.pid::bigint,
	self.backend_start,
	self.application_name::text,
	self.session_user,
	self.current_user,
	self.datid::bigint,
	self.datname::text,
	control.system_identifier::text
FROM self
CROSS JOIN control`

const schema56ProtectedPostgresControlSessionAttestationSQL = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
), self AS MATERIALIZED (
	SELECT
		activity.pid,
		activity.backend_start,
		activity.application_name,
		session_user::text AS session_user,
		current_user::text AS current_user,
		activity.datid,
		activity.datname
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN snapshot
	WHERE activity.pid = pg_catalog.pg_backend_pid()
	  AND activity.backend_type = 'client backend'
)
SELECT
	self.pid::bigint,
	self.backend_start,
	self.application_name::text,
	self.session_user,
	self.current_user,
	self.datid::bigint,
	self.datname::text,
	control.system_identifier,
	pg_catalog.current_setting('default_transaction_isolation')::text,
	pg_catalog.current_setting('transaction_isolation')::text,
	pg_catalog.current_setting('search_path')::text,
	pg_catalog.current_setting('synchronous_commit')::text,
	pg_catalog.current_setting('default_transaction_read_only')::boolean,
	pg_catalog.current_setting('transaction_read_only')::boolean,
	pg_catalog.current_setting('idle_session_timeout')::text,
	pg_catalog.current_setting('idle_in_transaction_session_timeout')::text,
	pg_catalog.current_setting('max_parallel_workers_per_gather')::integer,
	EXISTS (
		SELECT 1
		FROM pg_catalog.pg_locks AS held
		WHERE held.locktype = 'advisory'
		  AND held.pid = self.pid
		  AND held.database = self.datid
		  AND held.classid::bigint = (($1::bigint >> 32) & 4294967295)
		  AND held.objid::bigint = ($1::bigint & 4294967295)
		  AND held.objsubid = 1
		  AND held.mode = 'ExclusiveLock'
		  AND held.granted
	) AS advisory_lock_held
FROM self
CROSS JOIN control`

const postgresControlSessionSetApplicationNameSQL = `
SELECT pg_catalog.set_config('application_name', $1, $2)`

// postgresControlSessionIdentity is an exact live backend identity. PID alone
// is reusable; application name alone is forgeable; database OID alone is only
// cluster-local. The complete tuple is therefore required and cluster-bound.
// It can represent target-database and postgres/control-database sessions in
// the same set.
type postgresControlSessionIdentity struct {
	Name                    postgresControlSessionName
	PID                     int32
	BackendStart            time.Time
	ApplicationName         string
	SessionUser             string
	CurrentUser             string
	DatabaseOID             uint32
	DatabaseName            string
	ClusterSystemIdentifier string
}

type schema56ProtectedPostgresControlSessionAttestation struct {
	Identity                    postgresControlSessionIdentity
	DefaultTransactionIsolation string
	TransactionIsolation        string
	SearchPath                  string
	SynchronousCommit           string
	DefaultTransactionReadOnly  bool
	TransactionReadOnly         bool
	IdleSessionTimeout          string
	IdleInTransactionTimeout    string
	MaxParallelWorkersPerGather int
	AdvisoryLockHeld            bool
}

// schema56ProtectedPostgresControlSessionCapability exposes no raw connection
// or transaction. Its closures own lifecycle checks and serialization. The
// signalling method always executes the compiled drain statement and derives
// its arguments from a complete, validated drain input. It is not a read-only
// API: that statement may call pg_terminate_backend. Only the migration-driver
// capability may expose it, because that capability also proves the migration
// advisory-lock generation is still live. No ordinary protected-identity
// path is allowed to call it.
type schema56ProtectedPostgresControlSessionCapability struct {
	name                    postgresControlSessionName
	expectedIdentity        postgresControlSessionIdentity
	expectedAdvisoryLockKey int64
	reattestFn              func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	)
	drainSignallingFn func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error)
	clusterBackendDrainLiveFn func(
		context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error)
	clusterBackendDrainObservationFn func(
		context.Context,
		[]any,
	) (schema56PostgresClusterBackendDrainObservation, error)
	clusterBackendDrainSignallingFn func(
		context.Context,
		[]any,
	) (schema56PostgresClusterBackendDrainSignalObservation, error)
	heldAttestationFn func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		func(),
		error,
	)
	phaseLease *schema56ProtectedPostgresControlSessionPhaseLease
	revokeOnce sync.Once
	revokeFn   func()
}

type schema56ProtectedPostgresControlSessionCapabilitySet struct {
	capabilities map[postgresControlSessionName]*schema56ProtectedPostgresControlSessionCapability
}

type schema56ProtectedPostgresControlSessionContextKey struct{}
type schema56ProtectedPostgresControlSessionJointDrainContextKey struct{}

// schema56ProtectedPostgresControlSessionPhaseLease is shared by the two
// derived capabilities issued for exactly one Prepare or Verify callback. A
// saved context, capability set, or individual capability cannot be prolonged
// with context.WithoutCancel: callback cleanup flips active permanently. The
// gate also joins an already-started destructive statement before cleanup
// returns, subject to the same bounded fail-stop ceiling as the control plane.
type schema56ProtectedPostgresControlSessionPhaseLease struct {
	active     atomic.Bool
	gate       chan struct{}
	revokeOnce sync.Once
}

type schema56ProtectedPostgresControlSessionOperationError struct {
	operation string
	name      postgresControlSessionName
}

func (failure *schema56ProtectedPostgresControlSessionOperationError) Error() string {
	if failure == nil || failure.operation == "" {
		return ErrSchema56ProtectedPostgresControlSession.Error()
	}
	return "schema56 protected PostgreSQL control session " +
		string(failure.name) + " " + failure.operation + " failed"
}

func schema56ProtectedPostgresControlSessionFailure(
	operation string,
	name postgresControlSessionName,
) error {
	return errors.Join(
		ErrSchema56ProtectedPostgresControlSession,
		&schema56ProtectedPostgresControlSessionOperationError{
			operation: operation,
			name:      name,
		},
	)
}

// postgresControlSessionSet is immutable by convention. Constructors and
// accessors copy its slice, sort by reviewed name, reject duplicate logical or
// physical sessions, and require every entry to belong to the same cluster.
// It is intentionally N-ary: Schema56 may require control sessions connected
// to both the target database and a separate cluster-control database.
type postgresControlSessionSet struct {
	identities []postgresControlSessionIdentity
}

type postgresControlSessionContextKey struct{}

type postgresIdentityRow interface {
	Scan(...any) error
}

type postgresIdentityQueryRow func(
	context.Context,
	string,
	...any,
) postgresIdentityRow

var postgresSystemIdentifierPattern = regexp.MustCompile(`^[0-9]{1,20}$`)

// postgresMigrationDriverIdentityProvider is private so a generic
// golang-migrate driver cannot accidentally claim to be a trusted PostgreSQL
// control session. The bounded owned-pool driver is the production provider.
type postgresMigrationDriverIdentityProvider interface {
	migrationDriverControlSessionIdentity(
		context.Context,
	) (postgresControlSessionIdentity, error)
}

type schema56ProtectedMigrationDriverCapabilityProvider interface {
	schema56ProtectedMigrationDriverCapability(
		context.Context,
	) (*schema56ProtectedPostgresControlSessionCapability, error)
}

func postgresControlSessionApplicationName(
	name postgresControlSessionName,
) (string, error) {
	switch name {
	case postgresControlSessionOuterOperationLock:
		return "w2cpay-migrate/outer-operation-lock", nil
	case postgresControlSessionMigrationDriver:
		return "w2cpay-migrate/migration-driver", nil
	case postgresControlSessionPreflightControlA:
		return "w2cpay-migrate/preflight-control-a", nil
	case postgresControlSessionPreflightControlB:
		return "w2cpay-migrate/preflight-control-b", nil
	case postgresControlSessionClusterControl:
		return "w2cpay-migrate/cluster-control", nil
	default:
		return "", ErrPostgresControlSessionIdentity
	}
}

func configurePostgresControlSessionApplicationName(
	ctx context.Context,
	name postgresControlSessionName,
	transactionLocal bool,
	queryRow postgresIdentityQueryRow,
) error {
	if ctx == nil || ctx.Err() != nil || queryRow == nil {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrPostgresControlSessionIdentity
	}
	expected, err := postgresControlSessionApplicationName(name)
	if err != nil {
		return err
	}
	var configured string
	if err := queryRow(
		ctx,
		postgresControlSessionSetApplicationNameSQL,
		expected,
		transactionLocal,
	).Scan(&configured); err != nil {
		return fmt.Errorf(
			"configure PostgreSQL control session %q application name: %w",
			name,
			err,
		)
	}
	if configured != expected {
		return fmt.Errorf(
			"%w: PostgreSQL control session %q application name mismatch",
			ErrPostgresControlSessionIdentity,
			name,
		)
	}
	return nil
}

func readPostgresControlSessionIdentity(
	ctx context.Context,
	name postgresControlSessionName,
	queryRow postgresIdentityQueryRow,
) (postgresControlSessionIdentity, error) {
	if ctx == nil || ctx.Err() != nil || queryRow == nil {
		if ctx != nil && ctx.Err() != nil {
			return postgresControlSessionIdentity{}, ctx.Err()
		}
		return postgresControlSessionIdentity{}, ErrPostgresControlSessionIdentity
	}
	if _, err := postgresControlSessionApplicationName(name); err != nil {
		return postgresControlSessionIdentity{}, err
	}

	var (
		pidRaw         int64
		backendStart   time.Time
		application    string
		sessionUser    string
		currentUser    string
		databaseOIDRaw int64
		databaseName   string
		systemID       string
	)
	if err := queryRow(ctx, postgresControlSessionIdentitySQL).Scan(
		&pidRaw,
		&backendStart,
		&application,
		&sessionUser,
		&currentUser,
		&databaseOIDRaw,
		&databaseName,
		&systemID,
	); err != nil {
		return postgresControlSessionIdentity{}, fmt.Errorf(
			"read PostgreSQL control session %q identity: %w",
			name,
			err,
		)
	}
	if pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 ||
		databaseOIDRaw > 1<<32-1 {
		return postgresControlSessionIdentity{}, fmt.Errorf(
			"%w: PostgreSQL control session %q numeric identity is invalid",
			ErrPostgresControlSessionIdentity,
			name,
		)
	}
	identity := postgresControlSessionIdentity{
		Name:                    name,
		PID:                     int32(pidRaw),
		BackendStart:            backendStart,
		ApplicationName:         application,
		SessionUser:             sessionUser,
		CurrentUser:             currentUser,
		DatabaseOID:             uint32(databaseOIDRaw),
		DatabaseName:            databaseName,
		ClusterSystemIdentifier: systemID,
	}
	if err := validatePostgresControlSessionIdentity(identity); err != nil {
		return postgresControlSessionIdentity{}, err
	}
	return identity, nil
}

func readSchema56ProtectedPostgresControlSessionAttestation(
	ctx context.Context,
	name postgresControlSessionName,
	expectedAdvisoryLockKey int64,
	queryRow postgresIdentityQueryRow,
) (schema56ProtectedPostgresControlSessionAttestation, error) {
	if ctx == nil || ctx.Err() != nil || queryRow == nil ||
		expectedAdvisoryLockKey == 0 {
		return schema56ProtectedPostgresControlSessionAttestation{},
			schema56ProtectedPostgresControlSessionFailure("reattest", name)
	}
	if _, err := postgresControlSessionApplicationName(name); err != nil {
		return schema56ProtectedPostgresControlSessionAttestation{},
			schema56ProtectedPostgresControlSessionFailure("reattest", name)
	}

	var (
		pidRaw                      int64
		backendStart                time.Time
		applicationName             string
		sessionUser                 string
		currentUser                 string
		databaseOIDRaw              int64
		databaseName                string
		clusterSystemIdentifier     string
		defaultTransactionIsolation string
		transactionIsolation        string
		searchPath                  string
		synchronousCommit           string
		defaultTransactionReadOnly  bool
		transactionReadOnly         bool
		idleSessionTimeout          string
		idleInTransactionTimeout    string
		maxParallelWorkersPerGather int
		advisoryLockHeld            bool
	)
	if err := queryRow(
		ctx,
		schema56ProtectedPostgresControlSessionAttestationSQL,
		expectedAdvisoryLockKey,
	).Scan(
		&pidRaw,
		&backendStart,
		&applicationName,
		&sessionUser,
		&currentUser,
		&databaseOIDRaw,
		&databaseName,
		&clusterSystemIdentifier,
		&defaultTransactionIsolation,
		&transactionIsolation,
		&searchPath,
		&synchronousCommit,
		&defaultTransactionReadOnly,
		&transactionReadOnly,
		&idleSessionTimeout,
		&idleInTransactionTimeout,
		&maxParallelWorkersPerGather,
		&advisoryLockHeld,
	); err != nil || pidRaw <= 0 || pidRaw > 1<<31-1 ||
		databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 {
		return schema56ProtectedPostgresControlSessionAttestation{},
			schema56ProtectedPostgresControlSessionFailure("reattest", name)
	}
	attestation := schema56ProtectedPostgresControlSessionAttestation{
		Identity: postgresControlSessionIdentity{
			Name:                    name,
			PID:                     int32(pidRaw),
			BackendStart:            backendStart,
			ApplicationName:         applicationName,
			SessionUser:             sessionUser,
			CurrentUser:             currentUser,
			DatabaseOID:             uint32(databaseOIDRaw),
			DatabaseName:            databaseName,
			ClusterSystemIdentifier: clusterSystemIdentifier,
		},
		DefaultTransactionIsolation: defaultTransactionIsolation,
		TransactionIsolation:        transactionIsolation,
		SearchPath:                  searchPath,
		SynchronousCommit:           synchronousCommit,
		DefaultTransactionReadOnly:  defaultTransactionReadOnly,
		TransactionReadOnly:         transactionReadOnly,
		IdleSessionTimeout:          idleSessionTimeout,
		IdleInTransactionTimeout:    idleInTransactionTimeout,
		MaxParallelWorkersPerGather: maxParallelWorkersPerGather,
		AdvisoryLockHeld:            advisoryLockHeld,
	}
	if err := validatePostgresControlSessionIdentity(attestation.Identity); err != nil {
		return schema56ProtectedPostgresControlSessionAttestation{},
			schema56ProtectedPostgresControlSessionFailure("reattest", name)
	}
	return attestation, nil
}

func newSchema56ProtectedPostgresControlSessionCapability(
	expectedIdentity postgresControlSessionIdentity,
	expectedAdvisoryLockKey int64,
	requireDefaultIsolation bool,
	reattestFn func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	),
	drainFn func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error),
	revokeFn func(),
) (*schema56ProtectedPostgresControlSessionCapability, error) {
	if validatePostgresControlSessionIdentity(expectedIdentity) != nil ||
		expectedAdvisoryLockKey == 0 ||
		(expectedIdentity.Name != postgresControlSessionOuterOperationLock &&
			expectedIdentity.Name != postgresControlSessionMigrationDriver) ||
		!requireDefaultIsolation || reattestFn == nil || revokeFn == nil ||
		(expectedIdentity.Name == postgresControlSessionOuterOperationLock &&
			drainFn != nil) ||
		(expectedIdentity.Name == postgresControlSessionMigrationDriver &&
			drainFn == nil) {
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	return &schema56ProtectedPostgresControlSessionCapability{
		name:                    expectedIdentity.Name,
		expectedIdentity:        expectedIdentity,
		expectedAdvisoryLockKey: expectedAdvisoryLockKey,
		reattestFn:              reattestFn,
		drainSignallingFn:       drainFn,
		revokeFn:                revokeFn,
	}, nil
}

func (capability *schema56ProtectedPostgresControlSessionCapability) freshAttestation(
	ctx context.Context,
) (schema56ProtectedPostgresControlSessionAttestation, error) {
	if capability == nil || ctx == nil || ctx.Err() != nil ||
		capability.reattestFn == nil {
		return schema56ProtectedPostgresControlSessionAttestation{},
			schema56ProtectedPostgresControlSessionFailure(
				"reattest",
				func() postgresControlSessionName {
					if capability == nil {
						return ""
					}
					return capability.name
				}(),
			)
	}
	attestation, err := capability.reattestFn(ctx)
	if err != nil || capability.validateFreshAttestation(attestation) != nil {
		return schema56ProtectedPostgresControlSessionAttestation{},
			schema56ProtectedPostgresControlSessionFailure(
				"reattest",
				capability.name,
			)
	}
	return attestation, nil
}

func (capability *schema56ProtectedPostgresControlSessionCapability) validateFreshAttestation(
	attestation schema56ProtectedPostgresControlSessionAttestation,
) error {
	if capability == nil || attestation.Identity != capability.expectedIdentity ||
		attestation.Identity.Name != capability.name ||
		attestation.DefaultTransactionIsolation != "read committed" ||
		attestation.TransactionIsolation != "read committed" ||
		attestation.SearchPath != "public" ||
		attestation.SynchronousCommit != "on" ||
		attestation.DefaultTransactionReadOnly ||
		attestation.TransactionReadOnly ||
		attestation.IdleSessionTimeout != "0" ||
		attestation.IdleInTransactionTimeout != "0" ||
		attestation.MaxParallelWorkersPerGather != 0 ||
		!attestation.AdvisoryLockHeld {
		return ErrSchema56ProtectedPostgresControlSession
	}
	return nil
}

// withFreshAttestationLease validates the outer operation-lock session while
// retaining its lifecycle gate until operation returns. This closes the
// attest-then-act gap: rollback/revoke cannot pass the gate between the outer
// pg_locks observation and the migration-session destructive statement.
func (capability *schema56ProtectedPostgresControlSessionCapability) withFreshAttestationLease(
	ctx context.Context,
	operation func(schema56ProtectedPostgresControlSessionAttestation) error,
) error {
	if capability == nil || ctx == nil || ctx.Err() != nil || operation == nil ||
		capability.name != postgresControlSessionOuterOperationLock ||
		capability.heldAttestationFn == nil {
		return schema56ProtectedPostgresControlSessionFailure(
			"joint lease",
			postgresControlSessionOuterOperationLock,
		)
	}
	attestation, release, err := capability.heldAttestationFn(ctx)
	if release == nil {
		return schema56ProtectedPostgresControlSessionFailure(
			"joint lease",
			postgresControlSessionOuterOperationLock,
		)
	}
	defer release()
	if err != nil || capability.validateFreshAttestation(attestation) != nil {
		return schema56ProtectedPostgresControlSessionFailure(
			"joint lease",
			postgresControlSessionOuterOperationLock,
		)
	}
	if err := operation(attestation); err != nil {
		return err
	}
	return nil
}

func newSchema56ProtectedPostgresControlSessionPhaseLease() *schema56ProtectedPostgresControlSessionPhaseLease {
	lease := &schema56ProtectedPostgresControlSessionPhaseLease{
		gate: make(chan struct{}, 1),
	}
	lease.active.Store(true)
	lease.gate <- struct{}{}
	return lease
}

func (lease *schema56ProtectedPostgresControlSessionPhaseLease) acquire(
	ctx context.Context,
) (func(), error) {
	if lease == nil || ctx == nil || ctx.Err() != nil || !lease.active.Load() ||
		lease.gate == nil {
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	select {
	case <-lease.gate:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	releaseOnce := sync.Once{}
	release := func() {
		releaseOnce.Do(func() {
			lease.gate <- struct{}{}
		})
	}
	if !lease.active.Load() {
		release()
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	return release, nil
}

func (lease *schema56ProtectedPostgresControlSessionPhaseLease) revoke() {
	if lease == nil {
		return
	}
	lease.revokeOnce.Do(func() {
		lease.active.Store(false)
		if lease.gate == nil {
			return
		}
		timer := time.NewTimer(migrationOperationIdentityWait)
		defer timer.Stop()
		select {
		case <-lease.gate:
			lease.gate <- struct{}{}
		case <-timer.C:
			// Revocation is permanent. A non-cooperative database operation
			// remains part of the separately documented hard-cleanup P1.
		}
	})
}

func newSchema56ProtectedPostgresControlSessionPhaseCapability(
	original *schema56ProtectedPostgresControlSessionCapability,
	lease *schema56ProtectedPostgresControlSessionPhaseLease,
) (*schema56ProtectedPostgresControlSessionCapability, error) {
	if original == nil || lease == nil || !lease.active.Load() {
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	reattest := func(ctx context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	) {
		if !lease.active.Load() {
			return schema56ProtectedPostgresControlSessionAttestation{},
				ErrSchema56ProtectedPostgresControlSession
		}
		attestation, err := original.freshAttestation(ctx)
		if err != nil || !lease.active.Load() {
			return schema56ProtectedPostgresControlSessionAttestation{},
				ErrSchema56ProtectedPostgresControlSession
		}
		return attestation, nil
	}

	var drain func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error)
	if original.name == postgresControlSessionMigrationDriver {
		if original.drainSignallingFn == nil {
			return nil, ErrSchema56ProtectedPostgresControlSession
		}
		drain = func(
			ctx context.Context,
			arguments []any,
		) (schema56PostgresTargetBackendDrainObservation, error) {
			if ctx == nil || ctx.Value(
				schema56ProtectedPostgresControlSessionJointDrainContextKey{},
			) != lease {
				return schema56PostgresTargetBackendDrainObservation{},
					ErrSchema56ProtectedPostgresControlSession
			}
			release, err := lease.acquire(ctx)
			if err != nil {
				return schema56PostgresTargetBackendDrainObservation{},
					ErrSchema56ProtectedPostgresControlSession
			}
			defer release()
			return original.drainSignallingFn(ctx, arguments)
		}
	}

	derived, err := newSchema56ProtectedPostgresControlSessionCapability(
		original.expectedIdentity,
		original.expectedAdvisoryLockKey,
		true,
		reattest,
		drain,
		lease.revoke,
	)
	if err != nil {
		return nil, err
	}
	derived.phaseLease = lease
	if original.clusterBackendDrainLiveFn != nil {
		derived.clusterBackendDrainLiveFn = func(
			ctx context.Context,
		) (schema56PostgresClusterBackendDrainLiveSession, error) {
			release, err := lease.acquire(ctx)
			if err != nil {
				return schema56PostgresClusterBackendDrainLiveSession{},
					ErrSchema56ProtectedPostgresControlSession
			}
			defer release()
			return original.clusterBackendDrainLiveFn(ctx)
		}
	}
	if original.name == postgresControlSessionMigrationDriver {
		if original.clusterBackendDrainObservationFn != nil {
			derived.clusterBackendDrainObservationFn = func(
				ctx context.Context,
				arguments []any,
			) (schema56PostgresClusterBackendDrainObservation, error) {
				if ctx == nil || ctx.Value(
					schema56ProtectedPostgresControlSessionJointDrainContextKey{},
				) != lease {
					return schema56PostgresClusterBackendDrainObservation{},
						ErrSchema56ProtectedPostgresControlSession
				}
				release, err := lease.acquire(ctx)
				if err != nil {
					return schema56PostgresClusterBackendDrainObservation{},
						ErrSchema56ProtectedPostgresControlSession
				}
				defer release()
				return original.clusterBackendDrainObservationFn(ctx, arguments)
			}
		}
		if original.clusterBackendDrainSignallingFn != nil {
			derived.clusterBackendDrainSignallingFn = func(
				ctx context.Context,
				arguments []any,
			) (schema56PostgresClusterBackendDrainSignalObservation, error) {
				if ctx == nil || ctx.Value(
					schema56ProtectedPostgresControlSessionJointDrainContextKey{},
				) != lease {
					return schema56PostgresClusterBackendDrainSignalObservation{},
						ErrSchema56ProtectedPostgresControlSession
				}
				release, err := lease.acquire(ctx)
				if err != nil {
					return schema56PostgresClusterBackendDrainSignalObservation{},
						ErrSchema56ProtectedPostgresControlSession
				}
				defer release()
				return original.clusterBackendDrainSignallingFn(ctx, arguments)
			}
		}
	}
	if original.name == postgresControlSessionOuterOperationLock {
		if original.heldAttestationFn == nil {
			return nil, ErrSchema56ProtectedPostgresControlSession
		}
		derived.heldAttestationFn = func(ctx context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			func(),
			error,
		) {
			if !lease.active.Load() {
				return schema56ProtectedPostgresControlSessionAttestation{}, nil,
					ErrSchema56ProtectedPostgresControlSession
			}
			attestation, release, err := original.heldAttestationFn(ctx)
			if release == nil {
				return schema56ProtectedPostgresControlSessionAttestation{}, nil,
					ErrSchema56ProtectedPostgresControlSession
			}
			if err != nil {
				return schema56ProtectedPostgresControlSessionAttestation{}, release, err
			}
			if !lease.active.Load() {
				release()
				return schema56ProtectedPostgresControlSessionAttestation{}, nil,
					ErrSchema56ProtectedPostgresControlSession
			}
			return attestation, release, nil
		}
	}
	return derived, nil
}

func (capabilities schema56ProtectedPostgresControlSessionCapabilitySet) withTargetBackendDrainSignallingObservation(
	ctx context.Context,
	input schema56PostgresTargetBackendDrainInput,
) (schema56PostgresTargetBackendDrainObservation, error) {
	outerCapability, outerExists := capabilities.capability(
		postgresControlSessionOuterOperationLock,
	)
	migrationCapability, migrationExists := capabilities.capability(
		postgresControlSessionMigrationDriver,
	)
	if ctx == nil || ctx.Err() != nil || !outerExists || !migrationExists ||
		outerCapability == nil || migrationCapability == nil ||
		migrationCapability.drainSignallingFn == nil ||
		outerCapability.phaseLease == nil ||
		outerCapability.phaseLease != migrationCapability.phaseLease ||
		!outerCapability.phaseLease.active.Load() ||
		schema56PostgresTargetBackendDrainValidateCapabilityInput(input) != nil ||
		outerCapability.expectedIdentity != input.OuterOperationLock ||
		migrationCapability.expectedIdentity != input.MigrationDriver {
		return schema56PostgresTargetBackendDrainObservation{},
			schema56ProtectedPostgresControlSessionFailure(
				"drain signalling",
				postgresControlSessionMigrationDriver,
			)
	}
	var observation schema56PostgresTargetBackendDrainObservation
	err := outerCapability.withFreshAttestationLease(
		ctx,
		func(outerAttestation schema56ProtectedPostgresControlSessionAttestation) error {
			if outerAttestation.Identity != input.OuterOperationLock {
				return schema56ProtectedPostgresControlSessionFailure(
					"drain signalling",
					postgresControlSessionOuterOperationLock,
				)
			}
			migrationAttestation, err := migrationCapability.freshAttestation(ctx)
			if err != nil || migrationAttestation.Identity != input.MigrationDriver {
				return schema56ProtectedPostgresControlSessionFailure(
					"drain signalling",
					postgresControlSessionMigrationDriver,
				)
			}
			arguments := schema56PostgresTargetBackendDrainArguments(input)
			if len(arguments) != 28 {
				return schema56ProtectedPostgresControlSessionFailure(
					"drain signalling",
					postgresControlSessionMigrationDriver,
				)
			}
			jointCtx := context.WithValue(
				ctx,
				schema56ProtectedPostgresControlSessionJointDrainContextKey{},
				outerCapability.phaseLease,
			)
			observation, err = migrationCapability.drainSignallingFn(
				jointCtx,
				arguments,
			)
			if err != nil {
				return schema56ProtectedPostgresControlSessionFailure(
					"drain signalling",
					postgresControlSessionMigrationDriver,
				)
			}
			return nil
		},
	)
	if err != nil {
		return schema56PostgresTargetBackendDrainObservation{}, err
	}
	return observation, nil
}

func executeSchema56ProtectedPostgresTargetBackendDrainSignalling(
	ctx context.Context,
	queryRow postgresIdentityQueryRow,
	arguments []any,
) (schema56PostgresTargetBackendDrainObservation, error) {
	if ctx == nil || ctx.Err() != nil || queryRow == nil || len(arguments) != 28 {
		return schema56PostgresTargetBackendDrainObservation{},
			ErrSchema56ProtectedPostgresControlSession
	}
	var (
		clusterSystemIdentifier  string
		targetRowCount           int64
		targetDatabaseOID        sql.NullInt64
		targetDatabaseName       sql.NullString
		targetDatabaseOwner      sql.NullString
		targetConnectionsFenced  bool
		targetIsTemplate         bool
		allowlistedSessionsJSON  []byte
		allowlistRowCount        int64
		allowlistExact           bool
		drainParallelismDisabled bool
		preparedTransactions     int64
		targetReplicationSlots   int64
		subscriptions            int64
		logicalApplyBackends     int64
		nonAllowlistedBackends   int64
		terminationAttempts      int64
		terminationFailures      int64
	)
	if err := queryRow(
		ctx,
		schema56PostgresTargetBackendDrainSQL,
		arguments...,
	).Scan(
		&clusterSystemIdentifier,
		&targetRowCount,
		&targetDatabaseOID,
		&targetDatabaseName,
		&targetDatabaseOwner,
		&targetConnectionsFenced,
		&targetIsTemplate,
		&allowlistedSessionsJSON,
		&allowlistRowCount,
		&allowlistExact,
		&drainParallelismDisabled,
		&preparedTransactions,
		&targetReplicationSlots,
		&subscriptions,
		&logicalApplyBackends,
		&nonAllowlistedBackends,
		&terminationAttempts,
		&terminationFailures,
	); err != nil || !targetDatabaseOID.Valid || targetDatabaseOID.Int64 <= 0 ||
		targetDatabaseOID.Int64 > 1<<32-1 || !targetDatabaseName.Valid ||
		!targetDatabaseOwner.Valid {
		return schema56PostgresTargetBackendDrainObservation{},
			ErrSchema56ProtectedPostgresControlSession
	}
	allowlistedSessions, err :=
		decodeSchema56ProtectedPostgresDrainSessions(allowlistedSessionsJSON)
	if err != nil {
		return schema56PostgresTargetBackendDrainObservation{},
			ErrSchema56ProtectedPostgresControlSession
	}
	return schema56PostgresTargetBackendDrainObservation{
		TargetRowCount:                  targetRowCount,
		TargetDatabaseOID:               uint32(targetDatabaseOID.Int64),
		TargetDatabaseName:              targetDatabaseName.String,
		TargetDatabaseOwner:             targetDatabaseOwner.String,
		ClusterSystemIdentifier:         clusterSystemIdentifier,
		TargetConnectionsFenced:         targetConnectionsFenced,
		TargetIsTemplate:                targetIsTemplate,
		AllowlistedSessions:             allowlistedSessions,
		AllowlistRowCount:               allowlistRowCount,
		AllowlistExact:                  allowlistExact,
		DrainSessionParallelismDisabled: drainParallelismDisabled,
		PreparedTransactions:            preparedTransactions,
		TargetReplicationSlots:          targetReplicationSlots,
		Subscriptions:                   subscriptions,
		LogicalApplyBackends:            logicalApplyBackends,
		NonAllowlistedBackends:          nonAllowlistedBackends,
		TerminationAttempts:             terminationAttempts,
		TerminationFailures:             terminationFailures,
	}, nil
}

func decodeSchema56ProtectedPostgresDrainSessions(
	encoded []byte,
) ([]schema56PostgresTargetBackendDrainSessionObservation, error) {
	var rows []struct {
		Name            string     `json:"name"`
		PID             *int32     `json:"pid"`
		BackendStart    *time.Time `json:"backend_start"`
		ApplicationName *string    `json:"application_name"`
		RoleName        *string    `json:"role_name"`
		DatabaseOID     *uint32    `json:"database_oid"`
		DatabaseName    *string    `json:"database_name"`
	}
	if len(encoded) == 0 || json.Unmarshal(encoded, &rows) != nil || len(rows) > 4 {
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	decoded := make(
		[]schema56PostgresTargetBackendDrainSessionObservation,
		0,
		len(rows),
	)
	for _, row := range rows {
		observation := schema56PostgresTargetBackendDrainSessionObservation{
			Name: postgresControlSessionName(row.Name),
		}
		if row.PID != nil {
			observation.PID = *row.PID
		}
		if row.BackendStart != nil {
			observation.BackendStart = *row.BackendStart
		}
		if row.ApplicationName != nil {
			observation.ApplicationName = *row.ApplicationName
		}
		if row.RoleName != nil {
			observation.RoleName = *row.RoleName
		}
		if row.DatabaseOID != nil {
			observation.DatabaseOID = *row.DatabaseOID
		}
		if row.DatabaseName != nil {
			observation.DatabaseName = *row.DatabaseName
		}
		decoded = append(decoded, observation)
	}
	return decoded, nil
}

func (capability *schema56ProtectedPostgresControlSessionCapability) revoke() {
	if capability == nil {
		return
	}
	capability.revokeOnce.Do(capability.revokeFn)
}

func newSchema56ProtectedPostgresControlSessionCapabilitySet(
	capabilities ...*schema56ProtectedPostgresControlSessionCapability,
) (schema56ProtectedPostgresControlSessionCapabilitySet, error) {
	if len(capabilities) == 0 || len(capabilities) > 2 {
		return schema56ProtectedPostgresControlSessionCapabilitySet{},
			ErrSchema56ProtectedPostgresControlSession
	}
	byName := make(
		map[postgresControlSessionName]*schema56ProtectedPostgresControlSessionCapability,
		len(capabilities),
	)
	for _, capability := range capabilities {
		if capability == nil || capability.expectedIdentity.Name != capability.name ||
			(capability.name != postgresControlSessionOuterOperationLock &&
				capability.name != postgresControlSessionMigrationDriver) {
			return schema56ProtectedPostgresControlSessionCapabilitySet{},
				ErrSchema56ProtectedPostgresControlSession
		}
		if _, duplicate := byName[capability.name]; duplicate {
			return schema56ProtectedPostgresControlSessionCapabilitySet{},
				ErrSchema56ProtectedPostgresControlSession
		}
		byName[capability.name] = capability
	}
	return schema56ProtectedPostgresControlSessionCapabilitySet{
		capabilities: byName,
	}, nil
}

func (capabilities schema56ProtectedPostgresControlSessionCapabilitySet) capability(
	name postgresControlSessionName,
) (*schema56ProtectedPostgresControlSessionCapability, bool) {
	capability, exists := capabilities.capabilities[name]
	return capability, exists && capability != nil
}

func validatePostgresControlSessionIdentity(
	identity postgresControlSessionIdentity,
) error {
	expectedApplication, err := postgresControlSessionApplicationName(identity.Name)
	if err != nil || identity.PID <= 0 || identity.BackendStart.IsZero() ||
		identity.ApplicationName != expectedApplication ||
		!validPostgresControlSessionRole(identity.SessionUser) ||
		identity.CurrentUser != identity.SessionUser ||
		identity.DatabaseOID == 0 || identity.DatabaseName == "" ||
		!validPostgresSystemIdentifier(identity.ClusterSystemIdentifier) {
		return fmt.Errorf(
			"%w: invalid PostgreSQL control session %q",
			ErrPostgresControlSessionIdentity,
			identity.Name,
		)
	}
	return nil
}

func validPostgresControlSessionRole(value string) bool {
	// PostgreSQL returns the catalog's canonical role spelling. Preserve that
	// exact spelling (including valid quoted-role spaces) and reject only values
	// that cannot be a non-empty NAMEDATALEN-1 catalog identifier.
	return value != "" && utf8.ValidString(value) && len(value) <= 63 &&
		!strings.ContainsRune(value, '\x00')
}

func validPostgresSystemIdentifier(value string) bool {
	if !postgresSystemIdentifierPattern.MatchString(value) {
		return false
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && parsed != 0 && strconv.FormatUint(parsed, 10) == value
}

func newPostgresControlSessionSet(
	identities ...postgresControlSessionIdentity,
) (postgresControlSessionSet, error) {
	if len(identities) == 0 {
		return postgresControlSessionSet{}, ErrPostgresControlSessionIdentity
	}
	copyOfIdentities := append([]postgresControlSessionIdentity(nil), identities...)
	sort.Slice(copyOfIdentities, func(left, right int) bool {
		return copyOfIdentities[left].Name < copyOfIdentities[right].Name
	})

	logicalNames := make(map[postgresControlSessionName]struct{}, len(identities))
	physicalPIDs := make(map[int32]struct{}, len(identities))
	databaseNames := make(map[uint32]string, len(identities))
	databaseOIDs := make(map[string]uint32, len(identities))
	clusterID := copyOfIdentities[0].ClusterSystemIdentifier
	expectedRole := copyOfIdentities[0].SessionUser
	for _, identity := range copyOfIdentities {
		if err := validatePostgresControlSessionIdentity(identity); err != nil {
			return postgresControlSessionSet{}, err
		}
		if identity.ClusterSystemIdentifier != clusterID {
			return postgresControlSessionSet{}, fmt.Errorf(
				"%w: control sessions span PostgreSQL clusters",
				ErrPostgresControlSessionIdentity,
			)
		}
		if identity.SessionUser != expectedRole ||
			identity.CurrentUser != expectedRole {
			return postgresControlSessionSet{}, fmt.Errorf(
				"%w: control sessions do not share the migration role",
				ErrPostgresControlSessionIdentity,
			)
		}
		if _, exists := logicalNames[identity.Name]; exists {
			return postgresControlSessionSet{}, fmt.Errorf(
				"%w: duplicate control session name %q",
				ErrPostgresControlSessionIdentity,
				identity.Name,
			)
		}
		logicalNames[identity.Name] = struct{}{}
		if _, exists := physicalPIDs[identity.PID]; exists {
			return postgresControlSessionSet{}, fmt.Errorf(
				"%w: duplicate control session PID %d",
				ErrPostgresControlSessionIdentity,
				identity.PID,
			)
		}
		physicalPIDs[identity.PID] = struct{}{}
		if existing, exists := databaseNames[identity.DatabaseOID]; exists && existing != identity.DatabaseName {
			return postgresControlSessionSet{}, fmt.Errorf(
				"%w: database OID %d has conflicting names",
				ErrPostgresControlSessionIdentity,
				identity.DatabaseOID,
			)
		}
		databaseNames[identity.DatabaseOID] = identity.DatabaseName
		if existing, exists := databaseOIDs[identity.DatabaseName]; exists && existing != identity.DatabaseOID {
			return postgresControlSessionSet{}, fmt.Errorf(
				"%w: database %q has conflicting OIDs",
				ErrPostgresControlSessionIdentity,
				identity.DatabaseName,
			)
		}
		databaseOIDs[identity.DatabaseName] = identity.DatabaseOID
	}
	return postgresControlSessionSet{identities: copyOfIdentities}, nil
}

func (sessions postgresControlSessionSet) require(
	names ...postgresControlSessionName,
) error {
	if len(names) == 0 || len(sessions.identities) == 0 {
		return ErrPostgresControlSessionIdentity
	}
	validated, err := newPostgresControlSessionSet(sessions.identities...)
	if err != nil {
		return err
	}
	available := make(map[postgresControlSessionName]struct{}, len(validated.identities))
	for _, identity := range validated.identities {
		available[identity.Name] = struct{}{}
	}
	seen := make(map[postgresControlSessionName]struct{}, len(names))
	for _, name := range names {
		if _, err := postgresControlSessionApplicationName(name); err != nil {
			return err
		}
		if _, duplicate := seen[name]; duplicate {
			return ErrPostgresControlSessionIdentity
		}
		seen[name] = struct{}{}
		if _, exists := available[name]; !exists {
			return fmt.Errorf(
				"%w: missing PostgreSQL control session %q",
				ErrPostgresControlSessionIdentity,
				name,
			)
		}
	}
	return nil
}

func (sessions postgresControlSessionSet) all() []postgresControlSessionIdentity {
	return append([]postgresControlSessionIdentity(nil), sessions.identities...)
}

func (sessions postgresControlSessionSet) identity(
	name postgresControlSessionName,
) (postgresControlSessionIdentity, bool) {
	for _, identity := range sessions.identities {
		if identity.Name == name {
			return identity, true
		}
	}
	return postgresControlSessionIdentity{}, false
}

func (sessions postgresControlSessionSet) requireProtectedTargetPair() error {
	if err := sessions.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	); err != nil {
		return err
	}
	outer, outerExists := sessions.identity(
		postgresControlSessionOuterOperationLock,
	)
	migration, migrationExists := sessions.identity(
		postgresControlSessionMigrationDriver,
	)
	if !outerExists || !migrationExists ||
		outer.DatabaseOID != migration.DatabaseOID ||
		outer.DatabaseName != migration.DatabaseName {
		return fmt.Errorf(
			"%w: outer and migration-driver sessions must share the target database",
			ErrPostgresControlSessionIdentity,
		)
	}
	return nil
}

func contextWithPostgresControlSessions(
	parent context.Context,
	sessions postgresControlSessionSet,
) (context.Context, error) {
	if parent == nil || parent.Err() != nil {
		if parent != nil && parent.Err() != nil {
			return nil, parent.Err()
		}
		return nil, ErrPostgresControlSessionIdentity
	}
	validated, err := newPostgresControlSessionSet(sessions.identities...)
	if err != nil {
		return nil, err
	}
	return context.WithValue(
		parent,
		postgresControlSessionContextKey{},
		validated,
	), nil
}

func contextWithSchema56ProtectedPostgresControlSessionCapabilities(
	parent context.Context,
	capabilities ...*schema56ProtectedPostgresControlSessionCapability,
) (context.Context, error) {
	if parent == nil || parent.Err() != nil {
		if parent != nil && parent.Err() != nil {
			return nil, parent.Err()
		}
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	validated, err := newSchema56ProtectedPostgresControlSessionCapabilitySet(
		capabilities...,
	)
	if err != nil {
		return nil, err
	}
	return context.WithValue(
		parent,
		schema56ProtectedPostgresControlSessionContextKey{},
		validated,
	), nil
}

func contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(
	parent context.Context,
) (context.Context, func(), error) {
	if parent == nil || parent.Err() != nil {
		if parent != nil && parent.Err() != nil {
			return nil, nil, parent.Err()
		}
		return nil, nil, ErrSchema56ProtectedPostgresControlSession
	}
	base, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(parent)
	if err != nil {
		return nil, nil, err
	}
	lease := newSchema56ProtectedPostgresControlSessionPhaseLease()
	derived := make(
		[]*schema56ProtectedPostgresControlSessionCapability,
		0,
		len(base.capabilities),
	)
	for _, capability := range base.capabilities {
		if capability == nil || capability.phaseLease != nil {
			lease.revoke()
			return nil, nil, ErrSchema56ProtectedPostgresControlSession
		}
		phaseCapability, err :=
			newSchema56ProtectedPostgresControlSessionPhaseCapability(capability, lease)
		if err != nil {
			lease.revoke()
			return nil, nil, err
		}
		derived = append(derived, phaseCapability)
	}
	phaseContext, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		parent,
		derived...,
	)
	if err != nil {
		lease.revoke()
		return nil, nil, err
	}
	return phaseContext, lease.revoke, nil
}

func schema56ProtectedPostgresControlSessionCapabilitiesFromContext(
	ctx context.Context,
) (schema56ProtectedPostgresControlSessionCapabilitySet, error) {
	if ctx == nil || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return schema56ProtectedPostgresControlSessionCapabilitySet{}, ctx.Err()
		}
		return schema56ProtectedPostgresControlSessionCapabilitySet{},
			ErrSchema56ProtectedPostgresControlSession
	}
	stored, ok := ctx.Value(
		schema56ProtectedPostgresControlSessionContextKey{},
	).(schema56ProtectedPostgresControlSessionCapabilitySet)
	if !ok {
		return schema56ProtectedPostgresControlSessionCapabilitySet{},
			ErrSchema56ProtectedPostgresControlSession
	}
	copyOfCapabilities := make(
		[]*schema56ProtectedPostgresControlSessionCapability,
		0,
		len(stored.capabilities),
	)
	for _, capability := range stored.capabilities {
		if capability == nil ||
			(capability.phaseLease != nil && !capability.phaseLease.active.Load()) {
			return schema56ProtectedPostgresControlSessionCapabilitySet{},
				ErrSchema56ProtectedPostgresControlSession
		}
		copyOfCapabilities = append(copyOfCapabilities, capability)
	}
	return newSchema56ProtectedPostgresControlSessionCapabilitySet(
		copyOfCapabilities...,
	)
}

func postgresControlSessionsFromContext(
	ctx context.Context,
) (postgresControlSessionSet, error) {
	if ctx == nil || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return postgresControlSessionSet{}, ctx.Err()
		}
		return postgresControlSessionSet{}, ErrPostgresControlSessionIdentity
	}
	sessions, ok := ctx.Value(postgresControlSessionContextKey{}).(postgresControlSessionSet)
	if !ok {
		return postgresControlSessionSet{}, ErrPostgresControlSessionIdentity
	}
	validated, err := newPostgresControlSessionSet(sessions.identities...)
	if err != nil {
		return postgresControlSessionSet{}, err
	}
	return validated, nil
}

func requireProtectedMigrationControlSessions(
	ctx context.Context,
) (postgresControlSessionSet, error) {
	sessions, err := postgresControlSessionsFromContext(ctx)
	if err != nil {
		return postgresControlSessionSet{}, err
	}
	if err := sessions.requireProtectedTargetPair(); err != nil {
		return postgresControlSessionSet{}, err
	}
	return sessions, nil
}

func protectedMigrationControlSessionContext(
	ctx context.Context,
	operationIdentity postgresControlSessionIdentity,
	driver migratedatabase.Driver,
) (context.Context, error) {
	bindingCtx, bindingCancel, bindingCtxErr := migrationOperationIdentityContext(ctx)
	if bindingCtxErr != nil {
		return nil, bindingCtxErr
	}
	defer bindingCancel()
	capabilities, err :=
		schema56ProtectedPostgresControlSessionCapabilitiesFromContext(bindingCtx)
	if err != nil {
		return nil, err
	}
	outerCapability, exists := capabilities.capability(
		postgresControlSessionOuterOperationLock,
	)
	if !exists {
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	outerAttestation, err := outerCapability.freshAttestation(bindingCtx)
	if err != nil || outerAttestation.Identity != operationIdentity {
		return nil, schema56ProtectedPostgresControlSessionFailure(
			"bind outer",
			postgresControlSessionOuterOperationLock,
		)
	}

	provider, ok := driver.(schema56ProtectedMigrationDriverCapabilityProvider)
	if !ok || provider == nil {
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	migrationCapability, err := provider.schema56ProtectedMigrationDriverCapability(bindingCtx)
	if err != nil {
		return nil, schema56ProtectedPostgresControlSessionFailure(
			"bind migration driver",
			postgresControlSessionMigrationDriver,
		)
	}
	migrationAttestation, err := migrationCapability.freshAttestation(bindingCtx)
	if err != nil {
		return nil, err
	}
	sessions, err := newPostgresControlSessionSet(
		operationIdentity,
		migrationAttestation.Identity,
	)
	if err != nil {
		return nil, err
	}
	if err := sessions.requireProtectedTargetPair(); err != nil {
		return nil, err
	}
	protectedCtx, err := contextWithPostgresControlSessions(ctx, sessions)
	if err != nil {
		return nil, err
	}
	return contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		protectedCtx,
		outerCapability,
		migrationCapability,
	)
}
