package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	migratedatabase "github.com/golang-migrate/migrate/v4/database"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	pgxstdlib "github.com/jackc/pgx/v5/stdlib"
)

const (
	// The golang-migrate v4.19 PostgreSQL driver waits in pg_advisory_lock
	// with context.Background. Its library-level LockTimeout returns without
	// joining that Driver.Lock goroutine, so a late lock acquisition can be
	// orphaned. Keep lock acquisition bounded inside the driver instead.
	migrationPostgresDriverLockWait = 30 * time.Second
	migrationPostgresDriverLockPoll = 100 * time.Millisecond

	// golang-migrate's timer must never win against the complete Driver.Lock
	// lifecycle. Lock also includes forward-guard validation and a candidate
	// preflight after the PostgreSQL lock is acquired, so a finite duration based
	// only on migrationPostgresDriverLockWait cannot establish that ordering.
	// Driver lock acquisition and target preflights own their actual deadlines;
	// this maximum-duration timer is only a fail-stop library safety barrier.
	migrationLibraryLockWatchdog = time.Duration(1<<63 - 1)
)

const schema56ProtectedMigrationDriverConfigureSQL = `
WITH previous AS MATERIALIZED (
	SELECT
		pg_catalog.current_setting('application_name')::text AS application_name,
		pg_catalog.current_setting('search_path')::text AS search_path,
		pg_catalog.current_setting('synchronous_commit')::text AS synchronous_commit,
		pg_catalog.current_setting('default_transaction_isolation')::text
			AS default_transaction_isolation,
		pg_catalog.current_setting('default_transaction_read_only')::text
			AS default_transaction_read_only,
		pg_catalog.current_setting('idle_session_timeout')::text
			AS idle_session_timeout,
		pg_catalog.current_setting('idle_in_transaction_session_timeout')::text
			AS idle_in_transaction_session_timeout,
		pg_catalog.current_setting('max_parallel_workers_per_gather')::text
			AS max_parallel_workers_per_gather
), configured AS MATERIALIZED (
	SELECT
		pg_catalog.set_config(
		'application_name',
		'w2cpay-migrate/migration-driver',
			false
		) AS application_name,
		pg_catalog.set_config(
			'search_path',
			'public',
			false
		) AS search_path,
		pg_catalog.set_config(
			'synchronous_commit',
			'on',
			false
		) AS synchronous_commit,
		pg_catalog.set_config(
			'default_transaction_isolation',
			'read committed',
			false
		) AS default_transaction_isolation,
		pg_catalog.set_config(
			'default_transaction_read_only',
			'off',
			false
		) AS default_transaction_read_only,
		pg_catalog.set_config(
			'idle_session_timeout',
			'0',
			false
		) AS idle_session_timeout,
		pg_catalog.set_config(
			'idle_in_transaction_session_timeout',
			'0',
			false
		) AS idle_in_transaction_session_timeout,
		pg_catalog.set_config(
			'max_parallel_workers_per_gather',
			'0',
			false
		) AS max_parallel_workers_per_gather
	FROM previous
)
SELECT
	configured.application_name,
	configured.search_path,
	configured.synchronous_commit,
	configured.default_transaction_isolation,
	configured.default_transaction_read_only,
	configured.idle_session_timeout,
	configured.idle_in_transaction_session_timeout,
	configured.max_parallel_workers_per_gather,
	previous.application_name,
	previous.search_path,
	previous.synchronous_commit,
	previous.default_transaction_isolation,
	previous.default_transaction_read_only,
	previous.idle_session_timeout,
	previous.idle_in_transaction_session_timeout,
	previous.max_parallel_workers_per_gather
FROM configured
CROSS JOIN previous`

const schema56ProtectedMigrationDriverRestoreSQL = `
SELECT
	pg_catalog.set_config('application_name', $1, false),
	pg_catalog.set_config('search_path', $2, false),
	pg_catalog.set_config('synchronous_commit', $3, false),
	pg_catalog.set_config('default_transaction_isolation', $4, false),
	pg_catalog.set_config('default_transaction_read_only', $5, false),
	pg_catalog.set_config('idle_session_timeout', $6, false),
	pg_catalog.set_config('idle_in_transaction_session_timeout', $7, false),
	pg_catalog.set_config('max_parallel_workers_per_gather', $8, false)`

type schema56ProtectedMigrationDriverSessionSettings struct {
	ApplicationName             string
	SearchPath                  string
	SynchronousCommit           string
	DefaultTransactionIsolation string
	DefaultTransactionReadOnly  string
	IdleSessionTimeout          string
	IdleInTransactionTimeout    string
	MaxParallelWorkersPerGather string
}

var (
	ErrMigrationDriverLockTimeout = errors.New(
		"timed out waiting for the PostgreSQL migration advisory lock",
	)
	ErrMigrationDriverClosed = errors.New(
		"PostgreSQL migration lock driver is closed",
	)
	ErrMigrationDriverLockLost = errors.New(
		"PostgreSQL migration advisory lock ownership was lost",
	)
	ErrMigrationDriverFactoryUnsupported = errors.New(
		"bounded PostgreSQL migration driver cannot be reopened by URL",
	)
)

// boundedPostgresLockDriver replaces only the PostgreSQL driver's Lock and
// Unlock methods. All migration reads and writes still use golang-migrate's
// upstream PostgreSQL implementation on the exact same dedicated connection.
//
// pg_try_advisory_lock avoids an uninterruptible server-side wait. Every probe
// has the driver's deadline, and the method is synchronous: when it returns no
// lock-acquisition work remains that can race with guard-policy cleanup or
// Runner.Close. An ambiguous probe/unlock error closes the dedicated session,
// which makes PostgreSQL release any session advisory lock fail-closed.
type boundedPostgresLockDriver struct {
	migratedatabase.Driver

	lifecycleMu                sync.Mutex
	mu                         sync.Mutex
	tryLock                    func(context.Context) (bool, error)
	unlock                     func(context.Context) (bool, error)
	wait                       time.Duration
	poll                       time.Duration
	locked                     bool
	closed                     bool
	closeErr                   error
	lockGeneration             uint64
	protectedAdvisoryLockKey   int64
	readControlSessionIdentity func(
		context.Context,
	) (postgresControlSessionIdentity, error)
	configureSchema56ProtectedSession func(
		context.Context,
	) (schema56ProtectedMigrationDriverSessionSettings, error)
	restoreSchema56ProtectedSession func(
		context.Context,
		schema56ProtectedMigrationDriverSessionSettings,
	) error
	readSchema56ProtectedAttestation func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	)
	executeSchema56ProtectedDrain func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error)
	executeSchema56ProtectedClusterBackendDrainLive func(
		context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error)
	executeSchema56ProtectedClusterBackendDrainObservation func(
		context.Context,
		[]any,
	) (schema56PostgresClusterBackendDrainObservation, error)
	executeSchema56ProtectedClusterBackendDrainSignal func(
		context.Context,
		[]any,
	) (schema56PostgresClusterBackendDrainSignalObservation, error)
	protectedSessionRestore    *schema56ProtectedMigrationDriverSessionSettings
	protectedSessionGeneration uint64
	protectedSessionInFlight   uint64
	protectedSessionDrained    chan struct{}
	protectedSessionClosing    bool
	terminal                   atomic.Bool

	// The upstream postgres driver owns only a *sql.Conn. Conn.Close returns a
	// healthy connection to its pool; it does not prove the PostgreSQL session
	// was physically terminated. This driver therefore owns a one-connection
	// pool exclusively for that session and closes the pool immediately after
	// the upstream driver returns its connection.
	closeOwnedPool              func() error
	physicalConnection          net.Conn
	physicalConnectionCloseOnce sync.Once
	physicalConnectionCloseErr  error
	hardCloseFinalizeOnce       sync.Once
}

var _ migratedatabase.Driver = (*boundedPostgresLockDriver)(nil)

// newBoundedPostgresMigrationDriver creates the upstream driver on its own
// one-connection *sql.DB pool. The Runner's general-purpose database pool must
// remain separate: closing this owned pool is what physically discards the
// lock-owning PostgreSQL session after an ambiguous probe or unlock result.
func newBoundedPostgresMigrationDriver(
	ctx context.Context,
	databaseURL,
	migrationsTable string,
) (migratedatabase.Driver, error) {
	if ctx == nil || ctx.Err() != nil {
		if ctx == nil {
			return nil, context.Canceled
		}
		return nil, ctx.Err()
	}
	if databaseURL == "" {
		return nil, errors.New("bounded PostgreSQL migration driver requires a database URL")
	}

	ownedPool, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("open owned PostgreSQL migration pool: %w", err)
	}
	ownedPool.SetMaxOpenConns(1)
	ownedPool.SetMaxIdleConns(1)
	ownedPool.SetConnMaxIdleTime(0)
	ownedPool.SetConnMaxLifetime(0)
	if err := ownedPool.PingContext(ctx); err != nil {
		return nil, errors.Join(
			fmt.Errorf("ping owned PostgreSQL migration pool: %w", err),
			ownedPool.Close(),
		)
	}

	connection, err := ownedPool.Conn(ctx)
	if err != nil {
		return nil, errors.Join(
			fmt.Errorf("reserve PostgreSQL migration connection: %w", err),
			ownedPool.Close(),
		)
	}
	var physicalConnection net.Conn
	if err := connection.Raw(func(raw any) error {
		stdlibConnection, ok := raw.(*pgxstdlib.Conn)
		if !ok || stdlibConnection.Conn() == nil ||
			stdlibConnection.Conn().PgConn() == nil ||
			stdlibConnection.Conn().PgConn().Conn() == nil {
			return errors.New("capture physical PostgreSQL migration connection")
		}
		physicalConnection = stdlibConnection.Conn().PgConn().Conn()
		return nil
	}); err != nil || physicalConnection == nil {
		return nil, errors.Join(
			errors.New("capture physical PostgreSQL migration connection"),
			err,
			connection.Close(),
			ownedPool.Close(),
		)
	}
	var canonicalSearchPath string
	if err := connection.QueryRowContext(
		ctx,
		`SELECT pg_catalog.set_config('search_path', 'public', false)`,
	).Scan(&canonicalSearchPath); err != nil || canonicalSearchPath != "public" {
		return nil, errors.Join(
			errors.New("configure canonical PostgreSQL migration schema"),
			connection.Close(),
			ownedPool.Close(),
		)
	}
	config := &postgres.Config{
		MigrationsTable: migrationsTable,
		SchemaName:      "public",
	}
	upstream, err := postgres.WithConnection(ctx, connection, config)
	if err != nil {
		return nil, errors.Join(
			fmt.Errorf("create PostgreSQL migration driver: %w", err),
			connection.Close(),
			ownedPool.Close(),
		)
	}

	// This project deliberately uses an unquoted, unqualified table name. If a
	// future caller changes that contract, fail instead of deriving an advisory
	// lock ID that differs from the upstream/raw golang-migrate driver.
	if config.MigrationsTableQuoted || config.DatabaseName == "" ||
		config.SchemaName != "public" || config.MigrationsTable == "" {
		return nil, errors.Join(
			errors.New("unsupported PostgreSQL migration lock identity"),
			upstream.Close(),
			ownedPool.Close(),
		)
	}
	lockID, err := migratedatabase.GenerateAdvisoryLockId(
		config.DatabaseName,
		config.SchemaName,
		config.MigrationsTable,
	)
	if err != nil {
		return nil, errors.Join(
			fmt.Errorf("derive PostgreSQL migration advisory lock ID: %w", err),
			upstream.Close(),
			ownedPool.Close(),
		)
	}
	lockKey, err := strconv.ParseInt(lockID, 10, 64)
	if err != nil || lockKey == 0 {
		return nil, errors.Join(
			errors.New("derive canonical PostgreSQL migration advisory lock key"),
			upstream.Close(),
			ownedPool.Close(),
		)
	}
	queryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return connection.QueryRowContext(queryCtx, statement, arguments...)
	}
	readIdentity := func(
		identityCtx context.Context,
	) (postgresControlSessionIdentity, error) {
		if err := configurePostgresControlSessionApplicationName(
			identityCtx,
			postgresControlSessionMigrationDriver,
			false,
			queryRow,
		); err != nil {
			return postgresControlSessionIdentity{}, err
		}
		return readPostgresControlSessionIdentity(
			identityCtx,
			postgresControlSessionMigrationDriver,
			queryRow,
		)
	}
	driver := newBoundedPostgresLockDriver(
		upstream,
		func(lockCtx context.Context) (bool, error) {
			var acquired bool
			err := connection.QueryRowContext(
				lockCtx,
				`SELECT pg_catalog.pg_try_advisory_lock($1)`,
				lockID,
			).Scan(&acquired)
			return acquired, err
		},
		func(unlockCtx context.Context) (bool, error) {
			var released bool
			err := connection.QueryRowContext(
				unlockCtx,
				`SELECT pg_catalog.pg_advisory_unlock($1)`,
				lockID,
			).Scan(&released)
			return released, err
		},
		migrationPostgresDriverLockWait,
		migrationPostgresDriverLockPoll,
		ownedPool.Close,
	)
	driver.physicalConnection = physicalConnection
	driver.readControlSessionIdentity = readIdentity
	driver.protectedAdvisoryLockKey = lockKey
	driver.configureSchema56ProtectedSession = func(
		configureCtx context.Context,
	) (schema56ProtectedMigrationDriverSessionSettings, error) {
		var (
			applicationName           string
			searchPath                string
			synchronousCommit         string
			defaultIsolation          string
			defaultReadOnly           string
			idleSessionTimeout        string
			idleInTransactionTimeout  string
			maxParallel               string
			previousApplicationName   string
			previousSearchPath        string
			previousSynchronousCommit string
			previousIsolation         string
			previousDefaultReadOnly   string
			previousIdleSession       string
			previousIdleInTransaction string
			previousMaxParallel       string
		)
		if err := connection.QueryRowContext(
			configureCtx,
			schema56ProtectedMigrationDriverConfigureSQL,
		).Scan(
			&applicationName,
			&searchPath,
			&synchronousCommit,
			&defaultIsolation,
			&defaultReadOnly,
			&idleSessionTimeout,
			&idleInTransactionTimeout,
			&maxParallel,
			&previousApplicationName,
			&previousSearchPath,
			&previousSynchronousCommit,
			&previousIsolation,
			&previousDefaultReadOnly,
			&previousIdleSession,
			&previousIdleInTransaction,
			&previousMaxParallel,
		); err != nil ||
			applicationName != "w2cpay-migrate/migration-driver" ||
			searchPath != "public" || synchronousCommit != "on" ||
			defaultIsolation != "read committed" || defaultReadOnly != "off" ||
			idleSessionTimeout != "0" || idleInTransactionTimeout != "0" ||
			maxParallel != "0" || previousSearchPath != "public" {
			return schema56ProtectedMigrationDriverSessionSettings{},
				ErrSchema56ProtectedPostgresControlSession
		}
		return schema56ProtectedMigrationDriverSessionSettings{
			ApplicationName:             previousApplicationName,
			SearchPath:                  "public",
			SynchronousCommit:           previousSynchronousCommit,
			DefaultTransactionIsolation: previousIsolation,
			DefaultTransactionReadOnly:  previousDefaultReadOnly,
			IdleSessionTimeout:          previousIdleSession,
			IdleInTransactionTimeout:    previousIdleInTransaction,
			MaxParallelWorkersPerGather: previousMaxParallel,
		}, nil
	}
	driver.restoreSchema56ProtectedSession = func(
		restoreCtx context.Context,
		settings schema56ProtectedMigrationDriverSessionSettings,
	) error {
		var (
			applicationName   string
			searchPath        string
			synchronousCommit string
			defaultIsolation  string
			defaultReadOnly   string
			idleSession       string
			idleInTransaction string
			maxParallel       string
		)
		if err := connection.QueryRowContext(
			restoreCtx,
			schema56ProtectedMigrationDriverRestoreSQL,
			settings.ApplicationName,
			settings.SearchPath,
			settings.SynchronousCommit,
			settings.DefaultTransactionIsolation,
			settings.DefaultTransactionReadOnly,
			settings.IdleSessionTimeout,
			settings.IdleInTransactionTimeout,
			settings.MaxParallelWorkersPerGather,
		).Scan(
			&applicationName,
			&searchPath,
			&synchronousCommit,
			&defaultIsolation,
			&defaultReadOnly,
			&idleSession,
			&idleInTransaction,
			&maxParallel,
		); err != nil ||
			applicationName != settings.ApplicationName ||
			searchPath != settings.SearchPath ||
			synchronousCommit != settings.SynchronousCommit ||
			defaultIsolation != settings.DefaultTransactionIsolation ||
			defaultReadOnly != settings.DefaultTransactionReadOnly ||
			idleSession != settings.IdleSessionTimeout ||
			idleInTransaction != settings.IdleInTransactionTimeout ||
			maxParallel != settings.MaxParallelWorkersPerGather {
			return ErrSchema56ProtectedPostgresControlSession
		}
		return nil
	}
	driver.readSchema56ProtectedAttestation = func(
		attestationCtx context.Context,
	) (schema56ProtectedPostgresControlSessionAttestation, error) {
		return readSchema56ProtectedPostgresControlSessionAttestation(
			attestationCtx,
			postgresControlSessionMigrationDriver,
			lockKey,
			queryRow,
		)
	}
	driver.executeSchema56ProtectedDrain = func(
		drainCtx context.Context,
		arguments []any,
	) (schema56PostgresTargetBackendDrainObservation, error) {
		return executeSchema56ProtectedPostgresTargetBackendDrainSignalling(
			drainCtx,
			queryRow,
			arguments,
		)
	}
	driver.executeSchema56ProtectedClusterBackendDrainLive = func(
		drainCtx context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error) {
		return executeSchema56PostgresClusterBackendDrainLiveCandidate(
			drainCtx,
			postgresControlSessionMigrationDriver,
			queryRow,
		)
	}
	driver.executeSchema56ProtectedClusterBackendDrainObservation = func(
		drainCtx context.Context,
		arguments []any,
	) (schema56PostgresClusterBackendDrainObservation, error) {
		return executeSchema56PostgresClusterBackendDrainObservationCandidate(
			drainCtx,
			queryRow,
			arguments,
		)
	}
	driver.executeSchema56ProtectedClusterBackendDrainSignal = func(
		drainCtx context.Context,
		arguments []any,
	) (schema56PostgresClusterBackendDrainSignalObservation, error) {
		return executeSchema56PostgresClusterBackendDrainSignalCandidate(
			drainCtx,
			queryRow,
			arguments,
		)
	}
	return driver, nil
}

func newBoundedPostgresLockDriver(
	upstream migratedatabase.Driver,
	tryLock func(context.Context) (bool, error),
	unlock func(context.Context) (bool, error),
	wait,
	poll time.Duration,
	closeOwnedPool func() error,
) *boundedPostgresLockDriver {
	return &boundedPostgresLockDriver{
		Driver:         upstream,
		tryLock:        tryLock,
		unlock:         unlock,
		wait:           wait,
		poll:           poll,
		closeOwnedPool: closeOwnedPool,
	}
}

func (driver *boundedPostgresLockDriver) Lock() error {
	if driver == nil || driver.Driver == nil || driver.tryLock == nil ||
		driver.closeOwnedPool == nil ||
		driver.wait <= 0 || driver.poll <= 0 {
		return errors.New("invalid bounded PostgreSQL migration lock driver")
	}
	if driver.terminal.Load() {
		return ErrMigrationDriverClosed
	}
	driver.lifecycleMu.Lock()
	defer driver.lifecycleMu.Unlock()

	driver.mu.Lock()
	defer driver.mu.Unlock()
	if driver.closed {
		return ErrMigrationDriverClosed
	}
	if driver.locked {
		return migratedatabase.ErrLocked
	}

	ctx, cancel := context.WithTimeout(context.Background(), driver.wait)
	defer cancel()
	for {
		acquired, err := driver.tryLock(ctx)
		if err != nil {
			lockErr := fmt.Errorf("probe PostgreSQL migration advisory lock: %w", err)
			if errors.Is(err, context.DeadlineExceeded) ||
				errors.Is(err, context.Canceled) {
				lockErr = errors.Join(ErrMigrationDriverLockTimeout, lockErr)
			}
			return errors.Join(lockErr, driver.closeUnderLock())
		}
		if acquired {
			if driver.lockGeneration == ^uint64(0) {
				return errors.Join(
					ErrSchema56ProtectedPostgresControlSession,
					driver.closeUnderLock(),
				)
			}
			driver.lockGeneration++
			driver.locked = true
			return nil
		}

		timer := time.NewTimer(driver.poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(ErrMigrationDriverLockTimeout, ctx.Err())
		case <-timer.C:
		}
	}
}

func (driver *boundedPostgresLockDriver) Unlock() error {
	if driver == nil || driver.Driver == nil || driver.unlock == nil ||
		driver.closeOwnedPool == nil ||
		driver.wait <= 0 {
		return errors.New("invalid bounded PostgreSQL migration lock driver")
	}
	if driver.terminal.Load() {
		return ErrMigrationDriverClosed
	}
	driver.lifecycleMu.Lock()
	defer driver.lifecycleMu.Unlock()

	driver.mu.Lock()
	if driver.closed {
		driver.mu.Unlock()
		return ErrMigrationDriverClosed
	}
	if !driver.locked {
		driver.mu.Unlock()
		return migratedatabase.ErrNotLocked
	}
	drained := driver.beginSchema56ProtectedSessionStopUnderLock()
	driver.mu.Unlock()
	if !waitForSchema56ProtectedSessionDrain(drained, driver.wait) {
		physicalCloseErr := driver.forceClosePhysicalConnection()
		driver.mu.Lock()
		closeErr := driver.closeUnderLock()
		driver.mu.Unlock()
		return errors.Join(
			schema56ProtectedPostgresControlSessionFailure(
				"drain wait",
				postgresControlSessionMigrationDriver,
			),
			physicalCloseErr,
			closeErr,
		)
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if driver.closed || !driver.locked || driver.protectedSessionInFlight != 0 {
		_ = driver.closeUnderLock()
		return schema56ProtectedPostgresControlSessionFailure(
			"drain wait",
			postgresControlSessionMigrationDriver,
		)
	}

	if driver.protectedSessionRestore != nil {
		restoreCtx, restoreCancel := context.WithTimeout(
			context.Background(),
			driver.wait,
		)
		restoreErr := driver.restoreSchema56ProtectedSessionUnderLock(restoreCtx)
		restoreCancel()
		if restoreErr != nil {
			_ = driver.closeUnderLock()
			return schema56ProtectedPostgresControlSessionFailure(
				"restore",
				postgresControlSessionMigrationDriver,
			)
		}
	}

	unlockCtx, unlockCancel := context.WithTimeout(context.Background(), driver.wait)
	defer unlockCancel()
	released, err := driver.unlock(unlockCtx)
	if err != nil {
		return errors.Join(
			fmt.Errorf("release PostgreSQL migration advisory lock: %w", err),
			driver.closeUnderLock(),
		)
	}
	if !released {
		return errors.Join(
			ErrMigrationDriverLockLost,
			driver.closeUnderLock(),
		)
	}
	driver.locked = false
	driver.protectedSessionClosing = false
	return nil
}

func (driver *boundedPostgresLockDriver) migrationDriverControlSessionIdentity(
	ctx context.Context,
) (postgresControlSessionIdentity, error) {
	if driver == nil || driver.Driver == nil ||
		driver.readControlSessionIdentity == nil || driver.wait <= 0 {
		return postgresControlSessionIdentity{}, ErrPostgresControlSessionIdentity
	}
	if driver.terminal.Load() {
		return postgresControlSessionIdentity{}, ErrMigrationDriverClosed
	}
	if ctx == nil || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return postgresControlSessionIdentity{}, ctx.Err()
		}
		return postgresControlSessionIdentity{}, ErrPostgresControlSessionIdentity
	}

	driver.mu.Lock()
	defer driver.mu.Unlock()
	if driver.closed {
		return postgresControlSessionIdentity{}, ErrMigrationDriverClosed
	}
	if !driver.locked {
		return postgresControlSessionIdentity{}, ErrPostgresControlSessionIdentity
	}
	identityCtx, cancel := context.WithTimeout(ctx, driver.wait)
	defer cancel()
	identity, err := driver.readControlSessionIdentity(identityCtx)
	if err != nil {
		return postgresControlSessionIdentity{}, fmt.Errorf(
			"read live migration-driver control session: %w",
			err,
		)
	}
	if identity.Name != postgresControlSessionMigrationDriver {
		return postgresControlSessionIdentity{}, ErrPostgresControlSessionIdentity
	}
	return identity, nil
}

func (driver *boundedPostgresLockDriver) schema56ProtectedMigrationDriverCapability(
	ctx context.Context,
) (*schema56ProtectedPostgresControlSessionCapability, error) {
	if driver == nil || ctx == nil || ctx.Err() != nil ||
		driver.protectedAdvisoryLockKey == 0 ||
		driver.configureSchema56ProtectedSession == nil ||
		driver.restoreSchema56ProtectedSession == nil ||
		driver.readSchema56ProtectedAttestation == nil ||
		driver.executeSchema56ProtectedDrain == nil {
		return nil, schema56ProtectedPostgresControlSessionFailure(
			"configure",
			postgresControlSessionMigrationDriver,
		)
	}
	if driver.terminal.Load() {
		return nil, ErrMigrationDriverClosed
	}
	driver.lifecycleMu.Lock()
	defer driver.lifecycleMu.Unlock()

	driver.mu.Lock()
	if driver.closed || !driver.locked || driver.lockGeneration == 0 ||
		driver.protectedSessionClosing {
		driver.mu.Unlock()
		return nil, schema56ProtectedPostgresControlSessionFailure(
			"configure",
			postgresControlSessionMigrationDriver,
		)
	}
	setupCtx, cancelSetup, setupCtxErr :=
		schema56ProtectedMigrationDriverContext(ctx, driver.wait)
	if setupCtxErr != nil {
		driver.mu.Unlock()
		return nil, schema56ProtectedPostgresControlSessionFailure(
			"configure",
			postgresControlSessionMigrationDriver,
		)
	}
	defer cancelSetup()
	if driver.protectedSessionRestore == nil {
		restore, err := driver.configureSchema56ProtectedSession(setupCtx)
		if err != nil {
			_ = driver.closeUnderLock()
			driver.mu.Unlock()
			return nil, schema56ProtectedPostgresControlSessionFailure(
				"configure",
				postgresControlSessionMigrationDriver,
			)
		}
		driver.protectedSessionRestore = &restore
		driver.protectedSessionGeneration = driver.lockGeneration
	} else if driver.protectedSessionGeneration != driver.lockGeneration {
		_ = driver.closeUnderLock()
		driver.mu.Unlock()
		return nil, schema56ProtectedPostgresControlSessionFailure(
			"configure",
			postgresControlSessionMigrationDriver,
		)
	}
	attestation, err := driver.readSchema56ProtectedAttestation(setupCtx)
	generation := driver.lockGeneration
	if err != nil {
		cleanupCtx, cleanupCancel, cleanupCtxErr :=
			schema56ProtectedMigrationDriverContext(context.Background(), driver.wait)
		cleanupFailed := cleanupCtxErr != nil
		if !cleanupFailed {
			cleanupFailed = driver.restoreSchema56ProtectedSessionUnderLock(cleanupCtx) != nil
			cleanupCancel()
		}
		if cleanupFailed {
			_ = driver.closeUnderLock()
		}
		driver.mu.Unlock()
		return nil, schema56ProtectedPostgresControlSessionFailure(
			"reattest",
			postgresControlSessionMigrationDriver,
		)
	}
	driver.mu.Unlock()

	capability, err := newSchema56ProtectedPostgresControlSessionCapability(
		attestation.Identity,
		driver.protectedAdvisoryLockKey,
		true,
		func(reattestCtx context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			driver.mu.Lock()
			defer driver.mu.Unlock()
			if driver.closed || !driver.locked ||
				driver.lockGeneration != generation ||
				driver.protectedSessionClosing ||
				driver.protectedSessionInFlight != 0 {
				return schema56ProtectedPostgresControlSessionAttestation{},
					ErrSchema56ProtectedPostgresControlSession
			}
			boundedCtx, cancel, err := schema56ProtectedMigrationDriverContext(
				reattestCtx,
				driver.wait,
			)
			if err != nil {
				return schema56ProtectedPostgresControlSessionAttestation{}, err
			}
			defer cancel()
			return driver.readSchema56ProtectedAttestation(boundedCtx)
		},
		func(
			drainCtx context.Context,
			arguments []any,
		) (schema56PostgresTargetBackendDrainObservation, error) {
			boundedCtx, cancel, err := schema56ProtectedMigrationDriverContext(
				drainCtx,
				driver.wait,
			)
			if err != nil {
				return schema56PostgresTargetBackendDrainObservation{},
					ErrSchema56ProtectedPostgresControlSession
			}
			defer cancel()

			driver.mu.Lock()
			if driver.closed || !driver.locked ||
				driver.lockGeneration != generation ||
				driver.protectedSessionClosing ||
				driver.protectedSessionRestore == nil ||
				driver.protectedSessionGeneration != generation {
				driver.mu.Unlock()
				return schema56PostgresTargetBackendDrainObservation{},
					ErrSchema56ProtectedPostgresControlSession
			}
			if driver.protectedSessionInFlight != 0 {
				driver.mu.Unlock()
				return schema56PostgresTargetBackendDrainObservation{},
					ErrSchema56ProtectedPostgresControlSession
			}
			driver.protectedSessionDrained = make(chan struct{})
			driver.protectedSessionInFlight = 1
			execute := driver.executeSchema56ProtectedDrain
			driver.mu.Unlock()

			defer driver.finishSchema56ProtectedDrain()
			return execute(boundedCtx, arguments)
		},
		func() {},
	)
	if err != nil {
		return nil, err
	}
	runClusterOperation := func(
		operationCtx context.Context,
		operation func(context.Context) error,
	) error {
		boundedCtx, cancel, err := schema56ProtectedMigrationDriverContext(
			operationCtx,
			driver.wait,
		)
		if err != nil {
			return ErrSchema56ProtectedPostgresControlSession
		}
		defer cancel()

		driver.mu.Lock()
		if driver.closed || !driver.locked ||
			driver.lockGeneration != generation ||
			driver.protectedSessionClosing ||
			driver.protectedSessionRestore == nil ||
			driver.protectedSessionGeneration != generation ||
			driver.protectedSessionInFlight != 0 {
			driver.mu.Unlock()
			return ErrSchema56ProtectedPostgresControlSession
		}
		driver.protectedSessionDrained = make(chan struct{})
		driver.protectedSessionInFlight = 1
		driver.mu.Unlock()

		defer driver.finishSchema56ProtectedDrain()
		return operation(boundedCtx)
	}
	if driver.executeSchema56ProtectedClusterBackendDrainLive == nil ||
		driver.executeSchema56ProtectedClusterBackendDrainObservation == nil ||
		driver.executeSchema56ProtectedClusterBackendDrainSignal == nil {
		return capability, nil
	}
	capability.clusterBackendDrainLiveFn = func(
		operationCtx context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error) {
		var observation schema56PostgresClusterBackendDrainLiveSession
		err := runClusterOperation(operationCtx, func(boundedCtx context.Context) error {
			var executeErr error
			observation, executeErr =
				driver.executeSchema56ProtectedClusterBackendDrainLive(boundedCtx)
			return executeErr
		})
		return observation, err
	}
	capability.clusterBackendDrainObservationFn = func(
		operationCtx context.Context,
		arguments []any,
	) (schema56PostgresClusterBackendDrainObservation, error) {
		var observation schema56PostgresClusterBackendDrainObservation
		err := runClusterOperation(operationCtx, func(boundedCtx context.Context) error {
			var executeErr error
			observation, executeErr =
				driver.executeSchema56ProtectedClusterBackendDrainObservation(
					boundedCtx,
					arguments,
				)
			return executeErr
		})
		return observation, err
	}
	capability.clusterBackendDrainSignallingFn = func(
		operationCtx context.Context,
		arguments []any,
	) (schema56PostgresClusterBackendDrainSignalObservation, error) {
		var observation schema56PostgresClusterBackendDrainSignalObservation
		err := runClusterOperation(operationCtx, func(boundedCtx context.Context) error {
			var executeErr error
			observation, executeErr =
				driver.executeSchema56ProtectedClusterBackendDrainSignal(
					boundedCtx,
					arguments,
				)
			return executeErr
		})
		return observation, err
	}
	return capability, nil
}

func schema56ProtectedMigrationDriverContext(
	parent context.Context,
	wait time.Duration,
) (context.Context, context.CancelFunc, error) {
	if parent == nil || parent.Err() != nil || wait <= 0 {
		return nil, nil, ErrSchema56ProtectedPostgresControlSession
	}
	budget := wait
	if budget > migrationOperationIdentityWait {
		budget = migrationOperationIdentityWait
	}
	bounded, cancel := context.WithTimeout(parent, budget)
	return bounded, cancel, nil
}

// Run, Version, SetVersion, and Drop are explicitly wrapped instead of being
// promoted from the embedded upstream driver. They share driver.mu with the
// protected drain single-flight gate, so migration I/O can never overlap the
// signalling statement on the same pinned PostgreSQL connection.
func (driver *boundedPostgresLockDriver) Run(migration io.Reader) error {
	if driver == nil || driver.Driver == nil {
		return ErrMigrationDriverClosed
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if err := driver.schema56ProtectedUpstreamCallAllowedUnderLock(); err != nil {
		return err
	}
	err := driver.Driver.Run(migration)
	if driver.terminal.Load() {
		return errors.Join(ErrMigrationDriverClosed, err)
	}
	return err
}

func (driver *boundedPostgresLockDriver) Version() (int, bool, error) {
	if driver == nil || driver.Driver == nil {
		return 0, false, ErrMigrationDriverClosed
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if err := driver.schema56ProtectedUpstreamCallAllowedUnderLock(); err != nil {
		return 0, false, err
	}
	version, dirty, err := driver.Driver.Version()
	if driver.terminal.Load() {
		return 0, false, errors.Join(ErrMigrationDriverClosed, err)
	}
	return version, dirty, err
}

func (driver *boundedPostgresLockDriver) SetVersion(version int, dirty bool) error {
	if driver == nil || driver.Driver == nil {
		return ErrMigrationDriverClosed
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if err := driver.schema56ProtectedUpstreamCallAllowedUnderLock(); err != nil {
		return err
	}
	err := driver.Driver.SetVersion(version, dirty)
	if driver.terminal.Load() {
		return errors.Join(ErrMigrationDriverClosed, err)
	}
	return err
}

func (driver *boundedPostgresLockDriver) Drop() error {
	if driver == nil || driver.Driver == nil {
		return ErrMigrationDriverClosed
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if err := driver.schema56ProtectedUpstreamCallAllowedUnderLock(); err != nil {
		return err
	}
	err := driver.Driver.Drop()
	if driver.terminal.Load() {
		return errors.Join(ErrMigrationDriverClosed, err)
	}
	return err
}

func (driver *boundedPostgresLockDriver) schema56ProtectedUpstreamCallAllowedUnderLock() error {
	if driver.closed || driver.terminal.Load() {
		return ErrMigrationDriverClosed
	}
	if driver.protectedSessionClosing || driver.protectedSessionInFlight != 0 {
		return schema56ProtectedPostgresControlSessionFailure(
			"upstream overlap",
			postgresControlSessionMigrationDriver,
		)
	}
	return nil
}

// restoreSchema56ProtectedSessionUnderLock restores the exact settings that
// preceded the first protected capability in this advisory-lock generation.
// The caller must hold driver.mu. A failed restore is ambiguous and requires
// physical session disposal by the caller.
func (driver *boundedPostgresLockDriver) restoreSchema56ProtectedSessionUnderLock(
	ctx context.Context,
) error {
	if driver == nil || ctx == nil || ctx.Err() != nil ||
		driver.restoreSchema56ProtectedSession == nil ||
		driver.protectedSessionRestore == nil ||
		driver.protectedSessionGeneration != driver.lockGeneration {
		return ErrSchema56ProtectedPostgresControlSession
	}
	settings := *driver.protectedSessionRestore
	if err := driver.restoreSchema56ProtectedSession(ctx, settings); err != nil {
		return ErrSchema56ProtectedPostgresControlSession
	}
	driver.protectedSessionRestore = nil
	driver.protectedSessionGeneration = 0
	return nil
}

// beginSchema56ProtectedSessionStopUnderLock blocks new protected capability
// work before Unlock or Close waits for already-started destructive work. The
// returned channel is closed by the last in-flight operation. The caller must
// hold driver.mu and must release it while waiting so a callback can re-enter a
// capability and fail promptly instead of deadlocking on lifecycle cleanup.
func (driver *boundedPostgresLockDriver) beginSchema56ProtectedSessionStopUnderLock() <-chan struct{} {
	if driver == nil {
		return nil
	}
	driver.protectedSessionClosing = true
	if driver.protectedSessionInFlight == 0 {
		return nil
	}
	return driver.protectedSessionDrained
}

func waitForSchema56ProtectedSessionDrain(
	drained <-chan struct{},
	wait time.Duration,
) bool {
	if drained == nil {
		return true
	}
	if wait <= 0 {
		return false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-drained:
		return true
	case <-timer.C:
		return false
	}
}

// forceClosePhysicalConnection is the hard cutoff for a protected operation
// that does not return after its context has expired. The dedicated pgx
// connection is captured before it is handed to golang-migrate, so this method
// does not need database/sql's connection lock and can interrupt an in-flight
// read or write. net.Conn permits concurrent method calls; an immediate
// deadline is set before Close so blocked I/O is released even if the close
// races with a transport operation.
func (driver *boundedPostgresLockDriver) forceClosePhysicalConnection() error {
	if driver == nil {
		return ErrMigrationDriverClosed
	}
	driver.terminal.Store(true)
	if driver.physicalConnection == nil {
		return ErrMigrationDriverClosed
	}
	driver.physicalConnectionCloseOnce.Do(func() {
		driver.physicalConnectionCloseErr = errors.Join(
			driver.physicalConnection.SetDeadline(time.Now()),
			driver.physicalConnection.Close(),
		)
	})
	return driver.physicalConnectionCloseErr
}

func tryLockBoundedPostgresDriverState(
	state *sync.Mutex,
	wait time.Duration,
	poll time.Duration,
) bool {
	if state == nil || wait <= 0 || poll <= 0 {
		return false
	}
	deadline := time.Now().Add(wait)
	for {
		if state.TryLock() {
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		delay := poll
		if delay > remaining {
			delay = remaining
		}
		timer := time.NewTimer(delay)
		<-timer.C
	}
}

func (driver *boundedPostgresLockDriver) finishSchema56ProtectedDrain() {
	if driver == nil {
		return
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if driver.protectedSessionInFlight == 0 {
		return
	}
	driver.protectedSessionInFlight--
	if driver.protectedSessionInFlight == 0 {
		if driver.protectedSessionDrained != nil {
			close(driver.protectedSessionDrained)
		}
		driver.protectedSessionDrained = nil
	}
}

// Open cannot safely preserve the bounded lock contract without reserving a
// new explicit connection. Production construction uses
// newBoundedPostgresMigrationDriver; rejecting the generic factory path is
// safer than silently returning the upstream unbounded driver.
func (driver *boundedPostgresLockDriver) Open(
	string,
) (migratedatabase.Driver, error) {
	return nil, ErrMigrationDriverFactoryUnsupported
}

func (driver *boundedPostgresLockDriver) Close() error {
	if driver == nil || driver.Driver == nil || driver.closeOwnedPool == nil {
		return errors.New("invalid bounded PostgreSQL migration lock driver")
	}
	driver.lifecycleMu.Lock()
	defer driver.lifecycleMu.Unlock()
	var cutoffErr error
	if !tryLockBoundedPostgresDriverState(&driver.mu, driver.wait, driver.poll) {
		cutoffErr = errors.Join(
			schema56ProtectedPostgresControlSessionFailure(
				"close state wait",
				postgresControlSessionMigrationDriver,
			),
			driver.forceClosePhysicalConnection(),
		)
		postCutoffWait := 10 * driver.poll
		if postCutoffWait < 10*time.Millisecond {
			postCutoffWait = 10 * time.Millisecond
		}
		if postCutoffWait > time.Second {
			postCutoffWait = time.Second
		}
		if !tryLockBoundedPostgresDriverState(
			&driver.mu,
			postCutoffWait,
			driver.poll,
		) {
			driver.hardCloseFinalizeOnce.Do(func() {
				go driver.finalizeHardClose(cutoffErr)
			})
			return cutoffErr
		}
	}
	if driver.closed {
		result := errors.Join(cutoffErr, driver.closeErr)
		driver.mu.Unlock()
		return result
	}
	drained := driver.beginSchema56ProtectedSessionStopUnderLock()
	driver.mu.Unlock()
	if !waitForSchema56ProtectedSessionDrain(drained, driver.wait) {
		physicalCloseErr := driver.forceClosePhysicalConnection()
		driver.mu.Lock()
		closeErr := driver.closeUnderLock()
		driver.mu.Unlock()
		return errors.Join(
			schema56ProtectedPostgresControlSessionFailure(
				"close drain wait",
				postgresControlSessionMigrationDriver,
			),
			physicalCloseErr,
			closeErr,
		)
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	driver.closeErr = errors.Join(cutoffErr, driver.closeUnderLock())
	return driver.closeErr
}

func (driver *boundedPostgresLockDriver) finalizeHardClose(cutoffErr error) {
	if driver == nil {
		return
	}
	driver.lifecycleMu.Lock()
	defer driver.lifecycleMu.Unlock()
	driver.mu.Lock()
	defer driver.mu.Unlock()
	driver.closeErr = errors.Join(cutoffErr, driver.closeUnderLock())
}

func (driver *boundedPostgresLockDriver) closeUnderLock() error {
	if driver.closed {
		return driver.closeErr
	}
	driver.closed = true
	driver.terminal.Store(true)
	driver.locked = false
	driver.protectedSessionRestore = nil
	driver.protectedSessionGeneration = 0
	driver.protectedSessionClosing = true
	// Upstream Close returns its dedicated *sql.Conn to the exclusively owned
	// pool. Closing that pool second physically closes the now-idle connection,
	// releasing any session advisory lock even when query outcome was ambiguous.
	upstreamErr := driver.Driver.Close()
	ownedPoolErr := driver.closeOwnedPool()
	driver.closeErr = errors.Join(upstreamErr, ownedPoolErr)
	return driver.closeErr
}
