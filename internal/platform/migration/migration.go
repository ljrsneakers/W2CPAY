// Package migration wraps golang-migrate with the W2C database driver.
package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	gomigrate "github.com/golang-migrate/migrate/v4"
	migratedatabase "github.com/golang-migrate/migrate/v4/database"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type Runner struct {
	instance            *gomigrate.Migrate
	database            *sql.DB
	forwardDriver       *forwardGuardDriver
	migrationsDirectory string
	databaseURLSHA256   [sha256.Size]byte
}

const (
	// ReleaseSchemaMax is the highest schema version approved for ordinary
	// deployments. Candidate files may be present in the image, but UpTo cannot
	// cross this boundary.
	ReleaseSchemaMax uint = 54

	// ReleaseSchemaLeaseABI is embedded into the immutable image compatibility
	// manifest. Rollback may rely on a long-lived schema lease only when the
	// approved image declares this exact implementation contract.
	ReleaseSchemaLeaseABI uint = 1

	// "W2CPAYMG" as one signed-safe advisory-lock domain. The transaction
	// holding this key contains no catalog or business reads; it only keeps
	// Version/preflight/migrate execution atomic with respect to another W2C
	// migration Runner connected to the same database.
	migrationOperationLockKey        int64 = 0x5732435041594d47
	migrationOperationLockWait             = 30 * time.Second
	migrationOperationIdentityWait         = 5 * time.Second
	releaseSchemaLeaseHealthInterval       = 250 * time.Millisecond
)

const (
	schema56ProtectedOuterOperationLockSearchPathSQL        = `SET LOCAL search_path = public`
	schema56ProtectedOuterOperationLockDefaultIsolationSQL  = `SET LOCAL default_transaction_isolation = 'read committed'`
	schema56ProtectedOuterOperationLockDefaultReadOnlySQL   = `SET LOCAL default_transaction_read_only = off`
	schema56ProtectedOuterOperationLockSynchronousCommitSQL = `SET LOCAL synchronous_commit = on`
	schema56ProtectedOuterOperationLockIdleSessionSQL       = `SET LOCAL idle_session_timeout = 0`
	schema56ProtectedOuterOperationLockIdleInTransactionSQL = `SET LOCAL idle_in_transaction_session_timeout = 0`
	schema56ProtectedOuterOperationLockParallelismSQL       = `SET LOCAL max_parallel_workers_per_gather = 0`
)

var ErrV28SettlementEvidence = errors.New(
	"v28 settlement evidence exists; refusing destructive rollback",
)

var ErrV29ReconciliationEvidence = errors.New(
	"v29 paid reconciliation evidence exists; refusing destructive rollback",
)

var ErrV55OutboxBindingRepairRollback = errors.New(
	"v55 outbox binding repair is irreversible; refusing known-defective rollback",
)

var ErrInvalidMigrationTarget = errors.New(
	"migration target must be a positive schema version",
)

var ErrMigrationTargetBehindCurrent = errors.New(
	"migration target is behind the current schema version",
)

var ErrMigrationTargetNotReleased = errors.New(
	"migration target exceeds the release-approved schema version",
)

var ErrCandidateMigrationAuthorization = errors.New(
	"candidate migration target is not exactly authorized",
)

var ErrDirtyMigrationState = errors.New(
	"cannot migrate a dirty schema state",
)

var ErrReleaseSchemaLease = errors.New(
	"release schema lease requires the exact clean released schema",
)

func Open(ctx context.Context, databaseURL, directory string) (*Runner, error) {
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return nil, fmt.Errorf("resolve migrations directory: %w", err)
	}
	sourceURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(absolute)}).String()

	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("open migration database: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping migration database: %w", err)
	}
	postgresDriver, err := newBoundedPostgresMigrationDriver(
		ctx,
		databaseURL,
		"schema_migrations",
	)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create migration driver: %w", err)
	}
	preflights, err := compiledTargetForwardPreflights(db)
	if err != nil {
		return nil, errors.Join(
			fmt.Errorf("build compiled migration preflights: %w", err),
			postgresDriver.Close(),
			db.Close(),
		)
	}
	forwardDriver := newForwardGuardDriverWithPreflights(
		postgresDriver,
		preflights,
	)
	instance, err := gomigrate.NewWithDatabaseInstance(
		sourceURL,
		"postgres",
		forwardDriver,
	)
	if err != nil {
		return nil, errors.Join(
			fmt.Errorf("open migrations: %w", err),
			forwardDriver.Close(),
			db.Close(),
		)
	}
	// golang-migrate's own timeout does not join its Driver.Lock goroutine.
	// Disable that early-return path; the bounded PostgreSQL driver owns lock
	// acquisition timeout and returns synchronously with no orphaned work.
	instance.LockTimeout = migrationLibraryLockWatchdog
	return &Runner{
		instance:            instance,
		database:            db,
		forwardDriver:       forwardDriver,
		migrationsDirectory: absolute,
		databaseURLSHA256:   sha256.Sum256([]byte(databaseURL)),
	}, nil
}

// UpTo applies only forward migrations through target. Unlike Migrate, it
// never interprets a lower target as permission to execute down migrations.
// Production callers use this boundary to keep candidate migrations present in
// an image without automatically crossing the release-approved schema ceiling.
func (r *Runner) UpTo(target uint) error {
	if target == 0 {
		return ErrInvalidMigrationTarget
	}
	if target > ReleaseSchemaMax {
		return fmt.Errorf(
			"%w: requested v%d, approved maximum v%d",
			ErrMigrationTargetNotReleased,
			target,
			ReleaseSchemaMax,
		)
	}
	return r.migrateForward(forwardPolicy{
		target:     target,
		maximum:    ReleaseSchemaMax,
		candidate:  false,
		authorized: target,
	})
}

// UpToCandidate is the only Runner API allowed to cross ReleaseSchemaMax. The
// caller must supply a separately approved exact target; there is deliberately
// no unbounded Up method.
func (r *Runner) UpToCandidate(target, approvedTarget uint) error {
	if target == 0 || target <= ReleaseSchemaMax || approvedTarget != target {
		return r.UpToCandidateContext(
			context.Background(),
			target,
			approvedTarget,
		)
	}
	descriptor, exists := candidateTargetDescriptorFor(
		target,
		compiledCandidateTargetDescriptors(),
	)
	if !exists || descriptor.Mode != candidateTargetRepair {
		return fmt.Errorf(
			"%w: target v%d",
			ErrTargetForwardPreflightContextRequired,
			target,
		)
	}
	return r.UpToCandidateContext(
		context.Background(),
		target,
		approvedTarget,
	)
}

// UpToCandidateContext is context-aware so a compiled target-specific
// stopped-safe preflight and both SetVersion rechecks share the caller's
// cancellation boundary. Only targets in the exact compiled descriptor
// registry are admitted; protected descriptors also require their runtime
// preflight instance.
func (r *Runner) UpToCandidateContext(
	ctx context.Context,
	target,
	approvedTarget uint,
) error {
	if target == 0 {
		return ErrInvalidMigrationTarget
	}
	if target <= ReleaseSchemaMax || approvedTarget != target {
		return fmt.Errorf(
			"%w: requested v%d, authorized v%d, release maximum v%d",
			ErrCandidateMigrationAuthorization,
			target,
			approvedTarget,
			ReleaseSchemaMax,
		)
	}
	descriptor, exists := candidateTargetDescriptorFor(
		target,
		compiledCandidateTargetDescriptors(),
	)
	if !exists {
		return fmt.Errorf(
			"%w: target v%d",
			ErrTargetForwardPreflightRequired,
			target,
		)
	}
	if descriptor.Mode == candidateTargetStoppedSafe &&
		(r == nil || r.forwardDriver == nil ||
			!r.forwardDriver.hasTargetPreflight(target)) {
		return fmt.Errorf(
			"%w: target v%d",
			ErrTargetForwardPreflightRequired,
			target,
		)
	}
	return r.migrateForwardContext(ctx, forwardPolicy{
		target:     target,
		maximum:    approvedTarget,
		candidate:  true,
		authorized: approvedTarget,
		descriptor: descriptor,
	})
}

// HoldReleaseSchemaLease validates the exact released schema while holding
// both W2C's operation fence and golang-migrate's PostgreSQL advisory lock,
// then retains both locks until ctx is cancelled. Deployment rollback uses
// this lease across its check, container replacement, and health verification
// so a concurrent raw or W2C migrator cannot change the schema between check
// and use.
func (r *Runner) HoldReleaseSchemaLease(
	ctx context.Context,
	expected uint,
	onReady func() error,
) error {
	if ctx == nil || ctx.Err() != nil || expected != ReleaseSchemaMax || onReady == nil {
		return ErrReleaseSchemaLease
	}
	return r.withOperationLockContext(ctx, func() error {
		if r.forwardDriver == nil || r.forwardDriver.Driver == nil {
			return errors.New("release schema lease driver is unavailable")
		}
		return holdReleaseSchemaLeaseUnderDriverLock(
			ctx,
			r.forwardDriver.Driver,
			expected,
			onReady,
		)
	})
}

func holdReleaseSchemaLeaseUnderDriverLock(
	ctx context.Context,
	driver migratedatabase.Driver,
	expected uint,
	onReady func() error,
) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || driver == nil ||
		expected != ReleaseSchemaMax || onReady == nil {
		return ErrReleaseSchemaLease
	}
	if err := driver.Lock(); err != nil {
		return fmt.Errorf("acquire release schema migration lock: %w", err)
	}
	defer func() {
		resultErr = errors.Join(resultErr, driver.Unlock())
	}()

	current, dirty, err := driver.Version()
	if err != nil {
		return fmt.Errorf("read release schema under migration lock: %w", err)
	}
	if dirty || current < 0 || uint(current) != expected {
		return fmt.Errorf(
			"%w: version=%d dirty=%t expected=%d",
			ErrReleaseSchemaLease,
			current,
			dirty,
			expected,
		)
	}
	if err := onReady(); err != nil {
		return fmt.Errorf("publish release schema lease readiness: %w", err)
	}

	healthTicker := time.NewTicker(releaseSchemaLeaseHealthInterval)
	defer healthTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-healthTicker.C:
			// Postgres.Version uses the same dedicated *sql.Conn that owns
			// the advisory lock. A server restart or connection loss therefore
			// terminates the lease instead of leaving a live-looking process
			// after PostgreSQL has released its session lock.
			current, dirty, err = driver.Version()
			if err != nil {
				return fmt.Errorf("verify release schema lease connection: %w", err)
			}
			if dirty || current < 0 || uint(current) != expected {
				return fmt.Errorf(
					"%w during lease: version=%d dirty=%t expected=%d",
					ErrReleaseSchemaLease,
					current,
					dirty,
					expected,
				)
			}
		}
	}
}

func (r *Runner) migrateForward(policy forwardPolicy) error {
	return r.migrateForwardContext(context.Background(), policy)
}

func (r *Runner) migrateForwardContext(
	ctx context.Context,
	policy forwardPolicy,
) error {
	if ctx == nil || ctx.Err() != nil {
		if ctx == nil {
			return context.Canceled
		}
		return ctx.Err()
	}
	runUnderLock := func(
		policyCtx context.Context,
		operationIdentity *postgresControlSessionIdentity,
	) error {
		if r.forwardDriver == nil {
			return errors.New("forward migration guard is unavailable")
		}
		if policy.candidate {
			if err := verifyCandidateMigrationSource(
				r.migrationsDirectory,
				policy.descriptor,
			); err != nil {
				return err
			}
		}
		var err error
		if operationIdentity != nil {
			err = r.forwardDriver.setPolicyContextWithOperationIdentity(
				policyCtx,
				policy,
				*operationIdentity,
			)
		} else {
			err = r.forwardDriver.setPolicyContext(policyCtx, policy)
		}
		if err != nil {
			return err
		}
		defer r.forwardDriver.clearPolicy()

		if err := r.instance.Migrate(policy.target); err != nil && !errors.Is(
			err,
			gomigrate.ErrNoChange,
		) {
			return fmt.Errorf(
				"apply migrations through v%d: %w",
				policy.target,
				err,
			)
		}
		return nil
	}
	if policy.candidate &&
		policy.descriptor.Mode == candidateTargetStoppedSafe {
		return r.withOperationLockIdentityContext(
			ctx,
			func(
				protectedCtx context.Context,
				operationIdentity postgresControlSessionIdentity,
			) error {
				return runUnderLock(protectedCtx, &operationIdentity)
			},
		)
	}
	return r.withOperationLockContext(ctx, func() error {
		return runUnderLock(ctx, nil)
	})
}

type forwardPolicy struct {
	target     uint
	maximum    uint
	candidate  bool
	authorized uint
	descriptor candidateTargetDescriptor
}

// forwardGuardDriver runs the forward-only safety decision after the wrapped
// PostgreSQL driver's migration advisory lock has been acquired. This closes
// the Version-then-Migrate TOCTOU window: after validation, golang-migrate's
// own Version read and SetVersion calls execute while that same lock is held.
type forwardGuardDriver struct {
	migratedatabase.Driver

	policyMu   sync.Mutex
	active     *activeForwardGuard
	preflights map[uint]targetForwardPreflight
	closeOnce  sync.Once
	closeErr   error
}

var _ migratedatabase.Driver = (*forwardGuardDriver)(nil)

func newForwardGuardDriver(driver migratedatabase.Driver) *forwardGuardDriver {
	return newForwardGuardDriverWithPreflights(driver, nil)
}

func newForwardGuardDriverWithPreflights(
	driver migratedatabase.Driver,
	preflights map[uint]targetForwardPreflight,
) *forwardGuardDriver {
	return &forwardGuardDriver{
		Driver:     driver,
		preflights: cloneTargetForwardPreflights(preflights),
	}
}

func (driver *forwardGuardDriver) setPolicy(policy forwardPolicy) error {
	return driver.setPolicyContext(context.Background(), policy)
}

func (driver *forwardGuardDriver) setPolicyContext(
	ctx context.Context,
	policy forwardPolicy,
) error {
	return driver.setPolicyContextWithOptionalOperationIdentity(
		ctx,
		policy,
		nil,
	)
}

func (driver *forwardGuardDriver) setPolicyContextWithOperationIdentity(
	ctx context.Context,
	policy forwardPolicy,
	operationIdentity postgresControlSessionIdentity,
) error {
	if operationIdentity.Name != postgresControlSessionOuterOperationLock ||
		validatePostgresControlSessionIdentity(operationIdentity) != nil {
		return ErrPostgresControlSessionIdentity
	}
	return driver.setPolicyContextWithOptionalOperationIdentity(
		ctx,
		policy,
		&operationIdentity,
	)
}

func (driver *forwardGuardDriver) setPolicyContextWithOptionalOperationIdentity(
	ctx context.Context,
	policy forwardPolicy,
	operationIdentity *postgresControlSessionIdentity,
) error {
	if driver == nil || driver.Driver == nil {
		return errors.New("forward migration guard requires a database driver")
	}
	driver.policyMu.Lock()
	defer driver.policyMu.Unlock()
	if driver.active != nil {
		return errors.New("forward migration guard already has an active policy")
	}
	driver.active = &activeForwardGuard{
		ctx:               ctx,
		policy:            policy,
		operationIdentity: operationIdentity,
	}
	return nil
}

func (driver *forwardGuardDriver) clearPolicy() {
	if driver == nil {
		return
	}
	driver.policyMu.Lock()
	driver.active = nil
	driver.policyMu.Unlock()
}

func (driver *forwardGuardDriver) Lock() error {
	if driver == nil || driver.Driver == nil {
		return errors.New("forward migration guard requires a database driver")
	}
	if err := driver.Driver.Lock(); err != nil {
		return err
	}

	driver.policyMu.Lock()
	active := driver.active
	driver.policyMu.Unlock()
	if active == nil {
		return nil
	}

	var (
		current int
		dirty   bool
	)
	err := driver.bindProtectedMigrationControlSessionsUnderLock(active)
	if err == nil {
		current, dirty, err = driver.Driver.Version()
		if err != nil {
			err = fmt.Errorf("read migration version under lock: %w", err)
		} else {
			err = validateForwardTargetUnderLock(current, dirty, active.policy)
		}
	}
	if err == nil {
		err = driver.prepareTargetForwardPreflightUnderLock(current, active)
	}
	if err == nil {
		return nil
	}

	// Migrate does not call Unlock when Driver.Lock returns an error. Release
	// the underlying advisory lock here; validation never calls SetVersion, so
	// a rejected target cannot create a dirty marker.
	return errors.Join(err, driver.Driver.Unlock())
}

// SetVersion is explicit so a target-specific stopped-safe preflight cannot be
// bypassed by the embedded driver. The committed database stop state is
// re-read immediately before both the dirty and clean marker updates.
func (driver *forwardGuardDriver) SetVersion(version int, dirty bool) error {
	if driver == nil || driver.Driver == nil {
		return errors.New("forward migration guard requires a database driver")
	}
	driver.policyMu.Lock()
	active := driver.active
	driver.policyMu.Unlock()
	if err := driver.verifyTargetForwardStopBeforeSetVersion(
		version,
		dirty,
		active,
	); err != nil {
		return err
	}
	if err := driver.Driver.SetVersion(version, dirty); err != nil {
		return err
	}
	if err := driver.resolveTargetForwardCommittedMarker(
		version,
		dirty,
		active,
	); err != nil {
		return err
	}
	if active != nil && active.policy.candidate &&
		active.policy.descriptor.Mode == candidateTargetStoppedSafe {
		driver.policyMu.Lock()
		if driver.active == active {
			if dirty {
				active.dirtyMarkerWritten = true
			} else {
				active.cleanMarkerWritten = true
			}
		}
		driver.policyMu.Unlock()
	}
	return nil
}

// Unlock clears in-memory evidence but never restores a revoked database
// capability. A failure after Prepare therefore remains stopped-safe.
func (driver *forwardGuardDriver) Unlock() error {
	if driver == nil || driver.Driver == nil {
		return errors.New("forward migration guard requires a database driver")
	}
	driver.policyMu.Lock()
	if driver.active != nil {
		driver.active.ctx = nil
		driver.active.operationIdentity = nil
		driver.active.preflight = nil
		driver.active.markerResolver = nil
		driver.active.receipt = nil
		driver.active.dirtyMarkerWritten = false
		driver.active.cleanMarkerWritten = false
	}
	driver.policyMu.Unlock()
	return driver.Driver.Unlock()
}

func validateForwardTargetUnderLock(
	current int,
	dirty bool,
	policy forwardPolicy,
) error {
	if policy.target == 0 || policy.target > uint(^uint(0)>>1) {
		return ErrInvalidMigrationTarget
	}
	if dirty {
		return ErrDirtyMigrationState
	}
	if policy.candidate {
		if policy.target <= ReleaseSchemaMax ||
			policy.authorized != policy.target ||
			policy.maximum != policy.authorized {
			return ErrCandidateMigrationAuthorization
		}
	} else if policy.maximum != ReleaseSchemaMax ||
		policy.target > ReleaseSchemaMax {
		return ErrMigrationTargetNotReleased
	}
	if current < migratedatabase.NilVersion {
		return fmt.Errorf("invalid current migration version %d", current)
	}
	if current >= 0 && uint(current) > policy.target {
		return fmt.Errorf(
			"%w: current v%d, requested v%d",
			ErrMigrationTargetBehindCurrent,
			current,
			policy.target,
		)
	}
	if policy.candidate {
		if err := validateCandidateTargetDescriptor(
			policy.target,
			policy.descriptor,
		); err != nil {
			return err
		}
		if current < 0 ||
			(uint(current) != policy.descriptor.RequiredBase &&
				uint(current) != policy.target) {
			return fmt.Errorf(
				"%w: current v%d target v%d required base v%d",
				ErrTargetForwardPreflightBase,
				current,
				policy.target,
				policy.descriptor.RequiredBase,
			)
		}
	}
	return nil
}

// Preserve the guard if a caller uses the Driver factory contract. The other
// Driver methods are intentionally promoted to the wrapped implementation.
func (driver *forwardGuardDriver) Open(
	databaseURL string,
) (migratedatabase.Driver, error) {
	opened, err := driver.Driver.Open(databaseURL)
	if err != nil || opened == nil {
		var openedCloseErr error
		if opened != nil {
			openedCloseErr = opened.Close()
		}
		if err == nil {
			err = errors.New("underlying migration driver Open returned nil")
		}
		return nil, errors.Join(err, openedCloseErr)
	}
	preflights, err := openTargetForwardPreflights(
		databaseURL,
		driver.preflights,
	)
	if err != nil {
		return nil, errors.Join(err, opened.Close())
	}
	return newForwardGuardDriverWithPreflights(
		opened,
		preflights,
	), nil
}

func (driver *forwardGuardDriver) Close() error {
	if driver == nil || driver.Driver == nil {
		return errors.New("forward migration guard requires a database driver")
	}
	driver.closeOnce.Do(func() {
		driver.closeErr = errors.Join(
			closeTargetForwardPreflights(driver.preflights),
			driver.Driver.Close(),
		)
	})
	return driver.closeErr
}

func (r *Runner) Down(steps int) error {
	if steps < 1 {
		return errors.New("migration down steps must be positive")
	}
	return r.withOperationLock(func() error {
		version, dirty, err := r.Version()
		if err != nil {
			return err
		}
		if dirty {
			return ErrDirtyMigrationState
		}
		// V55 repairs a proven mismatch between the immutable V28 outbox payload
		// and its deferred exact-binding assertion. Crossing back to V54 would
		// deliberately restore a non-committable settlement path. Reject before
		// golang-migrate can write a dirty marker; the SQL down guard remains the
		// authority for direct migration execution.
		if version >= 55 && uint(steps) > version-55 {
			return ErrV55OutboxBindingRepairRollback
		}
		// As with V28 settlement evidence, reject a V29 evidence-bearing rollback
		// before golang-migrate writes its dirty marker. The SQL down guard remains
		// the authority for concurrent evidence or direct migration execution.
		if version >= 29 && uint(steps) > version-29 {
			if err := r.preflightV29Down(); err != nil {
				return err
			}
		}
		// golang-migrate marks the target version dirty before it executes a down
		// file. Reject the common evidence-bearing V28 rollback before that marker
		// is written; the SQL guard remains authoritative for a concurrent insert
		// or an operator who executes the migration outside this runner.
		if version >= 28 && uint(steps) > version-28 {
			if err := r.preflightV28Down(); err != nil {
				return err
			}
		}
		if err := r.instance.Steps(-steps); err != nil && !errors.Is(
			err,
			gomigrate.ErrNoChange,
		) {
			return fmt.Errorf("roll back migrations: %w", err)
		}
		return nil
	})
}

func (r *Runner) withOperationLock(operation func() error) (resultErr error) {
	return r.withOperationLockContext(context.Background(), operation)
}

func (r *Runner) withOperationLockContext(
	ctx context.Context,
	operation func() error,
) (resultErr error) {
	if operation == nil {
		return errors.New("migration operation lock requires an operation")
	}
	return r.withOperationLockSessionContext(
		ctx,
		false,
		func(context.Context, postgresControlSessionIdentity) error {
			return operation()
		},
	)
}

func (r *Runner) withOperationLockIdentityContext(
	ctx context.Context,
	operation func(context.Context, postgresControlSessionIdentity) error,
) (resultErr error) {
	return r.withOperationLockSessionContext(ctx, true, operation)
}

func (r *Runner) withOperationLockSessionContext(
	ctx context.Context,
	requireIdentity bool,
	operation func(context.Context, postgresControlSessionIdentity) error,
) (resultErr error) {
	if r == nil || r.database == nil || operation == nil {
		return errors.New("migration operation lock requires an open runner")
	}
	if ctx == nil || ctx.Err() != nil {
		if ctx == nil {
			return context.Canceled
		}
		return ctx.Err()
	}

	acquireCtx, cancel := context.WithTimeout(
		ctx,
		migrationOperationLockWait,
	)
	defer cancel()
	connection, err := r.database.Conn(acquireCtx)
	if err != nil {
		return fmt.Errorf("reserve migration lock connection: %w", err)
	}
	transactionOptions := migrationOperationLockTransactionOptions(requireIdentity)
	transaction, err := connection.BeginTx(
		context.Background(),
		transactionOptions,
	)
	if err != nil {
		return errors.Join(
			fmt.Errorf("begin migration lock transaction: %w", err),
			connection.Close(),
		)
	}
	// The lock transaction is intentionally idle while golang-migrate uses a
	// separate connection. Deployment hardening may set a very small
	// idle_in_transaction_session_timeout; disable it only inside this lock
	// transaction so PostgreSQL cannot silently release the serialization fence
	// midway through Version/preflight/Steps.
	if _, err := transaction.ExecContext(
		acquireCtx,
		`SET LOCAL idle_in_transaction_session_timeout = 0`,
	); err != nil {
		return errors.Join(
			fmt.Errorf("disable migration lock idle timeout: %w", err),
			transaction.Rollback(),
			connection.Close(),
		)
	}
	for _, statement := range schema56ProtectedOuterOperationLockStatements(
		requireIdentity,
	) {
		if _, err := transaction.ExecContext(
			acquireCtx,
			statement,
		); err != nil {
			return schema56ProtectedOuterOperationLockFailureWithCleanup(
				"configure",
				transaction,
				connection,
			)
		}
	}
	if _, err := transaction.ExecContext(
		acquireCtx,
		`SELECT pg_catalog.pg_advisory_xact_lock($1)`,
		migrationOperationLockKey,
	); err != nil {
		return errors.Join(
			fmt.Errorf("acquire migration operation lock: %w", err),
			transaction.Rollback(),
			connection.Close(),
		)
	}
	var (
		operationIdentity   postgresControlSessionIdentity
		operationContext    = ctx
		protectedCapability *schema56ProtectedPostgresControlSessionCapability
	)
	if requireIdentity {
		// Lock acquisition may consume almost all of acquireCtx's 30-second
		// budget. Once the advisory lock is held, identity binding gets its own
		// short budget derived from the caller context; reusing acquireCtx here
		// would turn a successful late lock acquisition into a spurious timeout.
		identityCtx, identityCancel, identityCtxErr :=
			migrationOperationIdentityContext(ctx)
		if identityCtxErr != nil {
			return schema56ProtectedOuterOperationLockFailureWithCleanup(
				"identity context",
				transaction,
				connection,
			)
		}
		defer identityCancel()
		queryRow := func(
			queryCtx context.Context,
			statement string,
			arguments ...any,
		) postgresIdentityRow {
			return transaction.QueryRowContext(
				queryCtx,
				statement,
				arguments...,
			)
		}
		if err := configurePostgresControlSessionApplicationName(
			identityCtx,
			postgresControlSessionOuterOperationLock,
			true,
			queryRow,
		); err != nil {
			return schema56ProtectedOuterOperationLockFailureWithCleanup(
				"configure identity",
				transaction,
				connection,
			)
		}
		operationIdentity, err = readPostgresControlSessionIdentity(
			identityCtx,
			postgresControlSessionOuterOperationLock,
			queryRow,
		)
		if err != nil {
			return schema56ProtectedOuterOperationLockFailureWithCleanup(
				"read identity",
				transaction,
				connection,
			)
		}
		protectedCapability, err =
			newSchema56OuterOperationLockSessionCapability(
				transaction,
				operationIdentity,
			)
		if err != nil {
			return schema56ProtectedOuterOperationLockFailureWithCleanup(
				"create capability",
				transaction,
				connection,
			)
		}
		if _, err := protectedCapability.freshAttestation(identityCtx); err != nil {
			protectedCapability.revoke()
			return schema56ProtectedOuterOperationLockFailureWithCleanup(
				"reattest capability",
				transaction,
				connection,
			)
		}
		operationContext, err =
			contextWithSchema56ProtectedPostgresControlSessionCapabilities(
				ctx,
				protectedCapability,
			)
		if err != nil {
			protectedCapability.revoke()
			return schema56ProtectedOuterOperationLockFailureWithCleanup(
				"bind capability",
				transaction,
				connection,
			)
		}
	}

	defer func() {
		if protectedCapability != nil {
			protectedCapability.revoke()
			rollbackErr := transaction.Rollback()
			closeErr := connection.Close()
			if rollbackErr != nil || closeErr != nil {
				resultErr = errors.Join(
					resultErr,
					schema56ProtectedPostgresControlSessionFailure(
						"cleanup",
						postgresControlSessionOuterOperationLock,
					),
				)
			}
			return
		}
		resultErr = errors.Join(
			resultErr,
			transaction.Rollback(),
			connection.Close(),
		)
	}()
	return operation(operationContext, operationIdentity)
}

func migrationOperationLockTransactionOptions(
	requireIdentity bool,
) *sql.TxOptions {
	if !requireIdentity {
		return nil
	}
	return &sql.TxOptions{Isolation: sql.LevelReadCommitted}
}

func schema56ProtectedOuterOperationLockStatements(
	requireIdentity bool,
) []string {
	if !requireIdentity {
		return nil
	}
	return []string{
		schema56ProtectedOuterOperationLockSearchPathSQL,
		schema56ProtectedOuterOperationLockDefaultIsolationSQL,
		schema56ProtectedOuterOperationLockDefaultReadOnlySQL,
		schema56ProtectedOuterOperationLockSynchronousCommitSQL,
		schema56ProtectedOuterOperationLockIdleSessionSQL,
		schema56ProtectedOuterOperationLockIdleInTransactionSQL,
		schema56ProtectedOuterOperationLockParallelismSQL,
	}
}

func schema56ProtectedOuterOperationLockFailureWithCleanup(
	operation string,
	transaction *sql.Tx,
	connection *sql.Conn,
) error {
	var cleanupFailed bool
	if transaction != nil && transaction.Rollback() != nil {
		cleanupFailed = true
	}
	if connection != nil && connection.Close() != nil {
		cleanupFailed = true
	}
	result := schema56ProtectedPostgresControlSessionFailure(
		operation,
		postgresControlSessionOuterOperationLock,
	)
	if cleanupFailed {
		result = errors.Join(
			result,
			schema56ProtectedPostgresControlSessionFailure(
				"cleanup",
				postgresControlSessionOuterOperationLock,
			),
		)
	}
	return result
}

type schema56OuterOperationLockCapabilityState struct {
	gate        chan struct{}
	transaction *sql.Tx
	revoked     atomic.Bool
}

func newSchema56OuterOperationLockSessionCapability(
	transaction *sql.Tx,
	expectedIdentity postgresControlSessionIdentity,
) (*schema56ProtectedPostgresControlSessionCapability, error) {
	if transaction == nil ||
		expectedIdentity.Name != postgresControlSessionOuterOperationLock {
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	state := &schema56OuterOperationLockCapabilityState{
		gate:        make(chan struct{}, 1),
		transaction: transaction,
	}
	state.gate <- struct{}{}
	heldAttestation := func(ctx context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		func(),
		error,
	) {
		boundedCtx, cancel, err := migrationOperationIdentityContext(ctx)
		if err != nil {
			return schema56ProtectedPostgresControlSessionAttestation{}, nil,
				ErrSchema56ProtectedPostgresControlSession
		}
		if state.revoked.Load() {
			cancel()
			return schema56ProtectedPostgresControlSessionAttestation{}, nil,
				ErrSchema56ProtectedPostgresControlSession
		}
		select {
		case <-state.gate:
		case <-boundedCtx.Done():
			cancel()
			return schema56ProtectedPostgresControlSessionAttestation{}, nil,
				ErrSchema56ProtectedPostgresControlSession
		}
		releaseOnce := sync.Once{}
		release := func() {
			releaseOnce.Do(func() {
				state.gate <- struct{}{}
			})
		}
		if state.revoked.Load() || state.transaction == nil {
			release()
			cancel()
			return schema56ProtectedPostgresControlSessionAttestation{}, nil,
				ErrSchema56ProtectedPostgresControlSession
		}
		attestation, err := readSchema56ProtectedPostgresControlSessionAttestation(
			boundedCtx,
			postgresControlSessionOuterOperationLock,
			migrationOperationLockKey,
			func(
				queryCtx context.Context,
				statement string,
				arguments ...any,
			) postgresIdentityRow {
				return state.transaction.QueryRowContext(
					queryCtx,
					statement,
					arguments...,
				)
			},
		)
		cancel()
		if err != nil {
			release()
			return schema56ProtectedPostgresControlSessionAttestation{}, nil, err
		}
		return attestation, release, nil
	}
	capability, err := newSchema56ProtectedPostgresControlSessionCapability(
		expectedIdentity,
		migrationOperationLockKey,
		true,
		func(ctx context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			attestation, release, err := heldAttestation(ctx)
			if release != nil {
				defer release()
			}
			return attestation, err
		},
		nil,
		func() {
			state.revoked.Store(true)
			timer := time.NewTimer(migrationOperationIdentityWait)
			defer timer.Stop()
			select {
			case <-state.gate:
				state.transaction = nil
				state.gate <- struct{}{}
			case <-timer.C:
				// The atomic revocation is already permanent. The caller owns
				// the transaction and will roll it back/close its connection;
				// never wait forever for a non-cooperative driver query.
			}
		},
	)
	if err != nil {
		return nil, err
	}
	capability.heldAttestationFn = heldAttestation
	capability.clusterBackendDrainLiveFn = func(
		ctx context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error) {
		_, release, err := heldAttestation(ctx)
		if release == nil {
			return schema56PostgresClusterBackendDrainLiveSession{},
				ErrSchema56ProtectedPostgresControlSession
		}
		defer release()
		if err != nil || state.transaction == nil {
			return schema56PostgresClusterBackendDrainLiveSession{},
				ErrSchema56ProtectedPostgresControlSession
		}
		return executeSchema56PostgresClusterBackendDrainLiveCandidate(
			ctx,
			postgresControlSessionOuterOperationLock,
			func(
				queryCtx context.Context,
				statement string,
				arguments ...any,
			) postgresIdentityRow {
				return state.transaction.QueryRowContext(
					queryCtx,
					statement,
					arguments...,
				)
			},
		)
	}
	return capability, nil
}

func migrationOperationIdentityContext(
	parent context.Context,
) (context.Context, context.CancelFunc, error) {
	if parent == nil || parent.Err() != nil {
		if parent != nil && parent.Err() != nil {
			return nil, nil, parent.Err()
		}
		return nil, nil, ErrPostgresControlSessionIdentity
	}
	identityCtx, cancel := context.WithTimeout(
		parent,
		migrationOperationIdentityWait,
	)
	return identityCtx, cancel, nil
}

func (r *Runner) preflightV29Down() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return preflightV29DownWithQuerier(ctx, r.database)
}

type queryRower interface {
	QueryRowContext(
		context.Context,
		string,
		...any,
	) *sql.Row
}

func preflightV29DownWithQuerier(
	ctx context.Context,
	querier queryRower,
) error {
	var evidenceExists bool
	err := querier.QueryRowContext(ctx, `
		SELECT
			EXISTS (
				SELECT 1
				FROM payments.payment_reconciliation_findings
			)
			OR EXISTS (
				SELECT 1
				FROM chain.chain_finality_decision_policy_snapshots
			)
			OR EXISTS (
				SELECT 1
				FROM payments.invoice_status_history
				WHERE reason_code LIKE 'V29\_%' ESCAPE '\'
			)
			OR EXISTS (
				SELECT 1
				FROM infra.outbox_events
				WHERE payload ->>
					'reconciliation_contract_version' = '1'
			)
	`).Scan(&evidenceExists)
	if err != nil {
		return fmt.Errorf(
			"preflight v29 rollback evidence: %w",
			err,
		)
	}
	if evidenceExists {
		return ErrV29ReconciliationEvidence
	}
	return nil
}

func (r *Runner) preflightV28Down() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var evidenceExists bool
	err := r.database.QueryRowContext(ctx, `
		SELECT
			EXISTS (
				SELECT 1
				FROM payments.payment_allocations
				WHERE match_contract_version = 1
			)
			OR EXISTS (
				SELECT 1
				FROM chain.blockchain_transactions
				WHERE match_status = 'ALLOCATED'
			)
			OR EXISTS (
				SELECT 1
				FROM payments.invoice_status_history
				WHERE reason_code IN (
					'V28_FINALIZED_EXACT_DETECTED',
					'V28_FINALIZED_EXACT_CONFIRMING',
					'V28_FINALIZED_EXACT_PAID'
				)
			)
			OR EXISTS (
				SELECT 1
				FROM infra.outbox_events
				WHERE payload ->> 'match_contract_version' = '1'
			)
	`).Scan(&evidenceExists)
	if err != nil {
		return fmt.Errorf("preflight v28 rollback evidence: %w", err)
	}
	if evidenceExists {
		return ErrV28SettlementEvidence
	}
	return nil
}

func (r *Runner) Version() (uint, bool, error) {
	version, dirty, err := r.instance.Version()
	if errors.Is(err, gomigrate.ErrNilVersion) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read migration version: %w", err)
	}
	return version, dirty, nil
}

func (r *Runner) Close() error {
	sourceErr, databaseErr := r.instance.Close()
	return errors.Join(sourceErr, databaseErr, r.database.Close())
}
