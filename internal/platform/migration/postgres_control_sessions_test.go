package migration

import (
	"context"
	"database/sql"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	migratedatabase "github.com/golang-migrate/migrate/v4/database"
)

func TestReadPostgresControlSessionIdentityBindsExactBackendDatabaseAndCluster(
	t *testing.T,
) {
	t.Parallel()

	backendStart := time.Date(2026, 8, 3, 10, 11, 12, 0, time.UTC)
	query := ""
	identity, err := readPostgresControlSessionIdentity(
		context.Background(),
		postgresControlSessionOuterOperationLock,
		func(_ context.Context, statement string, _ ...any) postgresIdentityRow {
			query = statement
			return postgresIdentityRowFake{scan: func(destinations ...any) error {
				*destinations[0].(*int64) = 1001
				*destinations[1].(*time.Time) = backendStart
				*destinations[2].(*string) =
					"w2cpay-migrate/outer-operation-lock"
				*destinations[3].(*string) = "w2cpay_owner"
				*destinations[4].(*string) = "w2cpay_owner"
				*destinations[5].(*int64) = 16384
				*destinations[6].(*string) = "w2cpay"
				*destinations[7].(*string) = "18446744073709551615"
				return nil
			}}
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := postgresControlSessionIdentity{
		Name:                    postgresControlSessionOuterOperationLock,
		PID:                     1001,
		BackendStart:            backendStart,
		ApplicationName:         "w2cpay-migrate/outer-operation-lock",
		SessionUser:             "w2cpay_owner",
		CurrentUser:             "w2cpay_owner",
		DatabaseOID:             16384,
		DatabaseName:            "w2cpay",
		ClusterSystemIdentifier: "18446744073709551615",
	}
	if identity != want {
		t.Fatalf("identity = %#v, want %#v", identity, want)
	}
	for _, fragment := range []string{
		"pg_catalog.pg_control_system()",
		"pg_catalog.pg_stat_activity",
		"pg_catalog.pg_backend_pid()",
		"activity.backend_start",
		"activity.application_name",
		"session_user::text",
		"current_user::text",
		"activity.datid",
		"activity.datname",
	} {
		if !strings.Contains(query, fragment) {
			t.Fatalf("identity SQL missing %q", fragment)
		}
	}
}

func TestConfigurePostgresControlSessionApplicationNameIsTyped(t *testing.T) {
	t.Parallel()

	var arguments []any
	err := configurePostgresControlSessionApplicationName(
		context.Background(),
		postgresControlSessionMigrationDriver,
		false,
		func(_ context.Context, statement string, args ...any) postgresIdentityRow {
			if statement != postgresControlSessionSetApplicationNameSQL {
				t.Fatalf("statement = %q", statement)
			}
			arguments = append([]any(nil), args...)
			return postgresIdentityRowFake{scan: func(destinations ...any) error {
				*destinations[0].(*string) = "w2cpay-migrate/migration-driver"
				return nil
			}}
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(arguments, []any{
		"w2cpay-migrate/migration-driver",
		false,
	}) {
		t.Fatalf("set_config arguments = %#v", arguments)
	}
}

func TestPostgresControlSessionSetSupportsNamedCrossDatabaseSessions(
	t *testing.T,
) {
	t.Parallel()

	outer := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock,
		1001,
		16384,
		"w2cpay",
	)
	driver := validPostgresControlSessionIdentity(
		postgresControlSessionMigrationDriver,
		1002,
		16384,
		"w2cpay",
	)
	clusterControl := validPostgresControlSessionIdentity(
		postgresControlSessionClusterControl,
		1003,
		5,
		"postgres",
	)
	sessions, err := newPostgresControlSessionSet(
		clusterControl,
		driver,
		outer,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
		postgresControlSessionClusterControl,
	); err != nil {
		t.Fatal(err)
	}
	all := sessions.all()
	if len(all) != 3 || all[0].Name != postgresControlSessionClusterControl ||
		all[1].Name != postgresControlSessionMigrationDriver ||
		all[2].Name != postgresControlSessionOuterOperationLock {
		t.Fatalf("sorted sessions = %#v", all)
	}
}

func TestPostgresControlSessionSetRejectsAmbiguousIdentity(t *testing.T) {
	t.Parallel()

	outer := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock,
		1001,
		16384,
		"w2cpay",
	)
	tests := []struct {
		name     string
		identity postgresControlSessionIdentity
	}{
		{
			name: "duplicate physical PID",
			identity: validPostgresControlSessionIdentity(
				postgresControlSessionMigrationDriver,
				1001,
				16384,
				"w2cpay",
			),
		},
		{
			name: "different cluster",
			identity: func() postgresControlSessionIdentity {
				identity := validPostgresControlSessionIdentity(
					postgresControlSessionMigrationDriver,
					1002,
					16384,
					"w2cpay",
				)
				identity.ClusterSystemIdentifier = "7632001002"
				return identity
			}(),
		},
		{
			name: "database OID name conflict",
			identity: validPostgresControlSessionIdentity(
				postgresControlSessionMigrationDriver,
				1002,
				16384,
				"postgres",
			),
		},
		{
			name: "forged application name",
			identity: func() postgresControlSessionIdentity {
				identity := validPostgresControlSessionIdentity(
					postgresControlSessionMigrationDriver,
					1002,
					16384,
					"w2cpay",
				)
				identity.ApplicationName = "forged"
				return identity
			}(),
		},
		{
			name: "set role drift",
			identity: func() postgresControlSessionIdentity {
				identity := validPostgresControlSessionIdentity(
					postgresControlSessionMigrationDriver,
					1002,
					16384,
					"w2cpay",
				)
				identity.CurrentUser = "unexpected_role"
				return identity
			}(),
		},
		{
			name: "different migration role",
			identity: func() postgresControlSessionIdentity {
				identity := validPostgresControlSessionIdentity(
					postgresControlSessionMigrationDriver,
					1002,
					16384,
					"w2cpay",
				)
				identity.SessionUser = "other_owner"
				identity.CurrentUser = "other_owner"
				return identity
			}(),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := newPostgresControlSessionSet(outer, test.identity); !errors.Is(err, ErrPostgresControlSessionIdentity) {
				t.Fatalf("set error = %v", err)
			}
		})
	}
}

func TestPostgresControlSessionsContextCopiesAndValidates(t *testing.T) {
	t.Parallel()

	sessions, err := newPostgresControlSessionSet(
		validPostgresControlSessionIdentity(
			postgresControlSessionOuterOperationLock,
			1001,
			16384,
			"w2cpay",
		),
		validPostgresControlSessionIdentity(
			postgresControlSessionMigrationDriver,
			1002,
			16384,
			"w2cpay",
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := contextWithPostgresControlSessions(
		context.Background(),
		sessions,
	)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the source set after insertion must not alias the private context
	// value.
	sessions.identities[0].PID = 0
	// Mutating a caller-owned result must not mutate the context value.
	fromContext, err := postgresControlSessionsFromContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	all := fromContext.all()
	all[0].PID = 0
	// Mutating the returned set itself must also leave a subsequent lookup
	// unchanged.
	fromContext.identities[0].PID = 0
	fromContext, err = postgresControlSessionsFromContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := fromContext.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationOperationIdentityContextHasIndependentBoundedBudget(
	t *testing.T,
) {
	t.Parallel()

	// Model an acquisition context whose deadline was exhausted immediately
	// after a successful lock. Identity binding derives from the still-live
	// operation context, not from this expired acquisition child.
	operationCtx := context.Background()
	expiredAcquireCtx, expireAcquire := context.WithCancel(operationCtx)
	expireAcquire()
	if !errors.Is(expiredAcquireCtx.Err(), context.Canceled) {
		t.Fatalf("acquisition context error = %v", expiredAcquireCtx.Err())
	}
	identityCtx, cancel, err := migrationOperationIdentityContext(operationCtx)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if err := identityCtx.Err(); err != nil {
		t.Fatalf("independent identity context error = %v", err)
	}
	deadline, ok := identityCtx.Deadline()
	if !ok {
		t.Fatal("identity context has no deadline")
	}
	remaining := time.Until(deadline)
	if remaining <= 0 || remaining > migrationOperationIdentityWait {
		t.Fatalf("identity context remaining budget = %v", remaining)
	}
}

func TestProtectedMigrationControlSessionContextRejectsGenericDriver(
	t *testing.T,
) {
	t.Parallel()

	outer := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock,
		1001,
		16384,
		"w2cpay",
	)
	protectedCtx := schema56ProtectedTestCapabilityContext(t, outer)
	_, err := protectedMigrationControlSessionContext(
		protectedCtx,
		outer,
		&boundedLockFakeDriver{},
	)
	if !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("generic driver error = %v", err)
	}
}

func TestProtectedMigrationControlSessionContextRejectsCrossDatabaseDriver(
	t *testing.T,
) {
	t.Parallel()

	outer := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock,
		1001,
		16384,
		"w2cpay",
	)
	migration := validPostgresControlSessionIdentity(
		postgresControlSessionMigrationDriver,
		1002,
		5,
		"postgres",
	)
	protectedCtx := schema56ProtectedTestCapabilityContext(t, outer)
	_, err := protectedMigrationControlSessionContext(
		protectedCtx,
		outer,
		postgresMigrationDriverIdentityProviderFake{
			Driver:     &boundedLockFakeDriver{},
			identity:   migration,
			capability: schema56ProtectedTestCapability(t, migration, true),
		},
	)
	if !errors.Is(err, ErrPostgresControlSessionIdentity) {
		t.Fatalf("cross-database driver error = %v", err)
	}
}

func TestBoundedDriverExposesIdentityOnlyWhileMigrationLockIsHeld(
	t *testing.T,
) {
	t.Parallel()

	driver := newBoundedPostgresLockDriver(
		&boundedLockFakeDriver{},
		func(context.Context) (bool, error) { return true, nil },
		func(context.Context) (bool, error) { return true, nil },
		100*time.Millisecond,
		time.Millisecond,
		func() error { return nil },
	)
	want := validPostgresControlSessionIdentity(
		postgresControlSessionMigrationDriver,
		1002,
		16384,
		"w2cpay",
	)
	readCalls := 0
	driver.readControlSessionIdentity = func(
		context.Context,
	) (postgresControlSessionIdentity, error) {
		readCalls++
		return want, nil
	}

	if _, err := driver.migrationDriverControlSessionIdentity(
		context.Background(),
	); !errors.Is(err, ErrPostgresControlSessionIdentity) {
		t.Fatalf("unlocked identity error = %v", err)
	}
	if readCalls != 0 {
		t.Fatalf("pre-lock identity reads = %d, want 0", readCalls)
	}
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	got, err := driver.migrationDriverControlSessionIdentity(
		context.Background(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("locked identity = %#v, want %#v", got, want)
	}
	if readCalls != 1 {
		t.Fatalf("locked identity reads = %d, want 1", readCalls)
	}
	if err := driver.Unlock(); err != nil {
		t.Fatal(err)
	}
	if _, err := driver.migrationDriverControlSessionIdentity(
		context.Background(),
	); !errors.Is(err, ErrPostgresControlSessionIdentity) {
		t.Fatalf("post-unlock identity error = %v", err)
	}
	if readCalls != 1 {
		t.Fatalf("post-unlock identity reads = %d, want 1", readCalls)
	}
	if err := driver.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56ProtectedOperationLockSettingsDoNotAffectOrdinaryPath(
	t *testing.T,
) {
	t.Parallel()

	if options := migrationOperationLockTransactionOptions(false); options != nil {
		t.Fatalf("ordinary operation transaction options = %+v, want nil", options)
	}
	if statements := schema56ProtectedOuterOperationLockStatements(false); len(statements) != 0 {
		t.Fatalf("ordinary operation received Schema56 statements = %q", statements)
	}
	protectedOptions := migrationOperationLockTransactionOptions(true)
	if protectedOptions == nil ||
		protectedOptions.Isolation != sql.LevelReadCommitted ||
		protectedOptions.ReadOnly {
		t.Fatalf("protected operation transaction options = %+v", protectedOptions)
	}
	if statements := schema56ProtectedOuterOperationLockStatements(true); !reflect.DeepEqual(
		statements,
		[]string{
			schema56ProtectedOuterOperationLockSearchPathSQL,
			schema56ProtectedOuterOperationLockDefaultIsolationSQL,
			schema56ProtectedOuterOperationLockDefaultReadOnlySQL,
			schema56ProtectedOuterOperationLockSynchronousCommitSQL,
			schema56ProtectedOuterOperationLockIdleSessionSQL,
			schema56ProtectedOuterOperationLockIdleInTransactionSQL,
			schema56ProtectedOuterOperationLockParallelismSQL,
		},
	) {
		t.Fatalf("protected operation statements = %q", statements)
	}
}

func TestSchema56ProtectedCapabilityContextIsImmutable(t *testing.T) {
	t.Parallel()

	outer := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock,
		1001,
		16384,
		"w2cpay",
	)
	migration := validPostgresControlSessionIdentity(
		postgresControlSessionMigrationDriver,
		1002,
		16384,
		"w2cpay",
	)
	outerCapability := schema56ProtectedTestCapability(t, outer, true)
	migrationCapability := schema56ProtectedTestCapability(t, migration, true)
	ctx, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		context.Background(),
		outerCapability,
		migrationCapability,
	)
	if err != nil {
		t.Fatal(err)
	}
	first, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delete(first.capabilities, postgresControlSessionOuterOperationLock)
	first.capabilities[postgresControlSessionMigrationDriver] = outerCapability
	second, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if capability, exists := second.capability(
		postgresControlSessionOuterOperationLock,
	); !exists || capability != outerCapability {
		t.Fatal("context outer capability was mutated through a returned set")
	}
	if capability, exists := second.capability(
		postgresControlSessionMigrationDriver,
	); !exists || capability != migrationCapability {
		t.Fatal("context migration capability was mutated through a returned set")
	}
}

func TestSchema56ProtectedCapabilityRejectsUnsafeLiveAttestation(t *testing.T) {
	t.Parallel()

	identity := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock,
		1001,
		16384,
		"w2cpay",
	)
	for _, test := range []struct {
		name   string
		mutate func(*schema56ProtectedPostgresControlSessionAttestation)
	}{
		{name: "default isolation", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.DefaultTransactionIsolation = "serializable"
		}},
		{name: "current isolation", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.TransactionIsolation = "repeatable read"
		}},
		{name: "search path", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.SearchPath = "evil, public"
		}},
		{name: "durability", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.SynchronousCommit = "off"
		}},
		{name: "default read only", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.DefaultTransactionReadOnly = true
		}},
		{name: "current read only", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.TransactionReadOnly = true
		}},
		{name: "idle session timeout", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.IdleSessionTimeout = "100ms"
		}},
		{name: "idle transaction timeout", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.IdleInTransactionTimeout = "100ms"
		}},
		{name: "parallelism", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.MaxParallelWorkersPerGather = 2
		}},
		{name: "advisory lock lost", mutate: func(value *schema56ProtectedPostgresControlSessionAttestation) {
			value.AdvisoryLockHeld = false
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			attestation := schema56ProtectedTestAttestation(identity)
			test.mutate(&attestation)
			capability, err := newSchema56ProtectedPostgresControlSessionCapability(
				identity,
				migrationOperationLockKey,
				true,
				func(context.Context) (
					schema56ProtectedPostgresControlSessionAttestation,
					error,
				) {
					return attestation, nil
				},
				nil,
				func() {},
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := capability.freshAttestation(context.Background()); !errors.Is(
				err,
				ErrSchema56ProtectedPostgresControlSession,
			) {
				t.Fatalf("unsafe attestation error = %v", err)
			}
		})
	}
}

func TestSchema56ProtectedMigrationDriverCapabilityExpiresAcrossLifecycle(
	t *testing.T,
) {
	t.Parallel()

	driver, identity, configureCalls := schema56ProtectedTestDriver(t)
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	first, err := driver.schema56ProtectedMigrationDriverCapability(
		context.Background(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if attestation, err := first.freshAttestation(context.Background()); err != nil ||
		attestation.Identity != identity {
		t.Fatalf("first capability attestation = (%+v, %v)", attestation, err)
	}
	if err := driver.Unlock(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.freshAttestation(context.Background()); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("post-unlock old capability error = %v", err)
	}
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	second, err := driver.schema56ProtectedMigrationDriverCapability(
		context.Background(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.freshAttestation(context.Background()); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("relock revived old capability: %v", err)
	}
	if err := driver.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.freshAttestation(context.Background()); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("post-close capability error = %v", err)
	}
	if *configureCalls != 2 {
		t.Fatalf("protected configure calls = %d, want 2", *configureCalls)
	}
}

func TestSchema56ProtectedMigrationDriverRestoresSessionBeforeUnlock(
	t *testing.T,
) {
	t.Parallel()

	driver, _, _ := schema56ProtectedTestDriver(t)
	previous := schema56ProtectedMigrationDriverSessionSettings{
		ApplicationName:             "ordinary-runner",
		SearchPath:                  "public",
		SynchronousCommit:           "local",
		DefaultTransactionIsolation: "repeatable read",
		DefaultTransactionReadOnly:  "on",
		IdleSessionTimeout:          "10s",
		IdleInTransactionTimeout:    "20s",
		MaxParallelWorkersPerGather: "3",
	}
	driver.configureSchema56ProtectedSession = func(
		context.Context,
	) (schema56ProtectedMigrationDriverSessionSettings, error) {
		return previous, nil
	}
	var (
		restored       []schema56ProtectedMigrationDriverSessionSettings
		unlockSawClean bool
	)
	driver.restoreSchema56ProtectedSession = func(
		_ context.Context,
		settings schema56ProtectedMigrationDriverSessionSettings,
	) error {
		restored = append(restored, settings)
		return nil
	}
	driver.unlock = func(context.Context) (bool, error) {
		unlockSawClean = driver.protectedSessionRestore == nil &&
			driver.protectedSessionGeneration == 0
		return true, nil
	}
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	capability, err := driver.schema56ProtectedMigrationDriverCapability(
		context.Background(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.Unlock(); err != nil {
		t.Fatal(err)
	}
	if !unlockSawClean || !reflect.DeepEqual(restored, []schema56ProtectedMigrationDriverSessionSettings{previous}) {
		t.Fatalf(
			"restore before unlock = clean:%t settings:%+v",
			unlockSawClean,
			restored,
		)
	}
	if _, err := capability.freshAttestation(context.Background()); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("post-restore capability error = %v", err)
	}

	// A subsequent ordinary lock generation never invokes protected configure
	// or restore hooks and observes the original driver behavior.
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := driver.Unlock(); err != nil {
		t.Fatal(err)
	}
	if len(restored) != 1 {
		t.Fatalf("ordinary generation restore calls = %d, want 1", len(restored))
	}
	if err := driver.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56ProtectedMigrationDriverRestoreFailureClosesAndRedacts(
	t *testing.T,
) {
	t.Parallel()

	driver, _, _ := schema56ProtectedTestDriver(t)
	driver.restoreSchema56ProtectedSession = func(
		context.Context,
		schema56ProtectedMigrationDriverSessionSettings,
	) error {
		return errors.New("postgres://restore-secret@database/w2cpay")
	}
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	capability, err := driver.schema56ProtectedMigrationDriverCapability(
		context.Background(),
	)
	if err != nil {
		t.Fatal(err)
	}
	err = driver.Unlock()
	if !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) ||
		strings.Contains(err.Error(), "restore-secret") {
		t.Fatalf("restore failure = %v", err)
	}
	if !driver.closed || driver.locked {
		t.Fatalf("restore failure driver state = closed:%t locked:%t", driver.closed, driver.locked)
	}
	if _, err := capability.freshAttestation(context.Background()); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("post-close capability error = %v", err)
	}
	if err := driver.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56ProtectedMigrationCapabilitySerializesUnlock(t *testing.T) {
	t.Parallel()

	driver, identity, _ := schema56ProtectedTestDriver(t)
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	capability, err := driver.schema56ProtectedMigrationDriverCapability(
		context.Background(),
	)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	driver.readSchema56ProtectedAttestation = func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	) {
		close(entered)
		<-release
		return schema56ProtectedTestAttestation(identity), nil
	}
	attestationDone := make(chan error, 1)
	go func() {
		_, reattestErr := capability.freshAttestation(context.Background())
		attestationDone <- reattestErr
	}()
	<-entered
	unlockDone := make(chan error, 1)
	go func() { unlockDone <- driver.Unlock() }()
	select {
	case unlockErr := <-unlockDone:
		t.Fatalf("Unlock raced an in-flight capability: %v", unlockErr)
	default:
	}
	close(release)
	if err := <-attestationDone; err != nil {
		t.Fatal(err)
	}
	if err := <-unlockDone; err != nil {
		t.Fatal(err)
	}
	if _, err := capability.freshAttestation(context.Background()); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("post-unlock capability error = %v", err)
	}
	if err := driver.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56ProtectedCapabilityIssuanceSerializesZeroStateUnlock(
	t *testing.T,
) {
	t.Parallel()

	driver, _, _ := schema56ProtectedTestDriver(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	originalConfigure := driver.configureSchema56ProtectedSession
	driver.configureSchema56ProtectedSession = func(
		ctx context.Context,
	) (schema56ProtectedMigrationDriverSessionSettings, error) {
		close(entered)
		select {
		case <-release:
			return originalConfigure(ctx)
		case <-ctx.Done():
			return schema56ProtectedMigrationDriverSessionSettings{}, ctx.Err()
		}
	}
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	capabilityResult := make(chan *schema56ProtectedPostgresControlSessionCapability, 1)
	capabilityErrors := make(chan error, 1)
	go func() {
		capability, err := driver.schema56ProtectedMigrationDriverCapability(
			context.Background(),
		)
		capabilityResult <- capability
		capabilityErrors <- err
	}()
	<-entered
	unlockDone := make(chan error, 1)
	go func() { unlockDone <- driver.Unlock() }()
	select {
	case err := <-unlockDone:
		t.Fatalf("Unlock crossed capability issuance: %v", err)
	default:
	}
	close(release)
	capability := <-capabilityResult
	if err := <-capabilityErrors; err != nil || capability == nil {
		t.Fatalf("capability issuance = (%v, %v)", capability, err)
	}
	if err := <-unlockDone; err != nil {
		t.Fatal(err)
	}
	if _, err := capability.freshAttestation(context.Background()); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("post-unlock capability error = %v", err)
	}
	if err := driver.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56ProtectedDrainSingleFlightBlocksUpstreamAndSerializesUnlock(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresTargetBackendDrainValidInput(t)
	driver, _, _ := schema56ProtectedTestDriver(t)
	driver.readSchema56ProtectedAttestation = func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	) {
		return schema56ProtectedTestAttestation(input.MigrationDriver), nil
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	driver.executeSchema56ProtectedDrain = func(
		ctx context.Context,
		arguments []any,
	) (schema56PostgresTargetBackendDrainObservation, error) {
		if len(arguments) != 28 {
			return schema56PostgresTargetBackendDrainObservation{}, errors.New("bad arguments")
		}
		close(entered)
		select {
		case <-release:
			return schema56PostgresTargetBackendDrainValidObservation(input, 0), nil
		case <-ctx.Done():
			return schema56PostgresTargetBackendDrainObservation{}, ctx.Err()
		}
	}
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	migrationCapability, err := driver.schema56ProtectedMigrationDriverCapability(
		context.Background(),
	)
	if err != nil {
		t.Fatal(err)
	}
	outerCapability := schema56ProtectedTestCapability(
		t,
		input.OuterOperationLock,
		true,
	)
	capabilities, revokePhase := schema56ProtectedTestPhaseCapabilitySet(
		t,
		outerCapability,
		migrationCapability,
	)
	defer revokePhase()
	drainDone := make(chan error, 1)
	go func() {
		_, drainErr := capabilities.withTargetBackendDrainSignallingObservation(
			context.Background(),
			input,
		)
		drainDone <- drainErr
	}()
	select {
	case <-entered:
	case err := <-drainDone:
		t.Fatalf("drain did not enter single-flight: %v", err)
	}
	if err := driver.Run(strings.NewReader("SELECT 1")); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("overlapping upstream Run error = %v", err)
	}
	unlockDone := make(chan error, 1)
	go func() { unlockDone <- driver.Unlock() }()
	select {
	case err := <-unlockDone:
		t.Fatalf("Unlock crossed drain single-flight: %v", err)
	default:
	}
	close(release)
	if err := <-drainDone; err != nil {
		t.Fatal(err)
	}
	if err := <-unlockDone; err != nil {
		t.Fatal(err)
	}
	if err := driver.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56ProtectedDrainTimeoutHardClosesPhysicalConnection(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresTargetBackendDrainValidInput(t)
	driver, _, _ := schema56ProtectedTestDriver(t)
	driver.wait = 20 * time.Millisecond
	physical, peer := net.Pipe()
	driver.physicalConnection = physical
	defer peer.Close()
	driver.readSchema56ProtectedAttestation = func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	) {
		return schema56ProtectedTestAttestation(input.MigrationDriver), nil
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	driver.executeSchema56ProtectedDrain = func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error) {
		close(entered)
		<-release // Deliberately ignores the bounded operation context.
		return schema56PostgresTargetBackendDrainValidObservation(input, 0), nil
	}
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	migrationCapability, err := driver.schema56ProtectedMigrationDriverCapability(
		context.Background(),
	)
	if err != nil {
		t.Fatal(err)
	}
	capabilities, revokePhase := schema56ProtectedTestPhaseCapabilitySet(
		t,
		schema56ProtectedTestCapability(t, input.OuterOperationLock, true),
		migrationCapability,
	)
	defer revokePhase()
	drainDone := make(chan error, 1)
	go func() {
		_, drainErr := capabilities.withTargetBackendDrainSignallingObservation(
			context.Background(),
			input,
		)
		drainDone <- drainErr
	}()
	<-entered

	started := time.Now()
	unlockErr := driver.Unlock()
	if !errors.Is(unlockErr, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("Unlock() error = %v, want protected-session failure", unlockErr)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Unlock() elapsed = %v, want bounded hard cutoff", elapsed)
	}
	peerClosed := make(chan error, 1)
	go func() {
		buffer := make([]byte, 1)
		_, readErr := peer.Read(buffer)
		peerClosed <- readErr
	}()
	select {
	case readErr := <-peerClosed:
		if readErr == nil {
			t.Fatal("physical peer read unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("physical PostgreSQL connection was not closed after drain timeout")
	}
	if !driver.closed || driver.locked {
		t.Fatalf("timeout driver state = closed:%t locked:%t", driver.closed, driver.locked)
	}
	close(release)
	<-drainDone
}

func TestSchema56ProtectedMigrationConfigureTimeoutDoesNotIssueCapability(
	t *testing.T,
) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		context   func() context.Context
		configure func(context.Context) error
		wantCalls int
	}{
		{
			name:    "timeout",
			context: func() context.Context { return context.Background() },
			configure: func(ctx context.Context) error {
				<-ctx.Done()
				return errors.New("postgres://secret@database/w2cpay")
			},
			wantCalls: 1,
		},
		{
			name: "caller cancelled",
			context: func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx
			},
			configure: func(context.Context) error {
				return nil
			},
			wantCalls: 0,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			driver, _, _ := schema56ProtectedTestDriver(t)
			driver.wait = 20 * time.Millisecond
			calls := 0
			driver.configureSchema56ProtectedSession = func(
				ctx context.Context,
			) (schema56ProtectedMigrationDriverSessionSettings, error) {
				calls++
				return schema56ProtectedMigrationDriverSessionSettings{},
					test.configure(ctx)
			}
			if err := driver.Lock(); err != nil {
				t.Fatal(err)
			}
			capability, err := driver.schema56ProtectedMigrationDriverCapability(
				test.context(),
			)
			if capability != nil || !errors.Is(
				err,
				ErrSchema56ProtectedPostgresControlSession,
			) {
				t.Fatalf("configure result = (%v, %v)", capability, err)
			}
			if calls != test.wantCalls {
				t.Fatalf("configure calls = %d, want %d", calls, test.wantCalls)
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatalf("configure error exposed raw cause: %v", err)
			}
			if closeErr := driver.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		})
	}
}

func TestSchema56ProtectedDrainSignallingBindsCompleteInputAndMigrationCapability(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresTargetBackendDrainValidInput(t)
	attestation := schema56ProtectedTestAttestation(input.MigrationDriver)
	var (
		calls        int
		capturedArgs []any
	)
	migrationCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.MigrationDriver,
		schema56ProtectedTestAdvisoryLockKey(postgresControlSessionMigrationDriver),
		true,
		func(context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			return attestation, nil
		},
		func(
			_ context.Context,
			arguments []any,
		) (schema56PostgresTargetBackendDrainObservation, error) {
			calls++
			capturedArgs = append([]any(nil), arguments...)
			return schema56PostgresTargetBackendDrainValidObservation(input, 0), nil
		},
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	outerCapability := schema56ProtectedTestCapability(
		t,
		input.OuterOperationLock,
		true,
	)
	capabilities, revokePhase := schema56ProtectedTestPhaseCapabilitySet(
		t,
		outerCapability,
		migrationCapability,
	)
	defer revokePhase()
	observation, err := capabilities.withTargetBackendDrainSignallingObservation(
		context.Background(),
		input,
	)
	if err != nil {
		t.Fatal(err)
	}
	if observation.TargetDatabaseOID != input.TargetDatabaseOID {
		t.Fatalf("drain observation = %+v", observation)
	}
	wantArgs := schema56PostgresTargetBackendDrainArguments(input)
	if calls != 1 || len(capturedArgs) != 28 || !reflect.DeepEqual(capturedArgs, wantArgs) {
		t.Fatalf(
			"drain invocation = calls:%d args:%#v, want internally-derived %#v",
			calls,
			capturedArgs,
			wantArgs,
		)
	}

	for _, test := range []struct {
		name   string
		mutate func(*schema56PostgresTargetBackendDrainInput)
	}{
		{
			name: "target",
			mutate: func(candidate *schema56PostgresTargetBackendDrainInput) {
				candidate.TargetDatabaseName = "other"
			},
		},
		{
			name: "preflight identity",
			mutate: func(candidate *schema56PostgresTargetBackendDrainInput) {
				candidate.PreflightControlA.PID++
			},
		},
		{
			name: "outer identity",
			mutate: func(candidate *schema56PostgresTargetBackendDrainInput) {
				candidate.OuterOperationLock.PID++
			},
		},
		{
			name: "migration identity",
			mutate: func(candidate *schema56PostgresTargetBackendDrainInput) {
				candidate.MigrationDriver.PID++
			},
		},
		{
			name: "uncommitted fence",
			mutate: func(candidate *schema56PostgresTargetBackendDrainInput) {
				candidate.ConnectionFenceReceipt = schema56DatabaseConnectionFenceReceipt{}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := input
			test.mutate(&candidate)
			before := calls
			if _, err := capabilities.withTargetBackendDrainSignallingObservation(
				context.Background(),
				candidate,
			); !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) {
				t.Fatalf("invalid input error = %v", err)
			}
			if calls != before {
				t.Fatal("invalid input reached destructive drain closure")
			}
		})
	}

	migrationOnly, err := newSchema56ProtectedPostgresControlSessionCapabilitySet(
		migrationCapability,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := migrationOnly.withTargetBackendDrainSignallingObservation(
		context.Background(),
		input,
	); !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("migration-only signalling error = %v", err)
	}
}

func TestSchema56ProtectedPhaseCapabilitiesExpireEvenWithWithoutCancel(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresTargetBackendDrainValidInput(t)
	drainCalls := 0
	migrationCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.MigrationDriver,
		schema56ProtectedTestAdvisoryLockKey(postgresControlSessionMigrationDriver),
		true,
		func(context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			return schema56ProtectedTestAttestation(input.MigrationDriver), nil
		},
		func(
			context.Context,
			[]any,
		) (schema56PostgresTargetBackendDrainObservation, error) {
			drainCalls++
			return schema56PostgresTargetBackendDrainValidObservation(input, 0), nil
		},
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	outerCapability := schema56ProtectedTestCapability(
		t,
		input.OuterOperationLock,
		true,
	)
	baseContext, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		context.Background(),
		outerCapability,
		migrationCapability,
	)
	if err != nil {
		t.Fatal(err)
	}
	phaseContext, revokePhase, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(baseContext)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(
		phaseContext,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saved.withTargetBackendDrainSignallingObservation(
		phaseContext,
		input,
	); err != nil {
		t.Fatal(err)
	}
	if drainCalls != 1 {
		t.Fatalf("in-phase drain calls = %d, want 1", drainCalls)
	}
	escapedContext := context.WithoutCancel(phaseContext)
	revokePhase()
	if _, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(
		escapedContext,
	); !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("escaped context extraction error = %v", err)
	}
	if _, err := saved.withTargetBackendDrainSignallingObservation(
		escapedContext,
		input,
	); !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("escaped saved set drain error = %v", err)
	}
	for _, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	} {
		capability, exists := saved.capability(name)
		if !exists {
			t.Fatalf("missing saved phase capability %q", name)
		}
		if _, err := capability.freshAttestation(escapedContext); !errors.Is(
			err,
			ErrSchema56ProtectedPostgresControlSession,
		) {
			t.Fatalf("escaped capability %q attestation error = %v", name, err)
		}
	}
	if drainCalls != 1 {
		t.Fatalf("post-phase drain calls = %d, want 1", drainCalls)
	}
}

func TestSchema56ProtectedPhaseRevocationBetweenAttestAndDrainPreventsSignal(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresTargetBackendDrainValidInput(t)
	migrationAttestationEntered := make(chan struct{})
	allowMigrationAttestation := make(chan struct{})
	drainCalls := 0
	migrationCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.MigrationDriver,
		schema56ProtectedTestAdvisoryLockKey(postgresControlSessionMigrationDriver),
		true,
		func(ctx context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			close(migrationAttestationEntered)
			select {
			case <-allowMigrationAttestation:
				return schema56ProtectedTestAttestation(input.MigrationDriver), nil
			case <-ctx.Done():
				return schema56ProtectedPostgresControlSessionAttestation{}, ctx.Err()
			}
		},
		func(
			context.Context,
			[]any,
		) (schema56PostgresTargetBackendDrainObservation, error) {
			drainCalls++
			return schema56PostgresTargetBackendDrainValidObservation(input, 0), nil
		},
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	capabilities, revokePhase := schema56ProtectedTestPhaseCapabilitySet(
		t,
		schema56ProtectedTestCapability(t, input.OuterOperationLock, true),
		migrationCapability,
	)
	drainDone := make(chan error, 1)
	go func() {
		_, drainErr := capabilities.withTargetBackendDrainSignallingObservation(
			context.Background(),
			input,
		)
		drainDone <- drainErr
	}()
	<-migrationAttestationEntered
	revokePhase()
	close(allowMigrationAttestation)
	if err := <-drainDone; !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("revoked phase drain error = %v", err)
	}
	if drainCalls != 0 {
		t.Fatalf("revoked phase reached destructive drain %d times", drainCalls)
	}
}

func TestSchema56ProtectedOuterJointLeaseLinearizesRevokeAfterDrain(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresTargetBackendDrainValidInput(t)
	outerAttestation := schema56ProtectedTestAttestation(input.OuterOperationLock)
	outerGate := make(chan struct{}, 1)
	outerGate <- struct{}{}
	var outerRevoked atomic.Bool
	revokeStarted := make(chan struct{})
	outerCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.OuterOperationLock,
		migrationOperationLockKey,
		true,
		func(context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			if outerRevoked.Load() {
				return schema56ProtectedPostgresControlSessionAttestation{},
					ErrSchema56ProtectedPostgresControlSession
			}
			return outerAttestation, nil
		},
		nil,
		func() {
			outerRevoked.Store(true)
			close(revokeStarted)
			<-outerGate
			outerGate <- struct{}{}
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	outerCapability.heldAttestationFn = func(ctx context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		func(),
		error,
	) {
		select {
		case <-outerGate:
		case <-ctx.Done():
			return schema56ProtectedPostgresControlSessionAttestation{}, nil, ctx.Err()
		}
		if outerRevoked.Load() {
			outerGate <- struct{}{}
			return schema56ProtectedPostgresControlSessionAttestation{}, nil,
				ErrSchema56ProtectedPostgresControlSession
		}
		return outerAttestation, func() { outerGate <- struct{}{} }, nil
	}
	migrationAttestationEntered := make(chan struct{})
	allowMigrationAttestation := make(chan struct{})
	drainCalls := 0
	migrationCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.MigrationDriver,
		schema56ProtectedTestAdvisoryLockKey(postgresControlSessionMigrationDriver),
		true,
		func(ctx context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			close(migrationAttestationEntered)
			select {
			case <-allowMigrationAttestation:
				return schema56ProtectedTestAttestation(input.MigrationDriver), nil
			case <-ctx.Done():
				return schema56ProtectedPostgresControlSessionAttestation{}, ctx.Err()
			}
		},
		func(
			context.Context,
			[]any,
		) (schema56PostgresTargetBackendDrainObservation, error) {
			drainCalls++
			return schema56PostgresTargetBackendDrainValidObservation(input, 0), nil
		},
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	capabilities, revokePhase := schema56ProtectedTestPhaseCapabilitySet(
		t,
		outerCapability,
		migrationCapability,
	)
	defer revokePhase()
	drainDone := make(chan error, 1)
	go func() {
		_, drainErr := capabilities.withTargetBackendDrainSignallingObservation(
			context.Background(),
			input,
		)
		drainDone <- drainErr
	}()
	<-migrationAttestationEntered
	revokeDone := make(chan struct{})
	go func() {
		outerCapability.revoke()
		close(revokeDone)
	}()
	<-revokeStarted
	select {
	case <-revokeDone:
		t.Fatal("outer revoke crossed the held drain joint lease")
	default:
	}
	close(allowMigrationAttestation)
	if err := <-drainDone; err != nil {
		t.Fatal(err)
	}
	<-revokeDone
	if drainCalls != 1 {
		t.Fatalf("joint-lease drain calls = %d, want 1", drainCalls)
	}
}

func TestSchema56ProtectedCapabilityConstructorSeparatesReadAndDestructiveRoles(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresTargetBackendDrainValidInput(t)
	reattest := func(identity postgresControlSessionIdentity) func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	) {
		return func(context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			return schema56ProtectedTestAttestation(identity), nil
		}
	}
	drain := func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error) {
		return schema56PostgresTargetBackendDrainObservation{}, nil
	}
	if capability, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.OuterOperationLock,
		schema56ProtectedTestAdvisoryLockKey(postgresControlSessionOuterOperationLock),
		true,
		reattest(input.OuterOperationLock),
		drain,
		func() {},
	); capability != nil || !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("outer destructive capability = (%v, %v)", capability, err)
	}
	if capability, err := newSchema56ProtectedPostgresControlSessionCapability(
		input.MigrationDriver,
		schema56ProtectedTestAdvisoryLockKey(postgresControlSessionMigrationDriver),
		true,
		reattest(input.MigrationDriver),
		nil,
		func() {},
	); capability != nil || !errors.Is(err, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("migration read-only capability = (%v, %v)", capability, err)
	}
}

func TestSchema56ProtectedDrainSignallingHasNoProductionCaller(t *testing.T) {
	t.Parallel()

	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve control-session test source")
	}
	directory := filepath.Dir(currentFile)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") ||
			strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(
			token.NewFileSet(),
			filepath.Join(directory, entry.Name()),
			nil,
			0,
		)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if ok && selector.Sel.Name == "withTargetBackendDrainSignallingObservation" {
				t.Fatalf(
					"unregistered Schema56 drain signalling is called by production file %q",
					entry.Name(),
				)
			}
			return true
		})
	}
}

type postgresIdentityRowFake struct {
	scan func(...any) error
}

type postgresMigrationDriverIdentityProviderFake struct {
	migratedatabase.Driver
	identity   postgresControlSessionIdentity
	capability *schema56ProtectedPostgresControlSessionCapability
	err        error
}

func (provider postgresMigrationDriverIdentityProviderFake) migrationDriverControlSessionIdentity(
	context.Context,
) (postgresControlSessionIdentity, error) {
	return provider.identity, provider.err
}

func (provider postgresMigrationDriverIdentityProviderFake) schema56ProtectedMigrationDriverCapability(
	context.Context,
) (*schema56ProtectedPostgresControlSessionCapability, error) {
	return provider.capability, provider.err
}

func (row postgresIdentityRowFake) Scan(destinations ...any) error {
	if row.scan == nil {
		return errors.New("scan not implemented")
	}
	return row.scan(destinations...)
}

func schema56ProtectedTestAttestation(
	identity postgresControlSessionIdentity,
) schema56ProtectedPostgresControlSessionAttestation {
	return schema56ProtectedPostgresControlSessionAttestation{
		Identity:                    identity,
		DefaultTransactionIsolation: "read committed",
		TransactionIsolation:        "read committed",
		SearchPath:                  "public",
		SynchronousCommit:           "on",
		DefaultTransactionReadOnly:  false,
		TransactionReadOnly:         false,
		IdleSessionTimeout:          "0",
		IdleInTransactionTimeout:    "0",
		MaxParallelWorkersPerGather: 0,
		AdvisoryLockHeld:            true,
	}
}

func schema56ProtectedTestAdvisoryLockKey(
	name postgresControlSessionName,
) int64 {
	if name == postgresControlSessionOuterOperationLock {
		return migrationOperationLockKey
	}
	return 0x1234567812345678
}

func schema56ProtectedTestCapability(
	t *testing.T,
	identity postgresControlSessionIdentity,
	requireDefaultIsolation bool,
) *schema56ProtectedPostgresControlSessionCapability {
	t.Helper()
	attestation := schema56ProtectedTestAttestation(identity)
	var drainFn func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error)
	if identity.Name == postgresControlSessionMigrationDriver {
		drainFn = func(
			context.Context,
			[]any,
		) (schema56PostgresTargetBackendDrainObservation, error) {
			return schema56PostgresTargetBackendDrainObservation{},
				ErrSchema56ProtectedPostgresControlSession
		}
	}
	capability, err := newSchema56ProtectedPostgresControlSessionCapability(
		identity,
		schema56ProtectedTestAdvisoryLockKey(identity.Name),
		requireDefaultIsolation,
		func(context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			return attestation, nil
		},
		drainFn,
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Name == postgresControlSessionOuterOperationLock {
		capability.heldAttestationFn = func(ctx context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			func(),
			error,
		) {
			if ctx == nil || ctx.Err() != nil {
				return schema56ProtectedPostgresControlSessionAttestation{}, nil,
					ErrSchema56ProtectedPostgresControlSession
			}
			return attestation, func() {}, nil
		}
	}
	return capability
}

func schema56ProtectedTestPhaseCapabilitySet(
	t *testing.T,
	capabilities ...*schema56ProtectedPostgresControlSessionCapability,
) (schema56ProtectedPostgresControlSessionCapabilitySet, func()) {
	t.Helper()
	baseContext, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		context.Background(),
		capabilities...,
	)
	if err != nil {
		t.Fatal(err)
	}
	phaseContext, revoke, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(baseContext)
	if err != nil {
		t.Fatal(err)
	}
	phaseCapabilities, err :=
		schema56ProtectedPostgresControlSessionCapabilitiesFromContext(phaseContext)
	if err != nil {
		revoke()
		t.Fatal(err)
	}
	return phaseCapabilities, revoke
}

func schema56ProtectedTestCapabilityContext(
	t *testing.T,
	outer postgresControlSessionIdentity,
) context.Context {
	t.Helper()
	ctx, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		context.Background(),
		schema56ProtectedTestCapability(t, outer, true),
	)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func schema56ProtectedTestDriver(
	t *testing.T,
) (*boundedPostgresLockDriver, postgresControlSessionIdentity, *int) {
	t.Helper()
	driver := newBoundedPostgresLockDriver(
		&boundedLockFakeDriver{},
		func(context.Context) (bool, error) { return true, nil },
		func(context.Context) (bool, error) { return true, nil },
		100*time.Millisecond,
		time.Millisecond,
		func() error { return nil },
	)
	identity := validPostgresControlSessionIdentity(
		postgresControlSessionMigrationDriver,
		1002,
		16384,
		"w2cpay",
	)
	driver.protectedAdvisoryLockKey =
		schema56ProtectedTestAdvisoryLockKey(postgresControlSessionMigrationDriver)
	configureCalls := 0
	driver.configureSchema56ProtectedSession = func(
		context.Context,
	) (schema56ProtectedMigrationDriverSessionSettings, error) {
		configureCalls++
		return schema56ProtectedMigrationDriverSessionSettings{
			ApplicationName:             "ordinary-runner",
			SearchPath:                  "public",
			SynchronousCommit:           "local",
			DefaultTransactionIsolation: "serializable",
			DefaultTransactionReadOnly:  "on",
			IdleSessionTimeout:          "10s",
			IdleInTransactionTimeout:    "20s",
			MaxParallelWorkersPerGather: "2",
		}, nil
	}
	driver.restoreSchema56ProtectedSession = func(
		context.Context,
		schema56ProtectedMigrationDriverSessionSettings,
	) error {
		return nil
	}
	driver.readSchema56ProtectedAttestation = func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		error,
	) {
		return schema56ProtectedTestAttestation(identity), nil
	}
	driver.executeSchema56ProtectedDrain = func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error) {
		return schema56PostgresTargetBackendDrainObservation{},
			ErrSchema56ProtectedPostgresControlSession
	}
	return driver, identity, &configureCalls
}

func validPostgresControlSessionIdentity(
	name postgresControlSessionName,
	pid int32,
	databaseOID uint32,
	databaseName string,
) postgresControlSessionIdentity {
	applicationName, err := postgresControlSessionApplicationName(name)
	if err != nil {
		panic(err)
	}
	return postgresControlSessionIdentity{
		Name:                    name,
		PID:                     pid,
		BackendStart:            time.Date(2026, 8, 3, 10, 0, int(pid%60), 0, time.UTC),
		ApplicationName:         applicationName,
		SessionUser:             "w2cpay_owner",
		CurrentUser:             "w2cpay_owner",
		DatabaseOID:             databaseOID,
		DatabaseName:            databaseName,
		ClusterSystemIdentifier: "7632001001",
	}
}

func TestPostgresSystemIdentifierCanonicalUnsigned64(t *testing.T) {
	t.Parallel()

	if !validPostgresSystemIdentifier("18446744073709551615") {
		t.Fatal("maximum uint64 system_identifier was rejected")
	}
	for _, invalid := range []string{
		"",
		"0",
		"01",
		"-1",
		"18446744073709551616",
		"999999999999999999999",
	} {
		if validPostgresSystemIdentifier(invalid) {
			t.Fatalf("invalid system_identifier %q was accepted", invalid)
		}
	}
}

func TestPostgresControlSessionRoleUsesCanonicalCatalogIdentity(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{"w2cpay_owner", "Quoted Role"} {
		if !validPostgresControlSessionRole(valid) {
			t.Fatalf("canonical role %q was rejected", valid)
		}
	}
	for _, invalid := range []string{
		"",
		strings.Repeat("r", 64),
		"role\x00name",
		string([]byte{0xff}),
	} {
		if validPostgresControlSessionRole(invalid) {
			t.Fatalf("invalid canonical role %q was accepted", invalid)
		}
	}
}
