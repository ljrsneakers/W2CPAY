package migration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSchema56PostgresControlPlaneConfigsSupportURLAndKeywordDSN(
	t *testing.T,
) {
	tests := []struct {
		name string
		dsn  string
	}{
		{
			name: "URL",
			dsn:  "postgres://w2cpay_owner:secret@database.example:5432/w2cpay?sslmode=require",
		},
		{
			name: "keyword",
			dsn: "host=database.example port=5432 user=w2cpay_owner " +
				"password='secret word' dbname=w2cpay sslmode=require",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configs, err := schema56BuildPostgresControlPlaneConnectionConfigs(
				schema56PostgresControlPlaneConfig{
					TargetDatabaseDSN:      test.dsn,
					ClusterControlDatabase: "postgres",
					ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
				},
				"w2cpay",
			)
			if err != nil {
				t.Fatal(err)
			}
			assertSchema56ControlConfig(
				t,
				configs.controlA,
				"w2cpay",
				"w2cpay-migrate/preflight-control-a",
			)
			assertSchema56ControlConfig(
				t,
				configs.controlB,
				"w2cpay",
				"w2cpay-migrate/preflight-control-b",
			)
			assertSchema56ControlConfig(
				t,
				configs.clusterControl,
				"postgres",
				"w2cpay-migrate/cluster-control",
			)
			if configs.controlA == configs.controlB ||
				configs.controlA == configs.clusterControl ||
				configs.controlB == configs.clusterControl {
				t.Fatal("control session configurations alias")
			}
			configs.controlA.RuntimeParams["application_name"] = "mutated"
			if configs.controlB.RuntimeParams["application_name"] !=
				"w2cpay-migrate/preflight-control-b" {
				t.Fatal("control session runtime parameter maps alias")
			}
		})
	}
}

func TestSchema56PostgresControlPlaneUsesConfigConnectorWithoutSerialization(
	t *testing.T,
) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source path")
	}
	productionFile := filepath.Join(
		filepath.Dir(testFile),
		"schema56_postgres_control_plane.go",
	)
	source, err := os.ReadFile(productionFile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	if !strings.Contains(text, "pgx.ParseConfig(") ||
		!strings.Contains(text, "stdlib.OpenDB(") {
		t.Fatal("control plane must parse once and use a config-based connector")
	}
	for _, forbidden := range []string{
		".ConnString(",
		"sql.Open(\"pgx\"",
		"pgx.Connect(",
		"pgxpool.New(",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("control-plane production source uses forbidden connector surface %q", forbidden)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(testFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") ||
			strings.HasSuffix(entry.Name(), "_test.go") ||
			entry.Name() == filepath.Base(productionFile) {
			continue
		}
		candidate, err := os.ReadFile(filepath.Join(filepath.Dir(testFile), entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(candidate), "newSchema56PostgresControlPlane(") {
			t.Fatalf("ordinary production file %q calls the unregistered control plane", entry.Name())
		}
	}
}

func TestSchema56PostgresControlPlaneConfigErrorsDoNotExposeDSNSecret(
	t *testing.T,
) {
	secret := "do-not-log-this-password"
	_, err := schema56BuildPostgresControlPlaneConnectionConfigs(
		schema56PostgresControlPlaneConfig{
			TargetDatabaseDSN: "postgres://alice:" + secret +
				"@database.example:not-a-port/w2cpay",
			ClusterControlDatabase: "postgres",
			ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
		},
		"w2cpay",
	)
	if !errors.Is(err, ErrSchema56PostgresControlPlane) {
		t.Fatalf("configuration error = %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("configuration error exposed DSN secret: %v", err)
	}
}

func TestSchema56PostgresControlPlaneValidatesExplicitControlDatabase(
	t *testing.T,
) {
	for _, controlDatabase := range []string{
		"",
		"w2cpay",
		" postgres",
		"postgres ",
		strings.Repeat("p", 64),
		"post\x00gres",
	} {
		_, err := schema56BuildPostgresControlPlaneConnectionConfigs(
			schema56PostgresControlPlaneConfig{
				TargetDatabaseDSN:      "postgres://w2cpay_owner:secret@database.example/w2cpay",
				ClusterControlDatabase: controlDatabase,
				ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
			},
			"w2cpay",
		)
		if !errors.Is(err, ErrSchema56PostgresControlPlane) {
			t.Fatalf("control database %q error = %v", controlDatabase, err)
		}
	}
}

func TestSchema56PostgresControlPlaneRejectsCallerRuntimeParameters(
	t *testing.T,
) {
	tests := []string{
		"postgres://w2cpay_owner:secret@database.example/w2cpay?sslmode=require&search_path=public",
		"postgres://w2cpay_owner:secret@database.example/w2cpay?sslmode=require&options=-c%20role%3Dpostgres",
		"postgres://w2cpay_owner:secret@database.example/w2cpay?default_transaction_isolation=serializable",
		"postgres://w2cpay_owner:secret@database.example/w2cpay?default_transaction_isolation=repeatable%20read",
		"postgres://w2cpay_owner:secret@database.example/w2cpay?max_parallel_workers_per_gather=2",
		"host=database.example user=w2cpay_owner password=secret dbname=w2cpay search_path=public",
		"host=database.example user=w2cpay_owner password=secret dbname=w2cpay options='-c role=postgres'",
		"host=database.example user=w2cpay_owner password=secret dbname=w2cpay default_transaction_isolation=serializable",
		"host=database.example user=w2cpay_owner password=secret dbname=w2cpay default_transaction_isolation='repeatable read'",
		"host=database.example user=w2cpay_owner password=secret dbname=w2cpay max_parallel_workers_per_gather=2",
		"host=database.example user=w2cpay_owner password=secret dbname=w2cpay synchronous_commit=off",
		"host=database.example user=w2cpay_owner password=secret dbname=w2cpay statement_timeout=0",
	}
	for _, dsn := range tests {
		_, err := schema56BuildPostgresControlPlaneConnectionConfigs(
			schema56PostgresControlPlaneConfig{
				TargetDatabaseDSN:      dsn,
				ClusterControlDatabase: "postgres",
				ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
			},
			"w2cpay",
		)
		if !errors.Is(err, ErrSchema56PostgresControlPlane) {
			t.Fatalf("runtime-parameter DSN was accepted")
		}
	}
}

func TestSchema56PostgresControlPlaneRequiresCompiledExpectedRole(
	t *testing.T,
) {
	for _, config := range []schema56PostgresControlPlaneConfig{
		{
			TargetDatabaseDSN:      "postgres://other_owner:secret@database.example/w2cpay",
			ClusterControlDatabase: "postgres",
			ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
		},
		{
			TargetDatabaseDSN:      "postgres://w2cpay_owner:secret@database.example/w2cpay",
			ClusterControlDatabase: "postgres",
			ExpectedMigrationRole:  "other_owner",
		},
	} {
		_, err := schema56BuildPostgresControlPlaneConnectionConfigs(config, "w2cpay")
		if !errors.Is(err, ErrSchema56PostgresControlPlane) {
			t.Fatalf("unexpected migration-role configuration was accepted")
		}
	}
}

func TestSchema56PostgresControlPlanePartialOpenFailureClosesReverse(
	t *testing.T,
) {
	pair, target := schema56ControlPlaneTestPair(t)
	configs := schema56ControlPlaneTestConfigs(t)
	openFailure := errors.New("open K failed")
	closeA := errors.New("close A failed")
	closeB := errors.New("close B failed")
	var closeOrder []postgresControlSessionName
	identities := schema56ControlPlaneTestOwnedIdentities(target)
	opener := func(
		_ context.Context,
		_ *pgx.ConnConfig,
		name postgresControlSessionName,
		_ string,
	) (*schema56OwnedPostgresControlSession, error) {
		identity := identities[name]
		session := schema56ControlPlaneTestOwnedSession(
			identity,
			target,
			func() error {
				closeOrder = append(closeOrder, name)
				if name == postgresControlSessionPreflightControlA {
					return closeA
				}
				return closeB
			},
		)
		if name == postgresControlSessionClusterControl {
			return session, openFailure
		}
		return session, nil
	}
	_, err := newSchema56PostgresControlPlaneWithOpener(
		context.Background(),
		pair,
		target,
		schema56ControlPlaneTestProtectedCapabilities(t, pair),
		"postgres",
		schema56PostgresExpectedMigrationRole,
		configs,
		opener,
	)
	if !errors.Is(err, ErrSchema56PostgresControlPlane) {
		t.Fatalf("partial-open error = %v", err)
	}
	if errors.Is(err, openFailure) || errors.Is(err, closeA) || errors.Is(err, closeB) {
		t.Fatalf("partial-open error retained a raw external cause: %v", err)
	}
	assertSchema56ErrorTreeRedacted(t, err, "open K failed", "close A failed", "close B failed")
	wantOrder := []postgresControlSessionName{
		postgresControlSessionClusterControl,
		postgresControlSessionPreflightControlB,
		postgresControlSessionPreflightControlA,
	}
	if !reflect.DeepEqual(closeOrder, wantOrder) {
		t.Fatalf("close order = %v, want %v", closeOrder, wantOrder)
	}
}

func TestSchema56PostgresControlPlaneOpenErrorRedactsCauseText(
	t *testing.T,
) {
	pair, target := schema56ControlPlaneTestPair(t)
	secret := "password-from-a-raw-dsn"
	rawCause := errors.New("postgres://alice:" + secret + "@database/w2cpay")
	_, err := newSchema56PostgresControlPlaneWithOpener(
		context.Background(),
		pair,
		target,
		schema56ControlPlaneTestProtectedCapabilities(t, pair),
		"postgres",
		schema56PostgresExpectedMigrationRole,
		schema56ControlPlaneTestConfigs(t),
		func(
			context.Context,
			*pgx.ConnConfig,
			postgresControlSessionName,
			string,
		) (*schema56OwnedPostgresControlSession, error) {
			return nil, rawCause
		},
	)
	if !errors.Is(err, ErrSchema56PostgresControlPlane) {
		t.Fatalf("open error = %v", err)
	}
	if errors.Is(err, rawCause) {
		t.Fatalf("open error retained raw cause: %v", err)
	}
	assertSchema56ErrorTreeRedacted(t, err, secret)
}

func TestSchema56PostgresControlPlaneRejectsIdentityBoundaryViolations(
	t *testing.T,
) {
	tests := []struct {
		name       string
		closeOrder []postgresControlSessionName
		mutate     func(
			map[postgresControlSessionName]postgresControlSessionIdentity,
		)
	}{
		{
			name: "target control crosses cluster",
			mutate: func(identities map[postgresControlSessionName]postgresControlSessionIdentity) {
				identity := identities[postgresControlSessionPreflightControlA]
				identity.ClusterSystemIdentifier = "7632001999"
				identities[postgresControlSessionPreflightControlA] = identity
			},
		},
		{
			name: "target control crosses database",
			closeOrder: []postgresControlSessionName{
				postgresControlSessionPreflightControlB,
				postgresControlSessionPreflightControlA,
			},
			mutate: func(identities map[postgresControlSessionName]postgresControlSessionIdentity) {
				identity := identities[postgresControlSessionPreflightControlB]
				identity.DatabaseOID = 5
				identity.DatabaseName = "postgres"
				identities[postgresControlSessionPreflightControlB] = identity
			},
		},
		{
			name: "cluster control uses target database",
			mutate: func(identities map[postgresControlSessionName]postgresControlSessionIdentity) {
				identity := identities[postgresControlSessionClusterControl]
				identity.DatabaseOID = 16384
				identity.DatabaseName = "w2cpay"
				identities[postgresControlSessionClusterControl] = identity
			},
		},
		{
			name: "cluster control crosses cluster",
			mutate: func(identities map[postgresControlSessionName]postgresControlSessionIdentity) {
				identity := identities[postgresControlSessionClusterControl]
				identity.ClusterSystemIdentifier = "7632001999"
				identities[postgresControlSessionClusterControl] = identity
			},
		},
		{
			name: "physical session duplicates outer",
			mutate: func(identities map[postgresControlSessionName]postgresControlSessionIdentity) {
				identity := identities[postgresControlSessionPreflightControlA]
				identity.PID = 1001
				identities[postgresControlSessionPreflightControlA] = identity
			},
		},
		{
			name: "control session changes migration role",
			closeOrder: []postgresControlSessionName{
				postgresControlSessionPreflightControlA,
			},
			mutate: func(identities map[postgresControlSessionName]postgresControlSessionIdentity) {
				identity := identities[postgresControlSessionPreflightControlA]
				identity.SessionUser = "other_owner"
				identity.CurrentUser = "other_owner"
				identities[postgresControlSessionPreflightControlA] = identity
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pair, target := schema56ControlPlaneTestPair(t)
			identities := schema56ControlPlaneTestOwnedIdentities(target)
			test.mutate(identities)
			var closeOrder []postgresControlSessionName
			_, err := newSchema56PostgresControlPlaneWithOpener(
				context.Background(),
				pair,
				target,
				schema56ControlPlaneTestProtectedCapabilities(t, pair),
				"postgres",
				schema56PostgresExpectedMigrationRole,
				schema56ControlPlaneTestConfigs(t),
				func(
					_ context.Context,
					_ *pgx.ConnConfig,
					name postgresControlSessionName,
					_ string,
				) (*schema56OwnedPostgresControlSession, error) {
					return schema56ControlPlaneTestOwnedSession(
						identities[name],
						target,
						func() error {
							closeOrder = append(closeOrder, name)
							return nil
						},
					), nil
				},
			)
			if !errors.Is(err, ErrSchema56PostgresControlPlane) &&
				!errors.Is(err, ErrPostgresControlSessionIdentity) {
				t.Fatalf("identity violation error = %v", err)
			}
			wantOrder := test.closeOrder
			if wantOrder == nil {
				wantOrder = []postgresControlSessionName{
					postgresControlSessionClusterControl,
					postgresControlSessionPreflightControlB,
					postgresControlSessionPreflightControlA,
				}
			}
			if !reflect.DeepEqual(closeOrder, wantOrder) {
				t.Fatalf("close order = %v, want %v", closeOrder, wantOrder)
			}
		})
	}
}

func TestSchema56PostgresControlPlaneRejectsUnsafeLiveAttestation(
	t *testing.T,
) {
	_, target := schema56ControlPlaneTestPair(t)
	identities := schema56ControlPlaneTestOwnedIdentities(target)
	configs := schema56ControlPlaneTestConfigs(t)
	tests := []struct {
		name   string
		mutate func(*schema56PostgresControlSessionAttestation)
	}{
		{name: "target owner changed", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.TargetDatabaseOwner = "other_owner"
		}},
		{name: "target ownership missing", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.IsTargetDatabaseOwner = false
		}},
		{name: "target admission closed", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.TargetAllowsConnections = false
		}},
		{name: "target create missing", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.CanCreateInTargetDatabase = false
		}},
		{name: "standby", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.InRecovery = true
		}},
		{name: "read only", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.TransactionReadOnly = true
		}},
		{name: "unsafe default transaction isolation", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.DefaultTransactionIsolation = "serializable"
		}},
		{name: "unsafe current transaction isolation", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.TransactionIsolation = "repeatable read"
		}},
		{name: "parallel workers enabled", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.MaxParallelWorkersPerGather = 2
		}},
		{name: "async commit", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.SynchronousCommit = "off"
		}},
		{name: "wrong server major", mutate: func(value *schema56PostgresControlSessionAttestation) {
			value.ServerVersionNumber = 150012
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session := schema56ControlPlaneTestOwnedSession(
				identities[postgresControlSessionPreflightControlA],
				target,
				func() error { return nil },
			)
			test.mutate(&session.attestation)
			if err := validateSchema56OwnedPostgresControlSession(
				session,
				configs.controlA,
				target,
			); !errors.Is(err, ErrSchema56PostgresControlPlane) {
				t.Fatalf("unsafe attestation error = %v", err)
			}
		})
	}

	// K needs CONNECT to its non-template control database, but must not be
	// owner of that unrelated database. Target ownership remains exact.
	clusterSession := schema56ControlPlaneTestOwnedSession(
		identities[postgresControlSessionClusterControl],
		target,
		func() error { return nil },
	)
	if clusterSession.attestation.IsCurrentDatabaseOwner {
		t.Fatal("test precondition: K unexpectedly owns its control database")
	}
	if err := validateSchema56OwnedPostgresControlSession(
		clusterSession,
		configs.clusterControl,
		target,
	); err != nil {
		t.Fatalf("non-owner K control database was rejected: %v", err)
	}
}

func TestSchema56PostgresControlPlaneSnapshotAndCloseAreImmutableIdempotent(
	t *testing.T,
) {
	pair, target := schema56ControlPlaneTestPair(t)
	identities := schema56ControlPlaneTestOwnedIdentities(target)
	closeErrors := map[postgresControlSessionName]error{
		postgresControlSessionPreflightControlA: errors.New("close A"),
		postgresControlSessionPreflightControlB: errors.New("close B"),
		postgresControlSessionClusterControl:    errors.New("close K"),
	}
	var closeOrder []postgresControlSessionName
	plane, err := newSchema56PostgresControlPlaneWithOpener(
		context.Background(),
		pair,
		target,
		schema56ControlPlaneTestProtectedCapabilities(t, pair),
		"postgres",
		schema56PostgresExpectedMigrationRole,
		schema56ControlPlaneTestConfigs(t),
		func(
			_ context.Context,
			_ *pgx.ConnConfig,
			name postgresControlSessionName,
			_ string,
		) (*schema56OwnedPostgresControlSession, error) {
			session := schema56ControlPlaneTestOwnedSession(
				identities[name],
				target,
				func() error {
					closeOrder = append(closeOrder, name)
					return closeErrors[name]
				},
			)
			return session, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	first, err := plane.identitySnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	first.identities[0].PID = 0
	all := first.all()
	all[1].DatabaseName = "mutated"
	second, err := plane.identitySnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSchema56PostgresControlPlaneIdentities(
		second,
		target,
		"postgres",
		schema56PostgresExpectedMigrationRole,
	); err != nil {
		t.Fatalf("immutable snapshot validation: %v", err)
	}
	for _, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	} {
		capability, exists := plane.protectedCapabilities.capability(name)
		if !exists {
			t.Fatalf("missing protected capability %q", name)
		}
		originalReattest := capability.reattestFn
		identity := capability.expectedIdentity
		capability.reattestFn = func(context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			attestation := schema56ProtectedPostgresControlSessionAttestation{
				Identity:                    identity,
				DefaultTransactionIsolation: "read committed",
				TransactionIsolation:        "read committed",
				SearchPath:                  "public",
				SynchronousCommit:           "on",
				DefaultTransactionReadOnly:  false,
				TransactionReadOnly:         false,
				IdleSessionTimeout:          "0",
				IdleInTransactionTimeout:    "0",
				MaxParallelWorkersPerGather: 2,
				AdvisoryLockHeld:            true,
			}
			return attestation, nil
		}
		if _, err := plane.identitySnapshot(context.Background()); !errors.Is(
			err,
			ErrSchema56PostgresControlPlane,
		) {
			t.Fatalf("unsafe external capability %q error = %v", name, err)
		}
		capability.reattestFn = originalReattest
	}

	firstClose := plane.Close()
	secondClose := plane.Close()
	if firstClose == nil || secondClose == nil || firstClose.Error() != secondClose.Error() {
		t.Fatalf("memoized close errors = (%v, %v)", firstClose, secondClose)
	}
	for _, raw := range closeErrors {
		if errors.Is(firstClose, raw) || errors.Is(secondClose, raw) {
			t.Fatalf("close retained raw external cause %v", raw)
		}
		assertSchema56ErrorTreeRedacted(t, firstClose, raw.Error())
	}
	wantOrder := []postgresControlSessionName{
		postgresControlSessionClusterControl,
		postgresControlSessionPreflightControlB,
		postgresControlSessionPreflightControlA,
	}
	if !reflect.DeepEqual(closeOrder, wantOrder) {
		t.Fatalf("close order = %v, want %v", closeOrder, wantOrder)
	}
	if _, err := plane.identitySnapshot(context.Background()); !errors.Is(
		err,
		ErrSchema56PostgresControlPlane,
	) {
		t.Fatalf("post-close snapshot error = %v", err)
	}
}

func TestSchema56PostgresControlPlaneRebindsEachRevocablePhaseCapability(
	t *testing.T,
) {
	pair, target := schema56ControlPlaneTestPair(t)
	outerIdentity, outerOK := pair.identity(postgresControlSessionOuterOperationLock)
	driverIdentity, driverOK := pair.identity(postgresControlSessionMigrationDriver)
	if !outerOK || !driverOK {
		t.Fatal("test precondition: protected base pair is incomplete")
	}
	outer := schema56ProtectedTestCapability(t, outerIdentity, true)
	driver := schema56ProtectedTestCapability(t, driverIdentity, true)
	baseContext, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		context.Background(), outer, driver,
	)
	if err != nil {
		t.Fatal(err)
	}
	firstPhase, revokeFirst, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(baseContext)
	if err != nil {
		t.Fatal(err)
	}
	firstCapabilities, err :=
		schema56ProtectedPostgresControlSessionCapabilitiesFromContext(firstPhase)
	if err != nil {
		t.Fatal(err)
	}
	identities := schema56ControlPlaneTestOwnedIdentities(target)
	plane, err := newSchema56PostgresControlPlaneWithOpener(
		firstPhase,
		pair,
		target,
		firstCapabilities,
		"postgres",
		schema56PostgresExpectedMigrationRole,
		schema56ControlPlaneTestConfigs(t),
		func(
			_ context.Context,
			_ *pgx.ConnConfig,
			name postgresControlSessionName,
			_ string,
		) (*schema56OwnedPostgresControlSession, error) {
			return schema56ControlPlaneTestOwnedSession(
				identities[name], target, func() error { return nil },
			), nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer plane.Close()

	revokeFirst()
	if _, err := plane.identitySnapshot(firstPhase); !errors.Is(
		err,
		ErrSchema56PostgresControlPlane,
	) {
		t.Fatalf("revoked construction phase snapshot error = %v", err)
	}

	secondPhase, revokeSecond, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(baseContext)
	if err != nil {
		t.Fatal(err)
	}
	defer revokeSecond()
	snapshot, err := plane.identitySnapshot(secondPhase)
	if err != nil {
		t.Fatalf("fresh phase snapshot error = %v", err)
	}
	if err := validateSchema56PostgresControlPlaneIdentities(
		snapshot,
		target,
		"postgres",
		schema56PostgresExpectedMigrationRole,
	); err != nil {
		t.Fatalf("fresh phase snapshot validation: %v", err)
	}
}

func TestSchema56PostgresControlPlaneSnapshotRejectsUnsafeGUCReattestation(
	t *testing.T,
) {
	tests := []struct {
		name   string
		mutate func(*schema56PostgresControlSessionAttestation)
	}{
		{
			name: "default isolation drift",
			mutate: func(value *schema56PostgresControlSessionAttestation) {
				value.DefaultTransactionIsolation = "serializable"
			},
		},
		{
			name: "current isolation drift",
			mutate: func(value *schema56PostgresControlSessionAttestation) {
				value.TransactionIsolation = "repeatable read"
			},
		},
		{
			name: "parallelism drift",
			mutate: func(value *schema56PostgresControlSessionAttestation) {
				value.MaxParallelWorkersPerGather = 2
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pair, target := schema56ControlPlaneTestPair(t)
			identities := schema56ControlPlaneTestOwnedIdentities(target)
			plane, err := newSchema56PostgresControlPlaneWithOpener(
				context.Background(),
				pair,
				target,
				schema56ControlPlaneTestProtectedCapabilities(t, pair),
				"postgres",
				schema56PostgresExpectedMigrationRole,
				schema56ControlPlaneTestConfigs(t),
				func(
					_ context.Context,
					_ *pgx.ConnConfig,
					name postgresControlSessionName,
					_ string,
				) (*schema56OwnedPostgresControlSession, error) {
					return schema56ControlPlaneTestOwnedSession(
						identities[name],
						target,
						func() error { return nil },
					), nil
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = plane.Close() }()

			session := plane.sessions[0]
			liveAttestation := session.attestation
			test.mutate(&liveAttestation)
			session.reattestFn = func(context.Context) (
				postgresControlSessionIdentity,
				schema56PostgresControlSessionAttestation,
				error,
			) {
				return session.identity, liveAttestation, nil
			}
			if _, err := plane.identitySnapshot(context.Background()); !errors.Is(
				err,
				ErrSchema56PostgresControlPlane,
			) {
				t.Fatalf("unsafe live GUC reattestation error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresControlPlaneReattestationErrorIsRedacted(
	t *testing.T,
) {
	pair, target := schema56ControlPlaneTestPair(t)
	identities := schema56ControlPlaneTestOwnedIdentities(target)
	plane, err := newSchema56PostgresControlPlaneWithOpener(
		context.Background(),
		pair,
		target,
		schema56ControlPlaneTestProtectedCapabilities(t, pair),
		"postgres",
		schema56PostgresExpectedMigrationRole,
		schema56ControlPlaneTestConfigs(t),
		func(
			_ context.Context,
			_ *pgx.ConnConfig,
			name postgresControlSessionName,
			_ string,
		) (*schema56OwnedPostgresControlSession, error) {
			return schema56ControlPlaneTestOwnedSession(
				identities[name],
				target,
				func() error { return nil },
			), nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plane.Close() }()
	secret := "reattest-secret-password"
	rawCause := errors.New("postgres://user:" + secret + "@database/w2cpay")
	plane.sessions[0].reattestFn = func(context.Context) (
		postgresControlSessionIdentity,
		schema56PostgresControlSessionAttestation,
		error,
	) {
		return postgresControlSessionIdentity{},
			schema56PostgresControlSessionAttestation{}, rawCause
	}
	_, err = plane.identitySnapshot(context.Background())
	if !errors.Is(err, ErrSchema56PostgresControlPlane) || errors.Is(err, rawCause) {
		t.Fatalf("reattest error boundary = %v", err)
	}
	assertSchema56ErrorTreeRedacted(t, err, secret)
}

func TestSchema56PostgresControlPlaneCloseWaitsForLiveSnapshot(
	t *testing.T,
) {
	pair, target := schema56ControlPlaneTestPair(t)
	identities := schema56ControlPlaneTestOwnedIdentities(target)
	plane, err := newSchema56PostgresControlPlaneWithOpener(
		context.Background(),
		pair,
		target,
		schema56ControlPlaneTestProtectedCapabilities(t, pair),
		"postgres",
		schema56PostgresExpectedMigrationRole,
		schema56ControlPlaneTestConfigs(t),
		func(
			_ context.Context,
			_ *pgx.ConnConfig,
			name postgresControlSessionName,
			_ string,
		) (*schema56OwnedPostgresControlSession, error) {
			return schema56ControlPlaneTestOwnedSession(
				identities[name],
				target,
				func() error { return nil },
			), nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	identity := plane.sessions[0].identity
	attestation := plane.sessions[0].attestation
	plane.sessions[0].reattestFn = func(context.Context) (
		postgresControlSessionIdentity,
		schema56PostgresControlSessionAttestation,
		error,
	) {
		close(entered)
		<-release
		return identity, attestation, nil
	}
	snapshotDone := make(chan error, 1)
	go func() {
		_, snapshotErr := plane.identitySnapshot(context.Background())
		snapshotDone <- snapshotErr
	}()
	<-entered
	closeDone := make(chan error, 1)
	go func() { closeDone <- plane.Close() }()
	select {
	case closeErr := <-closeDone:
		t.Fatalf("Close raced a live snapshot: %v", closeErr)
	default:
	}
	close(release)
	if snapshotErr := <-snapshotDone; snapshotErr != nil {
		t.Fatalf("live snapshot error = %v", snapshotErr)
	}
	if closeErr := <-closeDone; closeErr != nil {
		t.Fatalf("close error = %v", closeErr)
	}
	if _, err := plane.identitySnapshot(context.Background()); !errors.Is(
		err,
		ErrSchema56PostgresControlPlane,
	) {
		t.Fatalf("post-close snapshot error = %v", err)
	}
}

func assertSchema56ControlConfig(
	t *testing.T,
	config *pgx.ConnConfig,
	databaseName,
	applicationName string,
) {
	t.Helper()
	expectedRuntimeParams := map[string]string{
		"application_name":                    applicationName,
		"default_transaction_isolation":       "read committed",
		"default_transaction_read_only":       "off",
		"idle_in_transaction_session_timeout": "0",
		"idle_session_timeout":                "0",
		"lock_timeout":                        "5000",
		"max_parallel_workers_per_gather":     "0",
		"search_path":                         "pg_catalog",
		"statement_timeout":                   "5000",
		"synchronous_commit":                  "on",
	}
	if config == nil || config.Database != databaseName ||
		!reflect.DeepEqual(config.RuntimeParams, expectedRuntimeParams) ||
		config.Password == "" ||
		config.ConnectTimeout != schema56PostgresControlConnectTimeout ||
		!schema56ExactPostgresControlRuntimeParams(config.RuntimeParams) {
		if config == nil {
			t.Fatal("control config is nil")
		}
		t.Fatalf(
			"control config safe fields: database=%q application_name=%q password_present=%t connect_timeout=%s runtime_param_count=%d",
			config.Database,
			config.RuntimeParams["application_name"],
			config.Password != "",
			config.ConnectTimeout,
			len(config.RuntimeParams),
		)
	}
}

func schema56ControlPlaneTestPair(
	t *testing.T,
) (postgresControlSessionSet, postgresControlSessionIdentity) {
	t.Helper()
	outer := validPostgresControlSessionIdentity(
		postgresControlSessionOuterOperationLock,
		1001,
		16384,
		"w2cpay",
	)
	migrationDriver := validPostgresControlSessionIdentity(
		postgresControlSessionMigrationDriver,
		1002,
		16384,
		"w2cpay",
	)
	pair, err := newPostgresControlSessionSet(outer, migrationDriver)
	if err != nil {
		t.Fatal(err)
	}
	return pair, outer
}

func schema56ControlPlaneTestProtectedCapabilities(
	t *testing.T,
	pair postgresControlSessionSet,
) schema56ProtectedPostgresControlSessionCapabilitySet {
	t.Helper()
	capabilities := make(
		[]*schema56ProtectedPostgresControlSessionCapability,
		0,
		2,
	)
	for _, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	} {
		identity, exists := pair.identity(name)
		if !exists {
			t.Fatalf("missing protected test identity %q", name)
		}
		attestation := schema56ProtectedPostgresControlSessionAttestation{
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
		var drainFn func(
			context.Context,
			[]any,
		) (schema56PostgresTargetBackendDrainObservation, error)
		if name == postgresControlSessionMigrationDriver {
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
			true,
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
		capabilities = append(capabilities, capability)
	}
	set, err := newSchema56ProtectedPostgresControlSessionCapabilitySet(
		capabilities...,
	)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func schema56ControlPlaneTestConfigs(
	t *testing.T,
) schema56PostgresControlPlaneConnectionConfigs {
	t.Helper()
	configs, err := schema56BuildPostgresControlPlaneConnectionConfigs(
		schema56PostgresControlPlaneConfig{
			TargetDatabaseDSN:      "postgres://w2cpay_owner:secret@database.example/w2cpay",
			ClusterControlDatabase: "postgres",
			ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
		},
		"w2cpay",
	)
	if err != nil {
		t.Fatal(err)
	}
	return configs
}

func schema56ControlPlaneTestAttestation(
	identity,
	target postgresControlSessionIdentity,
) schema56PostgresControlSessionAttestation {
	currentOwner := schema56PostgresExpectedMigrationRole
	isCurrentOwner := true
	if identity.Name == postgresControlSessionClusterControl {
		currentOwner = "postgres_control_owner"
		isCurrentOwner = false
	}
	return schema56PostgresControlSessionAttestation{
		SessionUser:                 schema56PostgresExpectedMigrationRole,
		CurrentUser:                 schema56PostgresExpectedMigrationRole,
		DatabaseAllowsConnections:   true,
		DatabaseIsTemplate:          false,
		CurrentDatabaseOwner:        currentOwner,
		IsCurrentDatabaseOwner:      isCurrentOwner,
		CanConnectCurrentDatabase:   true,
		TargetDatabaseOID:           int64(target.DatabaseOID),
		TargetDatabaseName:          target.DatabaseName,
		TargetAllowsConnections:     true,
		TargetIsTemplate:            false,
		TargetDatabaseOwner:         schema56PostgresExpectedMigrationRole,
		IsTargetDatabaseOwner:       true,
		CanConnectTargetDatabase:    true,
		CanCreateInTargetDatabase:   true,
		CanCreateTemporaryInTarget:  true,
		InRecovery:                  false,
		TransactionReadOnly:         false,
		DefaultTransactionIsolation: "read committed",
		TransactionIsolation:        "read committed",
		MaxParallelWorkersPerGather: 0,
		SynchronousCommit:           "on",
		ServerVersionNumber:         160014,
	}
}

func schema56ControlPlaneTestOwnedSession(
	identity,
	target postgresControlSessionIdentity,
	closeFn func() error,
) *schema56OwnedPostgresControlSession {
	attestation := schema56ControlPlaneTestAttestation(identity, target)
	return &schema56OwnedPostgresControlSession{
		name:               identity.Name,
		targetDatabaseName: target.DatabaseName,
		identity:           identity,
		attestation:        attestation,
		closeFn:            closeFn,
		reattestFn: func(context.Context) (
			postgresControlSessionIdentity,
			schema56PostgresControlSessionAttestation,
			error,
		) {
			return identity, attestation, nil
		},
	}
}

func assertSchema56ErrorTreeRedacted(
	t *testing.T,
	err error,
	secrets ...string,
) {
	t.Helper()
	var visit func(error)
	visit = func(current error) {
		if current == nil {
			return
		}
		for _, secret := range secrets {
			if secret != "" && strings.Contains(current.Error(), secret) {
				t.Fatalf("error tree exposed secret %q in %T: %v", secret, current, current)
			}
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range wrapped.Unwrap() {
				visit(child)
			}
		case interface{ Unwrap() error }:
			visit(wrapped.Unwrap())
		}
	}
	visit(err)
}

func schema56ControlPlaneTestOwnedIdentities(
	target postgresControlSessionIdentity,
) map[postgresControlSessionName]postgresControlSessionIdentity {
	controlA := validPostgresControlSessionIdentity(
		postgresControlSessionPreflightControlA,
		1003,
		target.DatabaseOID,
		target.DatabaseName,
	)
	controlB := validPostgresControlSessionIdentity(
		postgresControlSessionPreflightControlB,
		1004,
		target.DatabaseOID,
		target.DatabaseName,
	)
	clusterControl := validPostgresControlSessionIdentity(
		postgresControlSessionClusterControl,
		1005,
		5,
		"postgres",
	)
	return map[postgresControlSessionName]postgresControlSessionIdentity{
		postgresControlSessionPreflightControlA: controlA,
		postgresControlSessionPreflightControlB: controlB,
		postgresControlSessionClusterControl:    clusterControl,
	}
}
