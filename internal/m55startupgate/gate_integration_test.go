package m55startupgate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgres16ThreePoolStartupGate(t *testing.T) {
	if os.Getenv("W2CPAY_RUN_M55_STARTUP_GATE_INTEGRATION") != "1" {
		t.Skip("explicit startup gate opt-in required")
	}
	expected := integrationExpected(t)
	inputs := integrationInputs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	caps, err := Open(ctx, inputs, expected)
	if err != nil {
		f := diagnoseIntegrationFacts(t, ctx, integrationInputs(t).Dispatcher, expected)
		t.Fatalf("%v diagnostic={db:%v server:%v recovery:%v txro:%v tls:%v app:%v profile:%v role:%v catalog:%v acl:%v cdigest:%v adigest:%v}", err, f.database == expected.Database && f.databaseOID == int64(expected.DatabaseOID), f.serverMajor == 16 && f.systemID == expected.SystemIdentifier && f.timeline == expected.TimelineID, f.recovery, f.readOnly, f.tls, f.application == DispatcherApplicationName, f.searchPath == "pg_catalog" && f.timeZone == "UTC" && f.clientEncoding == "UTF8", f.roleGraphOK, f.functionCatalogOK, f.aclSurfaceOK, f.catalogDigest == expected.CatalogDigest, f.aclDigest == expected.ACLDigest)
	}
	if epoch, epochErr := caps.Epoch(); epochErr != nil || epoch != expected.DeploymentEpoch {
		t.Fatal("epoch drift")
	}
	if _, err = caps.Dispatcher.NewRepository(); err != nil {
		t.Fatal(err)
	}
	if _, err = caps.Reconciler.NewRepository(); err != nil {
		t.Fatal(err)
	}
	if _, err = caps.Promoter.NewRepository(); err != nil {
		t.Fatal(err)
	}
	testLivePoolLifecycle(t, ctx, caps, expected)
	if err = caps.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = caps.Dispatcher.NewRepository(); !errors.Is(err, ErrClosed) {
		t.Fatal("closed capability remained usable")
	}

	for name, permutation := range map[string][3]int{"drp": {0, 1, 2}, "dpr": {0, 2, 1}, "rdp": {1, 0, 2}, "rpd": {1, 2, 0}, "pdr": {2, 0, 1}, "prd": {2, 1, 0}} {
		if name == "drp" {
			continue
		}
		t.Run("identity_slots_"+name, func(t *testing.T) {
			original := integrationInputs(t)
			all := [3]ConnectionSpec{original.Dispatcher, original.Reconciler, original.Promoter}
			swapped := Inputs{Template: original.Template, Dispatcher: all[permutation[0]], Reconciler: all[permutation[1]], Promoter: all[permutation[2]]}
			if _, err := Open(ctx, swapped, expected); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("identity permutation accepted: %v", err)
			}
		})
	}
	for name, mutate := range map[string]func(*Expected){
		"epoch":            func(e *Expected) { e.DeploymentEpoch++ },
		"timeline":         func(e *Expected) { e.TimelineID++ },
		"catalog_digest":   func(e *Expected) { e.CatalogDigest[0]++ },
		"acl_digest":       func(e *Expected) { e.ACLDigest[0]++ },
		"cluster_identity": func(e *Expected) { e.ClusterIdentity[0]++ },
		"database_oid":     func(e *Expected) { e.DatabaseOID++ },
	} {
		t.Run("wrong_"+name, func(t *testing.T) {
			wrong := expected
			mutate(&wrong)
			if _, err := Open(ctx, integrationInputs(t), wrong); !errors.Is(err, ErrCapabilityRejected) {
				t.Fatalf("wrong expected value classification: %v", err)
			}
		})
	}
}

func testLivePoolLifecycle(t *testing.T, parent context.Context, caps *Capabilities, expected Expected) {
	t.Helper()
	if caps == nil || caps.owner == nil {
		t.Fatal("missing capability owner")
	}
	caps.owner.mu.RLock()
	pool := caps.owner.pools[dispatcherKind-1]
	caps.owner.mu.RUnlock()
	if pool == nil {
		t.Fatal("missing dispatcher pool")
	}
	s := slot{kind: dispatcherKind, login: "w2cpay_m55_dispatcher_login", capability: "w2cpay_m55_request_dispatcher", app: DispatcherApplicationName}

	t.Run("dirty_release_reset_and_same_connection_reuse", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(parent, 12*time.Second)
		defer cancel()
		conn, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pid := conn.Conn().PgConn().PID()
		pgConn := conn.Conn().PgConn()
		handler, ok := conn.Conn().Config().BuildContextWatcherHandler(pgConn).(*pgconn.DeadlineContextWatcherHandler)
		if !ok || handler.DeadlineDelay != 0 || handler.Conn != pgConn.Conn() {
			conn.Release()
			t.Fatal("live connection is not bound to exact deadline-only watcher socket")
		}
		if _, tempErr := conn.Exec(ctx, `CREATE TEMP TABLE m55_forbidden_temp(id integer)`); sqlState(tempErr) != "42501" {
			conn.Release()
			t.Fatalf("TEMP privilege boundary changed: SQLSTATE=%s", sqlState(tempErr))
		}
		var tempSchema uint32
		if err = conn.QueryRow(ctx, `SELECT pg_my_temp_schema()`).Scan(&tempSchema); err != nil || tempSchema != 0 {
			conn.Release()
			t.Fatal("forbidden TEMP attempt created a temp schema")
		}
		statements := []string{
			`SET application_name='dirty-m55'`,
			`SET search_path=public`,
			`SET row_security=off`,
			`SET statement_timeout=0`,
			`SET lock_timeout=0`,
			`SET idle_in_transaction_session_timeout=0`,
			`PREPARE m55_dirty_plan AS SELECT 1`,
			`LISTEN m55_dirty_channel`,
			`SELECT pg_advisory_lock(550055)`,
		}
		for _, statement := range statements {
			if _, err = conn.Exec(ctx, statement); err != nil {
				conn.Release()
				t.Fatal("dirty setup failed")
			}
		}
		conn.Release()

		reused, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer reused.Release()
		if reused.Conn().PgConn().PID() != pid {
			t.Fatal("dirty but resettable connection was retired instead of deterministically reused")
		}
		if _, err = attest(ctx, reused.Conn(), s, expected); err != nil {
			t.Fatal("reset connection failed full attestation")
		}
		var prepared, listening, advisory int
		if err = reused.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_prepared_statements WHERE name='m55_dirty_plan'),(SELECT count(*) FROM pg_listening_channels()),(SELECT count(*) FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory')`).Scan(&prepared, &listening, &advisory); err != nil {
			t.Fatal(err)
		}
		if prepared != 0 || listening != 0 || advisory != 0 {
			t.Fatalf("session residue survived reset: prepared=%d listen=%d advisory=%d", prepared, listening, advisory)
		}
	})

	t.Run("open_transaction_release_retires_connection", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(parent, 12*time.Second)
		defer cancel()
		conn, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pid := conn.Conn().PgConn().PID()
		if _, err = conn.Begin(ctx); err != nil {
			conn.Release()
			t.Fatal(err)
		}
		conn.Release()
		replacement, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer replacement.Release()
		if replacement.Conn().PgConn().PID() == pid {
			t.Fatal("connection with open transaction was reused")
		}
		if _, err = attest(ctx, replacement.Conn(), s, expected); err != nil {
			t.Fatal("replacement failed pin attestation")
		}
	})

	t.Run("deadline_cancel_replaces_connection", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(parent, 12*time.Second)
		defer cancel()
		conn, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pid := conn.Conn().PgConn().PID()
		sleepCtx, stopSleep := context.WithTimeout(ctx, 150*time.Millisecond)
		started := time.Now()
		_, sleepErr := conn.Exec(sleepCtx, `SELECT pg_sleep(10)`)
		stopSleep()
		if sleepErr == nil || time.Since(started) > 3*time.Second {
			conn.Release()
			t.Fatal("deadline-only cancellation was ineffective or unbounded")
		}
		conn.Release()
		replacement, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer replacement.Release()
		if replacement.Conn().PgConn().PID() == pid {
			t.Fatal("deadline-cancelled socket was reused")
		}
		if _, err = attest(ctx, replacement.Conn(), s, expected); err != nil {
			t.Fatal("post-cancel replacement failed pin attestation")
		}
	})

	t.Run("dropped_socket_replaces_connection", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(parent, 12*time.Second)
		defer cancel()
		conn, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pid := conn.Conn().PgConn().PID()
		if err = conn.Conn().PgConn().Conn().Close(); err != nil {
			conn.Release()
			t.Fatal(err)
		}
		conn.Release()
		replacement, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer replacement.Release()
		if replacement.Conn().PgConn().PID() == pid {
			t.Fatal("dropped socket was reused")
		}
		if _, err = attest(ctx, replacement.Conn(), s, expected); err != nil {
			t.Fatal("post-drop replacement failed pin attestation")
		}
	})
}

func diagnoseIntegrationFacts(t *testing.T, ctx context.Context, spec ConnectionSpec, expected Expected) facts {
	t.Helper()
	s := slot{kind: dispatcherKind, login: "w2cpay_m55_dispatcher_login", capability: "w2cpay_m55_request_dispatcher", app: DispatcherApplicationName}
	secret, err := spec.Secret.take()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	state := &gateState{expected: expected, slot: s}
	config, err := buildConfig(mustConfigTemplate(), spec, secret, s, state)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, config.ConnConfig)
	if err != nil {
		t.Fatal(ErrCapabilityRejected)
	}
	defer conn.Close(context.Background())
	tx, txErr := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if txErr != nil {
		t.Fatal(ErrCapabilityRejected)
	}
	rows, queryErr := tx.Query(ctx, factsSQL, s.login, s.capability)
	if queryErr != nil {
		t.Fatalf("diagnostic SQLSTATE only: %s", sqlState(queryErr))
	}
	rows.Close()
	_ = tx.Rollback(ctx)
	f, _ := attest(ctx, conn, s, expected)
	return f
}

func sqlState(err error) string {
	if got, ok := err.(*pgconn.PgError); ok {
		return got.Code
	}
	return "non-pg"
}

func integrationExpected(t *testing.T) Expected {
	t.Helper()
	return Expected{Database: mustEnv(t, "W2CPAY_M55_GATE_DATABASE"), DatabaseOID: uint32(mustInt(t, "W2CPAY_M55_GATE_DATABASE_OID")), SystemIdentifier: mustInt(t, "W2CPAY_M55_GATE_SYSTEM_ID"), TimelineID: int32(mustInt(t, "W2CPAY_M55_GATE_TIMELINE")), ClusterIdentity: parse16(t, mustEnv(t, "W2CPAY_M55_GATE_CLUSTER_ID")), DeploymentEpoch: 7, CatalogVersion: 55, CatalogDigest: parse32(t, mustEnv(t, "W2CPAY_M55_GATE_CATALOG_DIGEST")), ACLDigest: parse32(t, mustEnv(t, "W2CPAY_M55_GATE_ACL_DIGEST"))}
}

func integrationInputs(t *testing.T) Inputs {
	t.Helper()
	host := mustEnv(t, "W2CPAY_M55_GATE_HOST")
	caPEM, err := os.ReadFile(mustEnv(t, "W2CPAY_M55_GATE_CA_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrustBundlePEM(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	base := ConnectionSpec{Host: host, Port: 5432, Database: mustEnv(t, "W2CPAY_M55_GATE_DATABASE"), Trust: trust, TLSServerName: host, ConnectTimeout: 3 * time.Second, MaxConns: 1, MaxConnLifetime: time.Minute, MaxConnIdleTime: time.Minute, HealthCheckPeriod: 10 * time.Second}
	d, r, p := base, base, base
	d.User, d.Secret = "w2cpay_m55_dispatcher_login", mustLease(mustEnv(t, "W2CPAY_M55_GATE_DISPATCHER_PASSWORD"))
	r.User, r.Secret = "w2cpay_m55_reconciler_login", mustLease(mustEnv(t, "W2CPAY_M55_GATE_RECONCILER_PASSWORD"))
	p.User, p.Secret = "w2cpay_m55_primary_promoter_login", mustLease(mustEnv(t, "W2CPAY_M55_GATE_PROMOTER_PASSWORD"))
	return Inputs{Template: mustConfigTemplate(), Dispatcher: d, Reconciler: r, Promoter: p}
}

func mustEnv(t *testing.T, key string) string {
	t.Helper()
	value := os.Getenv(key)
	if value == "" {
		t.Fatalf("missing %s", key)
	}
	return value
}
func mustInt(t *testing.T, key string) int64 {
	t.Helper()
	value, err := strconv.ParseInt(mustEnv(t, key), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func parse16(t *testing.T, value string) [16]byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 16 {
		t.Fatal("invalid 16-byte value")
	}
	var out [16]byte
	copy(out[:], decoded)
	return out
}
func parse32(t *testing.T, value string) [32]byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		t.Fatal("invalid digest")
	}
	var out [32]byte
	copy(out[:], decoded)
	return out
}
