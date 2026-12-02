package paymentreconcilerjournalpg

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	journalIntegrationOptIn = "W2CPAY_RUN_M55_JOURNAL_INTEGRATION"
	journalIntegrationDSN   = "W2CPAY_TEST_M55_JOURNAL_DATABASE_URL"
)

func TestPostgres16JournalContractIntegration(t *testing.T) {
	if os.Getenv(journalIntegrationOptIn) != "1" {
		t.Skip(journalIntegrationOptIn + "=1 is required")
	}
	dsn := os.Getenv(journalIntegrationDSN)
	if dsn == "" {
		t.Fatal(journalIntegrationDSN + " is required when integration testing is enabled")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect fixture database: %v", err)
	}
	defer conn.Close(context.Background())

	// The external disposable-database fixture owns object creation. PostgreSQL
	// pg_temp objects cannot cross sessions and therefore are not supported by
	// this entry point. This test owns only a rollback-only transaction and never
	// changes migrations/080 SQL, roles or grants.
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())

	var major int
	var databaseName, fixtureMode string
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version_num')::integer/10000,current_database(),current_setting('w2cpay.fixture_mode',true)`).Scan(&major, &databaseName, &fixtureMode); err != nil || major != 16 || databaseName != "w2cpay_m55_journal_fixture" || fixtureMode != "on" {
		t.Fatalf("unsafe fixture target: major=%d database=%q fixture_mode=%q err=%v", major, databaseName, fixtureMode, err)
	}
	assertJournalCatalogABI(t, ctx, tx)

	repo, err := NewTx(tx)
	if err != nil {
		t.Fatal(err)
	}
	requestID, workerID := randomUUID(t), randomUUID(t)
	enqueued, err := repo.Enqueue(ctx, requestID, 7)
	if err != nil || enqueued.EnqueueStatus != EnqueueStatusEnqueued || enqueued.JournalState != StatePending {
		t.Fatalf("enqueue: %+v %v", enqueued, err)
	}
	replay, err := repo.Enqueue(ctx, requestID, 7)
	if err != nil || replay.EnqueueStatus != EnqueueStatusReplay || replay.RequestID != requestID {
		t.Fatalf("replay: %+v %v", replay, err)
	}

	claims, err := repo.Claim(ctx, MaxBatch, workerID, 30*time.Second)
	if err != nil {
		t.Fatalf("claim pgtype UUID/interval/cardinality: %v", err)
	}
	var claimed *Claim
	for i := range claims {
		if claims[i].RequestID == requestID {
			claimed = &claims[i]
			break
		}
	}
	if claimed == nil || claimed.LeaseToken == nil {
		t.Fatalf("fixture did not return newly enqueued request; claims=%d", len(claims))
	}
	var rawColumns, digestBytes int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE column_name='lease_token'),count(*) FILTER (WHERE column_name='lease_token_digest') FROM information_schema.columns WHERE table_schema='infra' AND table_name='journal_fixture'`).Scan(&rawColumns, &digestBytes); err != nil || rawColumns != 0 || digestBytes != 1 {
		t.Fatalf("token schema raw=%d digest_columns=%d err=%v", rawColumns, digestBytes, err)
	}
	var storedDigest []byte
	if err := tx.QueryRow(ctx, `SELECT lease_token_digest,octet_length(lease_token_digest) FROM infra.journal_fixture WHERE request_id=$1`, requestID.pg()).Scan(&storedDigest, &digestBytes); err != nil || digestBytes != 32 {
		t.Fatalf("persisted token digest bytes=%d err=%v", digestBytes, err)
	}
	firstRaw := append([]byte(nil), claimed.LeaseToken.bytes[:]...)
	firstExpected := sha256.Sum256(firstRaw)
	if subtle.ConstantTimeCompare(storedDigest, firstExpected[:]) != 1 || subtle.ConstantTimeCompare(storedDigest, firstRaw) == 1 {
		t.Fatal("stored digest is not independent SHA-256(raw token)")
	}
	assertTokenRedacted(t, claimed.LeaseToken)

	wrong := *claimed.LeaseToken
	wrong.bytes[0] ^= 0xff
	lost, err := repo.Heartbeat(ctx, Fence{
		RequestID: requestID, LeaseGeneration: claimed.LeaseGeneration,
		LeaseToken: &wrong, ClusterEpoch: claimed.ClusterEpoch,
	}, 15*time.Second)
	wrong.Destroy()
	if err != nil || lost.MutationStatus != MutationLostFence || lost.JournalState != nil || lost.LeaseGeneration != nil || lost.ClusterEpoch != nil || lost.LeaseExpiresAt != nil || lost.NextAttemptAt != nil {
		t.Fatalf("LOST_FENCE/null contract: %+v %v", lost, err)
	}

	if _, err := tx.Exec(ctx, `UPDATE infra.journal_fixture SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE request_id=$1`, requestID.pg()); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := repo.Claim(ctx, MaxBatch, workerID, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var second *Claim
	for i := range reclaimed {
		if reclaimed[i].RequestID == requestID {
			second = &reclaimed[i]
			break
		}
	}
	if second == nil || second.LeaseGeneration != claimed.LeaseGeneration+1 || second.LeaseToken == nil {
		t.Fatalf("reclaim did not rotate generation: %+v", second)
	}
	secondRaw := append([]byte(nil), second.LeaseToken.bytes[:]...)
	if subtle.ConstantTimeCompare(firstRaw, secondRaw) == 1 {
		t.Fatal("reclaim reused raw token")
	}
	var secondStored []byte
	if err := tx.QueryRow(ctx, `SELECT lease_token_digest FROM infra.journal_fixture WHERE request_id=$1`, requestID.pg()).Scan(&secondStored); err != nil {
		t.Fatal(err)
	}
	secondExpected := sha256.Sum256(secondRaw)
	if subtle.ConstantTimeCompare(secondStored, secondExpected[:]) != 1 || subtle.ConstantTimeCompare(secondStored, secondRaw) == 1 || subtle.ConstantTimeCompare(secondStored, storedDigest) == 1 {
		t.Fatal("reclaim digest did not rotate and bind new raw token")
	}
	clear(firstRaw)
	clear(secondRaw)
	clear(storedDigest)
	clear(secondStored)
	for i := range claims {
		claims[i].LeaseToken.Destroy()
	}
	for i := range reclaimed {
		reclaimed[i].LeaseToken.Destroy()
	}
}

func assertTokenRedacted(t *testing.T, token *LeaseToken) {
	t.Helper()
	if fmt.Sprint(token) != "REDACTED" || fmt.Sprintf("%#v", token) != "REDACTED" {
		t.Fatal("lease token formatter leaked")
	}
	b, err := json.Marshal(token)
	if err != nil || string(b) != `"REDACTED"` {
		t.Fatalf("lease token JSON=%q err=%v", b, err)
	}
}

func randomUUID(t *testing.T) UUID {
	t.Helper()
	var id UUID
	if _, err := cryptorand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return id
}

func assertJournalCatalogABI(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	type abi struct{ signature, args, result string }
	common := "TABLE(request_id uuid, mutation_status text, journal_state text, lease_generation bigint, cluster_epoch bigint, lease_expires_at timestamp with time zone, next_attempt_at timestamp with time zone)"
	want := []abi{
		{"infra.enqueue_paid_reconciliation_request_v2(uuid,integer)", "uuid, integer", "TABLE(request_id uuid, request_limit integer, journal_state text, enqueue_status text, created_at timestamp with time zone)"},
		{"infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval)", "integer, uuid, interval", "TABLE(request_id uuid, request_limit integer, journal_state text, lease_owner uuid, lease_generation bigint, lease_token bytea, cluster_epoch bigint, lease_expires_at timestamp with time zone, next_attempt_at timestamp with time zone, attempt_count integer)"},
		{"infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)", "uuid, bigint, bytea, bigint, interval", common},
		{"infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)", "uuid, bigint, bytea, bigint", common},
		{"infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)", "uuid, bigint, bytea, bigint", common},
		{"infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)", "uuid, bigint, bytea, bigint", common},
		{"infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)", "uuid, bigint, bytea, bigint, text", common},
		{"infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text)", "bigint, text", "TABLE(previous_epoch bigint, cluster_epoch bigint, advanced_at timestamp with time zone)"},
	}
	for _, item := range want {
		var args, result string
		err := tx.QueryRow(ctx, `SELECT oidvectortypes(p.proargtypes),pg_get_function_result(p.oid) FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, item.signature).Scan(&args, &result)
		if err != nil || args != item.args || result != item.result {
			t.Fatalf("ABI %s: args=%q result=%q err=%v", item.signature, args, result, err)
		}
	}
}
