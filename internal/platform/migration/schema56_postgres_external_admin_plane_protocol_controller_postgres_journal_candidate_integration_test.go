package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_DATABASE_URL is not set")
	}
	adminDatabaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL")
	if adminDatabaseURL == "" {
		adminDatabaseURL = databaseURL
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(8)
	database.SetMaxIdleConns(8)
	defer database.Close()
	if err := database.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	adminDatabase, err := sql.Open("pgx", adminDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminDatabase.Close()
	if err := adminDatabase.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	var runtimeTablePrivileges, auditorTablePrivileges bool
	var runtimeClaimExecute, runtimeCommitExecute, runtimeResolveExecute, auditorResolveExecute bool
	if err := adminDatabase.QueryRowContext(ctx, `
SELECT
    has_table_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.operation_journal_v1', 'SELECT,INSERT,UPDATE,DELETE'),
    has_table_privilege('w2cpay_schema56_controller_auditor', 'w2cpay_schema56_controller.operation_journal_v1', 'SELECT,INSERT,UPDATE,DELETE'),
    has_function_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.claim_operation_v1(bytea,text,bytea,bytea,bytea,bigint)', 'EXECUTE'),
    has_function_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.commit_operation_v1(bytea,text,bytea,bytea,bigint,bytea,bytea)', 'EXECUTE'),
    has_function_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.resolve_operation_v1(bytea,text,bytea,bytea)', 'EXECUTE'),
    has_function_privilege('w2cpay_schema56_controller_auditor', 'w2cpay_schema56_controller.resolve_operation_v1(bytea,text,bytea,bytea)', 'EXECUTE')`).Scan(
		&runtimeTablePrivileges,
		&auditorTablePrivileges,
		&runtimeClaimExecute,
		&runtimeCommitExecute,
		&runtimeResolveExecute,
		&auditorResolveExecute,
	); err != nil || runtimeTablePrivileges || auditorTablePrivileges || !runtimeClaimExecute ||
		!runtimeCommitExecute || !runtimeResolveExecute || !auditorResolveExecute {
		t.Fatalf("least privilege table/runtime/auditor=%v/%v/%v/%v/%v/%v err=%v",
			runtimeTablePrivileges, auditorTablePrivileges, runtimeClaimExecute,
			runtimeCommitExecute, runtimeResolveExecute, auditorResolveExecute, err)
	}
	if err := database.QueryRowContext(ctx, `
SELECT count(*) FROM w2cpay_schema56_controller.operation_journal_v1`).Scan(new(int64)); err == nil {
		t.Fatal("runtime login unexpectedly read the controller journal table directly")
	}
	authority := sha256.Sum256([]byte("pg16-controller-journal-authority"))
	journal, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	executor := &schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake{identity: authority}

	request, requestRaw, key := schema56PostgresExternalAdminPlaneProtocolControllerJournalPGRequest(t, "committed")
	var builds atomic.Uint32
	responseRaw, err := journal.executeOnce(ctx, key, requestRaw, func(buildContext context.Context) ([]byte, error) {
		builds.Add(1)
		return schema56PostgresExternalAdminPlaneProtocolControllerJournalPGResponse(
			t, buildContext, executor, request, key,
		), nil
	})
	if err != nil || builds.Load() != 1 {
		t.Fatalf("first execute err/builds=%v/%d", err, builds.Load())
	}
	disposition, resolvedRaw, err := journal.resolve(ctx, key)
	if err != nil || disposition != schema56PostgresExternalAdminPlaneProtocolWireCommitted ||
		!bytes.Equal(resolvedRaw, responseRaw) {
		t.Fatalf("committed resolve disposition/equal/err=%s/%v/%v", disposition, bytes.Equal(resolvedRaw, responseRaw), err)
	}

	restarted, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	replayedRaw, err := restarted.executeOnce(ctx, key, requestRaw, func(context.Context) ([]byte, error) {
		builds.Add(1)
		return nil, errors.New("committed replay executed callback")
	})
	if err != nil || builds.Load() != 1 || !bytes.Equal(replayedRaw, responseRaw) {
		t.Fatalf("restart replay err/builds/equal=%v/%d/%v", err, builds.Load(), bytes.Equal(replayedRaw, responseRaw))
	}

	pendingRequest, pendingRaw, pendingKey := schema56PostgresExternalAdminPlaneProtocolControllerJournalPGRequest(t, "pending")
	pendingFailure := errors.New("external mutation outcome unavailable")
	if _, err := journal.executeOnce(ctx, pendingKey, pendingRaw, func(context.Context) ([]byte, error) {
		builds.Add(1)
		return nil, pendingFailure
	}); !errors.Is(err, pendingFailure) {
		t.Fatalf("pending build failure=%v", err)
	}
	disposition, resolvedRaw, err = restarted.resolve(ctx, pendingKey)
	if err != nil || disposition != schema56PostgresExternalAdminPlaneProtocolWirePending || len(resolvedRaw) != 0 {
		t.Fatalf("pending resolve disposition/raw/err=%s/%d/%v", disposition, len(resolvedRaw), err)
	}
	if _, err := restarted.executeOnce(ctx, pendingKey, pendingRaw, func(context.Context) ([]byte, error) {
		builds.Add(1)
		return schema56PostgresExternalAdminPlaneProtocolControllerJournalPGResponse(
			t, ctx, executor, pendingRequest, pendingKey,
		), nil
	}); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate) || builds.Load() != 2 {
		t.Fatalf("pending restart retry err/builds=%v/%d", err, builds.Load())
	}

	concurrentRequest, concurrentRaw, concurrentKey := schema56PostgresExternalAdminPlaneProtocolControllerJournalPGRequest(t, "concurrent")
	concurrentResponse := schema56PostgresExternalAdminPlaneProtocolControllerJournalPGResponse(
		t, ctx, executor, concurrentRequest, concurrentKey,
	)
	entered := make(chan struct{})
	release := make(chan struct{})
	results := make(chan error, 2)
	var concurrentBuilds atomic.Uint32
	go func() {
		_, executeErr := journal.executeOnce(ctx, concurrentKey, concurrentRaw, func(buildContext context.Context) ([]byte, error) {
			concurrentBuilds.Add(1)
			close(entered)
			select {
			case <-release:
			case <-buildContext.Done():
				return nil, buildContext.Err()
			}
			return append([]byte(nil), concurrentResponse...), nil
		})
		results <- executeErr
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() {
		_, executeErr := restarted.executeOnce(ctx, concurrentKey, concurrentRaw, func(context.Context) ([]byte, error) {
			concurrentBuilds.Add(1)
			return nil, errors.New("second concurrent callback ran")
		})
		results <- executeErr
	}()
	second := <-results
	if !errors.Is(second, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate) {
		close(release)
		t.Fatalf("second concurrent execute=%v", second)
	}
	close(release)
	if first := <-results; first != nil || concurrentBuilds.Load() != 1 {
		t.Fatalf("first concurrent execute/builds=%v/%d", first, concurrentBuilds.Load())
	}

	_, _, absentKey := schema56PostgresExternalAdminPlaneProtocolControllerJournalPGRequest(t, "absent")
	disposition, resolvedRaw, err = journal.resolve(ctx, absentKey)
	if err != nil || disposition != schema56PostgresExternalAdminPlaneProtocolWireNotCommitted || len(resolvedRaw) != 0 {
		t.Fatalf("absent resolve disposition/raw/err=%s/%d/%v", disposition, len(resolvedRaw), err)
	}

	conflict := key
	conflict.requestSHA256 = sha256.Sum256([]byte("wrong-request-binding"))
	if _, _, err := journal.resolve(ctx, conflict); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate) {
		t.Fatalf("conflicting resolve=%v", err)
	}

	var state string
	var storedRequest, storedResponse []byte
	if err := adminDatabase.QueryRowContext(ctx, `
SELECT state, request_raw, response_raw
FROM w2cpay_schema56_controller.operation_journal_v1
WHERE request_id = $1::bytea`, mustDecodeHexForSchema56ControllerJournalPG(t, key.requestID)).Scan(
		&state, &storedRequest, &storedResponse,
	); err != nil || state != "COMMITTED" || !bytes.Equal(storedRequest, requestRaw) || !bytes.Equal(storedResponse, responseRaw) {
		t.Fatalf("durable row state/request/response/err=%s/%v/%v/%v", state, bytes.Equal(storedRequest, requestRaw), bytes.Equal(storedResponse, responseRaw), err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalRestartReplayPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	authority := sha256.Sum256([]byte("pg16-controller-journal-authority"))
	journal, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	_, requestRaw, key := schema56PostgresExternalAdminPlaneProtocolControllerJournalPGRequest(t, "committed")
	var replayBuilds atomic.Uint32
	replayedRaw, err := journal.executeOnce(ctx, key, requestRaw, func(context.Context) ([]byte, error) {
		replayBuilds.Add(1)
		return nil, errors.New("physical restart replay executed callback")
	})
	if err != nil || replayBuilds.Load() != 0 {
		t.Fatalf("physical restart replay err/builds=%v/%d", err, replayBuilds.Load())
	}
	disposition, resolvedRaw, err := journal.resolve(ctx, key)
	if err != nil || disposition != schema56PostgresExternalAdminPlaneProtocolWireCommitted ||
		!bytes.Equal(replayedRaw, resolvedRaw) {
		t.Fatalf("physical restart resolve disposition/equal/err=%s/%v/%v",
			disposition, bytes.Equal(replayedRaw, resolvedRaw), err)
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerJournalPGRequest(
	t *testing.T,
	suffix string,
) (
	schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
	[]byte,
	schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
) {
	t.Helper()
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(
		schema56PostgresExternalAdminPlaneValidSelector(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	request := schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
		Schema:      schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:   schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		RequestID:   schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("pg-journal-" + suffix),
		SelectorHex: hex.EncodeToString(selectorRaw),
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	return request, raw, schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate{
		operation: request.Operation, requestID: request.RequestID, requestSHA256: sha256.Sum256(raw),
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerJournalPGResponse(
	t *testing.T,
	ctx context.Context,
	executor *schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
	key schema56PostgresExternalAdminPlaneProtocolControllerOperationKeyCandidate,
) []byte {
	t.Helper()
	response, err := executor.executeControllerOperation(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	response.Schema = schema56PostgresExternalAdminPlaneProtocolWireSchema
	response.Operation = key.operation
	response.RequestID = key.requestID
	response.RequestSHA256 = hex.EncodeToString(key.requestSHA256[:])
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustDecodeHexForSchema56ControllerJournalPG(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
