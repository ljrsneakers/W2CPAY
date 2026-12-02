package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStorePG16(t *testing.T) {
	databaseURL, adminDatabaseURL := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()
	adminDatabase := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, adminDatabaseURL)
	defer adminDatabase.Close()

	var runtimeAuthorityPrivileges, runtimeLedgerPrivileges bool
	var runtimeOpenExecute, runtimeResolveExecute, auditorResolveExecute bool
	if err := adminDatabase.QueryRowContext(ctx, `
SELECT
    has_table_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.session_authority_v1', 'SELECT,INSERT,UPDATE,DELETE'),
    has_table_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.session_ledger_v1', 'SELECT,INSERT,UPDATE,DELETE'),
    has_function_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.open_change_session_v1(bytea,bytea,bytea,bytea,bytea,bytea,bytea,bigint)', 'EXECUTE'),
    has_function_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.resolve_session_v1(bytea,bytea)', 'EXECUTE'),
    has_function_privilege('w2cpay_schema56_controller_auditor', 'w2cpay_schema56_controller.resolve_session_v1(bytea,bytea)', 'EXECUTE')`).Scan(
		&runtimeAuthorityPrivileges, &runtimeLedgerPrivileges,
		&runtimeOpenExecute, &runtimeResolveExecute, &auditorResolveExecute,
	); err != nil || runtimeAuthorityPrivileges || runtimeLedgerPrivileges ||
		!runtimeOpenExecute || !runtimeResolveExecute || !auditorResolveExecute {
		t.Fatalf("session ledger ACL=%v/%v/%v/%v/%v err=%v",
			runtimeAuthorityPrivileges, runtimeLedgerPrivileges,
			runtimeOpenExecute, runtimeResolveExecute, auditorResolveExecute, err)
	}
	if err := database.QueryRowContext(ctx, `
SELECT count(*) FROM w2cpay_schema56_controller.session_ledger_v1`).Scan(new(int64)); err == nil {
		t.Fatal("runtime login unexpectedly read the controller session ledger directly")
	}

	authority := sha256.Sum256([]byte("pg16-controller-journal-authority"))
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.active(ctx); err != nil || found {
		t.Fatalf("initial active found/err=%v/%v", found, err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	token := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken("restart-change")
	leaseID := sha256.Sum256([]byte("pg16-session-ledger-restart-change-lease"))
	evidence, err := store.openChange(ctx, selector, token, leaseID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.openChange(ctx, selector,
		schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken("blocked-change"),
		sha256.Sum256([]byte("blocked-change-lease")),
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) {
		t.Fatalf("second active change=%v", err)
	}
	credential := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	hba := schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential)
	wrongToken := token
	wrongToken.sessionKey = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("wrong-session-key")
	if err := store.recordCredentialFence(ctx, wrongToken, selector, evidence, credential); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate,
	) {
		t.Fatalf("wrong session key credential fence=%v", err)
	}
	if err := store.recordAdmissionClose(ctx, token, selector, evidence, credential, hba); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate,
	) {
		t.Fatalf("out-of-order admission close=%v", err)
	}
	if err := store.recordCredentialFence(ctx, token, selector, evidence, credential); err != nil {
		t.Fatal(err)
	}
	if err := store.recordCredentialFence(ctx, token, selector, evidence, credential); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate,
	) {
		t.Fatalf("credential transition replay=%v", err)
	}
	if err := store.recordAdmissionClose(ctx, token, selector, evidence, credential, hba); err != nil {
		t.Fatal(err)
	}
	snapshot, found, err := store.active(ctx)
	if err != nil || !found || snapshot.sessionID != token.sessionID ||
		snapshot.sessionState != "ADMISSION_CLOSED" || snapshot.leaseEvidence.factsSHA256 != evidence.factsSHA256 ||
		snapshot.credentialFence.factsSHA256 != credential.factsSHA256 || snapshot.hbaFence.factsSHA256 != hba.factsSHA256 {
		t.Fatalf("active change state/found/err=%s/%v/%v", snapshot.sessionState, found, err)
	}
	var state string
	var rawLengths int
	if err := adminDatabase.QueryRowContext(ctx, `
SELECT session_state,
       octet_length(selector_raw) + octet_length(primary_evidence_raw) +
       octet_length(credential_receipt_raw) + octet_length(hba_receipt_raw)
FROM w2cpay_schema56_controller.session_ledger_v1
WHERE session_id = $1::bytea`, schema56PostgresExternalAdminPlaneProtocolControllerSessionPGDecode(t, token.sessionID)).Scan(
		&state, &rawLengths,
	); err != nil || state != "ADMISSION_CLOSED" || rawLengths <= 0 {
		t.Fatalf("durable session row state/bytes/err=%s/%d/%v", state, rawLengths, err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreRestartPG16(t *testing.T) {
	databaseURL, adminDatabaseURL := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()
	adminDatabase := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, adminDatabaseURL)
	defer adminDatabase.Close()
	authority := sha256.Sum256([]byte("pg16-controller-journal-authority"))
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	var initialLastCrashEpoch int64
	if err := adminDatabase.QueryRowContext(ctx, `
SELECT COALESCE((
    SELECT last_crash_epoch
    FROM w2cpay_schema56_controller.session_authority_v1
    WHERE external_authority_sha256 = $1::bytea
), 0)`, authority[:]).Scan(&initialLastCrashEpoch); err != nil {
		t.Fatal(err)
	}
	restartToken := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken("restart-change")
	snapshot, found, err := store.active(ctx)
	if err != nil || !found || snapshot.sessionID != restartToken.sessionID || snapshot.sessionState != "ADMISSION_CLOSED" {
		t.Fatalf("restart active state/found/err=%s/%v/%v", snapshot.sessionState, found, err)
	}
	resolved, found, err := store.resolve(ctx, restartToken.sessionID)
	if err != nil || !found || resolved.sessionState != "ADMISSION_CLOSED" ||
		resolved.hbaFence.factsSHA256 != snapshot.hbaFence.factsSHA256 {
		t.Fatalf("restart resolve state/found/err=%s/%v/%v", resolved.sessionState, found, err)
	}
	if err := store.releaseChange(ctx, restartToken); err != nil {
		t.Fatal(err)
	}
	if err := store.releaseChange(ctx, restartToken); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate,
	) {
		t.Fatalf("change release replay=%v", err)
	}
	if _, found, err := store.active(ctx); err != nil || found {
		t.Fatalf("active after release found/err=%v/%v", found, err)
	}

	selector, _, _, crashSessions := schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	changeToken := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken("superseded-change")
	if _, err := store.openChange(ctx, selector, changeToken,
		sha256.Sum256([]byte("superseded-change-lease"))); err != nil {
		t.Fatal(err)
	}
	stopped := sha256.Sum256([]byte("session-ledger-stopped-receipt"))
	crashOneToken := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken("crash-one")
	crashOne, err := store.openCrash(ctx, selector, crashOneToken, stopped,
		sha256.Sum256([]byte("crash-owner-one")))
	if err != nil || crashOne.epoch != uint64(initialLastCrashEpoch+1) {
		t.Fatalf("first crash epoch/err=%d/%v", crashOne.epoch, err)
	}
	superseded, found, err := store.resolve(ctx, changeToken.sessionID)
	if err != nil || !found || superseded.sessionState != "CHANGE_SUPERSEDED" {
		t.Fatalf("superseded change state/found/err=%s/%v/%v", superseded.sessionState, found, err)
	}
	if err := store.releaseChange(ctx, changeToken); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate,
	) {
		t.Fatalf("superseded change token remained usable=%v", err)
	}
	wrongCrashToken := crashOneToken
	wrongCrashToken.sessionKey = schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("wrong-crash-key")
	if err := store.releaseCrash(ctx, wrongCrashToken); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate,
	) {
		t.Fatalf("wrong crash release=%v", err)
	}
	crashTwoToken := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken("crash-two")
	crashTwo, err := store.openCrash(ctx, selector, crashTwoToken, stopped,
		sha256.Sum256([]byte("crash-owner-two")))
	if err != nil || crashTwo.epoch != uint64(initialLastCrashEpoch+2) {
		t.Fatalf("second crash epoch/err=%d/%v", crashTwo.epoch, err)
	}
	oldCrash, found, err := store.resolve(ctx, crashOneToken.sessionID)
	if err != nil || !found || oldCrash.sessionState != "CRASH_SUPERSEDED" {
		t.Fatalf("superseded crash state/found/err=%s/%v/%v", oldCrash.sessionState, found, err)
	}
	if err := store.releaseCrash(ctx, crashOneToken); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate,
	) {
		t.Fatalf("superseded crash token remained usable=%v", err)
	}
	if err := store.recordCrashControlTermination(
		ctx, wrongCrashToken, selector, crashTwo, crashSessions,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) {
		t.Fatalf("wrong crash key control termination=%v", err)
	}
	if err := store.recordCrashControlTermination(
		ctx, crashTwoToken, selector, crashTwo, crashSessions,
	); err != nil {
		t.Fatal(err)
	}
	if err := store.recordCrashControlTermination(
		ctx, crashTwoToken, selector, crashTwo, crashSessions,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) {
		t.Fatalf("crash control termination replay=%v", err)
	}
	crashActive, found, err := store.active(ctx)
	if err != nil || !found || crashActive.sessionID != crashTwoToken.sessionID ||
		crashActive.sessionState != "CRASH_CONTROLS_TERMINATED" {
		t.Fatalf("crash control termination state/found/err=%s/%v/%v", crashActive.sessionState, found, err)
	}
	var persistedControls []byte
	if err := adminDatabase.QueryRowContext(ctx, `
SELECT control_sessions_sha256
FROM w2cpay_schema56_controller.session_ledger_v1
WHERE session_id = $1::bytea`, schema56PostgresExternalAdminPlaneProtocolControllerSessionPGDecode(t, crashTwoToken.sessionID)).Scan(
		&persistedControls,
	); err != nil || string(persistedControls) != string(selector.controlSessionsSHA256[:]) {
		t.Fatalf("persisted crash control digest/err=%x/%v", persistedControls, err)
	}
	if err := store.releaseCrash(ctx, crashTwoToken); err != nil {
		t.Fatal(err)
	}

	var wait sync.WaitGroup
	results := make(chan error, 2)
	concurrentTokens := []schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate{
		schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken("concurrent-a"),
		schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken("concurrent-b"),
	}
	for index := 0; index < 2; index++ {
		index := index
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, openErr := store.openChange(ctx, selector, concurrentTokens[index],
				sha256.Sum256([]byte("concurrent-lease-"+string(rune('a'+index)))))
			results <- openErr
		}()
	}
	wait.Wait()
	close(results)
	successes := 0
	for result := range results {
		if result == nil {
			successes++
		} else if !errors.Is(result, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate) {
			t.Fatal(result)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent active winners=%d", successes)
	}
	active, found, err := store.active(ctx)
	if err != nil || !found || active.sessionKind != "CHANGE" || active.sessionState != "CHANGE_OPEN" {
		t.Fatalf("concurrent winner kind/state/found/err=%s/%s/%v/%v",
			active.sessionKind, active.sessionState, found, err)
	}
	winner := concurrentTokens[0]
	if active.sessionID == concurrentTokens[1].sessionID {
		winner = concurrentTokens[1]
	}
	if err := store.releaseChange(ctx, winner); err != nil {
		t.Fatalf("release concurrent winner=%v", err)
	}
	var reserved int
	var lastEpoch int64
	if err := adminDatabase.QueryRowContext(ctx, `
SELECT
    (SELECT count(*)
     FROM w2cpay_schema56_controller.session_ledger_v1
     WHERE external_authority_sha256 = $1::bytea
       AND session_state = 'CRASH_RESERVED'),
    (SELECT last_crash_epoch
     FROM w2cpay_schema56_controller.session_authority_v1
     WHERE external_authority_sha256 = $1::bytea)`, authority[:]).Scan(&reserved, &lastEpoch); err != nil || reserved != 0 || lastEpoch != initialLastCrashEpoch+2 {
		t.Fatalf("reserved/last epoch/err=%d/%d/%v", reserved, lastEpoch, err)
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t *testing.T) (string, string) {
	t.Helper()
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_DATABASE_URL is not set")
	}
	adminDatabaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL")
	if adminDatabaseURL == "" {
		adminDatabaseURL = databaseURL
	}
	return databaseURL, adminDatabaseURL
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(
	t *testing.T,
	ctx context.Context,
	databaseURL string,
) *sql.DB {
	t.Helper()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(8)
	database.SetMaxIdleConns(8)
	if err := database.PingContext(ctx); err != nil {
		database.Close()
		t.Fatal(err)
	}
	return database
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionPGToken(
	suffix string,
) schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate {
	return schema56PostgresExternalAdminPlaneProtocolControllerSessionTokenCandidate{
		sessionID:  schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("session-ledger-id-" + suffix),
		sessionKey: schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("session-ledger-key-" + suffix),
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerSessionPGDecode(t *testing.T, value string) []byte {
	t.Helper()
	return mustDecodeHexForSchema56ControllerJournalPG(t, value)
}
