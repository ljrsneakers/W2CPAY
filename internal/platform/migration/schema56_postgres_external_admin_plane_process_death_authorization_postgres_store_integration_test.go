package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchema56PostgresExternalProcessDeathAuthorizationStorePG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.ExecContext(ctx, `
DROP SCHEMA IF EXISTS w2cpay_schema56_control CASCADE;
CREATE SCHEMA w2cpay_schema56_control;
CREATE TABLE w2cpay_schema56_control.process_death_authorizations_v1 (
    request_facts_sha256 bytea NOT NULL,
    selector_sha256 bytea NOT NULL,
    stopped_receipt_sha256 bytea NOT NULL,
    manifest_sha256 bytea NOT NULL,
    request_id bytea NOT NULL,
    nonce bytea NOT NULL,
    requester_principal_sha256 bytea NOT NULL,
    requested_at_unix bigint NOT NULL,
    expires_at_unix bigint NOT NULL,
    authorization_id bytea NOT NULL,
    security_approver_principal_sha256 bytea NOT NULL,
    security_approval_evidence_sha256 bytea NOT NULL,
    security_approved_at_unix bigint NOT NULL,
    security_expires_at_unix bigint NOT NULL,
    security_approval_facts_sha256 bytea NOT NULL,
    operations_approver_principal_sha256 bytea NOT NULL,
    operations_approval_evidence_sha256 bytea NOT NULL,
    operations_approved_at_unix bigint NOT NULL,
    operations_expires_at_unix bigint NOT NULL,
    operations_approval_facts_sha256 bytea NOT NULL,
    consumer_principal_sha256 bytea NOT NULL,
    external_authority_sha256 bytea NOT NULL,
    admission_closed boolean NOT NULL,
    consumed_at_unix bigint NULL,
    consumed_facts_sha256 bytea NULL
);
CREATE FUNCTION w2cpay_schema56_control.consume_process_death_authorization_v1(
    expected_request_id bytea,
    expected_request_facts_sha256 bytea,
    new_consumed_at_unix bigint,
    new_consumed_facts_sha256 bytea
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    affected bigint;
BEGIN
    IF octet_length(expected_request_id) <> 32
       OR octet_length(expected_request_facts_sha256) <> 32
       OR octet_length(new_consumed_facts_sha256) <> 32
       OR new_consumed_at_unix <= 0 THEN
        RETURN false;
    END IF;
    WITH candidate AS MATERIALIZED (
        SELECT ctid
        FROM w2cpay_schema56_control.process_death_authorizations_v1
        WHERE request_id = expected_request_id
          AND request_facts_sha256 = expected_request_facts_sha256
          AND consumed_at_unix IS NULL
          AND consumed_facts_sha256 IS NULL
          AND requested_at_unix <= new_consumed_at_unix
          AND expires_at_unix > new_consumed_at_unix
        FOR UPDATE
    ), updated AS (
        UPDATE w2cpay_schema56_control.process_death_authorizations_v1 AS target_row
        SET consumed_at_unix = new_consumed_at_unix,
            consumed_facts_sha256 = new_consumed_facts_sha256
        WHERE target_row.ctid IN (SELECT candidate.ctid FROM candidate)
          AND (SELECT count(*) FROM candidate) = 1
        RETURNING 1
    )
    SELECT count(*) INTO affected FROM updated;
    RETURN affected = 1;
END
$function$`); err != nil {
		t.Fatal(err)
	}
	defer database.ExecContext(context.Background(), `DROP SCHEMA IF EXISTS w2cpay_schema56_control CASCADE`)

	selector, stopped, manifest, owner, _ := schema56PostgresAdminPlaneProcessDeathFixture(t)
	consumer := sha256.Sum256([]byte("pg16-external-authorization-consumer"))
	store, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore(
		database, consumer, owner.externalAuthoritySHA,
	)
	if err != nil {
		t.Fatal(err)
	}

	committedRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "external-pg16-committed",
	)
	schema56PostgresExternalProcessDeathAuthorizationInsertPG16(
		t, ctx, database, committedRequest, consumer, owner.externalAuthoritySHA, "committed",
	)
	callbacks := 0
	if err := store.withAuthorizedProcessDeathObservation(
		ctx,
		committedRequest,
		func(callbackCtx context.Context, evidence schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
			callbacks++
			var persisted []byte
			if err := database.QueryRowContext(callbackCtx, `
SELECT consumed_facts_sha256
FROM w2cpay_schema56_control.process_death_authorizations_v1
WHERE request_id = $1::bytea`, committedRequest.requestID[:]).Scan(&persisted); err != nil {
				return err
			}
			if len(persisted) != sha256.Size || string(persisted) != string(evidence.factsSHA256[:]) {
				return errors.New("callback ran before exact consumption became durable")
			}
			return nil
		},
	); err != nil || callbacks != 1 {
		t.Fatalf("committed consume/callbacks = %v/%d", err, callbacks)
	}
	restartedStore, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore(
		database, consumer, owner.externalAuthoritySHA,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := restartedStore.withAuthorizedProcessDeathObservation(
		ctx, committedRequest,
		func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
			callbacks++
			return nil
		},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore) || callbacks != 1 {
		t.Fatalf("restart replay/callbacks = %v/%d", err, callbacks)
	}

	callbackFailureRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "external-pg16-callback-failure",
	)
	schema56PostgresExternalProcessDeathAuthorizationInsertPG16(
		t, ctx, database, callbackFailureRequest, consumer, owner.externalAuthoritySHA, "callback-failure",
	)
	callbackFailure := errors.New("operator callback failed after durable consume")
	if err := store.withAuthorizedProcessDeathObservation(
		ctx, callbackFailureRequest,
		func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
			return callbackFailure
		},
	); !errors.Is(err, callbackFailure) {
		t.Fatalf("callback failure = %v", err)
	}
	if err := restartedStore.withAuthorizedProcessDeathObservation(
		ctx, callbackFailureRequest,
		func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
			t.Fatal("durably consumed callback-failure request replayed")
			return nil
		},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore) {
		t.Fatalf("callback-failure replay = %v", err)
	}

	concurrentRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "external-pg16-concurrent",
	)
	schema56PostgresExternalProcessDeathAuthorizationInsertPG16(
		t, ctx, database, concurrentRequest, consumer, owner.externalAuthoritySHA, "concurrent",
	)
	var concurrentCallbacks atomic.Uint32
	errorsByAttempt := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			errorsByAttempt <- store.withAuthorizedProcessDeathObservation(
				ctx, concurrentRequest,
				func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
					concurrentCallbacks.Add(1)
					return nil
				},
			)
		}()
	}
	wait.Wait()
	close(errorsByAttempt)
	successes, refusals := 0, 0
	for attemptErr := range errorsByAttempt {
		if attemptErr == nil {
			successes++
		} else if errors.Is(attemptErr, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore) {
			refusals++
		} else {
			t.Fatalf("unexpected concurrent error = %v", attemptErr)
		}
	}
	if successes != 1 || refusals != 1 || concurrentCallbacks.Load() != 1 {
		t.Fatalf("concurrent successes/refusals/callbacks = %d/%d/%d", successes, refusals, concurrentCallbacks.Load())
	}

	partialRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "external-pg16-partial-consumption",
	)
	schema56PostgresExternalProcessDeathAuthorizationInsertPG16(
		t, ctx, database, partialRequest, consumer, owner.externalAuthoritySHA, "partial-consumption",
	)
	partialFacts := sha256.Sum256([]byte("external-pg16-partial-consumption-facts"))
	if _, err := database.ExecContext(ctx, `
UPDATE w2cpay_schema56_control.process_death_authorizations_v1
SET consumed_facts_sha256 = $2::bytea
WHERE request_id = $1::bytea`, partialRequest.requestID[:], partialFacts[:]); err != nil {
		t.Fatal(err)
	}
	if err := store.withAuthorizedProcessDeathObservation(
		ctx, partialRequest,
		func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
			t.Fatal("partially consumed request invoked callback")
			return nil
		},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore) {
		t.Fatalf("partial consumption = %v", err)
	}

	duplicateRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "external-pg16-duplicate",
	)
	schema56PostgresExternalProcessDeathAuthorizationInsertPG16(
		t, ctx, database, duplicateRequest, consumer, owner.externalAuthoritySHA, "duplicate-a",
	)
	schema56PostgresExternalProcessDeathAuthorizationInsertPG16(
		t, ctx, database, duplicateRequest, consumer, owner.externalAuthoritySHA, "duplicate-b",
	)
	if err := store.withAuthorizedProcessDeathObservation(
		ctx, duplicateRequest,
		func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
			t.Fatal("non-unique request invoked callback")
			return nil
		},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore) {
		t.Fatalf("non-unique request = %v", err)
	}
	var duplicateConsumed int
	if err := database.QueryRowContext(ctx, `
SELECT count(*)::integer
FROM w2cpay_schema56_control.process_death_authorizations_v1
WHERE request_id = $1::bytea AND consumed_at_unix IS NOT NULL`, duplicateRequest.requestID[:]).Scan(&duplicateConsumed); err != nil || duplicateConsumed != 0 {
		t.Fatalf("duplicate consumed count/error = %d/%v", duplicateConsumed, err)
	}
	t.Log("SCHEMA56_EXTERNAL_PROCESS_DEATH_AUTHORIZATION_PG16_OK|COMMIT_BEFORE_CALLBACK=1|RESTART_REPLAY_REFUSED=1|CALLBACK_FAILURE_SPENT=1|CONCURRENT_WINNERS=1|PARTIAL_CONSUMPTION_REFUSED=1|NON_UNIQUE_REFUSED=1")
}

func schema56PostgresExternalProcessDeathAuthorizationInsertPG16(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	consumer [sha256.Size]byte,
	externalAuthority [sha256.Size]byte,
	tag string,
) {
	t.Helper()
	approvedAt := time.Unix(int64(request.requestedAtUnix), 0)
	expiresAt := time.Unix(int64(request.expiresAtUnix), 0)
	security, err := newSchema56PostgresExternalAdminPlaneProcessDeathApproval(
		request, schema56PostgresProcessDeathApprovalDutySecurity,
		sha256.Sum256([]byte("external-pg16-security-approver")),
		sha256.Sum256([]byte("external-pg16-security-evidence:"+tag)),
		approvedAt, expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := newSchema56PostgresExternalAdminPlaneProcessDeathApproval(
		request, schema56PostgresProcessDeathApprovalDutyOperations,
		sha256.Sum256([]byte("external-pg16-operations-approver")),
		sha256.Sum256([]byte("external-pg16-operations-evidence:"+tag)),
		approvedAt, expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	authorizationID := sha256.Sum256([]byte("external-pg16-authorization:" + tag))
	if _, err := database.ExecContext(ctx, `
INSERT INTO w2cpay_schema56_control.process_death_authorizations_v1 (
    request_facts_sha256, selector_sha256, stopped_receipt_sha256, manifest_sha256,
    request_id, nonce, requester_principal_sha256, requested_at_unix, expires_at_unix,
    authorization_id,
    security_approver_principal_sha256, security_approval_evidence_sha256,
    security_approved_at_unix, security_expires_at_unix, security_approval_facts_sha256,
    operations_approver_principal_sha256, operations_approval_evidence_sha256,
    operations_approved_at_unix, operations_expires_at_unix, operations_approval_facts_sha256,
    consumer_principal_sha256, external_authority_sha256, admission_closed
) VALUES (
    $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,true
)`,
		request.factsSHA256[:], request.selectorSHA256[:], request.stoppedReceiptSHA256[:], request.manifestSHA256[:],
		request.requestID[:], request.nonce[:], request.requesterPrincipalSHA256[:], int64(request.requestedAtUnix), int64(request.expiresAtUnix),
		authorizationID[:],
		security.approverPrincipalSHA256[:], security.approvalEvidenceSHA256[:], int64(security.approvedAtUnix), int64(security.expiresAtUnix), security.factsSHA256[:],
		operations.approverPrincipalSHA256[:], operations.approvalEvidenceSHA256[:], int64(operations.approvedAtUnix), int64(operations.expiresAtUnix), operations.factsSHA256[:],
		consumer[:], externalAuthority[:],
	); err != nil {
		t.Fatal(err)
	}
}
