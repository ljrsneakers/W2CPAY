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

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationStorePG16(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_SCHEMA56_SQL_ACTION_AUTHORIZATION_ADMIN_DATABASE_URL")
	consumerURL := os.Getenv("W2CPAY_SCHEMA56_SQL_ACTION_AUTHORIZATION_CONSUMER_DATABASE_URL")
	if adminURL == "" || consumerURL == "" {
		t.Skip("Schema56 SQL action authorization PostgreSQL URLs are not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	admin, err := sql.Open("pgx", adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	consumerDB, err := sql.Open("pgx", consumerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer consumerDB.Close()
	consumerDB.SetMaxOpenConns(4)

	consumer := sha256.Sum256([]byte("sql-action-pg16-consumer"))
	externalAuthority := sha256.Sum256([]byte("sql-action-pg16-external-authority"))
	store, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore(
		consumerDB, consumer, externalAuthority,
	)
	if err != nil {
		t.Fatal(err)
	}

	committed := schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestFixture(t, "committed")
	schema56PostgresAdminPlaneInsertProcessDeathSQLActionAuthorizationPG16(
		t, ctx, admin, committed, consumer, externalAuthority, "committed", committed.observationSHA256,
	)
	callbacks := 0
	if err := store.withAuthorizedProcessDeathSQLAction(
		ctx, committed,
		func(callbackCtx context.Context, evidence schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error {
			callbacks++
			var persisted []byte
			if err := admin.QueryRowContext(callbackCtx, `
SELECT consumed_facts_sha256
FROM w2cpay_schema56_control.process_death_sql_action_authorizations_v1
WHERE request_id = $1::bytea`, committed.requestID[:]).Scan(&persisted); err != nil {
				return err
			}
			if len(persisted) != sha256.Size || string(persisted) != string(evidence.factsSHA256[:]) {
				return errors.New("callback ran before exact SQL action authorization consumption became durable")
			}
			return nil
		},
	); err != nil || callbacks != 1 {
		t.Fatalf("committed consume/callbacks = %v/%d", err, callbacks)
	}
	if err := store.withAuthorizedProcessDeathSQLAction(
		ctx, committed,
		func(context.Context, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error {
			callbacks++
			return nil
		},
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore) || callbacks != 1 {
		t.Fatalf("replay/callbacks = %v/%d", err, callbacks)
	}

	callbackFailure := schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestFixture(t, "callback-failure")
	schema56PostgresAdminPlaneInsertProcessDeathSQLActionAuthorizationPG16(
		t, ctx, admin, callbackFailure, consumer, externalAuthority, "callback-failure", callbackFailure.observationSHA256,
	)
	callbackErr := errors.New("operator callback failed after durable SQL action authorization consume")
	if err := store.withAuthorizedProcessDeathSQLAction(
		ctx, callbackFailure,
		func(context.Context, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error {
			return callbackErr
		},
	); !errors.Is(err, callbackErr) {
		t.Fatalf("callback failure = %v", err)
	}
	if err := store.withAuthorizedProcessDeathSQLAction(
		ctx, callbackFailure,
		func(context.Context, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error {
			t.Fatal("durably consumed callback-failure authorization replayed")
			return nil
		},
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore) {
		t.Fatalf("callback-failure replay = %v", err)
	}

	concurrent := schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestFixture(t, "concurrent")
	schema56PostgresAdminPlaneInsertProcessDeathSQLActionAuthorizationPG16(
		t, ctx, admin, concurrent, consumer, externalAuthority, "concurrent", concurrent.observationSHA256,
	)
	var concurrentCallbacks atomic.Uint32
	errorsByAttempt := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			errorsByAttempt <- store.withAuthorizedProcessDeathSQLAction(
				ctx, concurrent,
				func(context.Context, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error {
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
		} else if errors.Is(attemptErr, errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore) {
			refusals++
		} else {
			t.Fatalf("unexpected concurrent error = %v", attemptErr)
		}
	}
	if successes != 1 || refusals != 1 || concurrentCallbacks.Load() != 1 {
		t.Fatalf("concurrent successes/refusals/callbacks = %d/%d/%d", successes, refusals, concurrentCallbacks.Load())
	}

	spliced := schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestFixture(t, "spliced")
	wrongObservation := sha256.Sum256([]byte("spliced-row-observation"))
	schema56PostgresAdminPlaneInsertProcessDeathSQLActionAuthorizationPG16(
		t, ctx, admin, spliced, consumer, externalAuthority, "spliced", wrongObservation,
	)
	if err := store.withAuthorizedProcessDeathSQLAction(
		ctx, spliced,
		func(context.Context, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error {
			t.Fatal("spliced observation invoked callback")
			return nil
		},
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore) {
		t.Fatalf("spliced observation = %v", err)
	}

	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PROCESS_DEATH_SQL_ACTION_AUTHORIZATION_STORE_PG16_OK|COMMIT_BEFORE_CALLBACK=1|REPLAY_REFUSED=1|CALLBACK_FAILURE_SPENT=1|CONCURRENT_WINNERS=1|OBSERVATION_SPLICE_REFUSED=1|CONSUMER_ROLE=1")
}

func schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestFixture(
	t *testing.T,
	tag string,
) schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest {
	t.Helper()
	selector, _, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	observation := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	now := time.Now().UTC().Truncate(time.Second)
	request, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest(
		selector, manifest, observation,
		schema56PostgresAdminPlaneProcessDeathSQLActionRepairCleanMarkerFromDirty56Exact,
		sha256.Sum256([]byte("sql-action-pg16-request:"+tag)),
		sha256.Sum256([]byte("sql-action-pg16-nonce:"+tag)),
		sha256.Sum256([]byte("sql-action-pg16-requester:"+tag)),
		now, now.Add(90*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func schema56PostgresAdminPlaneInsertProcessDeathSQLActionAuthorizationPG16(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	consumer [sha256.Size]byte,
	externalAuthority [sha256.Size]byte,
	tag string,
	rowObservation [sha256.Size]byte,
) {
	t.Helper()
	approvedAt := time.Unix(int64(request.requestedAtUnix), 0)
	expiresAt := time.Unix(int64(request.expiresAtUnix), 0)
	security, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionApproval(
		request, schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity,
		sha256.Sum256([]byte("sql-action-pg16-security")),
		sha256.Sum256([]byte("sql-action-pg16-security-evidence:"+tag)),
		approvedAt, expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionApproval(
		request, schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutyOperations,
		sha256.Sum256([]byte("sql-action-pg16-operations")),
		sha256.Sum256([]byte("sql-action-pg16-operations-evidence:"+tag)),
		approvedAt, expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	if _, err := transaction.ExecContext(ctx, `SET LOCAL ROLE w2cpay_schema56_authorization_issuer`); err != nil {
		t.Fatal(err)
	}
	authorizationID := sha256.Sum256([]byte("sql-action-pg16-authorization:" + tag))
	if _, err := transaction.ExecContext(ctx, `
INSERT INTO w2cpay_schema56_control.process_death_sql_action_authorizations_v1 (
    request_facts_sha256, selector_sha256, stopped_receipt_sha256, manifest_sha256,
    observation_sha256, action, request_id, nonce, requester_principal_sha256,
    requested_at_unix, expires_at_unix, authorization_id,
    security_approver_principal_sha256, security_approval_evidence_sha256,
    security_approved_at_unix, security_expires_at_unix, security_approval_facts_sha256,
    operations_approver_principal_sha256, operations_approval_evidence_sha256,
    operations_approved_at_unix, operations_expires_at_unix, operations_approval_facts_sha256,
    consumer_principal_sha256, external_authority_sha256, admission_closed
) VALUES (
    $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,true
)`,
		request.factsSHA256[:], request.selectorSHA256[:], request.stoppedReceiptSHA256[:], request.manifestSHA256[:],
		rowObservation[:], int16(request.action), request.requestID[:], request.nonce[:], request.requesterPrincipalSHA256[:],
		int64(request.requestedAtUnix), int64(request.expiresAtUnix), authorizationID[:],
		security.approverPrincipalSHA256[:], security.approvalEvidenceSHA256[:], int64(security.approvedAtUnix), int64(security.expiresAtUnix), security.factsSHA256[:],
		operations.approverPrincipalSHA256[:], operations.approvalEvidenceSHA256[:], int64(operations.approvedAtUnix), int64(operations.expiresAtUnix), operations.factsSHA256[:],
		consumer[:], externalAuthority[:],
	); err != nil {
		t.Fatal(err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
}
