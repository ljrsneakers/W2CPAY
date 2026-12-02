package paymentintentpg_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintentquote"
)

const concurrentAllocationWorkers = 16

type verticalConcurrencyHarness struct {
	adminPool       *pgxpool.Pool
	apiPool         *pgxpool.Pool
	adminConnection *pgxpool.Conn
	fixture         verticalIntegrationFixture
}

func TestPaymentIntentV23ConcurrentUniqueAmountAllocation(
	t *testing.T,
) {
	harness := newVerticalConcurrencyHarness(t)
	service, closeService := newVerticalIntegrationService(
		t,
		harness.apiPool,
	)
	t.Cleanup(closeService)

	type createOutcome struct {
		index    int
		attempts int
		result   paymentintent.CreatedPaymentIntent
		err      error
	}
	start := make(chan struct{})
	outcomes := make(chan createOutcome, concurrentAllocationWorkers)
	var workers sync.WaitGroup
	workers.Add(concurrentAllocationWorkers)
	for index := range concurrentAllocationWorkers {
		go func() {
			defer workers.Done()
			<-start
			ctx, cancel := context.WithTimeout(
				context.Background(),
				15*time.Second,
			)
			defer cancel()
			input := harness.fixture.createInput(
				fmt.Sprintf(
					"ORDER-CONCURRENT-%02d-%s",
					index,
					harness.fixture.suffix,
				),
				harness.fixture.fiatCode,
				"100",
				"concurrent",
			)
			var (
				result   paymentintent.CreatedPaymentIntent
				err      error
				attempts int
			)
			for {
				attempts++
				result, err = service.Create(ctx, input)
				if !errors.Is(
					err,
					paymentintent.ErrCapacityUnavailable,
				) {
					break
				}
				retry := time.NewTimer(
					time.Duration(2+(index%5)) * time.Millisecond,
				)
				select {
				case <-retry.C:
				case <-ctx.Done():
					if !retry.Stop() {
						<-retry.C
					}
					err = ctx.Err()
				}
				if ctx.Err() != nil {
					break
				}
			}
			outcomes <- createOutcome{
				index:    index,
				attempts: attempts,
				result:   result,
				err:      err,
			}
		}()
	}

	close(start)
	workers.Wait()
	close(outcomes)

	expectedAmounts := make(map[string]int, concurrentAllocationWorkers)
	for outcome := range outcomes {
		if outcome.err != nil {
			t.Fatalf(
				"concurrent create %d after %d attempts: %v",
				outcome.index,
				outcome.attempts,
				outcome.err,
			)
		}
		if outcome.result.Disposition != paymentintent.DispositionCreated ||
			outcome.result.Data.Payment.Address !=
				verticalIntegrationWallet ||
			outcome.result.Data.Payment.BaseAmount != "100" ||
			!strings.HasPrefix(
				outcome.result.Data.Payment.ExpectedAmount,
				"100.",
			) {
			t.Fatalf(
				"concurrent create %d projection = %#v",
				outcome.index,
				outcome.result,
			)
		}
		expected := outcome.result.Data.Payment.ExpectedAmount
		if previous, duplicated := expectedAmounts[expected]; duplicated {
			t.Fatalf(
				"workers %d and %d reused expected amount %s",
				previous,
				outcome.index,
				expected,
			)
		}
		expectedAmounts[expected] = outcome.index
	}
	if len(expectedAmounts) != concurrentAllocationWorkers {
		t.Fatalf(
			"unique expected amount count = %d",
			len(expectedAmounts),
		)
	}

	assertConcurrentAmountAllocationPersistence(
		t,
		harness.adminConnection,
		harness.fixture,
	)
}

func TestPaymentIntentV23CandidateRowLockWaitPastTTLRejectsAtomically(
	t *testing.T,
) {
	harness := newVerticalConcurrencyHarness(t)
	setupCtx, setupCancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer setupCancel()
	apiConnection, err := harness.apiPool.Acquire(setupCtx)
	if err != nil {
		t.Fatal("acquire dedicated API integration connection")
	}
	t.Cleanup(apiConnection.Release)

	var apiBackendPID int32
	if err := apiConnection.QueryRow(
		setupCtx,
		"SELECT pg_backend_pid()",
	).Scan(&apiBackendPID); err != nil {
		t.Fatal("read dedicated API backend PID")
	}
	quoteProvider, err := paymentintentquote.New(
		apiConnection,
		paymentintentquote.Options{},
	)
	if err != nil {
		t.Fatal("construct row-lock integration quote provider")
	}
	lockingProvider := &candidateRowLockingQuoteProvider{
		delegate: quoteProvider,
		admin:    harness.adminPool,
		locked:   make(chan lockedQuoteCandidate, 1),
	}
	service, closeService := newVerticalIntegrationServiceWithQuotes(
		t,
		apiConnection,
		lockingProvider,
	)
	t.Cleanup(closeService)

	createCtx, createCancel := context.WithTimeout(
		context.Background(),
		8*time.Second,
	)
	defer createCancel()
	type createOutcome struct {
		result paymentintent.CreatedPaymentIntent
		err    error
	}
	outcomeChannel := make(chan createOutcome, 1)
	var createWorker sync.WaitGroup
	createWorker.Add(1)
	go func() {
		defer createWorker.Done()
		result, createErr := service.Create(
			createCtx,
			harness.fixture.createInput(
				"ORDER-CANDIDATE-LOCK-"+harness.fixture.suffix,
				harness.fixture.fiatCode,
				"100",
				"candidate-lock",
			),
		)
		outcomeChannel <- createOutcome{
			result: result,
			err:    createErr,
		}
	}()
	t.Cleanup(func() {
		createCancel()
		waitDone := make(chan struct{})
		go func() {
			createWorker.Wait()
			close(waitDone)
		}()
		select {
		case <-waitDone:
		case <-time.After(3 * time.Second):
			t.Errorf("candidate lock create worker did not stop")
		}
	})

	var locked lockedQuoteCandidate
	select {
	case locked = <-lockingProvider.locked:
	case early := <-outcomeChannel:
		t.Fatalf(
			"Payment Intent completed before candidate lock: result=%#v error=%v",
			early.result,
			early.err,
		)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for candidate row lock")
	}
	rowLockReleased := false
	t.Cleanup(func() {
		if !rowLockReleased {
			rollbackIntegrationTransaction(t, locked.tx)
		}
	})

	if !waitForCandidateCompletionLock(
		t,
		harness.adminConnection,
		apiBackendPID,
		locked.backendPID,
		locked.consumeBefore,
	) {
		t.Fatal("API completion did not wait on the candidate row lock")
	}
	waitUntilAfterCandidateTTL(t, createCtx, locked.consumeBefore)

	commitCtx, commitCancel := context.WithTimeout(
		context.Background(),
		3*time.Second,
	)
	err = locked.tx.Commit(commitCtx)
	commitCancel()
	if err != nil {
		t.Fatalf("release candidate row lock: %v", err)
	}
	rowLockReleased = true

	var outcome createOutcome
	select {
	case outcome = <-outcomeChannel:
	case <-time.After(3 * time.Second):
		t.Fatal("Payment Intent did not reject after candidate TTL elapsed")
	}
	createWorker.Wait()
	if !errors.Is(outcome.err, paymentintent.ErrQuoteUnavailable) {
		t.Fatalf(
			"candidate expiration result=%#v error=%v",
			outcome.result,
			outcome.err,
		)
	}

	assertExpiredCandidateLeftNoPaymentArtifacts(
		t,
		harness.adminConnection,
		harness.fixture,
		locked.id,
	)
}

func newVerticalConcurrencyHarness(
	t *testing.T,
) verticalConcurrencyHarness {
	t.Helper()
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	apiURL := os.Getenv("W2CPAY_TEST_DATABASE_API_URL")
	if adminURL == "" || apiURL == "" {
		t.Skip(
			"W2CPAY_TEST_DATABASE_ADMIN_URL and " +
				"W2CPAY_TEST_DATABASE_API_URL are required",
		)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	defer cancel()
	adminPool, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatal("open concurrency administrator pool")
	}
	t.Cleanup(adminPool.Close)
	apiPool, err := pgxpool.New(ctx, apiURL)
	if err != nil {
		t.Fatal("open concurrency API pool")
	}
	t.Cleanup(apiPool.Close)
	if err := adminPool.Ping(ctx); err != nil {
		t.Fatal("ping concurrency administrator pool")
	}
	if err := apiPool.Ping(ctx); err != nil {
		t.Fatal("ping concurrency API pool")
	}
	requireV23DatabaseBoundary(t, ctx, adminPool, apiPool)

	adminConnection, err := adminPool.Acquire(ctx)
	if err != nil {
		t.Fatal("acquire concurrency administrator connection")
	}
	if _, err = adminConnection.Exec(
		ctx,
		"SELECT pg_advisory_lock(hashtextextended($1, 0))",
		verticalIntegrationAdvisoryLock,
	); err != nil {
		adminConnection.Release()
		t.Fatal("acquire concurrency integration advisory lock")
	}
	t.Cleanup(func() {
		unlockCtx, unlockCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer unlockCancel()
		if _, unlockErr := adminConnection.Exec(
			unlockCtx,
			"SELECT pg_advisory_unlock(hashtextextended($1, 0))",
			verticalIntegrationAdvisoryLock,
		); unlockErr != nil {
			t.Errorf("release concurrency integration advisory lock")
		}
		adminConnection.Release()
	})

	fixture := newVerticalIntegrationFixture(t)
	insertVerticalIntegrationFixture(
		t,
		ctx,
		adminConnection,
		fixture,
	)
	t.Cleanup(func() {
		cleanupVerticalIntegrationFixture(
			t,
			adminConnection,
			fixture,
		)
	})
	return verticalConcurrencyHarness{
		adminPool:       adminPool,
		apiPool:         apiPool,
		adminConnection: adminConnection,
		fixture:         fixture,
	}
}

func assertConcurrentAmountAllocationPersistence(
	t *testing.T,
	connection *pgxpool.Conn,
	fixture verticalIntegrationFixture,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()
	var (
		invoiceCount                 int
		distinctInvoiceAmounts       int
		canonicalInvoiceCount        int
		reservationCount             int
		distinctReservationAmounts   int
		canonicalReservationCount    int
		consumedCandidateCount       int
		quoteCount                   int
		outboxCount                  int
		bucketActiveReservationCount int
	)
	if err := connection.QueryRow(
		ctx,
		`
			SELECT
				(
					SELECT count(*)
					FROM payments.invoices
					WHERE store_id = $1::uuid
				),
				(
					SELECT count(DISTINCT expected_amount_atomic)
					FROM payments.invoices
					WHERE store_id = $1::uuid
				),
				(
					SELECT count(*)
					FROM payments.invoices
					WHERE store_id = $1::uuid
					  AND wallet_id = $2::uuid
					  AND base_payment_amount = '100'::numeric
					  AND payment_address = $3
				),
				(
					SELECT count(*)
					FROM payments.invoice_amount_reservations
					WHERE store_id = $1::uuid
					  AND released_at IS NULL
				),
				(
					SELECT count(DISTINCT expected_amount_atomic)
					FROM payments.invoice_amount_reservations
					WHERE store_id = $1::uuid
					  AND released_at IS NULL
				),
				(
					SELECT count(*)
					FROM payments.invoice_amount_reservations
					WHERE store_id = $1::uuid
					  AND wallet_id = $2::uuid
					  AND base_amount_atomic = '100000000'::numeric
					  AND released_at IS NULL
				),
				(
					SELECT count(*)
					FROM pricing.payment_intent_quote_candidates
					WHERE store_id = $1::uuid
					  AND status = 'CONSUMED'
				),
				(
					SELECT count(*)
					FROM pricing.exchange_rate_quotes
					WHERE rate_pair_id = $4::uuid
				),
				(
					SELECT count(*)
					FROM infra.outbox_events AS event
					WHERE event.aggregate_id IN (
						SELECT invoice.id
						FROM payments.invoices AS invoice
						WHERE invoice.store_id = $1::uuid
					)
				),
				(
					SELECT COALESCE(max(active_reservation_count), -1)
					FROM payments.amount_allocation_buckets
					WHERE store_id = $1::uuid
					  AND wallet_id = $2::uuid
					  AND base_amount_atomic = '100000000'::numeric
				)
		`,
		fixture.storeID,
		fixture.walletID,
		verticalIntegrationWallet,
		fixture.fiatPairID,
	).Scan(
		&invoiceCount,
		&distinctInvoiceAmounts,
		&canonicalInvoiceCount,
		&reservationCount,
		&distinctReservationAmounts,
		&canonicalReservationCount,
		&consumedCandidateCount,
		&quoteCount,
		&outboxCount,
		&bucketActiveReservationCount,
	); err != nil {
		t.Fatalf("read concurrent allocation persistence: %v", err)
	}
	if invoiceCount != concurrentAllocationWorkers ||
		distinctInvoiceAmounts != concurrentAllocationWorkers ||
		canonicalInvoiceCount != concurrentAllocationWorkers ||
		reservationCount != concurrentAllocationWorkers ||
		distinctReservationAmounts != concurrentAllocationWorkers ||
		canonicalReservationCount != concurrentAllocationWorkers ||
		consumedCandidateCount != concurrentAllocationWorkers ||
		quoteCount != concurrentAllocationWorkers ||
		outboxCount != concurrentAllocationWorkers ||
		bucketActiveReservationCount != concurrentAllocationWorkers {
		t.Fatalf(
			"concurrent persistence invoices=%d distinct_invoices=%d "+
				"canonical_invoices=%d reservations=%d "+
				"distinct_reservations=%d canonical_reservations=%d "+
				"candidates=%d quotes=%d outbox=%d bucket_active=%d",
			invoiceCount,
			distinctInvoiceAmounts,
			canonicalInvoiceCount,
			reservationCount,
			distinctReservationAmounts,
			canonicalReservationCount,
			consumedCandidateCount,
			quoteCount,
			outboxCount,
			bucketActiveReservationCount,
		)
	}
}

type lockedQuoteCandidate struct {
	id            string
	backendPID    int32
	consumeBefore time.Time
	tx            pgx.Tx
}

type candidateRowLockingQuoteProvider struct {
	delegate paymentintent.QuoteProvider
	admin    *pgxpool.Pool
	locked   chan lockedQuoteCandidate
}

func (provider *candidateRowLockingQuoteProvider) Quote(
	ctx context.Context,
	request paymentintent.QuoteRequest,
) (paymentintent.QuoteCandidate, error) {
	candidate, err := provider.delegate.Quote(ctx, request)
	if err != nil {
		return paymentintent.QuoteCandidate{}, err
	}
	candidateID, err := candidateIDFromSourceRates(candidate.SourceRates)
	if err != nil {
		return paymentintent.QuoteCandidate{}, fmt.Errorf(
			"%w: candidate identity extraction failed",
			paymentintent.ErrQuoteUnavailable,
		)
	}
	tx, err := provider.admin.Begin(ctx)
	if err != nil {
		return paymentintent.QuoteCandidate{}, fmt.Errorf(
			"%w: candidate lock transaction failed",
			paymentintent.ErrQuoteUnavailable,
		)
	}
	var (
		backendPID    int32
		consumeBefore time.Time
	)
	err = tx.QueryRow(
		ctx,
		`
			UPDATE pricing.payment_intent_quote_candidates
			SET consume_before = clock_timestamp() + interval '1 second'
			WHERE id = $1::uuid
			  AND status = 'ACTIVE'
			RETURNING pg_backend_pid(), consume_before
		`,
		candidateID,
	).Scan(&backendPID, &consumeBefore)
	if err != nil {
		rollbackTx(tx)
		return paymentintent.QuoteCandidate{}, fmt.Errorf(
			"%w: candidate row lock failed",
			paymentintent.ErrQuoteUnavailable,
		)
	}
	provider.locked <- lockedQuoteCandidate{
		id:            candidateID,
		backendPID:    backendPID,
		consumeBefore: consumeBefore,
		tx:            tx,
	}
	return candidate, nil
}

func candidateIDFromSourceRates(sourceRates []byte) (string, error) {
	var sources []struct {
		CandidateID string `json:"candidate_id"`
	}
	if err := json.Unmarshal(sourceRates, &sources); err != nil ||
		len(sources) == 0 ||
		sources[0].CandidateID == "" {
		return "", errors.New("candidate identity is absent")
	}
	candidateID := sources[0].CandidateID
	for _, source := range sources[1:] {
		if source.CandidateID != candidateID {
			return "", errors.New("candidate identities differ")
		}
	}
	return candidateID, nil
}

func waitForCandidateCompletionLock(
	t *testing.T,
	connection *pgxpool.Conn,
	apiBackendPID int32,
	lockingBackendPID int32,
	consumeBefore time.Time,
) bool {
	t.Helper()
	deadline := time.Now().Add(750 * time.Millisecond)
	if consumeBefore.Before(deadline) {
		deadline = consumeBefore
	}
	var (
		lastState         string
		lastWaitEventType string
		lastWaitEvent     string
		lastBlockedByTest bool
		lastQuery         string
	)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			250*time.Millisecond,
		)
		var (
			waitEventType string
			waitEvent     string
			state         string
			blockedByTest bool
			query         string
		)
		err := connection.QueryRow(
			ctx,
			`
				SELECT
					COALESCE(wait_event_type, ''),
					COALESCE(wait_event, ''),
					state,
					$2::integer = ANY(pg_blocking_pids(pid)),
					query
				FROM pg_stat_activity
				WHERE pid = $1
			`,
			apiBackendPID,
			lockingBackendPID,
		).Scan(
			&waitEventType,
			&waitEvent,
			&state,
			&blockedByTest,
			&query,
		)
		cancel()
		if err != nil {
			t.Fatalf("inspect candidate lock waiter: %v", err)
		}
		if waitEventType == "Lock" &&
			waitEvent == "transactionid" &&
			blockedByTest {
			return true
		}
		lastState = state
		lastWaitEventType = waitEventType
		lastWaitEvent = waitEvent
		lastBlockedByTest = blockedByTest
		lastQuery = query
		timer := time.NewTimer(10 * time.Millisecond)
		<-timer.C
	}
	t.Logf(
		"last API backend state=%q wait_type=%q wait_event=%q "+
			"blocked_by_test=%t query=%q",
		lastState,
		lastWaitEventType,
		lastWaitEvent,
		lastBlockedByTest,
		lastQuery,
	)
	return false
}

func waitUntilAfterCandidateTTL(
	t *testing.T,
	ctx context.Context,
	consumeBefore time.Time,
) {
	t.Helper()
	delay := time.Until(consumeBefore.Add(150 * time.Millisecond))
	if delay <= 0 {
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatalf("candidate TTL wait ended early: %v", ctx.Err())
	}
}

func assertExpiredCandidateLeftNoPaymentArtifacts(
	t *testing.T,
	connection *pgxpool.Conn,
	fixture verticalIntegrationFixture,
	candidateID string,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()
	var (
		candidateStatus             string
		candidateUnconsumed         bool
		candidateExpired            bool
		quoteCount                  int
		paymentIntentCount          int
		invoiceCount                int
		outboxCount                 int
		reservationCount            int
		allocationBucketCount       int
		retryableIdempotencyRecords int
	)
	if err := connection.QueryRow(
		ctx,
		`
			SELECT
				candidate.status,
				candidate.consumed_at IS NULL
					AND candidate.consumed_quote_id IS NULL,
				candidate.consume_before <= clock_timestamp(),
				(
					SELECT count(*)
					FROM pricing.exchange_rate_quotes
					WHERE rate_pair_id = $3::uuid
				),
				(
					SELECT count(*)
					FROM payments.payment_intents
					WHERE store_id = $1::uuid
				),
				(
					SELECT count(*)
					FROM payments.invoices
					WHERE store_id = $1::uuid
				),
				(
					SELECT count(*)
					FROM infra.outbox_events AS event
					WHERE event.aggregate_id IN (
						SELECT invoice.id
						FROM payments.invoices AS invoice
						WHERE invoice.store_id = $1::uuid
					)
				),
				(
					SELECT count(*)
					FROM payments.invoice_amount_reservations
					WHERE store_id = $1::uuid
				),
				(
					SELECT count(*)
					FROM payments.amount_allocation_buckets
					WHERE store_id = $1::uuid
				),
				(
					SELECT count(*)
					FROM payments.idempotency_records
					WHERE store_id = $1::uuid
					  AND state = 'RETRYABLE'
				)
			FROM pricing.payment_intent_quote_candidates AS candidate
			WHERE candidate.id = $2::uuid
		`,
		fixture.storeID,
		candidateID,
		fixture.fiatPairID,
	).Scan(
		&candidateStatus,
		&candidateUnconsumed,
		&candidateExpired,
		&quoteCount,
		&paymentIntentCount,
		&invoiceCount,
		&outboxCount,
		&reservationCount,
		&allocationBucketCount,
		&retryableIdempotencyRecords,
	); err != nil {
		t.Fatalf("read expired candidate atomicity evidence: %v", err)
	}
	if candidateStatus != "ACTIVE" ||
		!candidateUnconsumed ||
		!candidateExpired ||
		quoteCount != 0 ||
		paymentIntentCount != 0 ||
		invoiceCount != 0 ||
		outboxCount != 0 ||
		reservationCount != 0 ||
		allocationBucketCount != 0 ||
		retryableIdempotencyRecords != 1 {
		t.Fatalf(
			"expired candidate status=%s unconsumed=%t expired=%t "+
				"quotes=%d intents=%d invoices=%d outbox=%d "+
				"reservations=%d buckets=%d retryable=%d",
			candidateStatus,
			candidateUnconsumed,
			candidateExpired,
			quoteCount,
			paymentIntentCount,
			invoiceCount,
			outboxCount,
			reservationCount,
			allocationBucketCount,
			retryableIdempotencyRecords,
		)
	}
}

func rollbackIntegrationTransaction(t *testing.T, tx pgx.Tx) {
	t.Helper()
	ctx, cancel := context.WithTimeout(
		context.Background(),
		3*time.Second,
	)
	defer cancel()
	if err := tx.Rollback(ctx); err != nil &&
		!errors.Is(err, pgx.ErrTxClosed) {
		t.Errorf("rollback candidate row-lock transaction: %v", err)
	}
}

func rollbackTx(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		3*time.Second,
	)
	defer cancel()
	_ = tx.Rollback(ctx)
}
