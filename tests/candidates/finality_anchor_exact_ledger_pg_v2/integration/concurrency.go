package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const candidateSchema = finalityanchorexactledgerpgv2.CandidateSchemaV2

var errInjectedCallback = errors.New("candidate injected callback rollback")

type executeResult struct {
	outcome finalityanchorexactledgerv2.ResolveOutcomeV2
	err     error
}

type publication struct {
	operation      string
	requestSHA     string
	beforeSequence int64
	beforeSHA      string
	beforeRaw      []byte
	afterSequence  int64
	afterSHA       string
	afterRaw       []byte
	recordSHA      string
	recordRaw      []byte
	transitionSHA  string
	transitionRaw  []byte
}

// exerciseTransactionalEvidence resets the one disposable database between
// cases. No case creates a second PostgreSQL fixture.
func exerciseTransactionalEvidence(
	ctx context.Context,
	admin *pgxpool.Pool,
	adminDSN string,
	mutatorDSN string,
	resolverDSN string,
	chain finalityv5fixture.ExactResultAnchorChain,
	principalBinding string,
	pendingState string,
	genesisRaw []byte,
	genesisSHA string,
) error {
	basePrepare, _, err := buildMutations(chain, principalBinding, pendingState)
	if err != nil {
		return err
	}
	if err = resetSeed(ctx, admin, chain, principalBinding, genesisRaw, genesisSHA); err != nil {
		return fmt.Errorf("reset same-key case: %w", err)
	}
	if err = exerciseSameKeyBarrier(ctx, admin, mutatorDSN, chain, basePrepare); err != nil {
		return err
	}
	fmt.Println("FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_SAME_KEY_BARRIER_OK|1")

	if err = resetSeed(ctx, admin, chain, principalBinding, genesisRaw, genesisSHA); err != nil {
		return fmt.Errorf("reset state-CAS case: %w", err)
	}
	if err = exerciseDifferentKeyStateCAS(ctx, admin, mutatorDSN, chain, basePrepare); err != nil {
		return err
	}
	fmt.Println("FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_STATE_CAS_OK|1")

	if err = resetSeed(ctx, admin, chain, principalBinding, genesisRaw, genesisSHA); err != nil {
		return fmt.Errorf("reset callback-rollback case: %w", err)
	}
	if err = exercisePublishCallbackRollback(ctx, admin, mutatorDSN, resolverDSN, chain, basePrepare); err != nil {
		return err
	}
	fmt.Println("FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CALLBACK_ROLLBACK_OK|1")

	if err = resetSeed(ctx, admin, chain, principalBinding, genesisRaw, genesisSHA); err != nil {
		return fmt.Errorf("reset protected-clock case: %w", err)
	}
	if err = exerciseProtectedClockAndPolicyLock(ctx, admin, adminDSN, mutatorDSN); err != nil {
		return err
	}
	fmt.Println("FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_CLOCK_POLICY_LOCK_OK|1")
	return nil
}

func exerciseSameKeyBarrier(
	ctx context.Context,
	admin *pgxpool.Pool,
	mutatorDSN string,
	chain finalityv5fixture.ExactResultAnchorChain,
	fixture mutationFixture,
) error {
	firstPool, err := openNamedPool(ctx, mutatorDSN, "exact-ledger-same-key-first")
	if err != nil {
		return err
	}
	defer firstPool.Close()
	secondPool, err := openNamedPool(ctx, mutatorDSN, "exact-ledger-same-key-second")
	if err != nil {
		return err
	}
	defer secondPool.Close()
	firstEngine, err := mutatorEngine(firstPool)
	if err != nil {
		return err
	}
	secondEngine, err := mutatorEngine(secondPool)
	if err != nil {
		return err
	}
	call, err := authenticatedCall()
	if err != nil {
		return err
	}

	var factoryCalls atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseFirst()
	factory := blockingFactory(chain, fixture, &factoryCalls, entered, release)
	firstResult := make(chan executeResult, 1)
	secondResult := make(chan executeResult, 1)
	go func() {
		outcome, executeErr := firstEngine.Execute(ctx, call, fixture.requestRaw, factory)
		firstResult <- executeResult{outcome: outcome, err: executeErr}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		return fmt.Errorf("same-key first Factory did not start: %w", ctx.Err())
	}
	go func() {
		outcome, executeErr := secondEngine.Execute(ctx, call, fixture.requestRaw, factory)
		secondResult <- executeResult{outcome: outcome, err: executeErr}
	}()
	if err = waitForDatabaseLock(ctx, admin, "exact-ledger-same-key-second", "advisory"); err != nil {
		return fmt.Errorf("same-key second connection did not block on advisory barrier: %w", err)
	}
	releaseFirst()
	first := <-firstResult
	second := <-secondResult
	if first.err != nil || second.err != nil {
		return fmt.Errorf("same-key Execute failed: first=%v second=%v", first.err, second.err)
	}
	if first.outcome.KindV2() != finalityanchorexactledgerv2.OutcomeAppliedV2 ||
		second.outcome.KindV2() != finalityanchorexactledgerv2.OutcomeReplayV2 || factoryCalls.Load() != 1 {
		return fmt.Errorf("same-key barrier mismatch: first=%s second=%s factory_calls=%d",
			first.outcome.KindV2(), second.outcome.KindV2(), factoryCalls.Load())
	}
	firstRaw, err := outcomeRecordRaw(first.outcome)
	if err != nil {
		return err
	}
	secondRaw, err := outcomeRecordRaw(second.outcome)
	if err != nil {
		return err
	}
	if !bytes.Equal(firstRaw, secondRaw) {
		return errors.New("same-key waiter did not receive the exact committed Record")
	}
	return assertArtifactCounts(ctx, admin, []string{requestKey(fixture)}, 1, 1, 1, 2)
}

func exerciseDifferentKeyStateCAS(
	ctx context.Context,
	admin *pgxpool.Pool,
	mutatorDSN string,
	chain finalityv5fixture.ExactResultAnchorChain,
	base mutationFixture,
) error {
	firstFixture, err := rekeyMutation(base, "request.pg.cas.first", "idem.pg.cas.first")
	if err != nil {
		return err
	}
	secondFixture, err := rekeyMutation(base, "request.pg.cas.second", "idem.pg.cas.second")
	if err != nil {
		return err
	}
	firstPool, err := openNamedPool(ctx, mutatorDSN, "exact-ledger-state-cas-first")
	if err != nil {
		return err
	}
	defer firstPool.Close()
	secondPool, err := openNamedPool(ctx, mutatorDSN, "exact-ledger-state-cas-second")
	if err != nil {
		return err
	}
	defer secondPool.Close()
	firstEngine, err := mutatorEngine(firstPool)
	if err != nil {
		return err
	}
	secondEngine, err := mutatorEngine(secondPool)
	if err != nil {
		return err
	}
	call, err := authenticatedCall()
	if err != nil {
		return err
	}

	var factoryCalls atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseFirst()
	firstResult := make(chan executeResult, 1)
	secondResult := make(chan executeResult, 1)
	go func() {
		outcome, executeErr := firstEngine.Execute(
			ctx, call, firstFixture.requestRaw,
			blockingFactory(chain, firstFixture, &factoryCalls, entered, release),
		)
		firstResult <- executeResult{outcome: outcome, err: executeErr}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		return fmt.Errorf("state-CAS first Factory did not start: %w", ctx.Err())
	}
	go func() {
		outcome, executeErr := secondEngine.Execute(
			ctx, call, secondFixture.requestRaw,
			countingFactory(chain, secondFixture, &factoryCalls),
		)
		secondResult <- executeResult{outcome: outcome, err: executeErr}
	}()
	if err = waitForDatabaseLock(ctx, admin, "exact-ledger-state-cas-second", ""); err != nil {
		return fmt.Errorf("different-key competitor did not block on state lock: %w", err)
	}
	releaseFirst()
	first := <-firstResult
	second := <-secondResult
	if first.err != nil || second.err != nil {
		return fmt.Errorf("state-CAS Execute failed: first=%v second=%v", first.err, second.err)
	}
	if first.outcome.KindV2() != finalityanchorexactledgerv2.OutcomeAppliedV2 ||
		second.outcome.KindV2() != finalityanchorexactledgerv2.OutcomeConflictV2 || factoryCalls.Load() != 1 {
		return fmt.Errorf("state-CAS mismatch: first=%s second=%s factory_calls=%d",
			first.outcome.KindV2(), second.outcome.KindV2(), factoryCalls.Load())
	}
	return assertArtifactCounts(
		ctx, admin, []string{requestKey(firstFixture), requestKey(secondFixture)}, 1, 1, 1, 2,
	)
}

func exercisePublishCallbackRollback(
	ctx context.Context,
	admin *pgxpool.Pool,
	mutatorDSN string,
	resolverDSN string,
	chain finalityv5fixture.ExactResultAnchorChain,
	fixture mutationFixture,
) error {
	fixture, err := rekeyMutation(fixture, "request.pg.callback-rollback", "idem.pg.callback-rollback")
	if err != nil {
		return err
	}
	mutatorPool, err := openNamedPool(ctx, mutatorDSN, "exact-ledger-callback-capture")
	if err != nil {
		return err
	}
	defer mutatorPool.Close()
	store, err := finalityanchorexactledgerpgv2.New(mutatorPool, finalityanchorexactledgerpgv2.ConfigV2{
		PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeMutatorV2,
	})
	if err != nil {
		return err
	}
	capture := &publicationCaptureStore{delegate: store}
	engine, err := finalityanchorexactledgerv2.NewEngineV2(capture)
	if err != nil {
		return err
	}
	call, err := authenticatedCall()
	if err != nil {
		return err
	}
	var factoryCalls atomic.Int64
	_, executeErr := engine.Execute(ctx, call, fixture.requestRaw, countingFactory(chain, fixture, &factoryCalls))
	if executeErr == nil || factoryCalls.Load() != 1 || capture.value == nil {
		return fmt.Errorf("publication capture did not roll back: err=%v calls=%d captured=%t",
			executeErr, factoryCalls.Load(), capture.value != nil)
	}
	if err = assertArtifactCounts(ctx, admin, []string{requestKey(fixture)}, 0, 0, 0, 1); err != nil {
		return fmt.Errorf("capture callback leaked state: %w", err)
	}

	directPool, err := openNamedPool(ctx, mutatorDSN, "exact-ledger-callback-publish")
	if err != nil {
		return err
	}
	defer directPool.Close()
	callbackErr := withCallbackTransaction(ctx, directPool, func(tx pgx.Tx) error {
		if err := beginDirectMutation(ctx, tx, fixture, capture.value.beforeRaw); err != nil {
			return err
		}
		published := false
		p := capture.value
		if err := tx.QueryRow(ctx,
			"select "+candidateSchema+".publish_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
			principalID, requestKey(fixture), stateNamespace, p.operation, p.requestSHA,
			p.beforeSequence, p.beforeSHA, p.beforeRaw, p.afterSequence, p.afterSHA, p.afterRaw,
			p.recordSHA, p.recordRaw,
		).Scan(&published); err != nil {
			return fmt.Errorf("publish_v2 before injected callback error: %w", err)
		}
		if !published {
			return errors.New("publish_v2 returned false before injected callback error")
		}
		var kind string
		var raw []byte
		if err := tx.QueryRow(ctx,
			"select slot_kind, canonical_raw from "+candidateSchema+".lookup_slot_v2($1,$2,$3)",
			principalID, requestKey(fixture), string(finalityanchorexactledgerpgv2.ModeMutatorV2),
		).Scan(&kind, &raw); err != nil {
			return err
		}
		if kind != string(finalityanchorexactledgerv2.SlotRecordV2) || !bytes.Equal(raw, p.recordRaw) {
			return errors.New("publish_v2 was not transaction-locally visible before callback error")
		}
		// publish_transition_v2 is deliberately not called. Returning this error
		// makes the outer callback boundary roll the whole transaction back.
		return errInjectedCallback
	})
	if !errors.Is(callbackErr, errInjectedCallback) {
		return fmt.Errorf("injected callback error was not preserved: %v", callbackErr)
	}

	resolverPool, err := openNamedPool(ctx, resolverDSN, "exact-ledger-callback-resolve")
	if err != nil {
		return err
	}
	defer resolverPool.Close()
	resolver, err := resolverEngine(resolverPool)
	if err != nil {
		return err
	}
	queryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.requestRaw)
	if err != nil {
		return err
	}
	resolved, err := resolver.Resolve(ctx, call, queryRaw)
	if err != nil || resolved.KindV2() != finalityanchorexactledgerv2.OutcomeNotFoundV2 {
		return fmt.Errorf("fresh Resolve after callback rollback: outcome=%s err=%v", resolved.KindV2(), err)
	}
	return assertArtifactCounts(ctx, admin, []string{requestKey(fixture)}, 0, 0, 0, 1)
}

func exerciseProtectedClockAndPolicyLock(
	ctx context.Context,
	admin *pgxpool.Pool,
	adminDSN string,
	mutatorDSN string,
) error {
	mutatorPool, err := openNamedPool(ctx, mutatorDSN, "exact-ledger-clock-holder")
	if err != nil {
		return err
	}
	defer mutatorPool.Close()
	holder, err := mutatorPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return err
	}
	holderClosed := false
	defer func() {
		if !holderClosed {
			_ = holder.Rollback(context.WithoutCancel(ctx))
		}
	}()
	if err = beginAndLoadPolicy(ctx, holder, "idem.pg.clock-policy"); err != nil {
		return err
	}
	first, err := directProtectedNow(ctx, holder)
	if err != nil {
		return err
	}

	updaterPool, err := openNamedPool(ctx, adminDSN, "exact-ledger-policy-updater")
	if err != nil {
		return err
	}
	defer updaterPool.Close()
	updater, err := updaterPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return err
	}
	updaterClosed := false
	defer func() {
		if !updaterClosed {
			_ = updater.Rollback(context.WithoutCancel(ctx))
		}
	}()
	updateResult := make(chan error, 1)
	updateFinished := false
	go func() {
		command, updateErr := updater.Exec(ctx,
			"update "+candidateSchema+".trust_policies set policy_generation=policy_generation+1 where principal_id=$1",
			principalID,
		)
		if updateErr == nil && command.RowsAffected() != 1 {
			updateErr = fmt.Errorf("policy updater affected %d rows", command.RowsAffected())
		}
		updateResult <- updateErr
	}()
	// On every early return, release the policy lock before touching the
	// concurrently executing updater transaction.
	defer func() {
		cleanupContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if !holderClosed {
			_ = holder.Rollback(cleanupContext)
			holderClosed = true
		}
		if !updateFinished {
			select {
			case <-updateResult:
				updateFinished = true
			case <-cleanupContext.Done():
			}
		}
		if !updaterClosed {
			_ = updater.Rollback(cleanupContext)
			updaterClosed = true
		}
	}()
	if err = waitForDatabaseLock(ctx, admin, "exact-ledger-policy-updater", ""); err != nil {
		return fmt.Errorf("policy update did not block behind transaction-local verification lock: %w", err)
	}
	time.Sleep(60 * time.Millisecond)
	second, err := directProtectedNow(ctx, holder)
	if err != nil {
		return err
	}
	if second.Before(first) || second.Sub(first) < 50*time.Millisecond {
		return fmt.Errorf("protected clock did not reflect elapsed time: first=%s second=%s delta=%s",
			first.Format(time.RFC3339Nano), second.Format(time.RFC3339Nano), second.Sub(first))
	}
	if err = holder.Rollback(ctx); err != nil {
		return fmt.Errorf("release policy share lock: %w", err)
	}
	holderClosed = true
	select {
	case err = <-updateResult:
		updateFinished = true
		if err != nil {
			return fmt.Errorf("policy update after lock release: %w", err)
		}
	case <-ctx.Done():
		return fmt.Errorf("policy update stayed blocked after lock release: %w", ctx.Err())
	}
	if err = updater.Rollback(ctx); err != nil {
		return fmt.Errorf("rollback policy updater: %w", err)
	}
	updaterClosed = true
	return nil
}

func openNamedPool(ctx context.Context, dsn string, applicationName string) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse %s DSN: %w", applicationName, err)
	}
	config.MaxConns = 1
	config.MinConns = 0
	config.ConnConfig.RuntimeParams["application_name"] = applicationName
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("open %s pool: %w", applicationName, err)
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping %s pool: %w", applicationName, err)
	}
	return pool, nil
}

func mutatorEngine(pool *pgxpool.Pool) (*finalityanchorexactledgerv2.EngineV2, error) {
	store, err := finalityanchorexactledgerpgv2.New(pool, finalityanchorexactledgerpgv2.ConfigV2{
		PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeMutatorV2,
	})
	if err != nil {
		return nil, err
	}
	return finalityanchorexactledgerv2.NewEngineV2(store)
}

func resolverEngine(pool *pgxpool.Pool) (*finalityanchorexactledgerv2.EngineV2, error) {
	store, err := finalityanchorexactledgerpgv2.New(pool, finalityanchorexactledgerpgv2.ConfigV2{
		PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeResolverV2,
	})
	if err != nil {
		return nil, err
	}
	return finalityanchorexactledgerv2.NewEngineV2(store)
}

func authenticatedCall() (finalityanchorexactledgerv2.AuthenticatedCallV2, error) {
	return finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: principalID},
	)
}

func blockingFactory(
	chain finalityv5fixture.ExactResultAnchorChain,
	fixture mutationFixture,
	calls *atomic.Int64,
	entered chan<- struct{},
	release <-chan struct{},
) finalityanchorexactledgerv2.ResultFactoryV2 {
	return func(
		ctx context.Context,
		_ finalityanchorexactledgerv2.StateV2,
		requestRaw []byte,
		signing finalityanchorexactledgerv2.SigningContextV2,
	) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		if calls.Add(1) != 1 {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("concurrent loser invoked Factory")
		}
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return finalityanchorexactledgerv2.ResultMaterialV2{}, ctx.Err()
		}
		return materialForFixture(chain, fixture, requestRaw, signing)
	}
}

func countingFactory(
	chain finalityv5fixture.ExactResultAnchorChain,
	fixture mutationFixture,
	calls *atomic.Int64,
) finalityanchorexactledgerv2.ResultFactoryV2 {
	return func(
		_ context.Context,
		_ finalityanchorexactledgerv2.StateV2,
		requestRaw []byte,
		signing finalityanchorexactledgerv2.SigningContextV2,
	) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		calls.Add(1)
		return materialForFixture(chain, fixture, requestRaw, signing)
	}
}

func materialForFixture(
	chain finalityv5fixture.ExactResultAnchorChain,
	fixture mutationFixture,
	requestRaw []byte,
	signing finalityanchorexactledgerv2.SigningContextV2,
) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
	if !bytes.Equal(requestRaw, fixture.requestRaw) {
		return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("Factory request snapshot drifted")
	}
	startedAt, err := signing.StartedAtV2()
	if err != nil {
		return finalityanchorexactledgerv2.ResultMaterialV2{}, err
	}
	receipt := fixture.receiptTemplate
	receipt.CompletedAt = startedAt.UTC().Truncate(time.Microsecond).Format(timeFormat)
	receiptRaw, err := chain.SignExactResultReceipt(receipt)
	if err != nil {
		return finalityanchorexactledgerv2.ResultMaterialV2{}, err
	}
	return finalityanchorexactledgerv2.NewResultMaterialV2(
		finalityanchorexactledgerv2.ResultMaterialFieldsV2{
			CanonicalRequestRaw: fixture.requestRaw, CanonicalResponseRaw: fixture.responseRaw,
			SignedReceiptRaw: receiptRaw, ArtifactRaw: fixture.artifactRaw,
			BeforeCheckpointRaw: fixture.checkpointRaw, BeforePrepareRaw: fixture.beforePrepare,
		},
	)
}

func rekeyMutation(base mutationFixture, requestID string, idempotencyKey string) (mutationFixture, error) {
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(base.requestRaw)
	if err != nil {
		return mutationFixture{}, err
	}
	request.RequestID = requestID
	request.IdempotencyKey = idempotencyKey
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(request)
	if err != nil {
		return mutationFixture{}, err
	}
	requestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		return mutationFixture{}, err
	}
	response, err := finalityanchorexactresultv2.ParseCanonicalResponseV2(base.responseRaw)
	if err != nil {
		return mutationFixture{}, err
	}
	response.RequestID = requestID
	response.IdempotencyKey = idempotencyKey
	response.MutationRequestSHA256 = requestSHA
	responseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(response)
	if err != nil {
		return mutationFixture{}, err
	}
	receipt := base.receiptTemplate
	receipt.RequestID = requestID
	receipt.IdempotencyKey = idempotencyKey
	receipt.MutationRequestSHA256 = requestSHA
	return mutationFixture{
		requestRaw: requestRaw, responseRaw: responseRaw,
		artifactRaw: append([]byte(nil), base.artifactRaw...), checkpointRaw: append([]byte(nil), base.checkpointRaw...),
		beforePrepare: append([]byte(nil), base.beforePrepare...), receiptTemplate: receipt,
	}, nil
}

func requestKey(fixture mutationFixture) string {
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(fixture.requestRaw)
	if err != nil {
		return ""
	}
	return request.IdempotencyKey
}

func outcomeRecordRaw(outcome finalityanchorexactledgerv2.ResolveOutcomeV2) ([]byte, error) {
	record, err := outcome.RecordV2()
	if err != nil {
		return nil, err
	}
	return record.CanonicalCopyV2()
}

func waitForDatabaseLock(
	ctx context.Context,
	admin *pgxpool.Pool,
	applicationName string,
	expectedWaitEvent string,
) error {
	waitContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waitType string
		var waitEvent string
		err := admin.QueryRow(waitContext, `
select coalesce(wait_event_type, ''), coalesce(wait_event, '')
from pg_catalog.pg_stat_activity
where datname=current_database() and application_name=$1 and state='active'
order by pid desc limit 1`, applicationName).Scan(&waitType, &waitEvent)
		if err == nil && waitType == "Lock" && (expectedWaitEvent == "" || waitEvent == expectedWaitEvent) {
			return nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		select {
		case <-ticker.C:
		case <-waitContext.Done():
			return waitContext.Err()
		}
	}
}

func assertArtifactCounts(
	ctx context.Context,
	admin *pgxpool.Pool,
	keys []string,
	expectedSlots int64,
	expectedTransitions int64,
	expectedResultStates int64,
	expectedAllStates int64,
) error {
	var slots int64
	var transitions int64
	var resultStates int64
	var allStates int64
	err := admin.QueryRow(ctx, `
select
  (select count(*) from `+candidateSchema+`.ledger_slots where principal_id=$1 and idempotency_key::text=any($2::text[])),
  (select count(*) from `+candidateSchema+`.transition_log where principal_id=$1 and idempotency_key::text=any($2::text[])),
  (select count(*) from `+candidateSchema+`.state_versions where result_principal_id=$1 and result_idempotency_key::text=any($2::text[])),
  (select count(*) from `+candidateSchema+`.state_versions where state_namespace=$3)`,
		principalID, keys, stateNamespace,
	).Scan(&slots, &transitions, &resultStates, &allStates)
	if err != nil {
		return err
	}
	if slots != expectedSlots || transitions != expectedTransitions ||
		resultStates != expectedResultStates || allStates != expectedAllStates {
		return fmt.Errorf("artifact counts slots=%d transitions=%d result_states=%d all_states=%d; want %d/%d/%d/%d",
			slots, transitions, resultStates, allStates,
			expectedSlots, expectedTransitions, expectedResultStates, expectedAllStates)
	}
	return nil
}

type publicationCaptureStore struct {
	delegate finalityanchorexactledgerv2.TransactionalStoreV2
	value    *publication
}

func (s *publicationCaptureStore) WithLinearizableKeyTransaction(
	ctx context.Context,
	key finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	return s.delegate.WithLinearizableKeyTransaction(ctx, key, func(tx finalityanchorexactledgerv2.TransactionV2) error {
		return fn(&publicationCaptureTransaction{TransactionV2: tx, owner: s})
	})
}

type publicationCaptureTransaction struct {
	finalityanchorexactledgerv2.TransactionV2
	owner *publicationCaptureStore
}

func (t *publicationCaptureTransaction) Publish(
	_ context.Context,
	before finalityanchorexactledgerv2.StateV2,
	after finalityanchorexactledgerv2.StateV2,
	record finalityanchorexactledgerv2.RecordV2,
	transition finalityanchorexactledgerv2.TransitionV2,
) error {
	value, err := publicationFromValues(before, after, record, transition)
	if err != nil {
		return err
	}
	t.owner.value = &value
	return errInjectedCallback
}

func publicationFromValues(
	before finalityanchorexactledgerv2.StateV2,
	after finalityanchorexactledgerv2.StateV2,
	record finalityanchorexactledgerv2.RecordV2,
	transition finalityanchorexactledgerv2.TransitionV2,
) (publication, error) {
	beforeFields, err := before.FieldsV2()
	if err != nil {
		return publication{}, err
	}
	afterFields, err := after.FieldsV2()
	if err != nil {
		return publication{}, err
	}
	beforeRaw, err := before.CanonicalCopyV2()
	if err != nil {
		return publication{}, err
	}
	afterRaw, err := after.CanonicalCopyV2()
	if err != nil {
		return publication{}, err
	}
	beforeSHA, err := before.SHA256V2()
	if err != nil {
		return publication{}, err
	}
	afterSHA, err := after.SHA256V2()
	if err != nil {
		return publication{}, err
	}
	recordRaw, err := record.CanonicalCopyV2()
	if err != nil {
		return publication{}, err
	}
	recordSHA, err := record.SHA256V2()
	if err != nil {
		return publication{}, err
	}
	operation, err := record.OperationV2()
	if err != nil {
		return publication{}, err
	}
	requestSHA, err := record.RequestSHA256V2()
	if err != nil {
		return publication{}, err
	}
	transitionRaw, err := transition.CanonicalCopyV2()
	if err != nil {
		return publication{}, err
	}
	transitionSHA, err := transition.SHA256V2()
	if err != nil {
		return publication{}, err
	}
	return publication{
		operation: operation, requestSHA: requestSHA,
		beforeSequence: int64(beforeFields.Sequence), beforeSHA: beforeSHA, beforeRaw: beforeRaw,
		afterSequence: int64(afterFields.Sequence), afterSHA: afterSHA, afterRaw: afterRaw,
		recordSHA: recordSHA, recordRaw: recordRaw,
		transitionSHA: transitionSHA, transitionRaw: transitionRaw,
	}, nil
}

func withCallbackTransaction(
	ctx context.Context,
	pool *pgxpool.Pool,
	fn func(pgx.Tx) error,
) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return err
	}
	callbackErr := fn(tx)
	if callbackErr != nil {
		rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if rollbackErr := tx.Rollback(rollbackContext); rollbackErr != nil {
			return fmt.Errorf("callback=%v; rollback=%w", callbackErr, rollbackErr)
		}
		return callbackErr
	}
	return tx.Commit(ctx)
}

func beginDirectMutation(ctx context.Context, tx pgx.Tx, fixture mutationFixture, expectedStateRaw []byte) error {
	if err := beginAndLoadPolicy(ctx, tx, requestKey(fixture)); err != nil {
		return err
	}
	var kind string
	var raw []byte
	if err := tx.QueryRow(ctx,
		"select slot_kind, canonical_raw from "+candidateSchema+".lookup_slot_v2($1,$2,$3)",
		principalID, requestKey(fixture), string(finalityanchorexactledgerpgv2.ModeMutatorV2),
	).Scan(&kind, &raw); err != nil {
		return err
	}
	if kind != string(finalityanchorexactledgerv2.SlotMissingV2) || len(raw) != 0 {
		return errors.New("callback rollback fixture key was not missing")
	}
	if err := tx.QueryRow(ctx,
		"select state_raw from "+candidateSchema+".load_state_for_update_v2($1,$2,$3)",
		principalID, string(finalityanchorexactledgerpgv2.ModeMutatorV2), stateNamespace,
	).Scan(&raw); err != nil {
		return err
	}
	if !bytes.Equal(raw, expectedStateRaw) {
		return errors.New("callback rollback before-state bytes drifted")
	}
	var reserved bool
	if err := tx.QueryRow(ctx,
		"select "+candidateSchema+".reserve_missing_key_v2($1,$2)", principalID, requestKey(fixture),
	).Scan(&reserved); err != nil {
		return err
	}
	if !reserved {
		return errors.New("callback rollback key reservation failed")
	}
	return nil
}

func beginAndLoadPolicy(ctx context.Context, tx pgx.Tx, key string) error {
	var barrier bool
	if err := tx.QueryRow(ctx,
		"select "+candidateSchema+".begin_key_v2($1,$2,$3)",
		principalID, key, string(finalityanchorexactledgerpgv2.ModeMutatorV2),
	).Scan(&barrier); err != nil {
		return err
	}
	if !barrier {
		return errors.New("key barrier returned false")
	}
	var loadedPrincipal string
	var namespace string
	var principalBinding string
	var authorizationGeneration int64
	var minimumTrustSequence int64
	var minimumStateSequence int64
	var trustRaw []byte
	var trustPin string
	if err := tx.QueryRow(ctx,
		"select principal_id,state_namespace,principal_binding_sha256,authorization_generation,"+
			"minimum_anchor_trust_sequence,minimum_state_sequence,trust_raw,trust_pin from "+
			candidateSchema+".load_policy_for_share_v2($1,$2)",
		principalID, string(finalityanchorexactledgerpgv2.ModeMutatorV2),
	).Scan(
		&loadedPrincipal, &namespace, &principalBinding, &authorizationGeneration,
		&minimumTrustSequence, &minimumStateSequence, &trustRaw, &trustPin,
	); err != nil {
		return err
	}
	if loadedPrincipal != principalID || namespace != stateNamespace || len(trustRaw) == 0 || trustPin == "" ||
		authorizationGeneration <= 0 || minimumTrustSequence <= 0 || minimumStateSequence <= 0 || principalBinding == "" {
		return errors.New("protected policy scan returned invalid values")
	}
	return nil
}

func directProtectedNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var observed time.Time
	err := tx.QueryRow(ctx,
		"select "+candidateSchema+".protected_now_v2($1,$2)",
		principalID, string(finalityanchorexactledgerpgv2.ModeMutatorV2),
	).Scan(&observed)
	return observed.UTC().Truncate(time.Microsecond), err
}
