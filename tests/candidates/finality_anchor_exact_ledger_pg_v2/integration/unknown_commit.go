package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const unknownCommitCase = "unknown-commit"

type commitObservationStore struct {
	delegate             finalityanchorexactledgerv2.TransactionalStoreV2
	transactionCalls     int
	publishCalls         int
	lastTransactionError error
	recordRaw            []byte
	transitionRaw        []byte
	afterStateRaw        []byte
}

func (s *commitObservationStore) WithLinearizableKeyTransaction(
	ctx context.Context,
	key finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	s.transactionCalls++
	err := s.delegate.WithLinearizableKeyTransaction(ctx, key, func(tx finalityanchorexactledgerv2.TransactionV2) error {
		return fn(&commitObservationTransaction{TransactionV2: tx, owner: s})
	})
	s.lastTransactionError = err
	return err
}

type commitObservationTransaction struct {
	finalityanchorexactledgerv2.TransactionV2
	owner *commitObservationStore
}

func (tx *commitObservationTransaction) Publish(
	ctx context.Context,
	before finalityanchorexactledgerv2.StateV2,
	after finalityanchorexactledgerv2.StateV2,
	record finalityanchorexactledgerv2.RecordV2,
	transition finalityanchorexactledgerv2.TransitionV2,
) error {
	tx.owner.publishCalls++
	recordRaw, err := record.CanonicalCopyV2()
	if err != nil {
		return err
	}
	transitionRaw, err := transition.CanonicalCopyV2()
	if err != nil {
		return err
	}
	afterStateRaw, err := after.CanonicalCopyV2()
	if err != nil {
		return err
	}
	if err := tx.TransactionV2.Publish(ctx, before, after, record, transition); err != nil {
		return err
	}
	tx.owner.recordRaw = append([]byte(nil), recordRaw...)
	tx.owner.transitionRaw = append([]byte(nil), transitionRaw...)
	tx.owner.afterStateRaw = append([]byte(nil), afterStateRaw...)
	return nil
}

func runUnknownCommit() error {
	adminDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_ADMIN_DSN")
	mutatorDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_MUTATOR_DSN")
	resolverDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_RESOLVER_DSN")
	proxyHost := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_HOST")
	if adminDSN == "" || mutatorDSN == "" || resolverDSN == "" || proxyHost == "" {
		return errors.New("unknown-commit candidate DSNs and proxy host are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	now := time.Now().UTC().Truncate(time.Microsecond)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 18, 17)
	if err != nil {
		return fmt.Errorf("build unknown-commit anchor chain: %w", err)
	}
	principalBinding := digest([]byte("opaque-pg-store-unknown-commit-principal-binding"))
	pendingState := digest([]byte("canonical-pg-store-unknown-commit-pending-state"))
	prepare, _, err := buildMutations(chain, principalBinding, pendingState)
	if err != nil {
		return err
	}
	genesis, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: stateNamespace, Sequence: 1,
		CurrentCheckpointSHA256: digest(chain.CurrentCheckpointRaw),
		PendingPrepareSHA256:    zeroDigest, PendingStateSHA256: zeroDigest,
	})
	if err != nil {
		return fmt.Errorf("construct unknown-commit genesis state: %w", err)
	}
	genesisRaw, err := genesis.CanonicalCopyV2()
	if err != nil {
		return fmt.Errorf("serialize unknown-commit genesis state: %w", err)
	}
	genesisSHA, err := genesis.SHA256V2()
	if err != nil {
		return fmt.Errorf("digest unknown-commit genesis state: %w", err)
	}

	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("open unknown-commit admin pool: %w", err)
	}
	defer admin.Close()
	if err = resetSeed(ctx, admin, chain, principalBinding, genesisRaw, genesisSHA); err != nil {
		return err
	}

	mutatorConfig, err := pgxpool.ParseConfig(mutatorDSN)
	if err != nil {
		return fmt.Errorf("parse proxied mutator DSN: %w", err)
	}
	if mutatorConfig.ConnConfig.Host != proxyHost {
		return fmt.Errorf("mutator DSN bypasses required proxy: got host %q want %q", mutatorConfig.ConnConfig.Host, proxyHost)
	}
	mutatorConfig.MaxConns = 1
	mutatorConfig.MinConns = 0
	mutatorPool, err := pgxpool.NewWithConfig(ctx, mutatorConfig)
	if err != nil {
		return fmt.Errorf("open proxied mutator pool: %w", err)
	}
	defer mutatorPool.Close()
	if err = mutatorPool.Ping(ctx); err != nil {
		return fmt.Errorf("ping proxied mutator pool: %w", err)
	}
	pgStore, err := finalityanchorexactledgerpgv2.New(mutatorPool, finalityanchorexactledgerpgv2.ConfigV2{
		PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeMutatorV2,
	})
	if err != nil {
		return fmt.Errorf("construct proxied mutator Store: %w", err)
	}
	observedStore := &commitObservationStore{delegate: pgStore}
	mutatorEngine, err := finalityanchorexactledgerv2.NewEngineV2(observedStore)
	if err != nil {
		return fmt.Errorf("construct proxied mutator Engine: %w", err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: principalID},
	)
	if err != nil {
		return err
	}

	factoryCalls := 0
	unknown, err := mutatorEngine.Execute(ctx, call, prepare.requestRaw, func(
		_ context.Context,
		_ finalityanchorexactledgerv2.StateV2,
		requestRaw []byte,
		signing finalityanchorexactledgerv2.SigningContextV2,
	) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		factoryCalls++
		if !bytes.Equal(requestRaw, prepare.requestRaw) {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("unknown-commit factory request drifted")
		}
		startedAt, signingErr := signing.StartedAtV2()
		if signingErr != nil {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, signingErr
		}
		receipt := prepare.receiptTemplate
		receipt.CompletedAt = startedAt.UTC().Truncate(time.Microsecond).Format(timeFormat)
		receiptRaw, signingErr := chain.SignExactResultReceipt(receipt)
		if signingErr != nil {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, signingErr
		}
		return finalityanchorexactledgerv2.NewResultMaterialV2(
			finalityanchorexactledgerv2.ResultMaterialFieldsV2{
				CanonicalRequestRaw: prepare.requestRaw, CanonicalResponseRaw: prepare.responseRaw,
				SignedReceiptRaw: receiptRaw, ArtifactRaw: prepare.artifactRaw,
				BeforeCheckpointRaw: prepare.checkpointRaw, BeforePrepareRaw: prepare.beforePrepare,
			},
		)
	})
	if err != nil {
		return fmt.Errorf("unknown-commit Execute returned error: %w", err)
	}
	if unknown.KindV2() != finalityanchorexactledgerv2.OutcomeUnavailableV2 {
		return fmt.Errorf("lost COMMIT acknowledgement must be unavailable, got %s", unknown.KindV2())
	}
	if !errors.Is(observedStore.lastTransactionError, finalityanchorexactledgerv2.ErrCommitUnknown) {
		return fmt.Errorf("Store did not classify lost COMMIT acknowledgement as unknown: %v", observedStore.lastTransactionError)
	}
	if factoryCalls != 1 || observedStore.transactionCalls != 1 || observedStore.publishCalls != 1 ||
		len(observedStore.recordRaw) == 0 || len(observedStore.transitionRaw) == 0 || len(observedStore.afterStateRaw) == 0 {
		return fmt.Errorf(
			"unknown-commit execution count mismatch: factory=%d transaction=%d publish=%d record=%d transition=%d state=%d",
			factoryCalls, observedStore.transactionCalls, observedStore.publishCalls,
			len(observedStore.recordRaw), len(observedStore.transitionRaw), len(observedStore.afterStateRaw),
		)
	}

	// Resolve uses a newly constructed resolver pool connected directly to
	// PostgreSQL. Execute is deliberately never called again after ambiguity.
	resolverConfig, err := pgxpool.ParseConfig(resolverDSN)
	if err != nil {
		return fmt.Errorf("parse direct resolver DSN: %w", err)
	}
	if resolverConfig.ConnConfig.Host == proxyHost {
		return errors.New("fresh resolver must bypass the acknowledgement-suppression proxy")
	}
	resolverConfig.MaxConns = 1
	resolverConfig.MinConns = 0
	resolverPool, err := pgxpool.NewWithConfig(ctx, resolverConfig)
	if err != nil {
		return fmt.Errorf("open fresh direct resolver pool: %w", err)
	}
	defer resolverPool.Close()
	if err = resolverPool.Ping(ctx); err != nil {
		return fmt.Errorf("ping fresh direct resolver pool: %w", err)
	}
	resolverStore, err := finalityanchorexactledgerpgv2.New(resolverPool, finalityanchorexactledgerpgv2.ConfigV2{
		PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeResolverV2,
	})
	if err != nil {
		return fmt.Errorf("construct fresh resolver Store: %w", err)
	}
	resolverEngine, err := finalityanchorexactledgerv2.NewEngineV2(resolverStore)
	if err != nil {
		return fmt.Errorf("construct fresh resolver Engine: %w", err)
	}
	queryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(prepare.requestRaw)
	if err != nil {
		return err
	}
	resolved, err := resolverEngine.Resolve(ctx, call, queryRaw)
	if err != nil {
		return fmt.Errorf("fresh exact Resolve after lost COMMIT acknowledgement: %w", err)
	}
	if resolved.KindV2() != finalityanchorexactledgerv2.OutcomeReplayV2 {
		return fmt.Errorf("fresh Resolve outcome mismatch: %s", resolved.KindV2())
	}
	resolvedRecord, err := resolved.RecordV2()
	if err != nil {
		return err
	}
	resolvedRaw, err := resolvedRecord.CanonicalCopyV2()
	if err != nil {
		return err
	}
	if !bytes.Equal(resolvedRaw, observedStore.recordRaw) {
		return errors.New("fresh Resolve did not return the exact pre-COMMIT Record bytes")
	}

	var slotCount int64
	var transitionCount int64
	var stateAdvanceCount int64
	var storedRecordRaw []byte
	var storedTransitionRaw []byte
	var storedStateRaw []byte
	err = admin.QueryRow(ctx, `
select
  (select count(*) from w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
    where principal_id=$1 and idempotency_key=$2),
  (select count(*) from w2cpay_finality_anchor_exact_ledger_pg_v2.transition_log
    where principal_id=$1 and idempotency_key=$2),
  (select count(*) from w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions
    where result_principal_id=$1 and result_idempotency_key=$2),
  (select canonical_raw from w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
    where principal_id=$1 and idempotency_key=$2),
  (select transition_raw from w2cpay_finality_anchor_exact_ledger_pg_v2.transition_log
    where principal_id=$1 and idempotency_key=$2),
  (select state_raw from w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions
    where result_principal_id=$1 and result_idempotency_key=$2)
`, principalID, "idem.pg.prepare").Scan(
		&slotCount, &transitionCount, &stateAdvanceCount,
		&storedRecordRaw, &storedTransitionRaw, &storedStateRaw,
	)
	if err != nil {
		return fmt.Errorf("audit unknown-commit durable rows: %w", err)
	}
	if slotCount != 1 || transitionCount != 1 || stateAdvanceCount != 1 {
		return fmt.Errorf(
			"unknown-commit durable cardinality mismatch: slots=%d transitions=%d state_advances=%d",
			slotCount, transitionCount, stateAdvanceCount,
		)
	}
	if !bytes.Equal(storedRecordRaw, observedStore.recordRaw) ||
		!bytes.Equal(storedTransitionRaw, observedStore.transitionRaw) ||
		!bytes.Equal(storedStateRaw, observedStore.afterStateRaw) {
		return errors.New("unknown-commit durable Record, transition, or state bytes drifted")
	}
	if factoryCalls != 1 || observedStore.publishCalls != 1 {
		return errors.New("Resolve caused a blind Execute replay or a second signing/publish operation")
	}
	fmt.Println("FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_EXACTLY_ONCE_OK|1")
	return nil
}

var _ finalityanchorexactledgerv2.TransactionalStoreV2 = (*commitObservationStore)(nil)
var _ finalityanchorexactledgerv2.TransactionV2 = (*commitObservationTransaction)(nil)
