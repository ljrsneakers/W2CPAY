// Command integration proves the isolated pgx Store can carry authentic
// Prepare and Finalize exact-result bytes through PostgreSQL and exact Resolve.
// It is a disposable candidate test, not a Witness server.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const (
	principalID    = "principal.candidate"
	stateNamespace = "floor.integration"
	transition     = "commit-bundle"
	timeFormat     = "2006-01-02T15:04:05.000000Z"
)

var zeroDigest = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))

type mutationFixture struct {
	requestRaw      []byte
	responseRaw     []byte
	artifactRaw     []byte
	checkpointRaw   []byte
	beforePrepare   []byte
	receiptTemplate finalityanchorsignedresultv2.SignedResultReceiptV2
}

func main() {
	if err := run(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "exact-ledger pg V2 integration failed: %v\n", err)
		os.Exit(1)
	}
	if os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_CASE") == unknownCommitCase {
		fmt.Println("FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_RESOLVE_OK|1")
		return
	}
	fmt.Println("FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_GO_SQL_RESOLVE_OK|1")
}

func run() error {
	caseName := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_CASE")
	if caseName == unknownCommitCase {
		return runUnknownCommit()
	}
	if caseName == fencedV3Case {
		return runFencedV3()
	}
	if caseName != "" {
		return fmt.Errorf("unsupported exact-ledger pg V2 integration case %q", caseName)
	}
	adminDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_ADMIN_DSN")
	mutatorDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_MUTATOR_DSN")
	resolverDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_RESOLVER_DSN")
	if adminDSN == "" || mutatorDSN == "" || resolverDSN == "" {
		return errors.New("candidate DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	now := time.Now().UTC().Truncate(time.Microsecond)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		return fmt.Errorf("build authentic anchor chain: %w", err)
	}
	principalBinding := digest([]byte("opaque-pg-store-principal-binding"))
	pendingState := digest([]byte("canonical-pg-store-pending-state"))
	prepare, finalize, err := buildMutations(chain, principalBinding, pendingState)
	if err != nil {
		return err
	}
	genesis, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: stateNamespace, Sequence: 1,
		CurrentCheckpointSHA256: digest(chain.CurrentCheckpointRaw),
		PendingPrepareSHA256:    zeroDigest, PendingStateSHA256: zeroDigest,
	})
	if err != nil {
		return fmt.Errorf("construct genesis state: %w", err)
	}
	genesisRaw, err := genesis.CanonicalCopyV2()
	if err != nil {
		return fmt.Errorf("serialize genesis state: %w", err)
	}
	genesisSHA, err := genesis.SHA256V2()
	if err != nil {
		return fmt.Errorf("digest genesis state: %w", err)
	}
	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("open admin pool: %w", err)
	}
	defer admin.Close()
	if err = exerciseTransactionalEvidence(
		ctx, admin, adminDSN, mutatorDSN, resolverDSN,
		chain, principalBinding, pendingState, genesisRaw, genesisSHA,
	); err != nil {
		return fmt.Errorf("transactional PostgreSQL evidence: %w", err)
	}
	if err = resetSeed(ctx, admin, chain, principalBinding, genesisRaw, genesisSHA); err != nil {
		return err
	}

	mutatorPool, err := pgxpool.New(ctx, mutatorDSN)
	if err != nil {
		return fmt.Errorf("open mutator pool: %w", err)
	}
	defer mutatorPool.Close()
	resolverPool, err := pgxpool.New(ctx, resolverDSN)
	if err != nil {
		return fmt.Errorf("open resolver pool: %w", err)
	}
	defer resolverPool.Close()
	if err = mutatorPool.Ping(ctx); err != nil {
		return fmt.Errorf("ping mutator pool: %w", err)
	}
	if err = resolverPool.Ping(ctx); err != nil {
		return fmt.Errorf("ping resolver pool: %w", err)
	}
	mutatorStore, err := finalityanchorexactledgerpgv2.New(mutatorPool, finalityanchorexactledgerpgv2.ConfigV2{
		PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeMutatorV2,
	})
	if err != nil {
		return fmt.Errorf("construct mutator Store: %w", err)
	}
	resolverStore, err := finalityanchorexactledgerpgv2.New(resolverPool, finalityanchorexactledgerpgv2.ConfigV2{
		PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeResolverV2,
	})
	if err != nil {
		return fmt.Errorf("construct resolver Store: %w", err)
	}
	mutatorEngine, err := finalityanchorexactledgerv2.NewEngineV2(mutatorStore)
	if err != nil {
		return fmt.Errorf("construct mutator Engine: %w", err)
	}
	resolverEngine, err := finalityanchorexactledgerv2.NewEngineV2(resolverStore)
	if err != nil {
		return fmt.Errorf("construct resolver Engine: %w", err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: principalID},
	)
	if err != nil {
		return err
	}

	if err = exerciseMutation(ctx, mutatorEngine, resolverEngine, call, chain, prepare); err != nil {
		return fmt.Errorf("Prepare path: %w", err)
	}
	if err = exerciseMutation(ctx, mutatorEngine, resolverEngine, call, chain, finalize); err != nil {
		return fmt.Errorf("Finalize path: %w", err)
	}
	prepareQuery, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(prepare.requestRaw)
	if err != nil {
		return err
	}
	ancestorReplay, err := resolverEngine.Resolve(ctx, call, prepareQuery)
	if err != nil {
		return fmt.Errorf("post-Finalize Prepare ancestry replay: %w", err)
	}
	if ancestorReplay.KindV2() != finalityanchorexactledgerv2.OutcomeReplayV2 {
		return fmt.Errorf("post-Finalize Prepare ancestry replay mismatch: outcome=%s", ancestorReplay.KindV2())
	}
	return nil
}

func exerciseMutation(
	ctx context.Context,
	mutator *finalityanchorexactledgerv2.EngineV2,
	resolver *finalityanchorexactledgerv2.EngineV2,
	call finalityanchorexactledgerv2.AuthenticatedCallV2,
	chain finalityv5fixture.ExactResultAnchorChain,
	fixture mutationFixture,
) error {
	factoryCalls := 0
	factory := func(
		_ context.Context,
		_ finalityanchorexactledgerv2.StateV2,
		requestRaw []byte,
		signing finalityanchorexactledgerv2.SigningContextV2,
	) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		factoryCalls++
		if !bytes.Equal(requestRaw, fixture.requestRaw) {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("factory request snapshot drifted")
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
	applied, err := mutator.Execute(ctx, call, fixture.requestRaw, factory)
	if err != nil {
		return fmt.Errorf("apply mutation: %w", err)
	}
	if applied.KindV2() != finalityanchorexactledgerv2.OutcomeAppliedV2 || factoryCalls != 1 {
		return fmt.Errorf("apply mismatch: outcome=%s calls=%d", applied.KindV2(), factoryCalls)
	}
	appliedRecord, err := applied.RecordV2()
	if err != nil {
		return err
	}
	appliedRaw, err := appliedRecord.CanonicalCopyV2()
	if err != nil {
		return err
	}
	replay, err := mutator.Execute(ctx, call, fixture.requestRaw, func(
		context.Context, finalityanchorexactledgerv2.StateV2, []byte, finalityanchorexactledgerv2.SigningContextV2,
	) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		factoryCalls++
		return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("replay invoked factory")
	})
	if err != nil {
		return fmt.Errorf("mutation replay: %w", err)
	}
	if replay.KindV2() != finalityanchorexactledgerv2.OutcomeReplayV2 || factoryCalls != 1 {
		return fmt.Errorf("mutation replay mismatch: outcome=%s calls=%d", replay.KindV2(), factoryCalls)
	}
	queryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.requestRaw)
	if err != nil {
		return err
	}
	resolved, err := resolver.Resolve(ctx, call, queryRaw)
	if err != nil {
		return fmt.Errorf("exact Resolve: %w", err)
	}
	if resolved.KindV2() != finalityanchorexactledgerv2.OutcomeReplayV2 {
		return fmt.Errorf("Resolve mismatch: outcome=%s", resolved.KindV2())
	}
	resolvedRecord, err := resolved.RecordV2()
	if err != nil {
		return err
	}
	resolvedRaw, err := resolvedRecord.CanonicalCopyV2()
	if err != nil {
		return err
	}
	if !bytes.Equal(appliedRaw, resolvedRaw) {
		return errors.New("Resolve did not return byte-identical Record")
	}
	return nil
}

func resetSeed(
	ctx context.Context,
	admin *pgxpool.Pool,
	chain finalityv5fixture.ExactResultAnchorChain,
	principalBinding string,
	genesisRaw []byte,
	genesisSHA string,
) error {
	tx, err := admin.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin protected seed: %w", err)
	}
	defer func() {
		rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(rollbackContext)
	}()
	statements := []struct {
		sql       string
		arguments []any
	}{
		{
			sql: `truncate table
  w2cpay_finality_anchor_exact_ledger_pg_v2.transition_log,
  w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions,
  w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots,
  w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies,
  w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations,
  w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces`,
		},
		{
			sql:       `insert into w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces(state_namespace) values ($1)`,
			arguments: []any{stateNamespace},
		},
		{
			sql: `insert into w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations(
  principal_id,state_namespace,principal_binding_sha256,authorization_generation,active
) values ($1,$2,$3,3,true)`,
			arguments: []any{principalID, stateNamespace, principalBinding},
		},
		{
			sql: `insert into w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies(
  principal_id,policy_generation,minimum_anchor_trust_sequence,minimum_state_sequence,trust_raw,trust_pin
) values ($1,2,$2,1,$3,$4)`,
			arguments: []any{principalID, int64(chain.Trust.Sequence), chain.TrustRaw, chain.TrustPin},
		},
		{
			sql: `insert into w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions(
  state_namespace,state_sequence,state_sha256,state_raw,
  previous_sequence,previous_state_sha256,result_principal_id,result_idempotency_key
) values ($1,1,$2,$3,null,null,null,null)`,
			arguments: []any{stateNamespace, genesisSHA, genesisRaw},
		},
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement.sql, statement.arguments...); err != nil {
			return fmt.Errorf("seed protected policy/state: %w", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit protected seed: %w", err)
	}
	return nil
}

func buildMutations(
	chain finalityv5fixture.ExactResultAnchorChain,
	principalBinding string,
	pendingState string,
) (mutationFixture, mutationFixture, error) {
	currentDigest := digest(chain.CurrentCheckpointRaw)
	prepareDigest := digest(chain.PrepareRaw)
	nextDigest := digest(chain.NextCheckpointRaw)
	prepareEvidenceRaw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: chain.Prepare.CurrentEpoch, CurrentFloorSHA256: chain.Prepare.CurrentFloorSHA256,
			NextEpoch: chain.Prepare.NextEpoch, NextFloorSHA256: chain.Prepare.NextFloorSHA256,
			HandoffReceiptSHA256: chain.Prepare.HandoffReceiptSHA256, PendingStateSHA256: pendingState,
			TransitionOperation: chain.Prepare.Operation,
		},
	)
	if err != nil {
		return mutationFixture{}, mutationFixture{}, err
	}
	prepareRequest := finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.pg.prepare",
		IdempotencyKey: "idem.pg.prepare", Operation: finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: stateNamespace, PrincipalBindingSHA256: principalBinding, ExpectedStateSequence: 1,
		ExpectedCheckpointSHA256: currentDigest, ExpectedPendingPrepareSHA256: zeroDigest,
		EvidenceSchema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256: digest(prepareEvidenceRaw), Evidence: prepareEvidenceRaw,
	}
	prepareRequestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(prepareRequest)
	if err != nil {
		return mutationFixture{}, mutationFixture{}, err
	}
	prepareRequestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(prepareRequestRaw)
	if err != nil {
		return mutationFixture{}, mutationFixture{}, err
	}
	prepareResponse := finalityanchorexactresultv2.ResponseV2{
		Schema: finalityanchorexactresultv2.ResponseSchemaV2, RequestID: prepareRequest.RequestID,
		IdempotencyKey: prepareRequest.IdempotencyKey, Operation: prepareRequest.Operation,
		MutationRequestSHA256: prepareRequestSHA, Status: finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		ArtifactBase64: base64.RawURLEncoding.EncodeToString(chain.PrepareRaw), WitnessStateSequence: 2,
		CurrentCheckpointSHA256: currentDigest, PendingPrepareSHA256: prepareDigest,
	}
	prepareResponseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(prepareResponse)
	if err != nil {
		return mutationFixture{}, mutationFixture{}, err
	}
	prepareReceipt := receiptBase(chain, principalBinding, prepareRequest, prepareRequestSHA, prepareResponse)
	prepareReceipt.BeforeStateSequence = 1
	prepareReceipt.AfterStateSequence = 2
	prepareReceipt.BeforeCurrentCheckpointSHA256 = currentDigest
	prepareReceipt.BeforePendingPrepareSHA256 = zeroDigest
	prepareReceipt.BeforePendingStateSHA256 = zeroDigest
	prepareReceipt.AfterCurrentCheckpointSHA256 = currentDigest
	prepareReceipt.AfterPendingPrepareSHA256 = prepareDigest
	prepareReceipt.AfterPendingStateSHA256 = pendingState
	prepareReceipt.AfterPendingTransitionOperation = transition

	finalizeEvidenceRaw, err := finalityanchorexactresultv2.CanonicalFinalizeEvidenceV2(
		finalityanchorexactresultv2.FinalizeEvidenceV2{
			Schema:                finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
			ExpectedPrepareSHA256: prepareDigest, PendingStateSHA256: pendingState,
			NextEpoch: chain.NextCheckpoint.Epoch, NextFloorSHA256: chain.NextCheckpoint.FloorSHA256,
		},
	)
	if err != nil {
		return mutationFixture{}, mutationFixture{}, err
	}
	finalizeRequest := finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.pg.finalize",
		IdempotencyKey: "idem.pg.finalize", Operation: finalityanchorexactresultv2.OperationFinalize,
		StateNamespace: stateNamespace, PrincipalBindingSHA256: principalBinding, ExpectedStateSequence: 2,
		ExpectedCheckpointSHA256: currentDigest, ExpectedPendingPrepareSHA256: prepareDigest,
		EvidenceSchema: finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
		EvidenceSHA256: digest(finalizeEvidenceRaw), Evidence: finalizeEvidenceRaw,
	}
	finalizeRequestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(finalizeRequest)
	if err != nil {
		return mutationFixture{}, mutationFixture{}, err
	}
	finalizeRequestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(finalizeRequestRaw)
	if err != nil {
		return mutationFixture{}, mutationFixture{}, err
	}
	finalizeResponse := finalityanchorexactresultv2.ResponseV2{
		Schema: finalityanchorexactresultv2.ResponseSchemaV2, RequestID: finalizeRequest.RequestID,
		IdempotencyKey: finalizeRequest.IdempotencyKey, Operation: finalizeRequest.Operation,
		MutationRequestSHA256: finalizeRequestSHA, Status: finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.CheckpointSchemaV1, ArtifactSHA256: nextDigest,
		ArtifactBase64: base64.RawURLEncoding.EncodeToString(chain.NextCheckpointRaw), WitnessStateSequence: 3,
		CurrentCheckpointSHA256: nextDigest, PendingPrepareSHA256: zeroDigest,
	}
	finalizeResponseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(finalizeResponse)
	if err != nil {
		return mutationFixture{}, mutationFixture{}, err
	}
	finalizeReceipt := receiptBase(chain, principalBinding, finalizeRequest, finalizeRequestSHA, finalizeResponse)
	finalizeReceipt.BeforeStateSequence = 2
	finalizeReceipt.AfterStateSequence = 3
	finalizeReceipt.BeforeCurrentCheckpointSHA256 = currentDigest
	finalizeReceipt.BeforePendingPrepareSHA256 = prepareDigest
	finalizeReceipt.BeforePendingStateSHA256 = pendingState
	finalizeReceipt.BeforePendingTransitionOperation = transition
	finalizeReceipt.AfterCurrentCheckpointSHA256 = nextDigest
	finalizeReceipt.AfterPendingPrepareSHA256 = zeroDigest
	finalizeReceipt.AfterPendingStateSHA256 = zeroDigest

	return mutationFixture{
			requestRaw: prepareRequestRaw, responseRaw: prepareResponseRaw, artifactRaw: chain.PrepareRaw,
			checkpointRaw: chain.CurrentCheckpointRaw, receiptTemplate: prepareReceipt,
		}, mutationFixture{
			requestRaw: finalizeRequestRaw, responseRaw: finalizeResponseRaw, artifactRaw: chain.NextCheckpointRaw,
			checkpointRaw: chain.CurrentCheckpointRaw, beforePrepare: chain.PrepareRaw, receiptTemplate: finalizeReceipt,
		}, nil
}

func receiptBase(
	chain finalityv5fixture.ExactResultAnchorChain,
	principalBinding string,
	request finalityanchorexactresultv2.RequestV2,
	requestSHA string,
	response finalityanchorexactresultv2.ResponseV2,
) finalityanchorsignedresultv2.SignedResultReceiptV2 {
	return finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              chain.Trust.WitnessSetID, AnchorTrustStoreSHA256: chain.TrustPin,
		AnchorTrustSequence: chain.Trust.Sequence, StateNamespace: stateNamespace,
		PrincipalBindingSHA256: principalBinding, AuthorizationGeneration: 3,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		MutationOperation: request.Operation, TransitionOperation: transition,
		MutationRequestSHA256: requestSHA, RequestEvidenceSchema: request.EvidenceSchema,
		RequestEvidenceSHA256: request.EvidenceSHA256, ArtifactType: response.ArtifactType,
		ArtifactSHA256: response.ArtifactSHA256,
	}
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
