package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const (
	integrationSchemaV2 = finalityanchorwitnessintentpgv2.CandidateSchemaV2
	zeroDigestV2        = "0000000000000000000000000000000000000000000000000000000000000000"
)

type environmentV2 struct {
	admin    *pgxpool.Pool
	creatorA *pgxpool.Pool
	creatorB *pgxpool.Pool
}

func openEnvironmentV2(t *testing.T) environmentV2 {
	t.Helper()
	adminDSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_ADMIN_DSN")
	creatorADSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_CREATOR_A_DSN")
	creatorBDSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_CREATOR_B_DSN")
	if adminDSN == "" || creatorADSN == "" || creatorBDSN == "" {
		t.Skip("real witness intent pg V2 DSNs are absent")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	open := func(dsn string) *pgxpool.Pool {
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		if err := pool.Ping(ctx); err != nil {
			pool.Close()
			t.Fatal(err)
		}
		return pool
	}
	environment := environmentV2{admin: open(adminDSN), creatorA: open(creatorADSN), creatorB: open(creatorBDSN)}
	t.Cleanup(func() {
		environment.creatorB.Close()
		environment.creatorA.Close()
		environment.admin.Close()
	})
	return environment
}

func resetCandidateV2(t *testing.T, environment environmentV2) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := environment.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err = tx.Exec(ctx, "set local session_replication_role=replica"); err == nil {
		_, err = tx.Exec(ctx,
			"truncate table "+integrationSchemaV2+".durable_intents, "+
				integrationSchemaV2+".effect_authorizations",
		)
	}
	if err == nil {
		_, err = tx.Exec(ctx, "update "+integrationSchemaV2+`.policy_roots as root set
state_namespace = case root.principal_id when 'principal.candidate' then 'namespace.candidate' else 'namespace.other' end,
principal_binding_sha256 = case root.principal_id when 'principal.candidate' then repeat('b',64) else repeat('c',64) end,
principal_authorization_generation = 5,
allowed_operation = 'prepare',
current_policy_revision = case root.principal_id when 'principal.candidate' then 19 else 23 end,
current_witness_policy_sha256 = repeat('9',64),
endpoint_manifest_sha256 = manifest.manifest_sha256,
active = true
from `+integrationSchemaV2+`.endpoint_manifests as manifest
where manifest.client_principal_id = root.principal_id`)
	}
	if err == nil {
		_, err = tx.Exec(ctx, "update "+integrationSchemaV2+`.runtime_bindings set
runtime_mode='CREATOR', active=true,
principal_id=case database_role
  when 'w2cpay_fa_witness_intent_pg_v2_creator_a' then 'principal.candidate'
  else 'principal.other' end`)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	var roots, revisionTotal, activeRoots int64
	if err := environment.admin.QueryRow(ctx, "select count(*),sum(current_policy_revision),count(*) filter(where active) from "+integrationSchemaV2+".policy_roots").Scan(
		&roots, &revisionTotal, &activeRoots,
	); err != nil {
		t.Fatal(err)
	}
	if roots != 2 || revisionTotal != 42 || activeRoots != 2 {
		t.Fatalf("policy reset drifted: roots=%d revisionTotal=%d active=%d", roots, revisionTotal, activeRoots)
	}
}

type specFixtureV2 struct {
	spec finalityanchorwitnessintentv2.IntentSpecV2
	view finalityanchorwitnessintentv2.IntentSpecViewV2
}

func newSpecFixtureV2(
	t *testing.T,
	principal string,
	intentID string,
	effectID string,
	idempotency string,
	requestID string,
) specFixtureV2 {
	t.Helper()
	namespace, binding := "namespace.candidate", repeatV2("b", 64)
	if principal == "principal.other" {
		namespace, binding = "namespace.other", repeatV2("c", 64)
	}
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: 9, CurrentFloorSHA256: digestV2("current-" + requestID),
			NextEpoch: 10, NextFloorSHA256: digestV2("next-" + requestID),
			HandoffReceiptSHA256: digestV2("handoff-" + requestID),
			PendingStateSHA256:   digestV2("pending-" + requestID),
			TransitionOperation:  "commit-bundle",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(
		finalityanchorexactresultv2.RequestV2{
			Schema:    finalityanchorexactresultv2.RequestSchemaV2,
			RequestID: requestID, IdempotencyKey: idempotency,
			Operation:      finalityanchorexactresultv2.OperationPrepare,
			StateNamespace: namespace, PrincipalBindingSHA256: binding,
			ExpectedStateSequence: 11, ExpectedCheckpointSHA256: digestV2("checkpoint-" + requestID),
			ExpectedPendingPrepareSHA256: zeroDigestV2,
			EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			EvidenceSHA256:               digestBytesV2(evidence), Evidence: evidence,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := finalityanchorwitnessintentv2.NewIntentSpecV2(
		finalityanchorwitnessintentv2.IntentSpecFieldsV2{
			IntentID: intentID, EffectID: effectID, PrincipalID: principal,
			CanonicalRequestRaw: requestRaw,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	view, err := spec.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	return specFixtureV2{spec: spec, view: view}
}

func provisionEffectV2(t *testing.T, environment environmentV2, fixture specFixtureV2) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := environment.admin.Exec(ctx,
		"insert into "+integrationSchemaV2+`.effect_authorizations(
effect_id, intent_id, principal_id, idempotency_key, state_namespace, operation,
mutation_request_sha256, canonical_request_raw, policy_revision, endpoint_manifest_sha256
 ,effect_payload_operation_id,effect_payload_target_aggregate_id,
 effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,
 effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256
)
select $1, $2, root.principal_id, $3, $4, $5, $6, $7,
root.current_policy_revision, root.endpoint_manifest_sha256,
'operation.fixture.effect-authority','journal.fixture.effect-authority',7,repeat('1',64),8,repeat('2',64)
from `+integrationSchemaV2+`.policy_roots as root where root.principal_id = $8`,
		fixture.view.EffectID, fixture.view.IntentID, fixture.view.IdempotencyKey,
		fixture.view.StateNamespace, fixture.view.Operation, fixture.view.MutationRequestSHA256,
		fixture.view.CanonicalRequestRaw, fixture.view.PrincipalID,
	)
	if err != nil {
		t.Fatal(err)
	}
}

func newStoreAndCreatorV2(
	t *testing.T,
	pool *pgxpool.Pool,
	principal string,
) (*finalityanchorwitnessintentpgv2.StoreV2, *finalityanchorwitnessintentv2.CreatorV2) {
	t.Helper()
	store, err := finalityanchorwitnessintentpgv2.New(pool, finalityanchorwitnessintentpgv2.ConfigV2{
		PrincipalID: principal, Mode: finalityanchorwitnessintentpgv2.ModeCreatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	creator, err := finalityanchorwitnessintentv2.NewCreatorV2(store)
	if err != nil {
		t.Fatal(err)
	}
	return store, creator
}

func requireStatusV2(
	t *testing.T,
	result finalityanchorwitnessintentv2.CreationResultV2,
	expected finalityanchorwitnessintentv2.CreationStatusV2,
) {
	t.Helper()
	status, err := result.StatusV2()
	if err != nil || status != expected {
		t.Fatalf("status=%q err=%v expected=%q", status, err, expected)
	}
}

func requireNoPermitV2(t *testing.T, result finalityanchorwitnessintentv2.CreationResultV2) {
	t.Helper()
	if _, err := result.DispatchPermitV2(); !errors.Is(err, finalityanchorwitnessintentv2.ErrPermitInvalidV2) {
		t.Fatalf("unexpected permit: %v", err)
	}
}

func digestV2(value string) string { return digestBytesV2([]byte(value)) }

func digestBytesV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func repeatV2(value string, count int) string {
	result := ""
	for index := 0; index < count; index++ {
		result += value
	}
	return result
}

type blockingStoreV2 struct {
	delegate *finalityanchorwitnessintentpgv2.StoreV2
	entered  chan struct{}
	release  <-chan struct{}
	rollback bool
}

func (store *blockingStoreV2) WithLinearizableIntentCreation(
	ctx context.Context,
	spec finalityanchorwitnessintentv2.IntentSpecV2,
	fn func(finalityanchorwitnessintentv2.TransactionV2) error,
) error {
	return store.delegate.WithLinearizableIntentCreation(ctx, spec, func(tx finalityanchorwitnessintentv2.TransactionV2) error {
		if err := fn(tx); err != nil {
			return err
		}
		close(store.entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-store.release:
		}
		if store.rollback {
			return errors.New("candidate forced callback rollback")
		}
		return nil
	})
}

func beginAdminTxV2(t *testing.T, environment environmentV2) pgx.Tx {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := environment.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}
