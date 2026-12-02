package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const exactPaidPostLockAuthorityRereadCandidateA25V1 = "A25_TEST_ONLY_SAME_TX_NO_RELOCK_AUTHORITY_ROOT_REREAD_V1"

const exactPaidBusinessRootBindingRereadQueryCandidateA25V1 = `SELECT
  database_role::text,
  business_root_id::text,
  runtime_mode,
  active
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings
WHERE database_role = session_user
ORDER BY database_role`

const exactPaidOwnerSourceRereadQueryCandidateA25V1 = `SELECT
  e.effect_id,
  e.intent_id,
  e.principal_id,
  e.state_namespace,
  e.operation,
  e.idempotency_key,
  e.mutation_request_sha256,
  e.canonical_request_raw,
  e.policy_revision,
  e.endpoint_manifest_sha256,
  e.effect_payload_operation_id,
  e.effect_payload_target_aggregate_id,
  e.effect_payload_expected_aggregate_version,
  e.effect_payload_expected_aggregate_state_sha256,
  e.effect_payload_next_aggregate_version,
  e.effect_payload_next_aggregate_state_sha256,
  e.active,
  d.intent_id,
  d.effect_id,
  d.principal_id,
  d.state_namespace,
  d.operation,
  d.idempotency_key,
  d.mutation_request_sha256,
  d.canonical_request_raw,
  d.endpoint_manifest_sha256,
  d.policy_revision,
  d.phase,
  d.canonical_intent_sha256,
  d.canonical_intent_raw,
  d.created_at
FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations AS e
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents AS d
  ON d.effect_id = e.effect_id AND d.intent_id = e.intent_id
WHERE e.effect_id = $1
ORDER BY e.effect_id`

const exactPaidCarrierRereadQueryCandidateA25V1 = `SELECT
  effect_id,
  intent_id,
  outbox_id,
  payload_raw,
  payload_sha256
FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
WHERE effect_id = $1
ORDER BY effect_id`

const exactPaidAdmissionFenceRereadQueryCandidateA25V1 = `SELECT
  j.intent_id,
  j.durable_intent_sha256,
  j.locked_intent_sha256,
  j.effect_id,
  j.principal_id,
  j.state_namespace,
  j.operation,
  j.idempotency_key,
  j.mutation_request_sha256,
  j.endpoint_policy_sha256,
  j.policy_revision,
  j.record_raw,
  j.record_sha256,
  j.verified_at,
  j.valid_through,
  j.admitted_at,
  j.outcome_sha256,
  t.effect_id,
  t.intent_id,
  t.record_sha256,
  t.outcome_sha256,
  s.intent_id,
  s.state_namespace,
  s.before_state_raw,
  s.before_state_sha256,
  s.after_state_raw,
  s.after_state_sha256,
  s.record_sha256,
  o.outbox_id,
  o.intent_id,
  o.effect_id,
  o.record_sha256,
  o.policy_revision,
  o.before_state_sha256,
  o.after_state_sha256,
  o.payload_raw,
  o.payload_sha256,
  f.armed_fence_sha256,
  f.armed_fence_raw,
  f.fence_spec_sha256,
  f.fence_spec_raw,
  f.phase,
  f.durable_intent_sha256,
  f.intent_id,
  f.effect_id,
  f.principal_id,
  f.witness_namespace,
  f.operation,
  f.idempotency_key,
  f.mutation_request_sha256,
  f.endpoint_manifest_sha256,
  f.policy_revision,
  f.current_witness_policy_sha256,
  f.principal_binding_sha256,
  f.server_ca_generation,
  f.server_ca_bundle_sha256,
  f.mapping_generation,
  f.client_certificate_spki_sha256,
  f.consumed_fence_raw,
  f.consumed_fence_sha256,
  f.consumed_record_sha256,
  f.stored_consumption_outcome_sha256,
  f.armed_at,
  f.consumed_at
FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals AS j
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones AS t
  ON t.effect_id = j.effect_id AND t.intent_id = j.intent_id
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations AS s
  ON s.intent_id = j.intent_id
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox AS o
  ON o.intent_id = j.intent_id AND o.effect_id = j.effect_id
JOIN w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences AS f
  ON f.intent_id = j.intent_id AND f.effect_id = j.effect_id
WHERE j.effect_id = $1 AND f.phase = 'CONSUMED'
ORDER BY j.effect_id`

type exactPaidPostLockAuthorityRereadCandidateA25ResultV1 struct {
	Binding     exactPaidBusinessRootBindingRawCandidateA22V1
	OwnerSource exactPaidOwnerSourceRawCandidateA2V1
	Carrier     exactPaidCarrierRawCandidateA2V1
	Admission   exactPaidAdmissionFenceRawCandidateA3V1
	Anchor      exactPaidSealedAuthorityAnchorV1
	Session     string
}

var errExactPaidPostLockAuthorityRereadCandidateA25V1 = errors.New("exact-paid A25 post-lock authority reread invariant")

func acquireExactPaidPostLockAuthorityRereadCandidateA25V1(
	ctx context.Context,
	transaction pgx.Tx,
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
) (exactPaidPostLockAuthorityRereadCandidateA25ResultV1, error) {
	lockedRoot, lockedEffect, handleErr := locked.Anchor.Handle.FieldsV2()
	lockedStored, storedErr := locked.Anchor.Stored.FieldsV2()
	lockedConsumed, consumedErr := locked.Anchor.Consumed.FieldsV2()
	if handleErr != nil || storedErr != nil || consumedErr != nil || lockedRoot == "" || lockedEffect == "" ||
		lockedStored.EffectID != lockedEffect || lockedConsumed.EffectID != lockedEffect ||
		lockedStored.IntentID == "" || lockedStored.IntentID != lockedConsumed.IntentID {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, errExactPaidPostLockAuthorityRereadCandidateA25V1
	}

	binding, err := scanExactPaidBusinessRootBindingRawCandidateA22V1(
		transaction.QueryRow(ctx, exactPaidBusinessRootBindingRereadQueryCandidateA25V1),
	)
	if err != nil {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, err
	}
	var session string
	if err = transaction.QueryRow(ctx, `SELECT session_user::text`).Scan(&session); err != nil || session != binding.DatabaseRole {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, errExactPaidPostLockAuthorityRereadCandidateA25V1
	}
	ownerSource, err := scanExactPaidOwnerSourceRawCandidateA2V1(
		transaction.QueryRow(ctx, exactPaidOwnerSourceRereadQueryCandidateA25V1, lockedEffect),
	)
	if err != nil {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, err
	}
	carrier, err := scanExactPaidCarrierRawCandidateA2V1(
		transaction.QueryRow(ctx, exactPaidCarrierRereadQueryCandidateA25V1, lockedEffect),
	)
	if err != nil {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, err
	}
	admission, err := scanExactPaidAdmissionFenceRawCandidateA3V1(
		transaction.QueryRow(ctx, exactPaidAdmissionFenceRereadQueryCandidateA25V1, lockedEffect),
	)
	if err != nil || exactPaidValidateA20AuthorityV1(ownerSource, carrier, admission) != nil {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, errExactPaidPostLockAuthorityRereadCandidateA25V1
	}
	seam, err := exactPaidReconstructStoredConsumedA21V1(admission)
	if err != nil {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, errExactPaidPostLockAuthorityRereadCandidateA25V1
	}
	handle, err := deriveExactPaidBusinessRootHandleCandidateA22V1(binding, lockedRoot, ownerSource.EffectID)
	if err != nil {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, errExactPaidPostLockAuthorityRereadCandidateA25V1
	}
	rereadRoot, rereadEffect, rereadHandleErr := handle.FieldsV2()
	rereadStored, rereadStoredErr := seam.Stored.FieldsV2()
	rereadConsumed, rereadConsumedErr := seam.Consumed.FieldsV2()
	envelope, envelopeErr := parseCanonicalExactPaidProtectedEffectEnvelopeV1(carrier.PayloadRaw)
	if rereadHandleErr != nil || rereadStoredErr != nil || rereadConsumedErr != nil || envelopeErr != nil ||
		rereadRoot != lockedRoot || rereadEffect != lockedEffect || rereadStored.EffectID != lockedEffect ||
		rereadConsumed.EffectID != lockedEffect || rereadStored.IntentID != lockedStored.IntentID ||
		rereadConsumed.IntentID != lockedConsumed.IntentID {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, errExactPaidPostLockAuthorityRereadCandidateA25V1
	}
	payload, payloadErr := envelope.effectPayloadV1()
	payloadFields, payloadFieldsErr := payload.FieldsV2()
	if payloadErr != nil || payloadFieldsErr != nil || payloadFields.BusinessRootID != rereadRoot ||
		payloadFields.EffectID != rereadEffect || payloadFields.IntentID != rereadStored.IntentID {
		return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{}, errExactPaidPostLockAuthorityRereadCandidateA25V1
	}
	anchor := exactPaidSealedAuthorityAnchorV1{Handle: handle, Stored: seam.Stored, Consumed: seam.Consumed}
	return exactPaidPostLockAuthorityRereadCandidateA25ResultV1{
		Binding: binding, OwnerSource: ownerSource, Carrier: carrier, Admission: admission,
		Anchor: anchor, Session: session,
	}, nil
}

func TestExactPaidPostLockAuthorityRereadCandidateA25ShapeV1(t *testing.T) {
	if exactPaidPostLockAuthorityRereadCandidateA25V1 != "A25_TEST_ONLY_SAME_TX_NO_RELOCK_AUTHORITY_ROOT_REREAD_V1" {
		t.Fatal("candidate A25 identity drifted")
	}
	queries := map[string]string{
		"binding":   exactPaidBusinessRootBindingRereadQueryCandidateA25V1,
		"owner":     exactPaidOwnerSourceRereadQueryCandidateA25V1,
		"carrier":   exactPaidCarrierRereadQueryCandidateA25V1,
		"admission": exactPaidAdmissionFenceRereadQueryCandidateA25V1,
	}
	for name, query := range queries {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", " for update", " for share", "clock_timestamp", "statement_timestamp", "current_timestamp", "insert ", "update ", "delete ", "execute ", "format("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A25 %s query contains forbidden post-lock mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "ORDER BY") != 1 {
			t.Fatalf("candidate A25 %s query lost deterministic ordering", name)
		}
	}
	wantDigests := map[string]string{
		"binding":   "6afc385ef2d0b35a2acd66936c79d0fc2bb2413fad4cc6029d1793646bc9b2ea",
		"owner":     "94300c5122c83c3c037bc49b40314b65e6b15d8976b66b21bdb2366f2aa193c5",
		"carrier":   "38ac5e67a2f63f8a8d4f312b18abfefb612b8aa72f92931a36ce971d0199f459",
		"admission": "421f9f6cb25836caf1d9ad3d19a07d51114754fdf87038c6d27bbf32cc0624e4",
	}
	for name, query := range queries {
		if got := exactPaidRawQueryDigestCandidateA22V1(query); got != wantDigests[name] {
			t.Fatalf("candidate A25 %s query digest drifted: got %s want %s", name, got, wantDigests[name])
		}
	}
}

func TestExactPaidPostLockAuthorityRereadCandidateA25SourceOrderV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_authority_reread_pg_candidate_a25_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockAuthorityRereadCandidateA25V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidBusinessRootBindingRereadQueryCandidateA25V1",
		"exactPaidOwnerSourceRereadQueryCandidateA25V1",
		"exactPaidCarrierRereadQueryCandidateA25V1",
		"exactPaidAdmissionFenceRereadQueryCandidateA25V1",
		"exactPaidReconstructStoredConsumedA21V1",
		"deriveExactPaidBusinessRootHandleCandidateA22V1",
	)
	for _, forbidden := range []string{
		"acquireExactPaidBusinessRootHandleCandidateA22V1", "exactPaidAcquireStoredConsumedA21V1",
		"clock_timestamp", "statement_timestamp", ".Exec(", ".Commit(", "strings.Replace",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A25 contains forbidden relock/write/dynamic mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockAuthorityRereadCandidateA25PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_AUTHORITY_REREAD_A25_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock authority reread A25 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA21V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	locked, err := acquireExactPaidBusinessRootHandleCandidateA22V1(t, ctx, transaction, keys, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	locked.Binding.BusinessRootID = "stale.root.must.not.project"
	locked.Prefix.OwnerSource.EffectPrincipalID = "stale-principal"
	locked.Prefix.Carrier.PayloadSHA256 = "stale-payload"
	locked.Prefix.Admission.FencePhase = "STALE"
	result, err := acquireExactPaidPostLockAuthorityRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	root, effect, handleErr := result.Anchor.Handle.FieldsV2()
	stored, storedErr := result.Anchor.Stored.FieldsV2()
	consumed, consumedErr := result.Anchor.Consumed.FieldsV2()
	if handleErr != nil || storedErr != nil || consumedErr != nil || root != "root.finality.primary" ||
		effect != keys.EffectID || stored.EffectID != keys.EffectID || consumed.EffectID != keys.EffectID ||
		result.Binding.BusinessRootID == locked.Binding.BusinessRootID ||
		result.OwnerSource.EffectPrincipalID == locked.Prefix.OwnerSource.EffectPrincipalID ||
		result.Carrier.PayloadSHA256 == locked.Prefix.Carrier.PayloadSHA256 ||
		result.Admission.FencePhase != "CONSUMED" || result.Admission.FencePhase == locked.Prefix.Admission.FencePhase {
		t.Fatalf("candidate A25 projected stale A22 raw fields or lost authority identity: %+v", result)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_AUTHORITY_REREAD_A25_PG16_OK|1")
}

func TestExactPaidPostLockAuthorityRereadCandidateA25RemainsTestOnlyV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{exactPaidPostLockAuthorityRereadCandidateA25V1, "W2CPAY_EXACT_PAID_POST_LOCK_AUTHORITY_REREAD_A25_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A25 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
