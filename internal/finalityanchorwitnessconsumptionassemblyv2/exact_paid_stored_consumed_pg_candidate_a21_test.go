package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
)

const exactPaidStoredConsumedCandidateA21V1 = "A21_TEST_ONLY_A20_RAW_TO_CANONICAL_STORED_CONSUMED_V1"
const exactPaidStoredConsumptionTimeLayoutA21V1 = "2006-01-02T15:04:05.000000Z"

type exactPaidStoredConsumedA21V1 struct {
	Stored   finalityanchorwitnessadmissionv2.StoredConsumptionV2
	Consumed finalityanchorwitnessdispatchfencev2.ConsumedFenceV2
}

func exactPaidPreReadCandidateKeysA21V1(t *testing.T, ctx context.Context, connection *pgx.Conn) exactPaidCandidateKeysA20V1 {
	t.Helper()
	keys := exactPaidCandidateKeysA20V1{A19: exactPaidPreReadCandidateKeysA19V1(t, ctx, connection)}
	if err := connection.QueryRow(ctx, `SELECT effect_id FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents WHERE intent_id='intent.exact-paid.a21'`).Scan(&keys.EffectID); err != nil {
		t.Fatalf("candidate A21 canonical scalar pre-read failed: %v", err)
	}
	return keys
}

var errExactPaidStoredConsumedA21V1 = errors.New("exact-paid A21 stored-consumption or consumed-fence invariant")

func exactPaidReconstructStoredConsumedA21V1(raw exactPaidAdmissionFenceRawCandidateA3V1) (exactPaidStoredConsumedA21V1, error) {
	if raw.JournalPolicyRevision <= 0 || raw.OutboxPolicyRevision <= 0 || raw.FencePolicyRevision <= 0 ||
		raw.FencePhase != "CONSUMED" {
		return exactPaidStoredConsumedA21V1{}, fmt.Errorf("%w: revision or phase", errExactPaidStoredConsumedA21V1)
	}
	fields := finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2{
		Schema:   finalityanchorwitnessadmissionv2.StoredConsumptionSchemaV2,
		IntentID: raw.JournalIntentID, DurableIntentSHA256: raw.JournalDurableIntentSHA256,
		IntentSHA256: raw.JournalLockedIntentSHA256, EffectID: raw.JournalEffectID,
		PrincipalID: raw.JournalPrincipalID, StateNamespace: raw.JournalStateNamespace,
		Operation: raw.JournalOperation, IdempotencyKey: raw.JournalIdempotencyKey,
		MutationRequestSHA256:       raw.JournalMutationRequestSHA256,
		WitnessEndpointPolicySHA256: raw.JournalEndpointPolicySHA256,
		WitnessPolicyRevision:       uint64(raw.JournalPolicyRevision),
		RecordRaw:                   raw.JournalRecordRaw, RecordSHA256: raw.JournalRecordSHA256,
		BeforeStateRaw: raw.TransitionBeforeStateRaw, BeforeStateSHA256: raw.TransitionBeforeStateSHA256,
		AfterStateRaw: raw.TransitionAfterStateRaw, AfterStateSHA256: raw.TransitionAfterStateSHA256,
		OutboxID: raw.OutboxID, OutboxIntentID: raw.OutboxIntentID, OutboxEffectID: raw.OutboxEffectID,
		OutboxRecordSHA256: raw.OutboxRecordSHA256, OutboxPolicyRevision: uint64(raw.OutboxPolicyRevision),
		OutboxBeforeStateSHA256: raw.OutboxBeforeStateSHA256,
		OutboxAfterStateSHA256:  raw.OutboxAfterStateSHA256,
		OutboxPayloadRaw:        raw.OutboxPayloadRaw, OutboxPayloadSHA256: raw.OutboxPayloadSHA256,
		VerifiedAt:    raw.JournalVerifiedAt.UTC().Format(exactPaidStoredConsumptionTimeLayoutA21V1),
		ValidThrough:  raw.JournalValidThrough.UTC().Format(exactPaidStoredConsumptionTimeLayoutA21V1),
		AdmittedAt:    raw.JournalAdmittedAt.UTC().Format(exactPaidStoredConsumptionTimeLayoutA21V1),
		OutcomeSHA256: raw.JournalOutcomeSHA256,
	}
	computedOutcome, err := finalityanchorwitnessadmissionv2.StoredConsumptionOutcomeSHA256V2(fields)
	if err != nil || computedOutcome != raw.JournalOutcomeSHA256 {
		return exactPaidStoredConsumedA21V1{}, fmt.Errorf("%w: StoredConsumption outcome mismatch: computed=%s stored=%s cause=%v", errExactPaidStoredConsumedA21V1, computedOutcome, raw.JournalOutcomeSHA256, err)
	}
	stored, err := finalityanchorwitnessadmissionv2.NewStoredConsumptionV2(fields)
	if err != nil {
		return exactPaidStoredConsumedA21V1{}, fmt.Errorf("%w: StoredConsumptionV2: %v", errExactPaidStoredConsumedA21V1, err)
	}
	armed, err := finalityanchorwitnessdispatchfencev2.ParseCanonicalArmedFenceV2(raw.FenceArmedRaw)
	if err != nil {
		return exactPaidStoredConsumedA21V1{}, fmt.Errorf("%w: ArmedFenceV2: %v", errExactPaidStoredConsumedA21V1, err)
	}
	consumed, err := finalityanchorwitnessdispatchfencev2.ParseCanonicalConsumedFenceV2(armed, raw.FenceConsumedRaw)
	if err != nil {
		return exactPaidStoredConsumedA21V1{}, fmt.Errorf("%w: ConsumedFenceV2: %v", errExactPaidStoredConsumedA21V1, err)
	}
	storedFields, storedErr := stored.FieldsV2()
	consumedFields, consumedErr := consumed.FieldsV2()
	armedSHA, armedSHAErr := armed.SHA256V2()
	consumedSHA, consumedSHAErr := consumed.SHA256V2()
	if storedErr != nil || consumedErr != nil || armedSHAErr != nil || consumedSHAErr != nil ||
		armedSHA != raw.FenceArmedSHA256 || consumedSHA != raw.FenceConsumedSHA256 ||
		consumedFields.DurableIntentSHA256 != raw.FenceDurableIntentSHA256 ||
		consumedFields.IntentID != raw.FenceIntentID || consumedFields.EffectID != raw.FenceEffectID ||
		consumedFields.PrincipalID != raw.FencePrincipalID ||
		consumedFields.WitnessNamespace != raw.FenceWitnessNamespace ||
		consumedFields.Operation != raw.FenceOperation ||
		consumedFields.IdempotencyKey != raw.FenceIdempotencyKey ||
		consumedFields.MutationRequestSHA256 != raw.FenceMutationRequestSHA256 ||
		consumedFields.WitnessEndpointManifestSHA256 != raw.FenceEndpointManifestSHA256 ||
		consumedFields.WitnessPolicyRevision != uint64(raw.FencePolicyRevision) ||
		consumedFields.CurrentWitnessPolicySHA256 != raw.FenceCurrentPolicySHA256 ||
		consumedFields.IntentID != storedFields.IntentID || consumedFields.EffectID != storedFields.EffectID ||
		consumedFields.DurableIntentSHA256 != storedFields.DurableIntentSHA256 ||
		consumedFields.MutationRequestSHA256 != storedFields.MutationRequestSHA256 ||
		consumedFields.RecordSHA256 != storedFields.RecordSHA256 ||
		consumedFields.StoredConsumptionOutcomeSHA256 != storedFields.OutcomeSHA256 ||
		consumedFields.RecordSHA256 != raw.FenceConsumedRecordSHA256 ||
		consumedFields.StoredConsumptionOutcomeSHA256 != raw.FenceStoredOutcomeSHA256 {
		return exactPaidStoredConsumedA21V1{}, fmt.Errorf("%w: canonical-to-row cross-check", errExactPaidStoredConsumedA21V1)
	}
	return exactPaidStoredConsumedA21V1{Stored: stored, Consumed: consumed}, nil
}

func exactPaidAcquireStoredConsumedA21V1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA20V1) (exactPaidAuthorityMoneyPrefixA20V1, exactPaidStoredConsumedA21V1) {
	t.Helper()
	prefix := exactPaidAcquireAuthorityMoneyPrefixA20V1(t, ctx, transaction, keys)
	seam, err := exactPaidReconstructStoredConsumedA21V1(prefix.Admission)
	if err != nil {
		t.Fatal(err)
	}
	return prefix, seam
}

func TestExactPaidStoredConsumedCandidateA21SourceOrderV1(t *testing.T) {
	if exactPaidStoredConsumedCandidateA21V1 != "A21_TEST_ONLY_A20_RAW_TO_CANONICAL_STORED_CONSUMED_V1" {
		t.Fatal("candidate A21 identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_stored_consumed_pg_candidate_a21_test.go")
	acquireSource := exactPaidFunctionSourceCandidateA18V1(t, path, "exactPaidAcquireStoredConsumedA21V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, acquireSource,
		"exactPaidAcquireAuthorityMoneyPrefixA20V1",
		"exactPaidReconstructStoredConsumedA21V1",
	)
	reconstructSource := exactPaidFunctionSourceCandidateA18V1(t, path, "exactPaidReconstructStoredConsumedA21V1")
	source := acquireSource + reconstructSource
	for _, forbidden := range []string{
		"NewEffectHandleV2", "NewConsumedFenceV2", "mapV28ExactPaidSealedEffectInvoiceV1",
		"clock_timestamp", "statement_timestamp", "buildV28ExactPaidGenerationPlanV1", ".Commit(",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A21 contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidStoredConsumedCandidateA21PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_STORED_CONSUMED_A21_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 stored-consumed A21 candidate DSN is not set")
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
	closed := false
	defer func() {
		if !closed {
			_ = transaction.Rollback(context.Background())
		}
	}()
	var recovery bool
	var isolation string
	if err = transaction.QueryRow(ctx, `SELECT pg_is_in_recovery(),current_setting('transaction_isolation')`).Scan(&recovery, &isolation); err != nil {
		t.Fatal(err)
	}
	if recovery || isolation != "serializable" {
		t.Fatalf("candidate A21 is not current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}
	prefix, seam := exactPaidAcquireStoredConsumedA21V1(t, ctx, transaction, keys)
	storedFields, err := seam.Stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	consumedFields, err := seam.Consumed.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	outboxRaw, err := seam.Stored.OutboxPayloadCopyV2()
	if err != nil || !bytes.Equal(outboxRaw, prefix.Carrier.PayloadRaw) ||
		storedFields.OutboxPayloadSHA256 != prefix.Carrier.PayloadSHA256 ||
		storedFields.RecordSHA256 != consumedFields.RecordSHA256 ||
		storedFields.OutcomeSHA256 != consumedFields.StoredConsumptionOutcomeSHA256 {
		t.Fatalf("candidate A21 did not preserve the raw-to-canonical authority chain: %v", err)
	}
	t.Run("stored-outcome-splice", func(t *testing.T) {
		bad := prefix.Admission
		bad.JournalOutcomeSHA256 = strings.Repeat("a", 64)
		if _, rebuildErr := exactPaidReconstructStoredConsumedA21V1(bad); rebuildErr == nil {
			t.Fatal("candidate A21 accepted a stored outcome splice")
		}
	})
	t.Run("consumed-raw-splice", func(t *testing.T) {
		bad := prefix.Admission
		bad.FenceConsumedRaw = append([]byte(nil), bad.FenceConsumedRaw...)
		bad.FenceConsumedRaw[0] ^= 1
		if _, rebuildErr := exactPaidReconstructStoredConsumedA21V1(bad); rebuildErr == nil {
			t.Fatal("candidate A21 accepted a consumed raw splice")
		}
	})
	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var authorityRows, allocations, paidOutbox, holds int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations WHERE effect_id=$1) +
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents WHERE effect_id=$1) +
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities WHERE effect_id=$1) +
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals WHERE effect_id=$1) +
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences WHERE effect_id=$1),
  (SELECT count(*) FROM payments.payment_allocations WHERE invoice_id=$2),
  (SELECT count(*) FROM infra.outbox_events WHERE aggregate_id=$2 AND event_type='payment.paid'),
  (SELECT count(*) FROM fulfillment.holds WHERE invoice_id=$2)`, keys.EffectID, keys.A19.A13.A12.A11.InvoiceID).Scan(&authorityRows, &allocations, &paidOutbox, &holds); err != nil {
		t.Fatal(err)
	}
	if authorityRows != 5 || allocations != 0 || paidOutbox != 0 || holds != 0 {
		t.Fatalf("candidate A21 changed its fixtures: authority=%d allocations=%d paid_outbox=%d holds=%d", authorityRows, allocations, paidOutbox, holds)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_STORED_CONSUMED_A21_PG16_OK|1")
}

func TestExactPaidStoredConsumedCandidateA21RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("test-only A21 stored-consumed seam changed a production approval")
	}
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
			for _, forbidden := range []string{
				"exactPaidStoredConsumedCandidateA21V1",
				"W2CPAY_EXACT_PAID_STORED_CONSUMED_A21_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A21 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
