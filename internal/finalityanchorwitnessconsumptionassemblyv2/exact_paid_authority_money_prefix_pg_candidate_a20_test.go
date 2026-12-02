package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const exactPaidAuthorityMoneyPrefixCandidateA20V1 = "A20_TEST_ONLY_A2_A3_A19_RAW_AUTHORITY_MONEY_PREFIX_V1"

type exactPaidCandidateKeysA20V1 struct {
	EffectID string
	A19      exactPaidCandidateKeysA19V1
}

func exactPaidPreReadCandidateKeysA20V1(t *testing.T, ctx context.Context, connection *pgx.Conn) exactPaidCandidateKeysA20V1 {
	t.Helper()
	value := exactPaidCandidateKeysA20V1{A19: exactPaidPreReadCandidateKeysA19V1(t, ctx, connection)}
	if err := connection.QueryRow(ctx, `SELECT effect_id FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents WHERE intent_id='intent.candidate'`).Scan(&value.EffectID); err != nil {
		t.Fatalf("candidate A20 sealed-authority scalar pre-read failed: %v", err)
	}
	return value
}

type exactPaidAuthorityMoneyPrefixA20V1 struct {
	OwnerSource exactPaidOwnerSourceRawCandidateA2V1
	Carrier     exactPaidCarrierRawCandidateA2V1
	Admission   exactPaidAdmissionFenceRawCandidateA3V1
	Money       exactPaidCompleteMoneyPrefixA19V1
}

var errExactPaidA20AuthorityBindingV1 = errors.New("exact-paid A20 authority prefix is incomplete or spliced")

func exactPaidSHA256HexA20V1(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func exactPaidValidateA20AuthorityV1(source exactPaidOwnerSourceRawCandidateA2V1, carrier exactPaidCarrierRawCandidateA2V1, admission exactPaidAdmissionFenceRawCandidateA3V1) error {
	if source.EffectID == "" || source.EffectID != source.DurableEffectID ||
		source.EffectID != carrier.EffectID || source.EffectID != admission.JournalEffectID ||
		source.EffectID != admission.TombstoneEffectID || source.EffectID != admission.OutboxEffectID ||
		source.EffectID != admission.FenceEffectID || source.EffectIntentID == "" ||
		source.EffectIntentID != source.DurableIntentID || source.EffectIntentID != carrier.IntentID ||
		source.EffectIntentID != admission.JournalIntentID || source.EffectIntentID != admission.TombstoneIntentID ||
		source.EffectIntentID != admission.TransitionIntentID || source.EffectIntentID != admission.OutboxIntentID ||
		source.EffectIntentID != admission.FenceIntentID || !source.EffectActive || admission.FencePhase != "CONSUMED" ||
		source.DurableCanonicalSHA256 != admission.JournalDurableIntentSHA256 ||
		source.DurableCanonicalSHA256 != admission.FenceDurableIntentSHA256 ||
		source.EffectMutationRequestSHA256 != admission.JournalMutationRequestSHA256 ||
		source.EffectMutationRequestSHA256 != admission.FenceMutationRequestSHA256 ||
		source.EffectPrincipalID != admission.JournalPrincipalID || source.EffectPrincipalID != admission.FencePrincipalID ||
		source.EffectStateNamespace != admission.JournalStateNamespace || source.EffectStateNamespace != admission.FenceWitnessNamespace ||
		source.EffectOperation != admission.JournalOperation || source.EffectOperation != admission.FenceOperation ||
		source.EffectIdempotencyKey != admission.JournalIdempotencyKey || source.EffectIdempotencyKey != admission.FenceIdempotencyKey ||
		source.EffectPolicyRevision != admission.JournalPolicyRevision || source.EffectPolicyRevision != admission.FencePolicyRevision ||
		carrier.OutboxID != admission.OutboxID || carrier.PayloadSHA256 != exactPaidSHA256HexA20V1(carrier.PayloadRaw) ||
		admission.OutboxPayloadSHA256 != carrier.PayloadSHA256 || !bytes.Equal(admission.OutboxPayloadRaw, carrier.PayloadRaw) ||
		admission.JournalRecordSHA256 != admission.TombstoneRecordSHA256 ||
		admission.JournalRecordSHA256 != admission.TransitionRecordSHA256 ||
		admission.JournalRecordSHA256 != admission.OutboxRecordSHA256 ||
		admission.JournalRecordSHA256 != admission.FenceConsumedRecordSHA256 ||
		admission.JournalOutcomeSHA256 != admission.TombstoneOutcomeSHA256 ||
		admission.JournalOutcomeSHA256 != admission.FenceStoredOutcomeSHA256 ||
		admission.OutboxBeforeStateSHA256 != admission.TransitionBeforeStateSHA256 ||
		admission.OutboxAfterStateSHA256 != admission.TransitionAfterStateSHA256 {
		return errExactPaidA20AuthorityBindingV1
	}
	for _, rawAndSHA := range []struct {
		raw []byte
		sha string
	}{
		{admission.JournalRecordRaw, admission.JournalRecordSHA256},
		{admission.TransitionBeforeStateRaw, admission.TransitionBeforeStateSHA256},
		{admission.TransitionAfterStateRaw, admission.TransitionAfterStateSHA256},
		{admission.OutboxPayloadRaw, admission.OutboxPayloadSHA256},
		{admission.FenceArmedRaw, admission.FenceArmedSHA256},
		{admission.FenceSpecRaw, admission.FenceSpecSHA256},
		{admission.FenceConsumedRaw, admission.FenceConsumedSHA256},
	} {
		if len(rawAndSHA.raw) == 0 || exactPaidSHA256HexA20V1(rawAndSHA.raw) != rawAndSHA.sha {
			return errExactPaidA20AuthorityBindingV1
		}
	}
	return nil
}

func exactPaidAcquireAuthorityMoneyPrefixA20V1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA20V1) exactPaidAuthorityMoneyPrefixA20V1 {
	t.Helper()
	source, err := scanExactPaidOwnerSourceRawCandidateA2V1(transaction.QueryRow(ctx, exactPaidOwnerSourceRawQueryCandidateA2V1, keys.EffectID))
	if err != nil {
		t.Fatal(err)
	}
	carrier, err := scanExactPaidCarrierRawCandidateA2V1(transaction.QueryRow(ctx, exactPaidCarrierRawQueryCandidateA2V1, keys.EffectID))
	if err != nil {
		t.Fatal(err)
	}
	admission, err := scanExactPaidAdmissionFenceRawCandidateA3V1(transaction.QueryRow(ctx, exactPaidAdmissionFenceRawQueryCandidateA3V1, keys.EffectID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA20AuthorityV1(source, carrier, admission); err != nil {
		t.Fatal(err)
	}
	envelope, err := parseCanonicalExactPaidProtectedEffectEnvelopeV1(carrier.PayloadRaw)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := envelope.effectPayloadV1()
	if err != nil {
		t.Fatal(err)
	}
	payloadFields, err := payload.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	locator, err := envelope.locatorV1()
	if err != nil {
		t.Fatal(err)
	}
	locatorFields, err := locator.fieldsV1()
	if err != nil || payloadFields.EffectID != source.EffectID || payloadFields.IntentID != source.EffectIntentID ||
		payloadFields.DurableIntentSHA256 != source.DurableCanonicalSHA256 ||
		payloadFields.MutationRequestSHA256 != source.EffectMutationRequestSHA256 ||
		locatorFields.IntentID != source.EffectIntentID {
		t.Fatalf("candidate A20 exact-paid carrier is malformed or spliced: %v", err)
	}
	money := exactPaidAcquireCompleteMoneyPrefixA19V1(t, ctx, transaction, keys.A19)
	invoice := money.A15.A14.A13.A12.Invoice
	if !invoice.ID.Valid || !bytes.Equal(locatorFields.InvoiceID[:], invoice.ID.Bytes[:]) ||
		locatorFields.ExpectedInvoiceVersion != invoice.InvoiceVersion {
		t.Fatal("candidate A20 locator does not bind the retained Invoice predecessor")
	}
	return exactPaidAuthorityMoneyPrefixA20V1{OwnerSource: source, Carrier: carrier, Admission: admission, Money: money}
}

func TestExactPaidAuthorityMoneyPrefixCandidateA20SourceOrderV1(t *testing.T) {
	if exactPaidAuthorityMoneyPrefixCandidateA20V1 != "A20_TEST_ONLY_A2_A3_A19_RAW_AUTHORITY_MONEY_PREFIX_V1" {
		t.Fatal("candidate A20 identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_authority_money_prefix_pg_candidate_a20_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "exactPaidAcquireAuthorityMoneyPrefixA20V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidOwnerSourceRawQueryCandidateA2V1",
		"exactPaidCarrierRawQueryCandidateA2V1",
		"exactPaidAdmissionFenceRawQueryCandidateA3V1",
		"exactPaidAcquireCompleteMoneyPrefixA19V1",
	)
	for _, forbidden := range []string{"clock_timestamp", "statement_timestamp", "buildV28ExactPaidGenerationPlanV1", ".Commit("} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A20 authority-money prefix contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidAuthorityMoneyPrefixCandidateA20PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_AUTHORITY_MONEY_PREFIX_A20_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 authority-money-prefix A20 candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA20V1(t, ctx, connection)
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
		t.Fatalf("candidate A20 is not current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}
	prefix := exactPaidAcquireAuthorityMoneyPrefixA20V1(t, ctx, transaction, keys)
	if prefix.OwnerSource.EffectID != prefix.Admission.FenceEffectID ||
		len(prefix.Money.ProviderGroups) != 2 || len(prefix.Money.ProviderManifests) != 2 ||
		len(prefix.Money.A15.A14.Allocations) != 0 || prefix.Money.A15.A14.Total.Sign() != 0 ||
		len(prefix.Money.A15.Attempts) != 0 || len(prefix.Money.A15.Deliveries) != 0 ||
		len(prefix.Money.A15.Outbox) != 0 || len(prefix.Money.A15.Holds) != 0 {
		t.Fatal("candidate A20 did not retain the exact authority and money graph")
	}
	exactPaidAssertA14PredicateLockV1(t, ctx, transaction)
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
		t.Fatalf("candidate A20 changed its fixtures: authority=%d allocations=%d paid_outbox=%d holds=%d", authorityRows, allocations, paidOutbox, holds)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_AUTHORITY_MONEY_PREFIX_A20_PG16_OK|1")
}

func TestExactPaidAuthorityMoneyPrefixCandidateA20RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("test-only A20 authority-money prefix changed a production approval")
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
				"exactPaidAuthorityMoneyPrefixCandidateA20V1",
				"W2CPAY_EXACT_PAID_AUTHORITY_MONEY_PREFIX_A20_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A20 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
