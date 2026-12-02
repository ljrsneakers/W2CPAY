package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityanchorwitnessfixture"
)

const exactPaidA21FixtureOptInV2 = "W2CPAY_EXACT_PAID_A21_CANONICAL_FIXTURE"
const exactPaidA21IntentIDV2 = "intent.exact-paid.a21"

func exactPaidA21AppendLengthV2(target []byte, value []byte) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	target = append(target, length[:]...)
	return append(target, value...)
}

func exactPaidA21EnvelopeV2(t *testing.T, intentID, effectID, durableSHA, mutationSHA string) []byte {
	t.Helper()
	payload, err := workflow.NewEffectPayloadV2(workflow.EffectPayloadFieldsV2{
		Schema: workflow.EffectPayloadSchemaV2, BusinessRootID: "root.finality.primary",
		EffectID: effectID, IntentID: intentID, DurableIntentSHA256: durableSHA,
		MutationRequestSHA256: mutationSHA, OperationID: "operation.v28.exact-paid.candidate",
		OperationKind: workflow.EffectOperationV2, TargetAggregateID: "journal.finality.primary",
		ExpectedAggregateVersion: 7, ExpectedAggregateStateSHA256: strings.Repeat("1", 64),
		NextAggregateVersion: 8, NextAggregateStateSHA256: strings.Repeat("2", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	payloadRaw, err := payload.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	invoiceID, err := hex.DecodeString("28000000000070008000000000000601")
	if err != nil {
		t.Fatal(err)
	}
	locatorDomain := append([]byte("W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1"), 0)
	locator := exactPaidA21AppendLengthV2(nil, locatorDomain)
	locator = exactPaidA21AppendLengthV2(locator, []byte(intentID))
	locator = exactPaidA21AppendLengthV2(locator, invoiceID)
	var version [8]byte
	binary.BigEndian.PutUint64(version[:], 1)
	locator = exactPaidA21AppendLengthV2(locator, version[:])
	envelopeDomain := append([]byte("W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1"), 0)
	envelope := exactPaidA21AppendLengthV2(nil, envelopeDomain)
	envelope = exactPaidA21AppendLengthV2(envelope, payloadRaw)
	return exactPaidA21AppendLengthV2(envelope, locator)
}

func TestRealPGExactPaidCanonicalA21PrerequisiteV2(t *testing.T) {
	if os.Getenv(exactPaidA21FixtureOptInV2) != "1" || os.Getenv(realFencePGConsumptionReadyV2) != "1" {
		t.Skip("managed exact-paid A21 canonical fixture is not configured")
	}
	environment := openRealFencePGEnvironmentV2(t)
	selector, stored := finalityanchorwitnessfixture.StoredConsumptionInNamespaceV2(t, "exact-paid-a21", "namespace.candidate")
	selector.IntentID = exactPaidA21IntentIDV2
	var manifestSHA string
	if err := environment.admin.QueryRow(context.Background(), `select endpoint_manifest_sha256
from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
where intent_id='intent.candidate'`).Scan(&manifestSHA); err != nil {
		t.Fatal(err)
	}
	selector.WitnessEndpointManifestSHA256 = manifestSHA
	record, err := stored.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := record.VerificationInputsV2()
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := inputs.CanonicalRequestCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	durableRaw, err := json.Marshal(durableFlowDocumentV2{
		Schema: finalityanchorwitnessintentv2.IntentSchemaV2, Phase: finalityanchorwitnessintentv2.IntentPhaseResolveOnlyV2,
		IntentID: selector.IntentID, EffectID: selector.EffectID, PrincipalID: selector.PrincipalID,
		StateNamespace: selector.WitnessNamespace, Operation: selector.Operation, IdempotencyKey: selector.IdempotencyKey,
		MutationRequestSHA256:         selector.MutationRequestSHA256,
		MutationRequestBase64:         base64.RawURLEncoding.EncodeToString(requestRaw),
		WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: selector.WitnessPolicyRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(durableRaw); err != nil {
		t.Fatal(err)
	}
	selector.DurableIntentSHA256 = digestBytesFlowV2(durableRaw)
	envelope := exactPaidA21EnvelopeV2(t, selector.IntentID, selector.EffectID, selector.DurableIntentSHA256, selector.MutationRequestSHA256)
	stored = finalityanchorwitnessfixture.RebuildStoredConsumptionV2(t, stored,
		func(fields *finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2) {
			fields.IntentID = selector.IntentID
			fields.DurableIntentSHA256 = selector.DurableIntentSHA256
			fields.EffectID = selector.EffectID
			fields.OutboxID = "outbox.exact-paid.a21"
			fields.OutboxIntentID = selector.IntentID
			fields.OutboxEffectID = selector.EffectID
			fields.OutboxPayloadRaw = envelope
			fields.OutboxPayloadSHA256 = digestBytesFlowV2(envelope)
		})
	fields, err := stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(permitArmStoreV2{
		currentWitnessPolicySHA256: fields.WitnessEndpointPolicySHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	armed, err := engine.Arm(context.Background(), spec).ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	provisionRealConsumptionV2(t, environment, selector, stored, durableRaw, requestRaw, spec, armed)
	if _, err = environment.admin.Exec(context.Background(), `insert into
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities(
effect_id,intent_id,outbox_id,payload_raw,payload_sha256) values($1,$2,$3,$4,$5)`,
		selector.EffectID, selector.IntentID, fields.OutboxID, envelope, digestBytesFlowV2(envelope)); err != nil {
		t.Fatal(err)
	}
	resolver, err := NewConsumptionResolverV2(environment.consumer, selector.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	result := resolver.ResolveConsumption(ctx, stored)
	status, err := result.StatusV2()
	if err != nil || status != finalityanchorwitnessdispatchfencev2.ConsumptionKnownNewV2 {
		t.Fatalf("exact-paid A21 fence consumption status=%s err=%v", status, err)
	}
	if _, err = result.ConsumedFenceV2(); err != nil {
		t.Fatal(err)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_A21_CANONICAL_FIXTURE_OK|1")
}
