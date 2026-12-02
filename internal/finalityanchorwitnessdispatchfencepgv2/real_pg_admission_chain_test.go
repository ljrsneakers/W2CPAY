package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

func TestRealPGAdmissionConsumptionTerminatesExactArmedFenceV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMISSION_CHAIN_READY") != "1" {
		t.Skip("real admission-to-fence chain disabled")
	}
	adminDSN := os.Getenv("W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN")
	consumerDSN := os.Getenv(realFencePGConsumerDSNV2)
	admissionDSN := os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	consumer, err := pgxpool.New(ctx, consumerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()
	admission, err := pgxpool.New(ctx, admissionDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admission.Close()

	fields, selector := loadRealAdmissionConsumptionV2(t, ctx, admin)
	stored, err := finalityanchorwitnessadmissionv2.NewStoredConsumptionV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	armEngine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(permitArmStoreV2{
		currentWitnessPolicySHA256: fields.WitnessEndpointPolicySHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	armed, err := armEngine.Arm(ctx, spec).ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	insertRealAdmissionArmedFenceV2(t, ctx, admin, selector, spec, armed, fields.WitnessEndpointPolicySHA256)

	fenceStore, err := NewConsumptionResolverV2(consumer, fields.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	admissionStore, err := finalityanchorwitnessadmissionpgv2.New(admission, finalityanchorwitnessadmissionpgv2.ConfigV2{
		PrincipalID: fields.PrincipalID, Mode: finalityanchorwitnessadmissionpgv2.ModeAdmissionV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	assembler, err := finalityanchorwitnessconsumptionassemblyv2.NewAssemblerV2(admissionStore, fenceStore)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := finalityanchorwitnessadmissionv2.NewIntentHandleV2(fields.IntentID)
	if err != nil {
		t.Fatal(err)
	}
	record, err := stored.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	expected, err := finalityanchorwitnessadmissionv2.NewExpectedConsumptionV2(record)
	if err != nil {
		t.Fatal(err)
	}
	first := assembler.Complete(ctx, handle, expected)
	status, err := first.StatusV2()
	if err != nil || status != finalityanchorwitnessconsumptionassemblyv2.CompletionKnownNewV2 {
		t.Fatalf("first status=%s err=%v", status, err)
	}
	second := assembler.Complete(ctx, handle, expected)
	status, err = second.StatusV2()
	if err != nil || status != finalityanchorwitnessconsumptionassemblyv2.CompletionExistingExactV2 {
		t.Fatalf("replay status=%s err=%v", status, err)
	}
	var phase string
	if err = admin.QueryRow(ctx, `select phase from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences where intent_id=$1`, fields.IntentID).Scan(&phase); err != nil || phase != "CONSUMED" {
		t.Fatalf("phase=%s err=%v", phase, err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_ADMISSION_TO_FENCE_PG_V2_AUTHORITATIVE_ASSEMBLY_OK|1")
}

func TestRealPGAdmissionSeedsExactArmedFenceForFactoryV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_FACTORY_ARM_READY") != "1" {
		t.Skip("real factory admission-to-ARMED chain disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, os.Getenv("W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	fields, selector := loadRealAdmissionConsumptionV2(t, ctx, admin)
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	armEngine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(permitArmStoreV2{
		currentWitnessPolicySHA256: fields.WitnessEndpointPolicySHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	armed, err := armEngine.Arm(ctx, spec).ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	insertRealAdmissionArmedFenceV2(t, ctx, admin, selector, spec, armed, fields.WitnessEndpointPolicySHA256)

	var phase string
	var consumedRaw []byte
	if err = admin.QueryRow(ctx, `select phase,consumed_fence_raw
from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
where intent_id=$1`, fields.IntentID).Scan(&phase, &consumedRaw); err != nil {
		t.Fatal(err)
	}
	if phase != "ARMED" || consumedRaw != nil {
		t.Fatalf("factory fence prerequisite phase=%s consumed=%t", phase, consumedRaw != nil)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_ADMISSION_TO_FENCE_PG_V2_FACTORY_ARMED_OK|1")
}

func loadRealAdmissionConsumptionV2(t *testing.T, ctx context.Context, admin *pgxpool.Pool) (finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2, finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2) {
	t.Helper()
	var f finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2
	var verifiedAt, validThrough, admittedAt time.Time
	err := admin.QueryRow(ctx, `select
j.intent_id,j.durable_intent_sha256,j.locked_intent_sha256,j.effect_id,j.principal_id,j.state_namespace,
j.operation,j.idempotency_key,j.mutation_request_sha256,j.endpoint_policy_sha256,j.policy_revision,
j.record_raw,j.record_sha256,a.before_state_raw,a.before_state_sha256,a.after_state_raw,a.after_state_sha256,
o.outbox_id,o.intent_id,o.effect_id,o.record_sha256,o.policy_revision,o.before_state_sha256,o.after_state_sha256,
o.payload_raw,o.payload_sha256,j.verified_at,j.valid_through,j.admitted_at,j.outcome_sha256,
d.endpoint_manifest_sha256
from w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals j
join w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations a using(intent_id)
join w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox o using(intent_id)
join w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents d using(intent_id)
where j.intent_id='intent.admission.pg.real'`).Scan(
		&f.IntentID, &f.DurableIntentSHA256, &f.IntentSHA256, &f.EffectID, &f.PrincipalID, &f.StateNamespace,
		&f.Operation, &f.IdempotencyKey, &f.MutationRequestSHA256, &f.WitnessEndpointPolicySHA256, &f.WitnessPolicyRevision,
		&f.RecordRaw, &f.RecordSHA256, &f.BeforeStateRaw, &f.BeforeStateSHA256, &f.AfterStateRaw, &f.AfterStateSHA256,
		&f.OutboxID, &f.OutboxIntentID, &f.OutboxEffectID, &f.OutboxRecordSHA256, &f.OutboxPolicyRevision,
		&f.OutboxBeforeStateSHA256, &f.OutboxAfterStateSHA256, &f.OutboxPayloadRaw, &f.OutboxPayloadSHA256,
		&verifiedAt, &validThrough, &admittedAt, &f.OutcomeSHA256,
		new(string),
	)
	if err != nil {
		t.Fatal(err)
	}
	f.Schema = finalityanchorwitnessadmissionv2.StoredConsumptionSchemaV2
	f.VerifiedAt = verifiedAt.UTC().Format("2006-01-02T15:04:05.000000Z")
	f.ValidThrough = validThrough.UTC().Format("2006-01-02T15:04:05.000000Z")
	f.AdmittedAt = admittedAt.UTC().Format("2006-01-02T15:04:05.000000Z")
	var manifestSHA string
	if err = admin.QueryRow(ctx, `select endpoint_manifest_sha256 from w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents where intent_id=$1`, f.IntentID).Scan(&manifestSHA); err != nil {
		t.Fatal(err)
	}
	return f, finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		DurableIntentSHA256: f.DurableIntentSHA256, IntentID: f.IntentID, EffectID: f.EffectID,
		PrincipalID: f.PrincipalID, WitnessNamespace: f.StateNamespace, Operation: f.Operation,
		IdempotencyKey: f.IdempotencyKey, MutationRequestSHA256: f.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: f.WitnessPolicyRevision,
	}
}

func insertRealAdmissionArmedFenceV2(t *testing.T, ctx context.Context, admin *pgxpool.Pool, selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2, spec finalityanchorwitnessdispatchfencev2.FenceSpecV2, armed finalityanchorwitnessdispatchfencev2.ArmedFenceV2, policySHA string) {
	t.Helper()
	specRaw, _ := spec.CanonicalCopyV2()
	specSHA, _ := spec.SHA256V2()
	armedRaw, _ := armed.CanonicalCopyV2()
	armedSHA, _ := armed.SHA256V2()
	_, err := admin.Exec(ctx, `insert into w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences(
armed_fence_sha256,armed_fence_raw,fence_spec_sha256,fence_spec_raw,phase,durable_intent_sha256,
intent_id,effect_id,principal_id,witness_namespace,operation,idempotency_key,mutation_request_sha256,
endpoint_manifest_sha256,policy_revision,current_witness_policy_sha256,principal_binding_sha256,
server_ca_generation,server_ca_bundle_sha256,mapping_generation,client_certificate_spki_sha256)
select $1,$2,$3,$4,'ARMED',$5,$6,$7,$8::text,$9,$10,$11,$12,$13,$14,$15,
r.principal_binding_sha256,m.server_ca_generation,m.server_ca_bundle_sha256,
m.client_spki_mapping_generation,m.client_certificate_spki_sha256
from w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots r
join w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests m on m.manifest_sha256=r.endpoint_manifest_sha256
where r.principal_id::text=$8::text`, armedSHA, armedRaw, specSHA, specRaw, selector.DurableIntentSHA256, selector.IntentID,
		selector.EffectID, selector.PrincipalID, selector.WitnessNamespace, selector.Operation, selector.IdempotencyKey,
		selector.MutationRequestSHA256, selector.WitnessEndpointManifestSHA256, int64(selector.WitnessPolicyRevision), policySHA)
	if err != nil {
		t.Fatal(err)
	}
}
