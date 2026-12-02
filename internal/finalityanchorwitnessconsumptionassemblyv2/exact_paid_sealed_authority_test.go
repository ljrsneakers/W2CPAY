package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityanchorwitnessfixture"
)

func TestV28ExactPaidSealedEffectInvoiceMapsStoredEnvelopeIntoFreshPlanV1(t *testing.T) {
	fixture := exactPaidGenerationPlanFixtureV1(t)
	business := exactPaidGenerationBusinessFieldsFromPlanV1(fixture)
	anchor := exactPaidSealedAuthorityFixtureV1(t, "sealed-authority-a", business)
	mapped, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor)
	if err != nil {
		t.Fatal(err)
	}

	plan, err := validateV28ExactPaidFreshSealedEffectInvoiceTraceV1(
		exactPaidLockedFactsTraceFixtureV1(mapped), business, anchor,
	)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := plan.Receipt.FieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	envelope := exactPaidEnvelopeFromStoredV1(t, anchor)
	payload, _ := envelope.effectPayloadV1()
	payloadFields, _ := payload.FieldsV2()
	payloadSHA, _ := payload.SHA256V2()
	envelopeSHA, _ := envelope.sha256V1()
	storedFields, _ := anchor.Stored.FieldsV2()
	consumedSHA, _ := anchor.Consumed.SHA256V2()
	if receipt.BusinessRootID != payloadFields.BusinessRootID || receipt.EffectID != storedFields.EffectID ||
		receipt.IntentID != storedFields.IntentID || receipt.DurableIntentSHA256 != storedFields.DurableIntentSHA256 ||
		receipt.MutationRequestSHA256 != storedFields.MutationRequestSHA256 ||
		receipt.ProtectedEffectPayloadSHA256 != payloadSHA || receipt.RecordSHA256 != storedFields.RecordSHA256 ||
		receipt.StoredConsumptionOutcomeSHA256 != storedFields.OutcomeSHA256 ||
		receipt.ConsumedFenceSHA256 != consumedSHA || receipt.ProtectedConsumerOutboxID != storedFields.OutboxID ||
		receipt.ProtectedConsumerOutboxPayloadSHA256 != envelopeSHA || envelopeSHA != storedFields.OutboxPayloadSHA256 {
		t.Fatal("receipt authority was not derived from the stored protected-effect envelope")
	}

	direct, err := buildV28ExactPaidGenerationPlanV1(mapped)
	if err != nil {
		t.Fatal(err)
	}
	directRaw, _ := direct.Receipt.CanonicalCopyV1()
	tracedRaw, _ := plan.Receipt.CanonicalCopyV1()
	if !bytes.Equal(directRaw, tracedRaw) || direct.WriteOrder != plan.WriteOrder {
		t.Fatal("sealed effect-to-Invoice mapping changed the frozen plan")
	}
}

func TestV28ExactPaidSealedEffectInvoiceAnchorHasNoCallerPayloadSurfaceV1(t *testing.T) {
	typeOf := reflect.TypeOf(exactPaidSealedAuthorityAnchorV1{})
	want := []string{"Handle", "Stored", "Consumed"}
	if typeOf.NumField() != len(want) {
		t.Fatalf("anchor fields = %d; want %d", typeOf.NumField(), len(want))
	}
	for index, name := range want {
		if typeOf.Field(index).Name != name {
			t.Fatalf("anchor field %d = %s; want %s", index, typeOf.Field(index).Name, name)
		}
	}
	for _, forbidden := range []string{"Payload", "Envelope", "Locator", "Raw", "Digest", "SHA256"} {
		if _, ok := typeOf.FieldByName(forbidden); ok {
			t.Fatalf("caller authority field escaped into anchor: %s", forbidden)
		}
	}
	if err := exactPaidProtectedInvoiceLocatorCarrierApprovalV1(); !errors.Is(err, errExactPaidProtectedInvoiceLocatorCarrierV1) {
		t.Fatalf("carrier approval = %v", err)
	}
}

func TestV28ExactPaidSealedEffectInvoiceRejectsZeroAndCrossAnchorSplicesV1(t *testing.T) {
	fixture := exactPaidGenerationPlanFixtureV1(t)
	business := exactPaidGenerationBusinessFieldsFromPlanV1(fixture)
	valid := exactPaidSealedAuthorityFixtureV1(t, "sealed-authority-b", business)
	other := exactPaidSealedAuthorityFixtureV1(t, "sealed-authority-c", business)
	envelope := exactPaidEnvelopeFromStoredV1(t, valid)
	payload, _ := envelope.effectPayloadV1()
	payloadFields, _ := payload.FieldsV2()

	wrongRoot, err := workflow.NewEffectHandleV2("root.finality.other", payloadFields.EffectID)
	if err != nil {
		t.Fatal(err)
	}
	wrongEffect, err := workflow.NewEffectHandleV2(payloadFields.BusinessRootID, strings.Repeat("e", 64))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		anchor exactPaidSealedAuthorityAnchorV1
	}{
		{"zero handle", exactPaidSealedAuthorityAnchorV1{Stored: valid.Stored, Consumed: valid.Consumed}},
		{"zero stored", exactPaidSealedAuthorityAnchorV1{Handle: valid.Handle, Consumed: valid.Consumed}},
		{"zero consumed", exactPaidSealedAuthorityAnchorV1{Handle: valid.Handle, Stored: valid.Stored}},
		{"root splice", exactPaidSealedAuthorityAnchorV1{Handle: wrongRoot, Stored: valid.Stored, Consumed: valid.Consumed}},
		{"effect splice", exactPaidSealedAuthorityAnchorV1{Handle: wrongEffect, Stored: valid.Stored, Consumed: valid.Consumed}},
		{"stored splice", exactPaidSealedAuthorityAnchorV1{Handle: valid.Handle, Stored: other.Stored, Consumed: valid.Consumed}},
		{"consumed splice", exactPaidSealedAuthorityAnchorV1{Handle: valid.Handle, Stored: valid.Stored, Consumed: other.Consumed}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, mapErr := mapV28ExactPaidSealedEffectInvoiceV1(business, test.anchor); !errors.Is(mapErr, errExactPaidSealedAuthorityV1) {
				t.Fatalf("error = %v; want sealed authority invariant", mapErr)
			}
		})
	}
}

func TestV28ExactPaidSealedEffectInvoiceRejectsNonEnvelopeStoredPayloadV1(t *testing.T) {
	fixture := exactPaidGenerationPlanFixtureV1(t)
	business := exactPaidGenerationBusinessFieldsFromPlanV1(fixture)
	valid := exactPaidSealedAuthorityFixtureV1(t, "sealed-authority-wire", business)
	envelope := exactPaidEnvelopeFromStoredV1(t, valid)
	payload, _ := envelope.effectPayloadV1()
	locator, _ := envelope.locatorV1()
	payloadRaw, _ := payload.CanonicalCopyV2()
	locatorRaw, _ := locator.canonicalCopyV1()
	envelopeRaw, _ := envelope.canonicalCopyV1()
	for name, raw := range map[string][]byte{
		"generic effect only": payloadRaw,
		"locator only":        locatorRaw,
		"malformed envelope":  append(append([]byte(nil), envelopeRaw...), 0),
	} {
		t.Run(name, func(t *testing.T) {
			anchor := replaceExactPaidStoredOutboxPayloadV1(t, valid, raw)
			if _, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor); !errors.Is(err, errExactPaidSealedAuthorityV1) {
				t.Fatalf("error = %v; want sealed authority invariant", err)
			}
		})
	}
}

func TestV28ExactPaidSealedEffectInvoiceRejectsLocatorAndIntentDriftV1(t *testing.T) {
	fixture := exactPaidGenerationPlanFixtureV1(t)
	business := exactPaidGenerationBusinessFieldsFromPlanV1(fixture)
	valid := exactPaidSealedAuthorityFixtureV1(t, "sealed-authority-locator", business)
	tests := map[string]func(*workflow.EffectPayloadFieldsV2, *exactPaidProtectedInvoiceLocatorFieldsV1){
		"invoice": func(_ *workflow.EffectPayloadFieldsV2, locator *exactPaidProtectedInvoiceLocatorFieldsV1) {
			locator.InvoiceID = mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000009999")
		},
		"version": func(_ *workflow.EffectPayloadFieldsV2, locator *exactPaidProtectedInvoiceLocatorFieldsV1) {
			locator.ExpectedInvoiceVersion++
		},
		"intent": func(payload *workflow.EffectPayloadFieldsV2, locator *exactPaidProtectedInvoiceLocatorFieldsV1) {
			payload.IntentID = "intent.sealed-authority-spliced"
			locator.IntentID = payload.IntentID
		},
		"durable intent": func(payload *workflow.EffectPayloadFieldsV2, _ *exactPaidProtectedInvoiceLocatorFieldsV1) {
			payload.DurableIntentSHA256 = strings.Repeat("9", 64)
		},
		"mutation": func(payload *workflow.EffectPayloadFieldsV2, _ *exactPaidProtectedInvoiceLocatorFieldsV1) {
			payload.MutationRequestSHA256 = strings.Repeat("8", 64)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			anchor := rebuildExactPaidStoredEnvelopeV1(t, valid, mutate)
			if _, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor); !errors.Is(err, errExactPaidSealedAuthorityV1) {
				t.Fatalf("error = %v; want sealed authority invariant", err)
			}
		})
	}
}

func TestV28ExactPaidSealedEffectInvoiceIgnoresGenericJournalTargetMechanicsV1(t *testing.T) {
	fixture := exactPaidGenerationPlanFixtureV1(t)
	business := exactPaidGenerationBusinessFieldsFromPlanV1(fixture)
	anchor := exactPaidSealedAuthorityFixtureV1(t, "sealed-authority-generic-target", business)
	envelope := exactPaidEnvelopeFromStoredV1(t, anchor)
	payload, _ := envelope.effectPayloadV1()
	payloadFields, _ := payload.FieldsV2()
	if payloadFields.TargetAggregateID == exactPaidProjectionUUIDTextV1(business.InvoiceBefore.ID) ||
		payloadFields.ExpectedAggregateVersion == uint64(business.InvoiceBefore.InvoiceVersion) {
		t.Fatal("fixture accidentally treats generic journal target/version as Invoice authority")
	}
	if _, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor); err != nil {
		t.Fatal(err)
	}
}

func TestV28ExactPaidSealedEffectInvoiceStillRejectsMoneyFactSpliceV1(t *testing.T) {
	fixture := exactPaidGenerationPlanFixtureV1(t)
	business := exactPaidGenerationBusinessFieldsFromPlanV1(fixture)
	anchor := exactPaidSealedAuthorityFixtureV1(t, "sealed-authority-d", business)
	business.History.AmountAtomic = "2000000"
	if _, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor); !errors.Is(err, errExactPaidSealedAuthorityV1) {
		t.Fatalf("error = %v; want sealed authority invariant", err)
	}
}

func TestV28ExactPaidFreshSealedEffectInvoiceTraceFailsClosedAtBothBoundariesV1(t *testing.T) {
	fixture := exactPaidGenerationPlanFixtureV1(t)
	business := exactPaidGenerationBusinessFieldsFromPlanV1(fixture)
	anchor := exactPaidSealedAuthorityFixtureV1(t, "sealed-authority-e", business)
	mapped, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor)
	if err != nil {
		t.Fatal(err)
	}
	validTrace := exactPaidLockedFactsTraceFixtureV1(mapped)
	if _, err = validateV28ExactPaidFreshSealedEffectInvoiceTraceV1(
		validTrace, business, exactPaidSealedAuthorityAnchorV1{},
	); !errors.Is(err, errExactPaidSealedAuthorityV1) {
		t.Fatalf("authority error = %v; want sealed authority invariant", err)
	}
	invalidTrace := cloneExactPaidLockedFactsTraceV1(validTrace)
	invalidTrace.Steps[2].Mode = exactPaidLockedModeUpdateV1
	if _, err = validateV28ExactPaidFreshSealedEffectInvoiceTraceV1(
		invalidTrace, business, anchor,
	); !errors.Is(err, errExactPaidSealedAuthorityV1) {
		t.Fatalf("trace error = %v; want sealed authority invariant", err)
	}
}

func exactPaidSealedAuthorityFixtureV1(
	t *testing.T,
	suffix string,
	business exactPaidGenerationBusinessFieldsV1,
) exactPaidSealedAuthorityAnchorV1 {
	t.Helper()
	selector, stored := finalityanchorwitnessfixture.StoredConsumptionV2(t, suffix)
	storedFields, err := stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	root := "root.finality.primary"
	handle, err := workflow.NewEffectHandleV2(root, storedFields.EffectID)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := workflow.NewEffectPayloadV2(workflow.EffectPayloadFieldsV2{
		Schema: workflow.EffectPayloadSchemaV2, BusinessRootID: root,
		EffectID: storedFields.EffectID, IntentID: storedFields.IntentID,
		DurableIntentSHA256:   storedFields.DurableIntentSHA256,
		MutationRequestSHA256: storedFields.MutationRequestSHA256,
		OperationID:           "operation.v28.exact-paid", OperationKind: workflow.EffectOperationV2,
		TargetAggregateID:            "journal.finality.primary",
		ExpectedAggregateVersion:     43,
		ExpectedAggregateStateSHA256: strings.Repeat("a", 64),
		NextAggregateVersion:         44,
		NextAggregateStateSHA256:     strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	locator, err := newExactPaidProtectedInvoiceLocatorV1(exactPaidProtectedInvoiceLocatorFieldsV1{
		IntentID: storedFields.IntentID, InvoiceID: business.InvoiceBefore.ID,
		ExpectedInvoiceVersion: business.InvoiceBefore.InvoiceVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := newExactPaidProtectedEffectEnvelopeV1(payload, locator)
	if err != nil {
		t.Fatal(err)
	}
	envelopeRaw, _ := envelope.canonicalCopyV1()
	stored = finalityanchorwitnessfixture.RebuildStoredConsumptionV2(t, stored, func(fields *finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2) {
		fields.OutboxPayloadRaw = envelopeRaw
		digest := sha256.Sum256(envelopeRaw)
		fields.OutboxPayloadSHA256 = hex.EncodeToString(digest[:])
	})
	storedFields, err = stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	armed := armedFixtureV2(t, selector, storedFields.WitnessEndpointPolicySHA256)
	consumed, err := finalityanchorwitnessdispatchfencev2.NewConsumedFenceV2(armed, stored)
	if err != nil {
		t.Fatal(err)
	}
	return exactPaidSealedAuthorityAnchorV1{Handle: handle, Stored: stored, Consumed: consumed}
}

func exactPaidEnvelopeFromStoredV1(
	t *testing.T,
	anchor exactPaidSealedAuthorityAnchorV1,
) exactPaidProtectedEffectEnvelopeV1 {
	t.Helper()
	raw, err := anchor.Stored.OutboxPayloadCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := parseCanonicalExactPaidProtectedEffectEnvelopeV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func replaceExactPaidStoredOutboxPayloadV1(
	t *testing.T,
	anchor exactPaidSealedAuthorityAnchorV1,
	raw []byte,
) exactPaidSealedAuthorityAnchorV1 {
	t.Helper()
	stored := finalityanchorwitnessfixture.RebuildStoredConsumptionV2(t, anchor.Stored, func(fields *finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2) {
		fields.OutboxPayloadRaw = append([]byte(nil), raw...)
		digest := sha256.Sum256(raw)
		fields.OutboxPayloadSHA256 = hex.EncodeToString(digest[:])
	})
	armed, err := anchor.Consumed.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	consumed, err := finalityanchorwitnessdispatchfencev2.NewConsumedFenceV2(armed, stored)
	if err != nil {
		t.Fatal(err)
	}
	return exactPaidSealedAuthorityAnchorV1{Handle: anchor.Handle, Stored: stored, Consumed: consumed}
}

func rebuildExactPaidStoredEnvelopeV1(
	t *testing.T,
	anchor exactPaidSealedAuthorityAnchorV1,
	mutate func(*workflow.EffectPayloadFieldsV2, *exactPaidProtectedInvoiceLocatorFieldsV1),
) exactPaidSealedAuthorityAnchorV1 {
	t.Helper()
	envelope := exactPaidEnvelopeFromStoredV1(t, anchor)
	payload, _ := envelope.effectPayloadV1()
	payloadFields, err := payload.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	locator, _ := envelope.locatorV1()
	locatorFields, err := locator.fieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	mutate(&payloadFields, &locatorFields)
	payload, err = workflow.NewEffectPayloadV2(payloadFields)
	if err != nil {
		t.Fatal(err)
	}
	locator, err = newExactPaidProtectedInvoiceLocatorV1(locatorFields)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err = newExactPaidProtectedEffectEnvelopeV1(payload, locator)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := envelope.canonicalCopyV1()
	return replaceExactPaidStoredOutboxPayloadV1(t, anchor, raw)
}
