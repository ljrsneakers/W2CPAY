package finalityanchorwitnessworkflowauthorityv2

import (
	"bytes"
	"errors"
	"testing"
)

func payloadFixtureV2() EffectPayloadFieldsV2 {
	return EffectPayloadFieldsV2{
		Schema: EffectPayloadSchemaV2, BusinessRootID: "root.finality.primary",
		EffectID: digestV2([]byte("effect")), IntentID: "intent.finality.primary",
		DurableIntentSHA256: digestV2([]byte("intent")), MutationRequestSHA256: digestV2([]byte("request")),
		OperationID: "operation.finality.primary", OperationKind: EffectOperationV2,
		TargetAggregateID: "journal.finality.primary", ExpectedAggregateVersion: 7,
		ExpectedAggregateStateSHA256: digestV2([]byte("before")), NextAggregateVersion: 8,
		NextAggregateStateSHA256: digestV2([]byte("after")),
	}
}

func TestEffectPayloadCanonicalRoundTripAndDefensiveCopyV2(t *testing.T) {
	value, err := NewEffectPayloadV2(payloadFixtureV2())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := value.CanonicalCopyV2()
	parsed, err := ParseCanonicalEffectPayloadV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := parsed.CanonicalCopyV2()
	if !bytes.Equal(raw, second) {
		t.Fatal("canonical round trip drift")
	}
	raw[0] ^= 1
	third, _ := value.CanonicalCopyV2()
	if bytes.Equal(raw, third) {
		t.Fatal("canonical storage aliased caller")
	}
	sha, _ := value.SHA256V2()
	if sha != digestV2(third) {
		t.Fatal("payload digest mismatch")
	}
}

func TestEffectPayloadRejectsNoncanonicalUnknownAndFieldDriftV2(t *testing.T) {
	value, _ := NewEffectPayloadV2(payloadFixtureV2())
	raw, _ := value.CanonicalCopyV2()
	for _, invalid := range [][]byte{
		append(append([]byte(nil), raw...), '\n'),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"unknown":1,"schema":`), 1),
		nil,
	} {
		if _, err := ParseCanonicalEffectPayloadV2(invalid); !errors.Is(err, ErrPayloadInvariantV2) {
			t.Fatalf("invalid accepted: %v", err)
		}
	}
	tests := []func(*EffectPayloadFieldsV2){
		func(v *EffectPayloadFieldsV2) { v.Schema = "wrong" },
		func(v *EffectPayloadFieldsV2) { v.EffectID = "0" },
		func(v *EffectPayloadFieldsV2) { v.OperationKind = "arbitrary" },
		func(v *EffectPayloadFieldsV2) { v.NextAggregateVersion = v.ExpectedAggregateVersion + 2 },
		func(v *EffectPayloadFieldsV2) { v.NextAggregateStateSHA256 = v.ExpectedAggregateStateSHA256 },
	}
	for _, mutate := range tests {
		fields := payloadFixtureV2()
		mutate(&fields)
		if _, err := NewEffectPayloadV2(fields); !errors.Is(err, ErrPayloadInvariantV2) {
			t.Fatalf("field drift accepted: %#v", fields)
		}
	}
}

func TestEffectHandleIsNarrowAndSealedV2(t *testing.T) {
	effect := digestV2([]byte("effect"))
	handle, err := NewEffectHandleV2("root.finality.primary", effect)
	if err != nil {
		t.Fatal(err)
	}
	root, gotEffect, err := handle.FieldsV2()
	if err != nil || root != "root.finality.primary" || gotEffect != effect {
		t.Fatalf("handle=%s/%s err=%v", root, gotEffect, err)
	}
	copyValue := handle
	copyValue.binding.seal = digestV2([]byte("tampered"))
	if _, _, err = handle.FieldsV2(); !errors.Is(err, ErrHandleInvariantV2) {
		t.Fatal("shared binding tamper accepted")
	}
	if _, err = NewEffectHandleV2("BAD", effect); !errors.Is(err, ErrHandleInvariantV2) {
		t.Fatal("invalid root accepted")
	}
}

func receiptFixtureV2() EffectReceiptFieldsV2 {
	return EffectReceiptFieldsV2{
		Schema: EffectReceiptSchemaV2, BusinessRootID: "root.finality.primary",
		EffectID: digestV2([]byte("effect")), IntentID: "intent.finality.primary",
		DurableIntentSHA256: digestV2([]byte("intent")), MutationRequestSHA256: digestV2([]byte("request")),
		PayloadSHA256: digestV2([]byte("payload")), RecordSHA256: digestV2([]byte("record")),
		StoredConsumptionOutcomeSHA256: digestV2([]byte("outcome")), ConsumedFenceSHA256: digestV2([]byte("fence")),
		TargetAggregateID: "journal.finality.primary", PreviousAggregateVersion: 7,
		PreviousAggregateStateSHA256: digestV2([]byte("before")), AppliedAggregateVersion: 8,
		AppliedAggregateStateSHA256: digestV2([]byte("after")), AppliedAt: "2026-08-12T12:00:00.000000Z",
	}
}

func TestEffectReceiptBindsLaterAuthorityFactsAndReplaysExactlyV2(t *testing.T) {
	receipt, err := NewEffectReceiptV2(receiptFixtureV2())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := receipt.CanonicalCopyV2()
	replayed, err := ParseCanonicalEffectReceiptV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := replayed.CanonicalCopyV2()
	if !bytes.Equal(raw, second) {
		t.Fatal("receipt replay drift")
	}
	sha, _ := replayed.SHA256V2()
	if sha != digestV2(raw) {
		t.Fatal("receipt digest mismatch")
	}
}

func TestEffectReceiptRejectsAuthorityAndTransitionDriftV2(t *testing.T) {
	tests := []func(*EffectReceiptFieldsV2){
		func(v *EffectReceiptFieldsV2) { v.RecordSHA256 = "0" },
		func(v *EffectReceiptFieldsV2) { v.StoredConsumptionOutcomeSHA256 = "0" },
		func(v *EffectReceiptFieldsV2) { v.ConsumedFenceSHA256 = "0" },
		func(v *EffectReceiptFieldsV2) { v.AppliedAggregateVersion++ },
		func(v *EffectReceiptFieldsV2) { v.AppliedAggregateStateSHA256 = v.PreviousAggregateStateSHA256 },
		func(v *EffectReceiptFieldsV2) { v.AppliedAt = "2026-08-12T12:00:00Z" },
	}
	for _, mutate := range tests {
		fields := receiptFixtureV2()
		mutate(&fields)
		if _, err := NewEffectReceiptV2(fields); !errors.Is(err, ErrReceiptInvariantV2) {
			t.Fatalf("receipt drift accepted: %#v", fields)
		}
	}
	receipt, _ := NewEffectReceiptV2(receiptFixtureV2())
	raw, _ := receipt.CanonicalCopyV2()
	if _, err := ParseCanonicalEffectReceiptV2(append(raw, '\n')); !errors.Is(err, ErrReceiptInvariantV2) {
		t.Fatal("noncanonical receipt accepted")
	}
}
