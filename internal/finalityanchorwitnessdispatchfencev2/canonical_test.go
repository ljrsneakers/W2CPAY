package finalityanchorwitnessdispatchfencev2

import (
	"bytes"
	"testing"
)

func TestFenceSpecCanonicalRoundTripCopiesAndRejectsTamperV2(t *testing.T) {
	selector := selectorFixtureV2("canonical")
	spec, err := NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := spec.FieldsV2()
	if err != nil || fields.DurableIntentSHA256 != selector.DurableIntentSHA256 ||
		fields.IntentID != selector.IntentID || fields.EffectID != selector.EffectID ||
		fields.PrincipalID != selector.PrincipalID || fields.WitnessNamespace != selector.WitnessNamespace ||
		fields.Operation != selector.Operation || fields.IdempotencyKey != selector.IdempotencyKey ||
		fields.MutationRequestSHA256 != selector.MutationRequestSHA256 ||
		fields.WitnessEndpointManifestSHA256 != selector.WitnessEndpointManifestSHA256 ||
		fields.WitnessPolicyRevision != selector.WitnessPolicyRevision {
		t.Fatalf("fields=%+v err=%v", fields, err)
	}
	raw, _ := spec.CanonicalCopyV2()
	copyRaw, _ := spec.CanonicalCopyV2()
	copyRaw[0] ^= 1
	again, _ := spec.CanonicalCopyV2()
	if !bytes.Equal(raw, again) || bytes.Equal(copyRaw, again) {
		t.Fatal("canonical copy aliases sealed bytes")
	}
	parsed, err := ParseCanonicalFenceSpecV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsedRaw, _ := parsed.CanonicalCopyV2()
	if !bytes.Equal(raw, parsedRaw) {
		t.Fatal("round trip changed canonical bytes")
	}
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 1
	if _, err = ParseCanonicalFenceSpecV2(bad); err == nil {
		t.Fatal("tampered canonical spec accepted")
	}

	tampered := spec
	tampered.binding.digest = digestFixtureV2([]byte("wrong"))
	if _, err = tampered.FieldsV2(); err == nil {
		t.Fatal("tampered sealed spec accepted")
	}
}

func TestFenceSpecRejectsEveryInvalidSelectorClassV2(t *testing.T) {
	base := selectorFixtureV2("invalid")
	tests := []func(*FenceSpecFieldsV2){
		func(v *FenceSpecFieldsV2) { v.DurableIntentSHA256 = "bad" },
		func(v *FenceSpecFieldsV2) { v.IntentID = "x" },
		func(v *FenceSpecFieldsV2) { v.EffectID = zeroDigestV2 },
		func(v *FenceSpecFieldsV2) { v.PrincipalID = "BAD" },
		func(v *FenceSpecFieldsV2) { v.WitnessNamespace = "" },
		func(v *FenceSpecFieldsV2) { v.Operation = "resolve" },
		func(v *FenceSpecFieldsV2) { v.IdempotencyKey = "i" },
		func(v *FenceSpecFieldsV2) { v.MutationRequestSHA256 = "bad" },
		func(v *FenceSpecFieldsV2) { v.WitnessEndpointManifestSHA256 = zeroDigestV2 },
		func(v *FenceSpecFieldsV2) { v.WitnessPolicyRevision = 0 },
	}
	for index, mutate := range tests {
		fields := FenceSpecFieldsV2{
			DurableIntentSHA256: base.DurableIntentSHA256, IntentID: base.IntentID,
			EffectID: base.EffectID, PrincipalID: base.PrincipalID, WitnessNamespace: base.WitnessNamespace,
			Operation: base.Operation, IdempotencyKey: base.IdempotencyKey,
			MutationRequestSHA256:         base.MutationRequestSHA256,
			WitnessEndpointManifestSHA256: base.WitnessEndpointManifestSHA256,
			WitnessPolicyRevision:         base.WitnessPolicyRevision,
		}
		mutate(&fields)
		if _, err := fenceSpecFromDocumentV2(fenceSpecDocumentFromFieldsV2(fields)); err == nil {
			t.Fatalf("invalid selector class %d accepted", index)
		}
	}
}

func TestArmedFenceCanonicalRoundTripAndTamperRejectionV2(t *testing.T) {
	store, _ := consumptionStoreFixtureV2(t, "armed-canonical")
	kind, armed, _, err := store.slot.snapshotV2()
	if err != nil || kind != ConsumptionFenceArmedV2 {
		t.Fatalf("fixture kind=%s err=%v", kind, err)
	}
	raw, err := armed.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalArmedFenceV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsedRaw, _ := parsed.CanonicalCopyV2()
	if !bytes.Equal(raw, parsedRaw) {
		t.Fatal("armed round trip changed canonical bytes")
	}
	unknown := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"unknown":true}`)...)
	if _, err = ParseCanonicalArmedFenceV2(unknown); err == nil {
		t.Fatal("armed fence accepted an unknown field")
	}
	noncanonical := append([]byte(" "), raw...)
	if _, err = ParseCanonicalArmedFenceV2(noncanonical); err == nil {
		t.Fatal("armed fence accepted noncanonical JSON")
	}
	tamperedBinding := *armed.binding
	tamperedBinding.seal = digestFixtureV2([]byte("wrong-armed-seal"))
	if _, err = (ArmedFenceV2{binding: &tamperedBinding}).FieldsV2(); err == nil {
		t.Fatal("armed fence accepted a tampered seal")
	}
}

func TestConsumedFenceCanonicalRoundTripAndBindingTamperRejectionV2(t *testing.T) {
	store, stored := consumptionStoreFixtureV2(t, "consumed-canonical")
	_, armed, _, err := store.slot.snapshotV2()
	if err != nil {
		t.Fatal(err)
	}
	consumed, err := NewConsumedFenceV2(armed, stored)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := consumed.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalConsumedFenceV2(armed, raw)
	if err != nil {
		t.Fatal(err)
	}
	parsedRaw, _ := parsed.CanonicalCopyV2()
	if !bytes.Equal(raw, parsedRaw) {
		t.Fatal("consumed round trip changed canonical bytes")
	}
	unknown := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"unknown":true}`)...)
	if _, err = ParseCanonicalConsumedFenceV2(armed, unknown); err == nil {
		t.Fatal("consumed fence accepted an unknown field")
	}
	if _, err = ParseCanonicalConsumedFenceV2(armed, append([]byte("\n"), raw...)); err == nil {
		t.Fatal("consumed fence accepted noncanonical JSON")
	}
	otherStore, _ := consumptionStoreFixtureV2(t, "wrong-armed-canonical")
	_, otherArmed, _, otherErr := otherStore.slot.snapshotV2()
	if otherErr != nil {
		t.Fatal(otherErr)
	}
	if _, err = ParseCanonicalConsumedFenceV2(otherArmed, raw); err == nil {
		t.Fatal("consumed fence accepted the wrong armed identity")
	}

	for name, mutate := range map[string]func(*consumedFenceBindingV2){
		"record": func(binding *consumedFenceBindingV2) {
			binding.document.RecordSHA256 = digestFixtureV2([]byte("wrong-record"))
		},
		"outcome": func(binding *consumedFenceBindingV2) {
			binding.document.StoredConsumptionOutcomeSHA256 = digestFixtureV2([]byte("wrong-outcome"))
		},
		"seal": func(binding *consumedFenceBindingV2) {
			binding.seal = digestFixtureV2([]byte("wrong-consumed-seal"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			binding := *consumed.binding
			mutate(&binding)
			if _, err := (ConsumedFenceV2{binding: &binding}).FieldsV2(); err == nil {
				t.Fatalf("consumed fence accepted %s mutation", name)
			}
		})
	}
}
