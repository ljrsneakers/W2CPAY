package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

func TestExactPaidProtectedEffectEnvelopeGoldenV1(t *testing.T) {
	effectPayload, locator := exactPaidProtectedEffectEnvelopeFixtureV1(t, "intent.v28.exact-paid.001")
	value, err := newExactPaidProtectedEffectEnvelopeV1(effectPayload, locator)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := value.canonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := value.sha256V1()
	if err != nil {
		t.Fatal(err)
	}
	const wantLength = 978
	const wantSHA256 = "564b9b3458291246464fc571cde162b9a1b31a5faf55d618161a5b792b1f828a"
	if len(raw) != wantLength || digest != wantSHA256 {
		t.Fatalf("protected effect envelope golden = len %d sha %s", len(raw), digest)
	}

	parsed, err := parseCanonicalExactPaidProtectedEffectEnvelopeV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsedRaw, _ := parsed.canonicalCopyV1()
	parsedSHA, _ := parsed.sha256V1()
	if !bytes.Equal(parsedRaw, raw) || parsedSHA != digest {
		t.Fatal("protected effect envelope roundtrip drifted")
	}
	effectSHA, locatorSHA, err := parsed.constituentSHA256V1()
	if err != nil {
		t.Fatal(err)
	}
	wantEffectSHA, _ := effectPayload.SHA256V2()
	wantLocatorSHA, _ := locator.sha256V1()
	if effectSHA != wantEffectSHA || locatorSHA != wantLocatorSHA {
		t.Fatal("protected effect envelope constituent digest drifted")
	}
	parsedEffect, err := parsed.effectPayloadV1()
	if err != nil {
		t.Fatal(err)
	}
	parsedLocator, err := parsed.locatorV1()
	if err != nil {
		t.Fatal(err)
	}
	parsedEffectSHA, _ := parsedEffect.SHA256V2()
	parsedLocatorSHA, _ := parsedLocator.sha256V1()
	if parsedEffectSHA != wantEffectSHA || parsedLocatorSHA != wantLocatorSHA {
		t.Fatal("protected effect envelope accessor drifted")
	}
}

func TestExactPaidProtectedEffectEnvelopeRejectsCrossIntentAndZeroConstituentsV1(t *testing.T) {
	effectPayload, locator := exactPaidProtectedEffectEnvelopeFixtureV1(t, "intent.v28.exact-paid.001")
	_, otherLocator := exactPaidProtectedEffectEnvelopeFixtureV1(t, "intent.v28.exact-paid.002")
	for name, candidate := range map[string]struct {
		effect  workflow.EffectPayloadV2
		locator exactPaidProtectedInvoiceLocatorV1
	}{
		"cross intent": {effectPayload, otherLocator},
		"zero effect":  {workflow.EffectPayloadV2{}, locator},
		"zero locator": {effectPayload, exactPaidProtectedInvoiceLocatorV1{}},
	} {
		if _, err := newExactPaidProtectedEffectEnvelopeV1(candidate.effect, candidate.locator); !errors.Is(err, errExactPaidProtectedEffectEnvelopeV1) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}

func TestExactPaidProtectedEffectEnvelopeRejectsNoncanonicalWireV1(t *testing.T) {
	effectPayload, locator := exactPaidProtectedEffectEnvelopeFixtureV1(t, "intent.v28.exact-paid.001")
	value, err := newExactPaidProtectedEffectEnvelopeV1(effectPayload, locator)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := value.canonicalCopyV1()
	domainEnd := 4 + len(exactPaidProtectedEffectEnvelopeDomainV1)
	effectEnd := domainEnd + 4
	effectLength := int(uint32(raw[domainEnd])<<24 | uint32(raw[domainEnd+1])<<16 | uint32(raw[domainEnd+2])<<8 | uint32(raw[domainEnd+3]))
	effectEnd += effectLength

	invalid := map[string][]byte{
		"empty":        nil,
		"effect only":  mustExactPaidEffectPayloadRawV1(t, effectPayload),
		"locator only": mustExactPaidLocatorRawV1(t, locator),
		"trailing":     append(append([]byte(nil), raw...), 0),
		"truncated":    append([]byte(nil), raw[:len(raw)-1]...),
		"oversized":    make([]byte, exactPaidProtectedEffectEnvelopeMaxV1+1),
	}
	domainBit := append([]byte(nil), raw...)
	domainBit[4] ^= 1
	invalid["domain"] = domainBit
	effectBit := append([]byte(nil), raw...)
	effectBit[domainEnd+4] ^= 1
	invalid["effect"] = effectBit
	locatorBit := append([]byte(nil), raw...)
	locatorBit[effectEnd+4] ^= 1
	invalid["locator"] = locatorBit
	nullLength := append([]byte(nil), raw...)
	copy(nullLength[domainEnd:domainEnd+4], []byte{0xff, 0xff, 0xff, 0xff})
	invalid["null length"] = nullLength

	for name, candidate := range invalid {
		if _, err := parseCanonicalExactPaidProtectedEffectEnvelopeV1(candidate); !errors.Is(err, errExactPaidProtectedEffectEnvelopeV1) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}

func TestExactPaidProtectedEffectEnvelopeDetectsInternalBindingDriftV1(t *testing.T) {
	effectPayload, locator := exactPaidProtectedEffectEnvelopeFixtureV1(t, "intent.v28.exact-paid.001")
	valid, err := newExactPaidProtectedEffectEnvelopeV1(effectPayload, locator)
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*exactPaidProtectedEffectEnvelopeV1){
		"raw":         func(v *exactPaidProtectedEffectEnvelopeV1) { v.binding.raw[5] ^= 1 },
		"sha":         func(v *exactPaidProtectedEffectEnvelopeV1) { v.binding.sha = strings.Repeat("0", 64) },
		"effect sha":  func(v *exactPaidProtectedEffectEnvelopeV1) { v.binding.effectSHA = strings.Repeat("0", 64) },
		"locator sha": func(v *exactPaidProtectedEffectEnvelopeV1) { v.binding.locatorSHA = strings.Repeat("0", 64) },
		"locator": func(v *exactPaidProtectedEffectEnvelopeV1) {
			_, replacement := exactPaidProtectedEffectEnvelopeFixtureV1(t, "intent.v28.exact-paid.002")
			v.binding.locator = replacement
		},
	}
	for name, mutate := range mutations {
		candidate := valid
		candidate.binding = &exactPaidProtectedEffectEnvelopeBindingV1{
			effectPayload: valid.binding.effectPayload,
			locator:       valid.binding.locator,
			raw:           append([]byte(nil), valid.binding.raw...),
			sha:           valid.binding.sha,
			effectSHA:     valid.binding.effectSHA,
			locatorSHA:    valid.binding.locatorSHA,
		}
		mutate(&candidate)
		if _, err := candidate.canonicalCopyV1(); !errors.Is(err, errExactPaidProtectedEffectEnvelopeV1) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}

func TestExactPaidProtectedEffectEnvelopeSurfaceStaysPrivateAndCarrierUnassignedV1(t *testing.T) {
	if _, err := (exactPaidProtectedEffectEnvelopeV1{}).effectPayloadV1(); !errors.Is(err, errExactPaidProtectedEffectEnvelopeV1) {
		t.Fatalf("zero envelope error = %v", err)
	}
	typeOf := reflect.TypeOf(exactPaidProtectedEffectEnvelopeBindingV1{})
	want := []string{"effectPayload", "locator", "raw", "sha", "effectSHA", "locatorSHA"}
	if typeOf.NumField() != len(want) {
		t.Fatalf("binding fields = %d; want %d", typeOf.NumField(), len(want))
	}
	for index, name := range want {
		if typeOf.Field(index).Name != name {
			t.Fatalf("binding field %d = %s; want %s", index, typeOf.Field(index).Name, name)
		}
	}
	if err := exactPaidProtectedInvoiceLocatorCarrierApprovalV1(); !errors.Is(err, errExactPaidProtectedInvoiceLocatorCarrierV1) {
		t.Fatalf("carrier approval = %v", err)
	}
	anchorType := reflect.TypeOf(exactPaidSealedAuthorityAnchorV1{})
	if _, ok := anchorType.FieldByName("Envelope"); ok {
		t.Fatal("unassigned protected effect envelope escaped into sealed authority mapper")
	}
}

func exactPaidProtectedEffectEnvelopeFixtureV1(
	t *testing.T,
	intentID string,
) (workflow.EffectPayloadV2, exactPaidProtectedInvoiceLocatorV1) {
	t.Helper()
	effectPayload, err := workflow.NewEffectPayloadV2(workflow.EffectPayloadFieldsV2{
		Schema: workflow.EffectPayloadSchemaV2, BusinessRootID: "root.finality.primary",
		EffectID: strings.Repeat("e", 64), IntentID: intentID,
		DurableIntentSHA256: strings.Repeat("a", 64), MutationRequestSHA256: strings.Repeat("b", 64),
		OperationID: "operation.v28.exact-paid", OperationKind: workflow.EffectOperationV2,
		TargetAggregateID: "journal.finality.primary", ExpectedAggregateVersion: 7,
		ExpectedAggregateStateSHA256: strings.Repeat("c", 64), NextAggregateVersion: 8,
		NextAggregateStateSHA256: strings.Repeat("d", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	locator, err := newExactPaidProtectedInvoiceLocatorV1(exactPaidProtectedInvoiceLocatorFieldsV1{
		IntentID: intentID, InvoiceID: mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000602"),
		ExpectedInvoiceVersion: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	return effectPayload, locator
}

func mustExactPaidEffectPayloadRawV1(t *testing.T, value workflow.EffectPayloadV2) []byte {
	t.Helper()
	raw, err := value.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustExactPaidLocatorRawV1(t *testing.T, value exactPaidProtectedInvoiceLocatorV1) []byte {
	t.Helper()
	raw, err := value.canonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
