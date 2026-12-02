package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"
)

func TestV28ExactPaidProtectedInvoiceLocatorGoldenAndRoundTripV1(t *testing.T) {
	fields := exactPaidProtectedInvoiceLocatorFixtureV1(t)
	locator, err := newExactPaidProtectedInvoiceLocatorV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := locator.canonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := locator.sha256V1()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 120 {
		t.Fatalf("locator preimage length = %d; want 120", len(raw))
	}
	if digest != "77aeb5f2a90a8fbbc998288edd25a0f2da8e2806f860d2ba286781fdef860888" {
		t.Fatalf("locator SHA-256 = %s; want frozen golden", digest)
	}
	parsed, err := parseCanonicalExactPaidProtectedInvoiceLocatorV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsedFields, err := parsed.fieldsV1()
	if err != nil || parsedFields != fields {
		t.Fatalf("parsed fields = %#v, %v; want %#v", parsedFields, err, fields)
	}
	parsedRaw, _ := parsed.canonicalCopyV1()
	if !bytes.Equal(parsedRaw, raw) {
		t.Fatal("canonical locator round trip changed bytes")
	}
}

func TestV28ExactPaidProtectedInvoiceLocatorRejectsFieldAndWireDriftV1(t *testing.T) {
	valid := exactPaidProtectedInvoiceLocatorFixtureV1(t)
	fieldTests := []struct {
		name   string
		change func(*exactPaidProtectedInvoiceLocatorFieldsV1)
	}{
		{"empty intent", func(value *exactPaidProtectedInvoiceLocatorFieldsV1) { value.IntentID = "" }},
		{"uppercase intent", func(value *exactPaidProtectedInvoiceLocatorFieldsV1) { value.IntentID = "Intent.Bad" }},
		{"zero Invoice", func(value *exactPaidProtectedInvoiceLocatorFieldsV1) { value.InvoiceID = [16]byte{} }},
		{"zero version", func(value *exactPaidProtectedInvoiceLocatorFieldsV1) { value.ExpectedInvoiceVersion = 0 }},
		{"negative version", func(value *exactPaidProtectedInvoiceLocatorFieldsV1) { value.ExpectedInvoiceVersion = -1 }},
		{"version overflow", func(value *exactPaidProtectedInvoiceLocatorFieldsV1) {
			value.ExpectedInvoiceVersion = 9_223_372_036_854_775_805
		}},
	}
	for _, test := range fieldTests {
		t.Run(test.name, func(t *testing.T) {
			fields := valid
			test.change(&fields)
			if _, err := newExactPaidProtectedInvoiceLocatorV1(fields); !errors.Is(err, errExactPaidProtectedInvoiceLocatorV1) {
				t.Fatalf("error = %v; want locator invariant", err)
			}
		})
	}

	locator, err := newExactPaidProtectedInvoiceLocatorV1(valid)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := locator.canonicalCopyV1()
	wireTests := []struct {
		name   string
		change func([]byte) []byte
	}{
		{"empty", func([]byte) []byte { return nil }},
		{"trailing", func(value []byte) []byte { return append(value, 0) }},
		{"domain bit", func(value []byte) []byte { value[4] ^= 1; return value }},
		{"truncated", func(value []byte) []byte { return value[:len(value)-1] }},
		{"null length", func(value []byte) []byte { binary.BigEndian.PutUint32(value[:4], ^uint32(0)); return value }},
		{"oversize length", func(value []byte) []byte { binary.BigEndian.PutUint32(value[:4], uint32(len(value)+1)); return value }},
	}
	for _, test := range wireTests {
		t.Run(test.name, func(t *testing.T) {
			raw := append([]byte(nil), canonical...)
			raw = test.change(raw)
			if _, err := parseCanonicalExactPaidProtectedInvoiceLocatorV1(raw); !errors.Is(err, errExactPaidProtectedInvoiceLocatorV1) {
				t.Fatalf("error = %v; want locator invariant", err)
			}
		})
	}
}

func TestV28ExactPaidProtectedInvoiceLocatorSealAndCarrierStayFailClosedV1(t *testing.T) {
	locator, err := newExactPaidProtectedInvoiceLocatorV1(exactPaidProtectedInvoiceLocatorFixtureV1(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range []func(*exactPaidProtectedInvoiceLocatorV1){
		func(value *exactPaidProtectedInvoiceLocatorV1) { value.binding = nil },
		func(value *exactPaidProtectedInvoiceLocatorV1) { value.binding.raw[4] ^= 1 },
		func(value *exactPaidProtectedInvoiceLocatorV1) { value.binding.sha = "bad" },
		func(value *exactPaidProtectedInvoiceLocatorV1) { value.binding.fields.IntentID = "intent.spliced" },
	} {
		value := locator
		value.binding = &exactPaidProtectedInvoiceLocatorBindingV1{
			fields: locator.binding.fields,
			raw:    append([]byte(nil), locator.binding.raw...),
			sha:    locator.binding.sha,
		}
		corrupt(&value)
		if _, err := value.canonicalCopyV1(); !errors.Is(err, errExactPaidProtectedInvoiceLocatorV1) {
			t.Fatalf("corrupt locator error = %v; want locator invariant", err)
		}
	}
	if err := exactPaidProtectedInvoiceLocatorCarrierApprovalV1(); !errors.Is(err, errExactPaidProtectedInvoiceLocatorCarrierV1) {
		t.Fatalf("carrier approval = %v; want unassigned", err)
	}
	first := exactPaidProtectedInvoiceLocatorCarrierRequirementsV1()
	second := exactPaidProtectedInvoiceLocatorCarrierRequirementsV1()
	if len(first) != 8 || !reflect.DeepEqual(first, second) {
		t.Fatal("carrier requirement inventory drifted")
	}
	first[0] = "caller-mutated"
	if second[0] == first[0] {
		t.Fatal("carrier requirements leaked mutable inventory")
	}
}

func TestV28ExactPaidProtectedInvoiceLocatorSurfaceCannotCarryPaymentFactsOrEnterMapperV1(t *testing.T) {
	fieldsType := reflect.TypeOf(exactPaidProtectedInvoiceLocatorFieldsV1{})
	if fieldsType.NumField() != 3 {
		t.Fatalf("locator field count = %d; want 3", fieldsType.NumField())
	}
	for _, required := range []string{"IntentID", "InvoiceID", "ExpectedInvoiceVersion"} {
		if _, exists := fieldsType.FieldByName(required); !exists {
			t.Fatalf("locator field missing: %s", required)
		}
	}
	for _, forbidden := range []string{
		"BusinessRootID", "EffectID", "Operation", "Amount", "Status", "Asset", "TransactionID",
		"OwnerTime", "Payload", "Digest", "TargetAggregateID", "ExpectedAggregateVersion",
	} {
		if _, exists := fieldsType.FieldByName(forbidden); exists {
			t.Fatalf("caller-selected payment or generic Workflow field escaped: %s", forbidden)
		}
	}
	anchorType := reflect.TypeOf(exactPaidSealedAuthorityAnchorV1{})
	if _, exists := anchorType.FieldByName("Locator"); exists {
		t.Fatal("unassigned locator carrier escaped into sealed authority mapper")
	}
}

func exactPaidProtectedInvoiceLocatorFixtureV1(t *testing.T) exactPaidProtectedInvoiceLocatorFieldsV1 {
	t.Helper()
	return exactPaidProtectedInvoiceLocatorFieldsV1{
		IntentID:               "intent.v28.exact-paid.locator",
		InvoiceID:              mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000601"),
		ExpectedInvoiceVersion: 7,
	}
}
