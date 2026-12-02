package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

func TestExactPaidCarrierCandidateAPropagationEnvelopeGoldenV1(t *testing.T) {
	envelope := exactPaidCarrierCandidateAPropagationEnvelopeV1(t)
	raw, err := envelope.canonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := envelope.sha256V1()
	if err != nil {
		t.Fatal(err)
	}
	if gotLength, wantLength := len(raw), 970; gotLength != wantLength {
		t.Fatalf("candidate A propagation envelope length drifted: got %d want %d", gotLength, wantLength)
	}
	if gotDigest, wantDigest := digest, "98a14361c2deac6cb4733867e8039c192b180e5413218e5021a6ce1e80375848"; gotDigest != wantDigest {
		t.Fatalf("candidate A propagation envelope digest drifted: got %s want %s", gotDigest, wantDigest)
	}
	parsed, err := parseCanonicalExactPaidProtectedEffectEnvelopeV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsedRaw, err := parsed.canonicalCopyV1()
	if err != nil || !bytes.Equal(parsedRaw, raw) {
		t.Fatal("candidate A propagation envelope did not round-trip exactly")
	}
	if _, err := workflow.ParseCanonicalEffectPayloadV2(raw); !errors.Is(err, workflow.ErrPayloadInvariantV2) {
		t.Fatalf("binary exact-paid envelope entered generic Workflow payload route: %v", err)
	}
}

func exactPaidCarrierCandidateAPropagationEnvelopeV1(t *testing.T) exactPaidProtectedEffectEnvelopeV1 {
	t.Helper()
	payload, err := workflow.NewEffectPayloadV2(workflow.EffectPayloadFieldsV2{
		Schema:                       workflow.EffectPayloadSchemaV2,
		BusinessRootID:               "root.finality.primary",
		EffectID:                     strings.Repeat("b", 64),
		IntentID:                     "intent.candidate",
		DurableIntentSHA256:          strings.Repeat("a", 64),
		MutationRequestSHA256:        strings.Repeat("c", 64),
		OperationID:                  "operation.v28.exact-paid.candidate",
		OperationKind:                workflow.EffectOperationV2,
		TargetAggregateID:            "journal.finality.primary",
		ExpectedAggregateVersion:     7,
		ExpectedAggregateStateSHA256: strings.Repeat("1", 64),
		NextAggregateVersion:         8,
		NextAggregateStateSHA256:     strings.Repeat("2", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	locator, err := newExactPaidProtectedInvoiceLocatorV1(exactPaidProtectedInvoiceLocatorFieldsV1{
		IntentID:               "intent.candidate",
		InvoiceID:              mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000601"),
		ExpectedInvoiceVersion: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := newExactPaidProtectedEffectEnvelopeV1(payload, locator)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}
