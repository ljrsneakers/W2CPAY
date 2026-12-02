package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestExactPaidProductionOwnerEnvelopeMatchesFrozenA1V1(t *testing.T) {
	fixture := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	mechanics, err := deriveExactPaidOwnerMechanicsV1(fixture.tx.handle, fixture.tx.source.Durable)
	if err != nil {
		t.Fatal(err)
	}
	candidateMechanics, err := deriveExactPaidOwnerMechanicsCandidateA35V1(fixture.tx.handle, fixture.tx.source.Durable)
	if err != nil {
		t.Fatal(err)
	}
	production, productionFields, err := buildExactPaidOwnerSourceEnvelopeV1(
		exactPaidOwnerLookupV1{businessRootID: "root.finality.primary", effectID: strings.Repeat("e", 64)},
		fixture.tx.handle,
		exactPaidOwnerSourceV1{durable: fixture.tx.source.Durable, mechanics: mechanics},
		fixture.tx.lockedInvoice,
	)
	if err != nil {
		t.Fatal(err)
	}
	candidate, candidateFields, err := buildExactPaidOwnerSourceEnvelopeCandidateA1V1(
		exactPaidOwnerProvisionerCandidateA1LookupV1{BusinessRootID: "root.finality.primary", EffectID: strings.Repeat("e", 64)},
		fixture.tx.handle,
		exactPaidOwnerProvisionerCandidateA1SourceV1{Durable: fixture.tx.source.Durable, Mechanics: candidateMechanics},
		fixture.tx.lockedInvoice,
	)
	if err != nil {
		t.Fatal(err)
	}
	productionRaw, productionRawErr := production.canonicalCopyV1()
	candidateRaw, candidateRawErr := candidate.canonicalCopyV1()
	productionSHA, productionSHAErr := production.sha256V1()
	candidateSHA, candidateSHAErr := candidate.sha256V1()
	if productionRawErr != nil || candidateRawErr != nil || productionSHAErr != nil || candidateSHAErr != nil ||
		!bytes.Equal(productionRaw, candidateRaw) || productionSHA != candidateSHA ||
		productionFields != candidateFields {
		t.Fatalf("production envelope parity failed: raw-errors=%v/%v sha-errors=%v/%v", productionRawErr, candidateRawErr, productionSHAErr, candidateSHAErr)
	}
}

func TestExactPaidProductionOwnerEnvelopeRejectsSourceAndInvoiceSplicesV1(t *testing.T) {
	fixture := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	mechanics, err := deriveExactPaidOwnerMechanicsV1(fixture.tx.handle, fixture.tx.source.Durable)
	if err != nil {
		t.Fatal(err)
	}
	lookup := exactPaidOwnerLookupV1{businessRootID: "root.finality.primary", effectID: strings.Repeat("e", 64)}
	source := exactPaidOwnerSourceV1{durable: fixture.tx.source.Durable, mechanics: mechanics}

	splicedMechanics := mechanics
	splicedMechanics.nextAggregateStateSHA256 = strings.Repeat("1", 64)
	if _, _, err := buildExactPaidOwnerSourceEnvelopeV1(lookup, fixture.tx.handle,
		exactPaidOwnerSourceV1{durable: source.durable, mechanics: splicedMechanics}, fixture.tx.lockedInvoice,
	); !errors.Is(err, errExactPaidOwnerEnvelopeV1) {
		t.Fatalf("mechanics splice accepted: %v", err)
	}
	splicedInvoice := fixture.tx.lockedInvoice
	splicedInvoice.IntentID = "intent.other"
	if _, _, err := buildExactPaidOwnerSourceEnvelopeV1(lookup, fixture.tx.handle, source, splicedInvoice); !errors.Is(err, errExactPaidOwnerEnvelopeV1) {
		t.Fatalf("Invoice splice accepted: %v", err)
	}
}
