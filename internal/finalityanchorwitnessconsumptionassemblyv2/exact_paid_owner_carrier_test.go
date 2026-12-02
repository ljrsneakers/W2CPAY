package finalityanchorwitnessconsumptionassemblyv2

import (
	"strings"
	"testing"
)

func TestExactPaidProductionOwnerCarrierReplayMatchesCandidateA1V1(t *testing.T) {
	fixture := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	mechanics, err := deriveExactPaidOwnerMechanicsV1(fixture.tx.handle, fixture.tx.source.Durable)
	if err != nil {
		t.Fatal(err)
	}
	envelope, fields, err := buildExactPaidOwnerSourceEnvelopeV1(
		exactPaidOwnerLookupV1{businessRootID: "root.finality.primary", effectID: strings.Repeat("e", 64)},
		fixture.tx.handle,
		exactPaidOwnerSourceV1{durable: fixture.tx.source.Durable, mechanics: mechanics},
		fixture.tx.lockedInvoice,
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := envelope.canonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := envelope.sha256V1()
	if err != nil {
		t.Fatal(err)
	}
	production := exactPaidOwnerCarrierRowV1{
		effectID: fields.EffectID, intentID: fields.IntentID, outboxID: "outbox.production.v1",
		payloadRaw: append([]byte(nil), raw...), payloadSHA256: digest,
	}
	candidate := exactPaidOwnerProvisionerCandidateA1CarrierRowV1{
		EffectID: production.effectID, IntentID: production.intentID, OutboxID: production.outboxID,
		PayloadRaw: append([]byte(nil), production.payloadRaw...), PayloadSHA256: production.payloadSHA256,
	}
	if !exactPaidOwnerCarrierExactV1(production, fields.EffectID, fields.IntentID, raw, digest) ||
		!exactPaidOwnerProvisionerCandidateA1CarrierExactV1(candidate, fields.EffectID, fields.IntentID, raw, digest) {
		t.Fatal("production carrier replay rejected an A1-canonical exact row")
	}

	mutations := map[string]func(*exactPaidOwnerCarrierRowV1){
		"effect": func(value *exactPaidOwnerCarrierRowV1) { value.effectID = strings.Repeat("d", 64) },
		"intent": func(value *exactPaidOwnerCarrierRowV1) { value.intentID = "intent.other" },
		"outbox": func(value *exactPaidOwnerCarrierRowV1) { value.outboxID = " bad " },
		"raw":    func(value *exactPaidOwnerCarrierRowV1) { value.payloadRaw[0] ^= 1 },
		"digest": func(value *exactPaidOwnerCarrierRowV1) { value.payloadSHA256 = strings.Repeat("1", 64) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := production
			changed.payloadRaw = append([]byte(nil), production.payloadRaw...)
			mutate(&changed)
			if exactPaidOwnerCarrierExactV1(changed, fields.EffectID, fields.IntentID, raw, digest) {
				t.Fatal("carrier drift accepted")
			}
		})
	}
}
