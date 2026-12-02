package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

var errExactPaidOwnerEnvelopeV1 = errors.New("exact-paid owner envelope invariant")

type exactPaidOwnerLookupV1 struct {
	businessRootID string
	effectID       string
}

// buildExactPaidOwnerSourceEnvelopeV1 binds a projected, owner-locked source
// to the separately locked Invoice predecessor. It is pure: it neither loads
// nor persists the resulting canonical envelope.
func buildExactPaidOwnerSourceEnvelopeV1(
	lookup exactPaidOwnerLookupV1,
	handle workflow.EffectHandleV2,
	source exactPaidOwnerSourceV1,
	lockedInvoice exactPaidProtectedInvoiceLocatorFieldsV1,
) (exactPaidProtectedEffectEnvelopeV1, workflow.EffectPayloadFieldsV2, error) {
	root, effectID, handleErr := handle.FieldsV2()
	durableFields, durableErr := source.durable.FieldsV2()
	derived, deriveErr := deriveExactPaidOwnerMechanicsV1(handle, source.durable)
	if handleErr != nil || durableErr != nil || deriveErr != nil ||
		root != lookup.businessRootID ||
		!exactPaidConstantStringV1(effectID, lookup.effectID) ||
		lockedInvoice.IntentID != durableFields.IntentID ||
		!sameExactPaidOwnerMechanicsV1(source.mechanics, derived) {
		return exactPaidProtectedEffectEnvelopeV1{}, workflow.EffectPayloadFieldsV2{}, errExactPaidOwnerEnvelopeV1
	}
	payload, mechanics, payloadErr := buildExactPaidOwnerPayloadV1(handle, source.durable)
	if payloadErr != nil || !sameExactPaidOwnerMechanicsV1(mechanics, source.mechanics) {
		return exactPaidProtectedEffectEnvelopeV1{}, workflow.EffectPayloadFieldsV2{}, errExactPaidOwnerEnvelopeV1
	}
	fields, fieldsErr := payload.FieldsV2()
	locator, locatorErr := newExactPaidProtectedInvoiceLocatorV1(lockedInvoice)
	if fieldsErr != nil || locatorErr != nil {
		return exactPaidProtectedEffectEnvelopeV1{}, workflow.EffectPayloadFieldsV2{}, errExactPaidOwnerEnvelopeV1
	}
	envelope, envelopeErr := newExactPaidProtectedEffectEnvelopeV1(payload, locator)
	if envelopeErr != nil {
		return exactPaidProtectedEffectEnvelopeV1{}, workflow.EffectPayloadFieldsV2{}, errExactPaidOwnerEnvelopeV1
	}
	return envelope, fields, nil
}
