package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

var errExactPaidSealedAuthorityV1 = errors.New("finality authority exact-paid sealed effect-to-Invoice mapper invariant")

// exactPaidGenerationBusinessFieldsV1 contains only the money-side facts and
// owner-generated identities consumed by the already frozen grouped plan. It
// deliberately has no caller-populated authority digest or business root.
type exactPaidGenerationBusinessFieldsV1 struct {
	InvoiceBefore schema56projection.ExactPaidInvoiceAuthoritySnapshotV1
	InvoicePaid   schema56projection.ExactPaidInvoiceAuthoritySnapshotV1
	Allocation    schema56projection.Allocation
	History       schema56projection.ExactPaidHistorySetFieldsV1
	Outbox        schema56projection.ExactPaidOutboxSetFieldsV1
	Hold          schema56projection.ExactPaidHoldCreationFieldsV1
}

// exactPaidSealedAuthorityAnchorV1 is a pure comparator bundle. A future
// source must independently reload each member under the reviewed database
// locks; accepting these sealed values here neither proves those locks nor
// grants a mutation capability.
type exactPaidSealedAuthorityAnchorV1 struct {
	Handle   workflow.EffectHandleV2
	Stored   finalityanchorwitnessadmissionv2.StoredConsumptionV2
	Consumed finalityanchorwitnessdispatchfencev2.ConsumedFenceV2
}

func validateV28ExactPaidFreshSealedEffectInvoiceTraceV1(
	trace exactPaidLockedFactsTraceV1,
	business exactPaidGenerationBusinessFieldsV1,
	anchor exactPaidSealedAuthorityAnchorV1,
) (exactPaidGenerationPlanV1, error) {
	fields, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor)
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidSealedAuthorityV1
	}
	plan, err := validateV28ExactPaidFreshLockedFactsTraceV1(trace, fields)
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidSealedAuthorityV1
	}
	return plan, nil
}

// mapV28ExactPaidSealedEffectInvoiceV1 replaces the old fixture-only authority
// strings with identities and digests revalidated from the exact immutable
// consumer-outbox payload. The caller supplies no payload, envelope, locator,
// raw bytes, or digest: all three canonical layers are reloaded through
// StoredConsumptionV2 and cross-checked against ConsumedFenceV2 and the fresh
// locked Invoice predecessor.
func mapV28ExactPaidSealedEffectInvoiceV1(
	business exactPaidGenerationBusinessFieldsV1,
	anchor exactPaidSealedAuthorityAnchorV1,
) (exactPaidGenerationPlanFieldsV1, error) {
	root, handleEffect, handleErr := anchor.Handle.FieldsV2()
	stored, storedErr := anchor.Stored.FieldsV2()
	outboxRaw, outboxRawErr := anchor.Stored.OutboxPayloadCopyV2()
	record, recordErr := anchor.Stored.RecordV2()
	recordSHA, recordSHAErr := record.SHA256V2()
	consumed, consumedErr := anchor.Consumed.FieldsV2()
	consumedSHA, consumedSHAErr := anchor.Consumed.SHA256V2()
	envelope, envelopeErr := parseCanonicalExactPaidProtectedEffectEnvelopeV1(outboxRaw)
	if handleErr != nil || storedErr != nil || outboxRawErr != nil || recordErr != nil ||
		recordSHAErr != nil || consumedErr != nil || consumedSHAErr != nil || envelopeErr != nil {
		return exactPaidGenerationPlanFieldsV1{}, errExactPaidSealedAuthorityV1
	}
	payload, payloadErr := envelope.effectPayloadV1()
	payloadFields, payloadFieldsErr := payload.FieldsV2()
	payloadSHA, payloadSHAErr := payload.SHA256V2()
	locator, locatorErr := envelope.locatorV1()
	locatorFields, locatorFieldsErr := locator.fieldsV1()
	envelopeRaw, envelopeRawErr := envelope.canonicalCopyV1()
	envelopeSHA, envelopeSHAErr := envelope.sha256V1()
	innerPayloadSHA, innerLocatorSHA, constituentErr := envelope.constituentSHA256V1()
	locatorSHA, locatorSHAErr := locator.sha256V1()
	if payloadErr != nil || payloadFieldsErr != nil || payloadSHAErr != nil || locatorErr != nil ||
		locatorFieldsErr != nil || envelopeRawErr != nil || envelopeSHAErr != nil || constituentErr != nil ||
		locatorSHAErr != nil {
		return exactPaidGenerationPlanFieldsV1{}, errExactPaidSealedAuthorityV1
	}

	if root != payloadFields.BusinessRootID || handleEffect != payloadFields.EffectID ||
		payloadFields.EffectID != stored.EffectID || payloadFields.EffectID != consumed.EffectID ||
		payloadFields.IntentID != stored.IntentID || payloadFields.IntentID != consumed.IntentID ||
		locatorFields.IntentID != payloadFields.IntentID ||
		payloadFields.DurableIntentSHA256 != stored.DurableIntentSHA256 ||
		payloadFields.DurableIntentSHA256 != consumed.DurableIntentSHA256 ||
		payloadFields.MutationRequestSHA256 != stored.MutationRequestSHA256 ||
		payloadFields.MutationRequestSHA256 != consumed.MutationRequestSHA256 ||
		stored.RecordSHA256 != recordSHA || stored.RecordSHA256 != consumed.RecordSHA256 ||
		stored.OutcomeSHA256 != consumed.StoredConsumptionOutcomeSHA256 ||
		!bytes.Equal(outboxRaw, envelopeRaw) || stored.OutboxPayloadSHA256 != envelopeSHA ||
		payloadSHA != innerPayloadSHA || locatorSHA != innerLocatorSHA ||
		locatorFields.InvoiceID != business.InvoiceBefore.ID || locatorFields.InvoiceID != business.InvoicePaid.ID ||
		locatorFields.ExpectedInvoiceVersion != business.InvoiceBefore.InvoiceVersion ||
		stored.OutboxIntentID != stored.IntentID || stored.OutboxEffectID != stored.EffectID ||
		stored.OutboxRecordSHA256 != stored.RecordSHA256 ||
		stored.OutboxPolicyRevision != stored.WitnessPolicyRevision ||
		stored.OutboxBeforeStateSHA256 != stored.BeforeStateSHA256 ||
		stored.OutboxAfterStateSHA256 != stored.AfterStateSHA256 {
		return exactPaidGenerationPlanFieldsV1{}, errExactPaidSealedAuthorityV1
	}

	fields := exactPaidGenerationPlanFieldsV1{
		Authority: exactPaidGenerationAuthorityV1{
			BusinessRootID:                       root,
			EffectID:                             stored.EffectID,
			IntentID:                             stored.IntentID,
			PaymentIntentID:                      business.InvoiceBefore.PaymentIntentID,
			ReservationID:                        business.Allocation.ReservationID,
			PaymentID:                            business.Outbox.PaymentID,
			OrderID:                              business.Outbox.OrderID,
			DurableIntentSHA256:                  stored.DurableIntentSHA256,
			MutationRequestSHA256:                stored.MutationRequestSHA256,
			ProtectedEffectPayloadSHA256:         payloadSHA,
			RecordSHA256:                         recordSHA,
			StoredConsumptionOutcomeSHA256:       stored.OutcomeSHA256,
			ConsumedFenceSHA256:                  consumedSHA,
			ProtectedConsumerOutboxID:            stored.OutboxID,
			ProtectedConsumerOutboxPayloadSHA256: envelopeSHA,
		},
		InvoiceBefore: business.InvoiceBefore,
		InvoicePaid:   business.InvoicePaid,
		Allocation:    business.Allocation,
		History:       business.History,
		Outbox:        business.Outbox,
		Hold:          business.Hold,
	}
	if !sameExactPaidGenerationFactsV1(fields) {
		return exactPaidGenerationPlanFieldsV1{}, errExactPaidSealedAuthorityV1
	}
	return fields, nil
}

func exactPaidGenerationBusinessFieldsFromPlanV1(
	fields exactPaidGenerationPlanFieldsV1,
) exactPaidGenerationBusinessFieldsV1 {
	return exactPaidGenerationBusinessFieldsV1{
		InvoiceBefore: fields.InvoiceBefore,
		InvoicePaid:   fields.InvoicePaid,
		Allocation:    fields.Allocation,
		History:       fields.History,
		Outbox:        fields.Outbox,
		Hold:          fields.Hold,
	}
}
