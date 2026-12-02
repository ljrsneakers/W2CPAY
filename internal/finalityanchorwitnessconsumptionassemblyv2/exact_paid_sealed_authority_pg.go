package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const exactPaidStoredConsumptionTimeLayoutV1 = "2006-01-02T15:04:05.000000Z"

var errExactPaidSealedAuthorityPGV1 = errors.New("exact-paid sealed PostgreSQL authority invariant")

func exactPaidReconstructStoredConsumedV1(raw exactPaidAdmissionFenceRawV1) (
	finalityanchorwitnessadmissionv2.StoredConsumptionV2,
	finalityanchorwitnessdispatchfencev2.ConsumedFenceV2,
	error,
) {
	if raw.journalPolicyRevision <= 0 || raw.outboxPolicyRevision <= 0 || raw.fencePolicyRevision <= 0 || raw.fencePhase != "CONSUMED" {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, errExactPaidSealedAuthorityPGV1
	}
	fields := finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2{
		Schema:   finalityanchorwitnessadmissionv2.StoredConsumptionSchemaV2,
		IntentID: raw.journalIntentID, DurableIntentSHA256: raw.journalDurableIntentSHA256,
		IntentSHA256: raw.journalLockedIntentSHA256, EffectID: raw.journalEffectID,
		PrincipalID: raw.journalPrincipalID, StateNamespace: raw.journalStateNamespace,
		Operation: raw.journalOperation, IdempotencyKey: raw.journalIdempotencyKey,
		MutationRequestSHA256: raw.journalMutationRequestSHA256, WitnessEndpointPolicySHA256: raw.journalEndpointPolicySHA256,
		WitnessPolicyRevision: uint64(raw.journalPolicyRevision), RecordRaw: raw.journalRecordRaw, RecordSHA256: raw.journalRecordSHA256,
		BeforeStateRaw: raw.transitionBeforeStateRaw, BeforeStateSHA256: raw.transitionBeforeStateSHA256,
		AfterStateRaw: raw.transitionAfterStateRaw, AfterStateSHA256: raw.transitionAfterStateSHA256,
		OutboxID: raw.outboxID, OutboxIntentID: raw.outboxIntentID, OutboxEffectID: raw.outboxEffectID,
		OutboxRecordSHA256: raw.outboxRecordSHA256, OutboxPolicyRevision: uint64(raw.outboxPolicyRevision),
		OutboxBeforeStateSHA256: raw.outboxBeforeStateSHA256, OutboxAfterStateSHA256: raw.outboxAfterStateSHA256,
		OutboxPayloadRaw: raw.outboxPayloadRaw, OutboxPayloadSHA256: raw.outboxPayloadSHA256,
		VerifiedAt:    raw.journalVerifiedAt.UTC().Format(exactPaidStoredConsumptionTimeLayoutV1),
		ValidThrough:  raw.journalValidThrough.UTC().Format(exactPaidStoredConsumptionTimeLayoutV1),
		AdmittedAt:    raw.journalAdmittedAt.UTC().Format(exactPaidStoredConsumptionTimeLayoutV1),
		OutcomeSHA256: raw.journalOutcomeSHA256,
	}
	computedOutcome, err := finalityanchorwitnessadmissionv2.StoredConsumptionOutcomeSHA256V2(fields)
	if err != nil || computedOutcome != raw.journalOutcomeSHA256 {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, errExactPaidSealedAuthorityPGV1
	}
	stored, err := finalityanchorwitnessadmissionv2.NewStoredConsumptionV2(fields)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, errExactPaidSealedAuthorityPGV1
	}
	armed, err := finalityanchorwitnessdispatchfencev2.ParseCanonicalArmedFenceV2(raw.fenceArmedRaw)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, errExactPaidSealedAuthorityPGV1
	}
	consumed, err := finalityanchorwitnessdispatchfencev2.ParseCanonicalConsumedFenceV2(armed, raw.fenceConsumedRaw)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, errExactPaidSealedAuthorityPGV1
	}
	storedFields, storedErr := stored.FieldsV2()
	consumedFields, consumedErr := consumed.FieldsV2()
	armedSHA, armedSHAErr := armed.SHA256V2()
	consumedSHA, consumedSHAErr := consumed.SHA256V2()
	if storedErr != nil || consumedErr != nil || armedSHAErr != nil || consumedSHAErr != nil ||
		armedSHA != raw.fenceArmedSHA256 || consumedSHA != raw.fenceConsumedSHA256 ||
		consumedFields.DurableIntentSHA256 != raw.fenceDurableIntentSHA256 || consumedFields.IntentID != raw.fenceIntentID ||
		consumedFields.EffectID != raw.fenceEffectID || consumedFields.PrincipalID != raw.fencePrincipalID ||
		consumedFields.WitnessNamespace != raw.fenceWitnessNamespace || consumedFields.Operation != raw.fenceOperation ||
		consumedFields.IdempotencyKey != raw.fenceIdempotencyKey || consumedFields.MutationRequestSHA256 != raw.fenceMutationRequestSHA256 ||
		consumedFields.WitnessEndpointManifestSHA256 != raw.fenceEndpointManifestSHA256 ||
		consumedFields.WitnessPolicyRevision != uint64(raw.fencePolicyRevision) ||
		consumedFields.CurrentWitnessPolicySHA256 != raw.fenceCurrentPolicySHA256 ||
		consumedFields.IntentID != storedFields.IntentID || consumedFields.EffectID != storedFields.EffectID ||
		consumedFields.DurableIntentSHA256 != storedFields.DurableIntentSHA256 ||
		consumedFields.MutationRequestSHA256 != storedFields.MutationRequestSHA256 ||
		consumedFields.RecordSHA256 != storedFields.RecordSHA256 ||
		consumedFields.StoredConsumptionOutcomeSHA256 != storedFields.OutcomeSHA256 ||
		consumedFields.RecordSHA256 != raw.fenceConsumedRecordSHA256 ||
		consumedFields.StoredConsumptionOutcomeSHA256 != raw.fenceStoredOutcomeSHA256 {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, errExactPaidSealedAuthorityPGV1
	}
	return stored, consumed, nil
}

func exactPaidSealedAuthorityAnchorFromCompleteV1(input exactPaidCompleteLockedFactsPGV1) (exactPaidSealedAuthorityAnchorV1, error) {
	if !sameExactPaidLockedFactsForPostLockV1(input.locked, input.reread.raw) {
		return exactPaidSealedAuthorityAnchorV1{}, errExactPaidSealedAuthorityPGV1
	}
	source := input.reread.raw
	envelope, err := parseCanonicalExactPaidProtectedEffectEnvelopeV1(source.carrier.payloadRaw)
	if err != nil {
		return exactPaidSealedAuthorityAnchorV1{}, errExactPaidSealedAuthorityPGV1
	}
	payload, err := envelope.effectPayloadV1()
	if err != nil {
		return exactPaidSealedAuthorityAnchorV1{}, errExactPaidSealedAuthorityPGV1
	}
	payloadFields, err := payload.FieldsV2()
	if err != nil || source.businessRoot.databaseRole == "" || !source.businessRoot.active ||
		source.businessRoot.runtimeMode != "WORKFLOW_AUTHORITY" || payloadFields.BusinessRootID != source.businessRoot.businessRootID ||
		payloadFields.EffectID != source.ownerSource.effectID {
		return exactPaidSealedAuthorityAnchorV1{}, errExactPaidSealedAuthorityPGV1
	}
	handle, err := workflow.NewEffectHandleV2(source.businessRoot.businessRootID, source.ownerSource.effectID)
	if err != nil {
		return exactPaidSealedAuthorityAnchorV1{}, errExactPaidSealedAuthorityPGV1
	}
	stored, consumed, err := exactPaidReconstructStoredConsumedV1(source.authorityFence)
	if err != nil {
		return exactPaidSealedAuthorityAnchorV1{}, err
	}
	return exactPaidSealedAuthorityAnchorV1{Handle: handle, Stored: stored, Consumed: consumed}, nil
}
