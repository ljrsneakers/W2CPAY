package finalityanchorwitnessadmissionv2

import (
	"bytes"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

const resolverExpectedDomainV2 = "W2CPAY_FINALITY_ANCHOR_WITNESS_EXPECTED_CONSUMPTION_V2"
const resolverIntentDomainV2 = "W2CPAY_FINALITY_ANCHOR_WITNESS_LOCKED_INTENT_V2"
const resolverOutcomeDomainV2 = "W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2"

func NewExpectedConsumptionV2(record finalityanchorexactledgerv2.RecordV2) (ExpectedConsumptionV2, error) {
	identity, recordRaw, err := consumptionRecordIdentityFromRecordV2(record)
	if err != nil {
		return ExpectedConsumptionV2{}, failV2(FailureCanonicalV2)
	}
	binding := &expectedConsumptionBindingV2{record: record, identity: identity}
	binding.seal = sealV2([]byte(resolverExpectedDomainV2), mustJSONV2(identity), recordRaw)
	return ExpectedConsumptionV2{binding: binding}, nil
}

func (value ExpectedConsumptionV2) snapshotV2() (
	consumptionRecordIdentityV2,
	finalityanchorexactledgerv2.RecordV2,
	error,
) {
	if value.binding == nil {
		return consumptionRecordIdentityV2{}, finalityanchorexactledgerv2.RecordV2{}, failV2(FailureCanonicalV2)
	}
	identity, recordRaw, err := consumptionRecordIdentityFromRecordV2(value.binding.record)
	if err != nil || identity != value.binding.identity ||
		!constantStringV2(value.binding.seal, sealV2([]byte(resolverExpectedDomainV2), mustJSONV2(identity), recordRaw)) {
		return consumptionRecordIdentityV2{}, finalityanchorexactledgerv2.RecordV2{}, failV2(FailureCanonicalV2)
	}
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	if err != nil {
		return consumptionRecordIdentityV2{}, finalityanchorexactledgerv2.RecordV2{}, failV2(FailureCanonicalV2)
	}
	return identity, record, nil
}

func NewLockedConsumptionIntentV2(fields LockedConsumptionIntentFieldsV2) (LockedConsumptionIntentV2, error) {
	requestRaw := cloneBytesV2(fields.CanonicalRequestRaw)
	recordRaw := cloneBytesV2(fields.ObservedRecordRaw)
	request, requestErr := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	requestDigest, requestDigestErr := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	record, recordErr := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	identity, observedRaw, identityErr := consumptionRecordIdentityFromRecordV2(record)
	if requestErr != nil || requestDigestErr != nil || recordErr != nil || identityErr != nil ||
		len(requestRaw) == 0 || len(requestRaw) > MaximumDocumentV2 ||
		len(recordRaw) == 0 || len(recordRaw) > MaximumDocumentV2 ||
		!validIdentifierV2(fields.IntentID) || !validIdentifierV2(fields.EffectID) ||
		!validNonzeroDigestV2(fields.DurableIntentSHA256) ||
		!validIdentifierV2(fields.PrincipalID) || !validNonzeroDigestV2(fields.ObservedRecordSHA256) ||
		!validNonzeroDigestV2(fields.WitnessEndpointPolicySHA256) || !validCounterV2(fields.WitnessPolicyRevision) ||
		(fields.Phase != IntentPhaseResolveOnlyV2 && fields.Phase != IntentPhaseConsumedV2) ||
		fields.PrincipalID != identity.PrincipalID || fields.StateNamespace != identity.StateNamespace ||
		fields.Operation != identity.Operation || fields.IdempotencyKey != identity.IdempotencyKey ||
		fields.StateNamespace != request.StateNamespace || fields.Operation != request.Operation ||
		fields.IdempotencyKey != request.IdempotencyKey ||
		!constantStringV2(fields.MutationRequestSHA256, requestDigest) ||
		!constantStringV2(fields.MutationRequestSHA256, identity.MutationRequestSHA256) ||
		!constantStringV2(fields.ObservedRecordSHA256, identity.RecordSHA256) ||
		!bytes.Equal(recordRaw, observedRaw) {
		return LockedConsumptionIntentV2{}, failV2(FailureIntentV2)
	}
	fields.CanonicalRequestRaw = nil
	fields.ObservedRecordRaw = nil
	binding := &lockedConsumptionIntentBindingV2{fields: fields, requestRaw: requestRaw, record: record}
	binding.seal = sealV2([]byte(resolverIntentDomainV2), mustJSONV2(fields), requestRaw, recordRaw)
	return LockedConsumptionIntentV2{binding: binding}, nil
}

func (value LockedConsumptionIntentV2) snapshotV2() (
	LockedConsumptionIntentFieldsV2,
	[]byte,
	finalityanchorexactledgerv2.RecordV2,
	error,
) {
	if value.binding == nil {
		return LockedConsumptionIntentFieldsV2{}, nil, finalityanchorexactledgerv2.RecordV2{}, failV2(FailureInternalV2)
	}
	recordRaw, recordErr := value.binding.record.CanonicalCopyV2()
	if recordErr != nil ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte(resolverIntentDomainV2), mustJSONV2(value.binding.fields), value.binding.requestRaw, recordRaw,
		)) {
		return LockedConsumptionIntentFieldsV2{}, nil, finalityanchorexactledgerv2.RecordV2{}, failV2(FailureInternalV2)
	}
	fields := value.binding.fields
	fields.CanonicalRequestRaw = nil
	fields.ObservedRecordRaw = nil
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	if err != nil {
		return LockedConsumptionIntentFieldsV2{}, nil, finalityanchorexactledgerv2.RecordV2{}, failV2(FailureInternalV2)
	}
	return fields, cloneBytesV2(value.binding.requestRaw), record, nil
}

func (value LockedConsumptionIntentV2) SHA256V2() (string, error) {
	if _, _, _, err := value.snapshotV2(); err != nil {
		return "", err
	}
	return value.binding.seal, nil
}

// DurableIntentSHA256V2 returns the original canonical DurableIntentV2
// identity, which is deliberately distinct from SHA256V2's locked-intent seal.
func (value LockedConsumptionIntentV2) DurableIntentSHA256V2() (string, error) {
	fields, _, _, err := value.snapshotV2()
	if err != nil {
		return "", err
	}
	return fields.DurableIntentSHA256, nil
}

// StoredConsumptionOutcomeSHA256V2 computes the canonical durable outcome
// commitment that a Store persists in the same atomic consume statement.
func StoredConsumptionOutcomeSHA256V2(fields StoredConsumptionFieldsV2) (string, error) {
	recordRaw := cloneBytesV2(fields.RecordRaw)
	beforeRaw := cloneBytesV2(fields.BeforeStateRaw)
	afterRaw := cloneBytesV2(fields.AfterStateRaw)
	outboxRaw := cloneBytesV2(fields.OutboxPayloadRaw)
	if len(recordRaw) == 0 || len(recordRaw) > MaximumDocumentV2 ||
		len(beforeRaw) == 0 || len(beforeRaw) > MaximumDocumentV2 ||
		len(afterRaw) == 0 || len(afterRaw) > MaximumDocumentV2 ||
		len(outboxRaw) == 0 || len(outboxRaw) > MaximumDocumentV2 {
		return "", failV2(FailureInternalV2)
	}
	fields.RecordRaw = nil
	fields.BeforeStateRaw = nil
	fields.AfterStateRaw = nil
	fields.OutboxPayloadRaw = nil
	fields.OutcomeSHA256 = ""
	return sealV2([]byte(resolverOutcomeDomainV2), mustJSONV2(fields), recordRaw, beforeRaw, afterRaw, outboxRaw), nil
}

func NewStoredConsumptionV2(fields StoredConsumptionFieldsV2) (StoredConsumptionV2, error) {
	recordRaw := cloneBytesV2(fields.RecordRaw)
	beforeRaw := cloneBytesV2(fields.BeforeStateRaw)
	afterRaw := cloneBytesV2(fields.AfterStateRaw)
	outboxRaw := cloneBytesV2(fields.OutboxPayloadRaw)
	record, recordErr := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	identity, exactRecordRaw, identityErr := consumptionRecordIdentityFromRecordV2(record)
	before, beforeErr := finalityanchorexactledgerv2.ParseCanonicalStateV2(beforeRaw)
	after, afterErr := finalityanchorexactledgerv2.ParseCanonicalStateV2(afterRaw)
	beforeFields, beforeFieldsErr := before.FieldsV2()
	afterFields, afterFieldsErr := after.FieldsV2()
	beforeDigest, beforeDigestErr := before.SHA256V2()
	afterDigest, afterDigestErr := after.SHA256V2()
	verifiedAt, verifiedOK := parseTimeV2(fields.VerifiedAt)
	validThrough, validThroughOK := parseTimeV2(fields.ValidThrough)
	admittedAt, admittedOK := parseTimeV2(fields.AdmittedAt)
	outcomeDigest, outcomeErr := StoredConsumptionOutcomeSHA256V2(fields)
	if recordErr != nil || identityErr != nil || beforeErr != nil || afterErr != nil ||
		beforeFieldsErr != nil || afterFieldsErr != nil || beforeDigestErr != nil || afterDigestErr != nil ||
		outcomeErr != nil || fields.Schema != StoredConsumptionSchemaV2 ||
		!validIdentifierV2(fields.IntentID) || !validIdentifierV2(fields.EffectID) ||
		!validIdentifierV2(fields.PrincipalID) || !validIdentifierV2(fields.StateNamespace) ||
		!validIdentifierV2(fields.IdempotencyKey) || !validIdentifierV2(fields.OutboxID) ||
		!validNonzeroDigestV2(fields.DurableIntentSHA256) || !validNonzeroDigestV2(fields.IntentSHA256) ||
		!validNonzeroDigestV2(fields.MutationRequestSHA256) ||
		!validNonzeroDigestV2(fields.WitnessEndpointPolicySHA256) || !validCounterV2(fields.WitnessPolicyRevision) ||
		!validNonzeroDigestV2(fields.RecordSHA256) || !validNonzeroDigestV2(fields.BeforeStateSHA256) ||
		!validNonzeroDigestV2(fields.AfterStateSHA256) || !validNonzeroDigestV2(fields.OutboxRecordSHA256) ||
		!validNonzeroDigestV2(fields.OutboxBeforeStateSHA256) || !validNonzeroDigestV2(fields.OutboxAfterStateSHA256) ||
		!validNonzeroDigestV2(fields.OutboxPayloadSHA256) || !validNonzeroDigestV2(fields.OutcomeSHA256) ||
		!validCounterV2(fields.OutboxPolicyRevision) || !verifiedOK || !validThroughOK || !admittedOK ||
		admittedAt.Before(verifiedAt) || !admittedAt.Before(validThrough) ||
		fields.PrincipalID != identity.PrincipalID || fields.StateNamespace != identity.StateNamespace ||
		fields.Operation != identity.Operation || fields.IdempotencyKey != identity.IdempotencyKey ||
		!constantStringV2(fields.MutationRequestSHA256, identity.MutationRequestSHA256) ||
		!constantStringV2(fields.RecordSHA256, identity.RecordSHA256) ||
		!constantStringV2(fields.BeforeStateSHA256, identity.BeforeStateSHA256) ||
		!constantStringV2(fields.AfterStateSHA256, identity.AfterStateSHA256) ||
		!constantStringV2(fields.BeforeStateSHA256, beforeDigest) ||
		!constantStringV2(fields.AfterStateSHA256, afterDigest) ||
		beforeFields.StateNamespace != fields.StateNamespace || afterFields.StateNamespace != fields.StateNamespace ||
		beforeFields.Sequence >= ^uint64(0) || afterFields.Sequence != beforeFields.Sequence+1 ||
		fields.OutboxIntentID != fields.IntentID || fields.OutboxEffectID != fields.EffectID ||
		!constantStringV2(fields.OutboxRecordSHA256, fields.RecordSHA256) ||
		fields.OutboxPolicyRevision != fields.WitnessPolicyRevision ||
		!constantStringV2(fields.OutboxBeforeStateSHA256, fields.BeforeStateSHA256) ||
		!constantStringV2(fields.OutboxAfterStateSHA256, fields.AfterStateSHA256) ||
		!constantStringV2(fields.OutboxPayloadSHA256, sha256V2(outboxRaw)) ||
		!constantStringV2(fields.OutcomeSHA256, outcomeDigest) ||
		!bytes.Equal(recordRaw, exactRecordRaw) {
		return StoredConsumptionV2{}, failV2(FailureInternalV2)
	}
	inputs, inputsErr := record.VerificationInputsV2()
	recordBeforeRaw, recordBeforeErr := inputs.BeforeStateCopyV2()
	recordAfterRaw, recordAfterErr := inputs.AfterStateCopyV2()
	if inputsErr != nil || recordBeforeErr != nil || recordAfterErr != nil ||
		!bytes.Equal(recordBeforeRaw, beforeRaw) || !bytes.Equal(recordAfterRaw, afterRaw) {
		return StoredConsumptionV2{}, failV2(FailureInternalV2)
	}
	fields.RecordRaw = nil
	fields.BeforeStateRaw = nil
	fields.AfterStateRaw = nil
	fields.OutboxPayloadRaw = nil
	binding := &storedConsumptionBindingV2{
		fields: fields, record: record, before: before, after: after,
		outboxRaw: cloneBytesV2(outboxRaw), admittedAt: admittedAt,
	}
	binding.seal = sealV2([]byte(resolverOutcomeDomainV2), mustJSONV2(fields), recordRaw, beforeRaw, afterRaw, outboxRaw)
	return StoredConsumptionV2{binding: binding}, nil
}

func (value StoredConsumptionV2) snapshotV2() (
	StoredConsumptionFieldsV2,
	finalityanchorexactledgerv2.RecordV2,
	finalityanchorexactledgerv2.StateV2,
	finalityanchorexactledgerv2.StateV2,
	error,
) {
	if value.binding == nil {
		return StoredConsumptionFieldsV2{}, finalityanchorexactledgerv2.RecordV2{},
			finalityanchorexactledgerv2.StateV2{}, finalityanchorexactledgerv2.StateV2{}, failV2(FailureInternalV2)
	}
	recordRaw, recordErr := value.binding.record.CanonicalCopyV2()
	beforeRaw, beforeErr := value.binding.before.CanonicalCopyV2()
	afterRaw, afterErr := value.binding.after.CanonicalCopyV2()
	if recordErr != nil || beforeErr != nil || afterErr != nil ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte(resolverOutcomeDomainV2), mustJSONV2(value.binding.fields), recordRaw, beforeRaw, afterRaw,
			value.binding.outboxRaw,
		)) {
		return StoredConsumptionFieldsV2{}, finalityanchorexactledgerv2.RecordV2{},
			finalityanchorexactledgerv2.StateV2{}, finalityanchorexactledgerv2.StateV2{}, failV2(FailureInternalV2)
	}
	fields := value.binding.fields
	fields.RecordRaw = nil
	fields.BeforeStateRaw = nil
	fields.AfterStateRaw = nil
	fields.OutboxPayloadRaw = nil
	record, recordParseErr := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	before, beforeParseErr := finalityanchorexactledgerv2.ParseCanonicalStateV2(beforeRaw)
	after, afterParseErr := finalityanchorexactledgerv2.ParseCanonicalStateV2(afterRaw)
	if recordParseErr != nil || beforeParseErr != nil || afterParseErr != nil {
		return StoredConsumptionFieldsV2{}, finalityanchorexactledgerv2.RecordV2{},
			finalityanchorexactledgerv2.StateV2{}, finalityanchorexactledgerv2.StateV2{}, failV2(FailureInternalV2)
	}
	return fields, record, before, after, nil
}

func (value StoredConsumptionV2) RecordV2() (finalityanchorexactledgerv2.RecordV2, error) {
	_, record, _, _, err := value.snapshotV2()
	return record, err
}

func (value StoredConsumptionV2) FieldsV2() (StoredConsumptionFieldsV2, error) {
	fields, _, _, _, err := value.snapshotV2()
	return fields, err
}

// DurableIntentSHA256V2 returns the sealed original DurableIntentV2 identity.
// It must not be confused with FieldsV2().IntentSHA256, which seals the locked
// consumption intent and therefore also commits to Record/phase material.
func (value StoredConsumptionV2) DurableIntentSHA256V2() (string, error) {
	fields, _, _, _, err := value.snapshotV2()
	if err != nil {
		return "", err
	}
	return fields.DurableIntentSHA256, nil
}

func (value StoredConsumptionV2) BeforeStateV2() (finalityanchorexactledgerv2.StateV2, error) {
	_, _, before, _, err := value.snapshotV2()
	return before, err
}

func (value StoredConsumptionV2) AfterStateV2() (finalityanchorexactledgerv2.StateV2, error) {
	_, _, _, after, err := value.snapshotV2()
	return after, err
}

func (value StoredConsumptionV2) AdmittedAtV2() (time.Time, error) {
	if _, _, _, _, err := value.snapshotV2(); err != nil {
		return time.Time{}, err
	}
	return value.binding.admittedAt, nil
}

func (value StoredConsumptionV2) OutboxPayloadCopyV2() ([]byte, error) {
	if _, _, _, _, err := value.snapshotV2(); err != nil {
		return nil, err
	}
	return cloneBytesV2(value.binding.outboxRaw), nil
}

func consumptionRecordIdentityFromRecordV2(record finalityanchorexactledgerv2.RecordV2) (
	consumptionRecordIdentityV2,
	[]byte,
	error,
) {
	recordRaw, recordErr := record.CanonicalCopyV2()
	recordDigest, recordDigestErr := record.SHA256V2()
	key, keyErr := record.KeyV2()
	keyFields, keyFieldsErr := key.FieldsV2()
	operation, operationErr := record.OperationV2()
	requestDigest, requestDigestErr := record.RequestSHA256V2()
	inputs, inputsErr := record.VerificationInputsV2()
	requestRaw, requestErr := inputs.CanonicalRequestCopyV2()
	beforeRaw, beforeErr := inputs.BeforeStateCopyV2()
	afterRaw, afterErr := inputs.AfterStateCopyV2()
	request, requestParseErr := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	before, beforeParseErr := finalityanchorexactledgerv2.ParseCanonicalStateV2(beforeRaw)
	after, afterParseErr := finalityanchorexactledgerv2.ParseCanonicalStateV2(afterRaw)
	beforeDigest, beforeDigestErr := before.SHA256V2()
	afterDigest, afterDigestErr := after.SHA256V2()
	if recordErr != nil || recordDigestErr != nil || keyErr != nil || keyFieldsErr != nil ||
		operationErr != nil || requestDigestErr != nil || inputsErr != nil || requestErr != nil ||
		beforeErr != nil || afterErr != nil || requestParseErr != nil || beforeParseErr != nil ||
		afterParseErr != nil || beforeDigestErr != nil || afterDigestErr != nil ||
		keyFields.IdempotencyKey != request.IdempotencyKey || operation != request.Operation ||
		request.StateNamespace == "" {
		return consumptionRecordIdentityV2{}, nil, failV2(FailureCanonicalV2)
	}
	return consumptionRecordIdentityV2{
		PrincipalID: keyFields.PrincipalID, IdempotencyKey: keyFields.IdempotencyKey,
		StateNamespace: request.StateNamespace, Operation: operation,
		MutationRequestSHA256: requestDigest, RecordSHA256: recordDigest,
		BeforeStateSHA256: beforeDigest, AfterStateSHA256: afterDigest,
	}, recordRaw, nil
}

func newConsumptionResolutionV2(
	status ConsumptionResolutionStatusV2,
	record finalityanchorexactledgerv2.RecordV2,
	stored StoredConsumptionV2,
) ConsumptionResolutionV2 {
	var recordRaw []byte
	var storedSeal string
	switch status {
	case ResolutionRolledBackResolveOnlyV2:
		recordRaw, _ = record.CanonicalCopyV2()
		if len(recordRaw) == 0 || stored.binding != nil {
			return ConsumptionResolutionV2{}
		}
	case ResolutionExactConsumedV2:
		fields, storedRecord, _, _, err := stored.snapshotV2()
		if err != nil || fields.OutcomeSHA256 == "" {
			return ConsumptionResolutionV2{}
		}
		record = storedRecord
		recordRaw, _ = record.CanonicalCopyV2()
		storedSeal = stored.binding.seal
	case ResolutionConflictManualV2, ResolutionUnavailableV2, ResolutionUnknownV2:
		if _, err := record.CanonicalCopyV2(); err == nil || stored.binding != nil {
			return ConsumptionResolutionV2{}
		}
		record = finalityanchorexactledgerv2.RecordV2{}
	default:
		return ConsumptionResolutionV2{}
	}
	binding := &consumptionResolutionBindingV2{status: status, record: record, stored: stored}
	binding.seal = sealV2([]byte(status), recordRaw, []byte(storedSeal))
	return ConsumptionResolutionV2{binding: binding}
}

func (value ConsumptionResolutionV2) validateSealV2() error {
	if value.binding == nil {
		return failV2(FailureInternalV2)
	}
	var recordRaw []byte
	var storedSeal string
	switch value.binding.status {
	case ResolutionRolledBackResolveOnlyV2:
		var err error
		recordRaw, err = value.binding.record.CanonicalCopyV2()
		if err != nil || value.binding.stored.binding != nil {
			return failV2(FailureInternalV2)
		}
	case ResolutionExactConsumedV2:
		_, storedRecord, _, _, err := value.binding.stored.snapshotV2()
		if err != nil {
			return failV2(FailureInternalV2)
		}
		recordRaw, err = value.binding.record.CanonicalCopyV2()
		storedRaw, storedRawErr := storedRecord.CanonicalCopyV2()
		if err != nil || storedRawErr != nil || !bytes.Equal(recordRaw, storedRaw) {
			return failV2(FailureInternalV2)
		}
		storedSeal = value.binding.stored.binding.seal
	case ResolutionConflictManualV2, ResolutionUnavailableV2, ResolutionUnknownV2:
		if _, err := value.binding.record.CanonicalCopyV2(); err == nil || value.binding.stored.binding != nil {
			return failV2(FailureInternalV2)
		}
	default:
		return failV2(FailureInternalV2)
	}
	if !constantStringV2(value.binding.seal, sealV2(
		[]byte(value.binding.status), recordRaw, []byte(storedSeal),
	)) {
		return failV2(FailureInternalV2)
	}
	return nil
}

func (value ConsumptionResolutionV2) StatusV2() (ConsumptionResolutionStatusV2, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.binding.status, nil
}

// RecordForLocalAdmissionV2 returns only the Store-pinned observed Record from
// a clean ROLLED_BACK_RESOLVE_ONLY result. It never returns caller-supplied
// bytes and is not a remote-mutation capability.
func (value ConsumptionResolutionV2) RecordForLocalAdmissionV2() (
	finalityanchorexactledgerv2.RecordV2,
	error,
) {
	if err := value.validateSealV2(); err != nil || value.binding.status != ResolutionRolledBackResolveOnlyV2 {
		return finalityanchorexactledgerv2.RecordV2{}, failV2(FailureInternalV2)
	}
	raw, _ := value.binding.record.CanonicalCopyV2()
	return finalityanchorexactledgerv2.ParseCanonicalRecordV2(raw)
}

func (value ConsumptionResolutionV2) StoredOutcomeV2() (StoredConsumptionV2, error) {
	if err := value.validateSealV2(); err != nil || value.binding.status != ResolutionExactConsumedV2 {
		return StoredConsumptionV2{}, failV2(FailureInternalV2)
	}
	fields, record, before, after, _ := value.binding.stored.snapshotV2()
	fields.RecordRaw, _ = record.CanonicalCopyV2()
	fields.BeforeStateRaw, _ = before.CanonicalCopyV2()
	fields.AfterStateRaw, _ = after.CanonicalCopyV2()
	fields.OutboxPayloadRaw = cloneBytesV2(value.binding.stored.binding.outboxRaw)
	return NewStoredConsumptionV2(fields)
}
