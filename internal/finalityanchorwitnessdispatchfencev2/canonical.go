package finalityanchorwitnessdispatchfencev2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

var identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var zeroDigestV2 = strings.Repeat("0", sha256.Size*2)

func NewFenceSpecV2(selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2) (FenceSpecV2, error) {
	fields := FenceSpecFieldsV2{
		DurableIntentSHA256: selector.DurableIntentSHA256, IntentID: selector.IntentID,
		EffectID: selector.EffectID, PrincipalID: selector.PrincipalID,
		WitnessNamespace: selector.WitnessNamespace, Operation: selector.Operation,
		IdempotencyKey: selector.IdempotencyKey, MutationRequestSHA256: selector.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: selector.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         selector.WitnessPolicyRevision,
	}
	return fenceSpecFromDocumentV2(fenceSpecDocumentFromFieldsV2(fields))
}

func ParseCanonicalFenceSpecV2(raw []byte) (FenceSpecV2, error) {
	if len(raw) == 0 || len(raw) > MaximumFenceDocumentV2 {
		return FenceSpecV2{}, ErrFenceConflictV2
	}
	document, err := parseCanonicalJSONV2[fenceSpecDocumentV2](cloneBytesV2(raw))
	if err != nil {
		return FenceSpecV2{}, ErrFenceConflictV2
	}
	value, err := fenceSpecFromDocumentV2(document)
	if err != nil || !bytes.Equal(value.binding.raw, raw) {
		return FenceSpecV2{}, ErrFenceConflictV2
	}
	return value, nil
}

func fenceSpecFromDocumentV2(document fenceSpecDocumentV2) (FenceSpecV2, error) {
	fields := fenceSpecFieldsFromDocumentV2(document)
	if document.Schema != FenceSpecSchemaV2 || !validFenceSpecFieldsV2(fields) {
		return FenceSpecV2{}, ErrFenceConflictV2
	}
	raw := mustJSONV2(document)
	if len(raw) == 0 || len(raw) > MaximumFenceDocumentV2 {
		return FenceSpecV2{}, ErrFenceConflictV2
	}
	binding := &fenceSpecBindingV2{document: document, raw: raw, digest: sha256V2(raw)}
	binding.seal = sealV2([]byte("FENCE_SPEC"), raw, []byte(binding.digest))
	return FenceSpecV2{binding: binding}, nil
}

func (value FenceSpecV2) snapshotV2() (FenceSpecFieldsV2, []byte, error) {
	if value.binding == nil || !bytes.Equal(value.binding.raw, mustJSONV2(value.binding.document)) ||
		!constantStringV2(value.binding.digest, sha256V2(value.binding.raw)) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("FENCE_SPEC"), value.binding.raw, []byte(value.binding.digest),
		)) {
		return FenceSpecFieldsV2{}, nil, ErrFenceConflictV2
	}
	parsed, err := ParseCanonicalFenceSpecV2(value.binding.raw)
	if err != nil || parsed.binding.document != value.binding.document {
		return FenceSpecFieldsV2{}, nil, ErrFenceConflictV2
	}
	return fenceSpecFieldsFromDocumentV2(value.binding.document), cloneBytesV2(value.binding.raw), nil
}

func (value FenceSpecV2) FieldsV2() (FenceSpecFieldsV2, error) {
	fields, _, err := value.snapshotV2()
	return fields, err
}

func (value FenceSpecV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, err := value.snapshotV2()
	return raw, err
}

func (value FenceSpecV2) SHA256V2() (string, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return "", err
	}
	return value.binding.digest, nil
}

func NewProtectedArmAuthorityV2(fields ProtectedArmAuthorityFieldsV2) (ProtectedArmAuthorityV2, error) {
	if !validProtectedArmAuthorityFieldsV2(fields) {
		return ProtectedArmAuthorityV2{}, ErrStoreInvariantV2
	}
	binding := &protectedArmAuthorityBindingV2{fields: fields}
	binding.seal = sealV2([]byte("PROTECTED_ARM_AUTHORITY"), mustJSONV2(fields))
	return ProtectedArmAuthorityV2{binding: binding}, nil
}

func (value ProtectedArmAuthorityV2) snapshotV2() (ProtectedArmAuthorityFieldsV2, error) {
	if value.binding == nil || !validProtectedArmAuthorityFieldsV2(value.binding.fields) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("PROTECTED_ARM_AUTHORITY"), mustJSONV2(value.binding.fields),
		)) {
		return ProtectedArmAuthorityFieldsV2{}, ErrStoreInvariantV2
	}
	return value.binding.fields, nil
}

func (value ProtectedArmAuthorityV2) FieldsV2() (ProtectedArmAuthorityFieldsV2, error) {
	return value.snapshotV2()
}

func newArmedFenceV2(spec FenceSpecV2, authority ProtectedArmAuthorityV2) (ArmedFenceV2, error) {
	specFields, _, specErr := spec.snapshotV2()
	authorityFields, authorityErr := authority.snapshotV2()
	if specErr != nil || authorityErr != nil || !specMatchesAuthorityV2(specFields, authorityFields) {
		return ArmedFenceV2{}, ErrFenceConflictV2
	}
	document := fenceIdentityDocumentV2{
		Schema:              FenceIdentitySchemaV2,
		DurableIntentSHA256: specFields.DurableIntentSHA256, IntentID: specFields.IntentID,
		EffectID: specFields.EffectID, PrincipalID: specFields.PrincipalID,
		WitnessNamespace: specFields.WitnessNamespace, Operation: specFields.Operation,
		IdempotencyKey: specFields.IdempotencyKey, MutationRequestSHA256: specFields.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: specFields.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         specFields.WitnessPolicyRevision,
		CurrentWitnessPolicySHA256:    authorityFields.CurrentWitnessPolicySHA256,
	}
	return armedFenceFromDocumentV2(document)
}

func ParseCanonicalArmedFenceV2(raw []byte) (ArmedFenceV2, error) {
	if len(raw) == 0 || len(raw) > MaximumFenceDocumentV2 {
		return ArmedFenceV2{}, ErrStoreInvariantV2
	}
	document, err := parseCanonicalJSONV2[fenceIdentityDocumentV2](cloneBytesV2(raw))
	if err != nil {
		return ArmedFenceV2{}, ErrStoreInvariantV2
	}
	value, err := armedFenceFromDocumentV2(document)
	if err != nil || !bytes.Equal(value.binding.raw, raw) {
		return ArmedFenceV2{}, ErrStoreInvariantV2
	}
	return value, nil
}

func armedFenceFromDocumentV2(document fenceIdentityDocumentV2) (ArmedFenceV2, error) {
	fields := armedFenceFieldsFromDocumentV2(document)
	if document.Schema != FenceIdentitySchemaV2 || !validFenceSpecFieldsV2(fields.FenceSpecFieldsV2) ||
		!validNonzeroDigestV2(fields.CurrentWitnessPolicySHA256) {
		return ArmedFenceV2{}, ErrStoreInvariantV2
	}
	raw := mustJSONV2(document)
	if len(raw) == 0 || len(raw) > MaximumFenceDocumentV2 {
		return ArmedFenceV2{}, ErrStoreInvariantV2
	}
	binding := &armedFenceBindingV2{document: document, raw: raw, digest: sha256V2(raw)}
	binding.seal = sealV2([]byte("ARMED_FENCE_IDENTITY"), raw, []byte(binding.digest))
	return ArmedFenceV2{binding: binding}, nil
}

func (value ArmedFenceV2) snapshotV2() (ArmedFenceFieldsV2, []byte, error) {
	if value.binding == nil || !bytes.Equal(value.binding.raw, mustJSONV2(value.binding.document)) ||
		!constantStringV2(value.binding.digest, sha256V2(value.binding.raw)) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("ARMED_FENCE_IDENTITY"), value.binding.raw, []byte(value.binding.digest),
		)) {
		return ArmedFenceFieldsV2{}, nil, ErrStoreInvariantV2
	}
	parsed, err := ParseCanonicalArmedFenceV2(value.binding.raw)
	if err != nil || parsed.binding.document != value.binding.document {
		return ArmedFenceFieldsV2{}, nil, ErrStoreInvariantV2
	}
	return armedFenceFieldsFromDocumentV2(value.binding.document), cloneBytesV2(value.binding.raw), nil
}

func (value ArmedFenceV2) FieldsV2() (ArmedFenceFieldsV2, error) {
	fields, _, err := value.snapshotV2()
	return fields, err
}

func (value ArmedFenceV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, err := value.snapshotV2()
	return raw, err
}

func (value ArmedFenceV2) SHA256V2() (string, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return "", err
	}
	return value.binding.digest, nil
}

func (value ArmedFenceV2) PhaseV2() (string, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return "", err
	}
	return FencePhaseArmedV2, nil
}

func NewKnownNewArmedSlotV2(fence ArmedFenceV2) (ArmSlotV2, error) {
	return newArmSlotV2(ArmInsertNewArmedV2, fence)
}

func NewExistingExactArmedSlotV2(fence ArmedFenceV2) (ArmSlotV2, error) {
	return newArmSlotV2(ArmInsertExistingArmedV2, fence)
}

func newArmSlotV2(disposition ArmDispositionV2, fence ArmedFenceV2) (ArmSlotV2, error) {
	raw, err := fence.CanonicalCopyV2()
	if err != nil || (disposition != ArmInsertNewArmedV2 && disposition != ArmInsertExistingArmedV2) {
		return ArmSlotV2{}, ErrStoreInvariantV2
	}
	binding := &armSlotBindingV2{disposition: disposition, fence: fence}
	binding.seal = sealV2([]byte("ARM_SLOT"), []byte(disposition), raw)
	return ArmSlotV2{binding: binding}, nil
}

func (value ArmSlotV2) snapshotV2() (ArmDispositionV2, ArmedFenceV2, error) {
	if value.binding == nil {
		return "", ArmedFenceV2{}, ErrStoreInvariantV2
	}
	raw, err := value.binding.fence.CanonicalCopyV2()
	if err != nil || (value.binding.disposition != ArmInsertNewArmedV2 &&
		value.binding.disposition != ArmInsertExistingArmedV2) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("ARM_SLOT"), []byte(value.binding.disposition), raw,
		)) {
		return "", ArmedFenceV2{}, ErrStoreInvariantV2
	}
	fence, err := ParseCanonicalArmedFenceV2(raw)
	if err != nil {
		return "", ArmedFenceV2{}, ErrStoreInvariantV2
	}
	return value.binding.disposition, fence, nil
}

func newConsumptionExpectationV2(
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) (ConsumptionExpectationV2, error) {
	fields, err := stored.FieldsV2()
	if err != nil {
		return ConsumptionExpectationV2{}, ErrFenceConflictV2
	}
	expectation := ConsumptionExpectationFieldsV2{
		IntentID: fields.IntentID, DurableIntentSHA256: fields.DurableIntentSHA256,
		IntentSHA256: fields.IntentSHA256, EffectID: fields.EffectID,
		PrincipalID: fields.PrincipalID, StateNamespace: fields.StateNamespace, Operation: fields.Operation,
		IdempotencyKey: fields.IdempotencyKey, MutationRequestSHA256: fields.MutationRequestSHA256,
		WitnessEndpointPolicySHA256:    fields.WitnessEndpointPolicySHA256,
		WitnessPolicyRevision:          fields.WitnessPolicyRevision,
		RecordSHA256:                   fields.RecordSHA256,
		StoredConsumptionOutcomeSHA256: fields.OutcomeSHA256,
	}
	if !validConsumptionExpectationFieldsV2(expectation) {
		return ConsumptionExpectationV2{}, ErrFenceConflictV2
	}
	binding := &consumptionExpectationBindingV2{fields: expectation}
	binding.seal = sealV2([]byte("CONSUMPTION_EXPECTATION"), mustJSONV2(expectation))
	return ConsumptionExpectationV2{binding: binding}, nil
}

func (value ConsumptionExpectationV2) snapshotV2() (ConsumptionExpectationFieldsV2, error) {
	if value.binding == nil || !validConsumptionExpectationFieldsV2(value.binding.fields) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("CONSUMPTION_EXPECTATION"), mustJSONV2(value.binding.fields),
		)) {
		return ConsumptionExpectationFieldsV2{}, ErrStoreInvariantV2
	}
	return value.binding.fields, nil
}

func (value ConsumptionExpectationV2) FieldsV2() (ConsumptionExpectationFieldsV2, error) {
	return value.snapshotV2()
}

func NewConsumedFenceV2(
	armed ArmedFenceV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) (ConsumedFenceV2, error) {
	armedFields, armedRaw, armedErr := armed.snapshotV2()
	storedFields, storedErr := stored.FieldsV2()
	if armedErr != nil || storedErr != nil || !armedMatchesStoredConsumptionV2(armedFields, storedFields) {
		return ConsumedFenceV2{}, ErrFenceConflictV2
	}
	document := consumedFenceDocumentV2{
		Schema: ConsumedFenceSchemaV2, FenceIdentitySHA256: sha256V2(armedRaw),
		RecordSHA256:                   storedFields.RecordSHA256,
		StoredConsumptionOutcomeSHA256: storedFields.OutcomeSHA256,
	}
	return consumedFenceFromDocumentV2(armed, document)
}

func ParseCanonicalConsumedFenceV2(armed ArmedFenceV2, raw []byte) (ConsumedFenceV2, error) {
	if len(raw) == 0 || len(raw) > MaximumFenceDocumentV2 {
		return ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	document, err := parseCanonicalJSONV2[consumedFenceDocumentV2](cloneBytesV2(raw))
	if err != nil {
		return ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	value, err := consumedFenceFromDocumentV2(armed, document)
	if err != nil || !bytes.Equal(value.binding.raw, raw) {
		return ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	return value, nil
}

func consumedFenceFromDocumentV2(
	armed ArmedFenceV2,
	document consumedFenceDocumentV2,
) (ConsumedFenceV2, error) {
	armedRaw, armedErr := armed.CanonicalCopyV2()
	if armedErr != nil || document.Schema != ConsumedFenceSchemaV2 ||
		!constantStringV2(document.FenceIdentitySHA256, sha256V2(armedRaw)) ||
		!validNonzeroDigestV2(document.RecordSHA256) ||
		!validNonzeroDigestV2(document.StoredConsumptionOutcomeSHA256) {
		return ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	raw := mustJSONV2(document)
	if len(raw) == 0 || len(raw) > MaximumFenceDocumentV2 {
		return ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	binding := &consumedFenceBindingV2{
		armed: armed, document: document, raw: raw, digest: sha256V2(raw),
	}
	binding.seal = sealV2(
		[]byte("CONSUMED_FENCE"), armedRaw, raw, []byte(binding.digest),
	)
	return ConsumedFenceV2{binding: binding}, nil
}

func (value ConsumedFenceV2) snapshotV2() (ConsumedFenceFieldsV2, []byte, error) {
	if value.binding == nil {
		return ConsumedFenceFieldsV2{}, nil, ErrStoreInvariantV2
	}
	armedFields, armedRaw, armedErr := value.binding.armed.snapshotV2()
	if armedErr != nil || !bytes.Equal(value.binding.raw, mustJSONV2(value.binding.document)) ||
		!constantStringV2(value.binding.digest, sha256V2(value.binding.raw)) ||
		!constantStringV2(value.binding.document.FenceIdentitySHA256, sha256V2(armedRaw)) ||
		!constantStringV2(value.binding.seal, sealV2(
			[]byte("CONSUMED_FENCE"), armedRaw, value.binding.raw, []byte(value.binding.digest),
		)) {
		return ConsumedFenceFieldsV2{}, nil, ErrStoreInvariantV2
	}
	parsed, err := ParseCanonicalConsumedFenceV2(value.binding.armed, value.binding.raw)
	if err != nil || parsed.binding.document != value.binding.document {
		return ConsumedFenceFieldsV2{}, nil, ErrStoreInvariantV2
	}
	return ConsumedFenceFieldsV2{
		ArmedFenceFieldsV2: armedFields, RecordSHA256: value.binding.document.RecordSHA256,
		StoredConsumptionOutcomeSHA256: value.binding.document.StoredConsumptionOutcomeSHA256,
	}, cloneBytesV2(value.binding.raw), nil
}

func (value ConsumedFenceV2) FieldsV2() (ConsumedFenceFieldsV2, error) {
	fields, _, err := value.snapshotV2()
	return fields, err
}

func (value ConsumedFenceV2) CanonicalCopyV2() ([]byte, error) {
	_, raw, err := value.snapshotV2()
	return raw, err
}

func (value ConsumedFenceV2) SHA256V2() (string, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return "", err
	}
	return value.binding.digest, nil
}

func (value ConsumedFenceV2) ArmedFenceV2() (ArmedFenceV2, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return ArmedFenceV2{}, err
	}
	raw, _ := value.binding.armed.CanonicalCopyV2()
	return ParseCanonicalArmedFenceV2(raw)
}

func (value ConsumedFenceV2) PhaseV2() (string, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return "", err
	}
	return FencePhaseConsumedV2, nil
}

func NewArmedConsumptionFenceSlotV2(armed ArmedFenceV2) (ConsumptionFenceSlotV2, error) {
	raw, err := armed.CanonicalCopyV2()
	if err != nil {
		return ConsumptionFenceSlotV2{}, ErrStoreInvariantV2
	}
	binding := &consumptionFenceSlotBindingV2{kind: ConsumptionFenceArmedV2, armed: armed}
	// Keep the framed seal shape identical for both durable phases. The final
	// segment is the canonical consumed fence and is deliberately empty while
	// the slot is ARMED; snapshotV2 always verifies all four segments.
	binding.seal = sealV2(
		[]byte("CONSUMPTION_FENCE_SLOT"), []byte(binding.kind), raw, nil,
	)
	return ConsumptionFenceSlotV2{binding: binding}, nil
}

func NewConsumedConsumptionFenceSlotV2(consumed ConsumedFenceV2) (ConsumptionFenceSlotV2, error) {
	armed, err := consumed.ArmedFenceV2()
	if err != nil {
		return ConsumptionFenceSlotV2{}, ErrStoreInvariantV2
	}
	armedRaw, _ := armed.CanonicalCopyV2()
	consumedRaw, _ := consumed.CanonicalCopyV2()
	binding := &consumptionFenceSlotBindingV2{
		kind: ConsumptionFenceConsumedV2, armed: armed, consumed: consumed,
	}
	binding.seal = sealV2(
		[]byte("CONSUMPTION_FENCE_SLOT"), []byte(binding.kind), armedRaw, consumedRaw,
	)
	return ConsumptionFenceSlotV2{binding: binding}, nil
}

func (value ConsumptionFenceSlotV2) snapshotV2() (
	ConsumptionFenceKindV2,
	ArmedFenceV2,
	ConsumedFenceV2,
	error,
) {
	if value.binding == nil {
		return "", ArmedFenceV2{}, ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	armedRaw, armedErr := value.binding.armed.CanonicalCopyV2()
	var consumedRaw []byte
	switch value.binding.kind {
	case ConsumptionFenceArmedV2:
		if value.binding.consumed.binding != nil {
			return "", ArmedFenceV2{}, ConsumedFenceV2{}, ErrStoreInvariantV2
		}
	case ConsumptionFenceConsumedV2:
		var err error
		consumedRaw, err = value.binding.consumed.CanonicalCopyV2()
		if err != nil {
			return "", ArmedFenceV2{}, ConsumedFenceV2{}, ErrStoreInvariantV2
		}
	default:
		return "", ArmedFenceV2{}, ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	if armedErr != nil || !constantStringV2(value.binding.seal, sealV2(
		[]byte("CONSUMPTION_FENCE_SLOT"), []byte(value.binding.kind), armedRaw, consumedRaw,
	)) {
		return "", ArmedFenceV2{}, ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	armed, err := ParseCanonicalArmedFenceV2(armedRaw)
	if err != nil {
		return "", ArmedFenceV2{}, ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	if value.binding.kind == ConsumptionFenceArmedV2 {
		return value.binding.kind, armed, ConsumedFenceV2{}, nil
	}
	consumed, err := ParseCanonicalConsumedFenceV2(armed, consumedRaw)
	if err != nil {
		return "", ArmedFenceV2{}, ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	return value.binding.kind, armed, consumed, nil
}

func fenceSpecDocumentFromFieldsV2(fields FenceSpecFieldsV2) fenceSpecDocumentV2 {
	return fenceSpecDocumentV2{
		Schema:              FenceSpecSchemaV2,
		DurableIntentSHA256: fields.DurableIntentSHA256, IntentID: fields.IntentID,
		EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
		WitnessNamespace: fields.WitnessNamespace, Operation: fields.Operation,
		IdempotencyKey: fields.IdempotencyKey, MutationRequestSHA256: fields.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: fields.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         fields.WitnessPolicyRevision,
	}
}

func fenceSpecFieldsFromDocumentV2(document fenceSpecDocumentV2) FenceSpecFieldsV2 {
	return FenceSpecFieldsV2{
		DurableIntentSHA256: document.DurableIntentSHA256, IntentID: document.IntentID,
		EffectID: document.EffectID, PrincipalID: document.PrincipalID,
		WitnessNamespace: document.WitnessNamespace, Operation: document.Operation,
		IdempotencyKey: document.IdempotencyKey, MutationRequestSHA256: document.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: document.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         document.WitnessPolicyRevision,
	}
}

func armedFenceFieldsFromDocumentV2(document fenceIdentityDocumentV2) ArmedFenceFieldsV2 {
	return ArmedFenceFieldsV2{
		FenceSpecFieldsV2: FenceSpecFieldsV2{
			DurableIntentSHA256: document.DurableIntentSHA256, IntentID: document.IntentID,
			EffectID: document.EffectID, PrincipalID: document.PrincipalID,
			WitnessNamespace: document.WitnessNamespace, Operation: document.Operation,
			IdempotencyKey: document.IdempotencyKey, MutationRequestSHA256: document.MutationRequestSHA256,
			WitnessEndpointManifestSHA256: document.WitnessEndpointManifestSHA256,
			WitnessPolicyRevision:         document.WitnessPolicyRevision,
		},
		CurrentWitnessPolicySHA256: document.CurrentWitnessPolicySHA256,
	}
}

func validFenceSpecFieldsV2(fields FenceSpecFieldsV2) bool {
	return validNonzeroDigestV2(fields.DurableIntentSHA256) && validIdentifierV2(fields.IntentID) &&
		validNonzeroDigestV2(fields.EffectID) && validIdentifierV2(fields.PrincipalID) &&
		validIdentifierV2(fields.WitnessNamespace) && validOperationV2(fields.Operation) &&
		validIdentifierV2(fields.IdempotencyKey) && validNonzeroDigestV2(fields.MutationRequestSHA256) &&
		validNonzeroDigestV2(fields.WitnessEndpointManifestSHA256) && validCounterV2(fields.WitnessPolicyRevision)
}

func validProtectedArmAuthorityFieldsV2(fields ProtectedArmAuthorityFieldsV2) bool {
	return validFenceSpecFieldsV2(FenceSpecFieldsV2{
		DurableIntentSHA256: fields.DurableIntentSHA256, IntentID: fields.IntentID,
		EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
		WitnessNamespace: fields.WitnessNamespace, Operation: fields.Operation,
		IdempotencyKey: fields.IdempotencyKey, MutationRequestSHA256: fields.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: fields.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         fields.WitnessPolicyRevision,
	}) && validNonzeroDigestV2(fields.CurrentWitnessPolicySHA256)
}

func validConsumptionExpectationFieldsV2(fields ConsumptionExpectationFieldsV2) bool {
	return validIdentifierV2(fields.IntentID) && validNonzeroDigestV2(fields.DurableIntentSHA256) &&
		validNonzeroDigestV2(fields.IntentSHA256) &&
		validNonzeroDigestV2(fields.EffectID) && validIdentifierV2(fields.PrincipalID) &&
		validIdentifierV2(fields.StateNamespace) && validOperationV2(fields.Operation) &&
		validIdentifierV2(fields.IdempotencyKey) && validNonzeroDigestV2(fields.MutationRequestSHA256) &&
		validNonzeroDigestV2(fields.WitnessEndpointPolicySHA256) && validCounterV2(fields.WitnessPolicyRevision) &&
		validNonzeroDigestV2(fields.RecordSHA256) &&
		validNonzeroDigestV2(fields.StoredConsumptionOutcomeSHA256)
}

func specMatchesAuthorityV2(spec FenceSpecFieldsV2, authority ProtectedArmAuthorityFieldsV2) bool {
	return constantStringV2(spec.DurableIntentSHA256, authority.DurableIntentSHA256) &&
		spec.IntentID == authority.IntentID && constantStringV2(spec.EffectID, authority.EffectID) &&
		spec.PrincipalID == authority.PrincipalID && spec.WitnessNamespace == authority.WitnessNamespace &&
		spec.Operation == authority.Operation && spec.IdempotencyKey == authority.IdempotencyKey &&
		constantStringV2(spec.MutationRequestSHA256, authority.MutationRequestSHA256) &&
		constantStringV2(spec.WitnessEndpointManifestSHA256, authority.WitnessEndpointManifestSHA256) &&
		spec.WitnessPolicyRevision == authority.WitnessPolicyRevision
}

func armedMatchesStoredConsumptionV2(
	armed ArmedFenceFieldsV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2,
) bool {
	return armed.IntentID == stored.IntentID &&
		constantStringV2(armed.DurableIntentSHA256, stored.DurableIntentSHA256) &&
		constantStringV2(armed.EffectID, stored.EffectID) && armed.PrincipalID == stored.PrincipalID &&
		armed.WitnessNamespace == stored.StateNamespace && armed.Operation == stored.Operation &&
		armed.IdempotencyKey == stored.IdempotencyKey &&
		constantStringV2(armed.MutationRequestSHA256, stored.MutationRequestSHA256) &&
		constantStringV2(armed.CurrentWitnessPolicySHA256, stored.WitnessEndpointPolicySHA256) &&
		armed.WitnessPolicyRevision == stored.WitnessPolicyRevision &&
		validNonzeroDigestV2(stored.RecordSHA256) && validNonzeroDigestV2(stored.OutcomeSHA256)
}

func expectationMatchesStoredConsumptionV2(
	expectation ConsumptionExpectationFieldsV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2,
) bool {
	return expectation.IntentID == stored.IntentID &&
		constantStringV2(expectation.DurableIntentSHA256, stored.DurableIntentSHA256) &&
		constantStringV2(expectation.IntentSHA256, stored.IntentSHA256) &&
		constantStringV2(expectation.EffectID, stored.EffectID) && expectation.PrincipalID == stored.PrincipalID &&
		expectation.StateNamespace == stored.StateNamespace && expectation.Operation == stored.Operation &&
		expectation.IdempotencyKey == stored.IdempotencyKey &&
		constantStringV2(expectation.MutationRequestSHA256, stored.MutationRequestSHA256) &&
		constantStringV2(expectation.WitnessEndpointPolicySHA256, stored.WitnessEndpointPolicySHA256) &&
		expectation.WitnessPolicyRevision == stored.WitnessPolicyRevision &&
		constantStringV2(expectation.RecordSHA256, stored.RecordSHA256) &&
		constantStringV2(expectation.StoredConsumptionOutcomeSHA256, stored.OutcomeSHA256)
}

func validIdentifierV2(value string) bool { return identifierV2.MatchString(value) }
func validNonzeroDigestV2(value string) bool {
	return digestV2.MatchString(value) && value != zeroDigestV2
}
func validCounterV2(value uint64) bool { return value > 0 && value <= maximumInteroperableUintV2 }
func validOperationV2(value string) bool {
	return value == finalityanchorexactresultv2.OperationPrepare || value == finalityanchorexactresultv2.OperationFinalize
}

func parseCanonicalJSONV2[T any](raw []byte) (T, error) {
	var value T
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return value, ErrFenceConflictV2
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, raw) {
		return value, ErrFenceConflictV2
	}
	return value, nil
}

func sha256V2(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func sealV2(parts ...[]byte) string {
	hash := sha256.New()
	for _, part := range parts {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		_, _ = hash.Write(size[:])
		_, _ = hash.Write(part)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func constantStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func mustJSONV2(value any) []byte {
	raw, _ := json.Marshal(value)
	return raw
}

func cloneBytesV2(raw []byte) []byte { return append([]byte(nil), raw...) }
