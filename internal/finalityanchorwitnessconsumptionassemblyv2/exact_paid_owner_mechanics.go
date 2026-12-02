package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"

	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const (
	exactPaidOwnerMechanicsOperationV1    = "operation.v28.exact-paid"
	exactPaidOwnerMechanicsTargetPrefixV1 = "effect.v28."
	exactPaidOwnerMechanicsDomainV1       = "W2CPAY_V28_EXACT_PAID_OWNER_DERIVED_GENERIC_MECHANICS_A35\x00"
	exactPaidOwnerMechanicsMaxVersionV1   = uint64(9223372036854775807)
)

var errExactPaidOwnerMechanicsV1 = errors.New("exact-paid owner-derived mechanics invariant")

type exactPaidOwnerMechanicsV1 struct {
	effectID                     string
	intentID                     string
	operationID                  string
	targetAggregateID            string
	expectedAggregateVersion     uint64
	expectedAggregateStateSHA256 string
	nextAggregateVersion         uint64
	nextAggregateStateSHA256     string
}

// deriveExactPaidOwnerMechanicsV1 owns every generic Workflow mechanics field
// for the exact-paid effect. The values are evidence-only and never serve as
// an Invoice locator, Invoice version, payment state digest or money fact.
func deriveExactPaidOwnerMechanicsV1(
	handle workflow.EffectHandleV2,
	durable intent.DurableIntentV2,
) (exactPaidOwnerMechanicsV1, error) {
	root, handleEffectID, handleErr := handle.FieldsV2()
	durableFields, durableErr := durable.FieldsV2()
	durableSHA256, durableSHAErr := durable.SHA256V2()
	if handleErr != nil || durableErr != nil || durableSHAErr != nil ||
		!exactPaidIdentifierV1.MatchString(root) ||
		!exactPaidConstantStringV1(handleEffectID, durableFields.EffectID) {
		return exactPaidOwnerMechanicsV1{}, errExactPaidOwnerMechanicsV1
	}
	target := exactPaidOwnerMechanicsTargetPrefixV1 + handleEffectID
	if !exactPaidIdentifierV1.MatchString(target) {
		return exactPaidOwnerMechanicsV1{}, errExactPaidOwnerMechanicsV1
	}
	before := exactPaidOwnerMechanicsStateV1(
		"before", root, handleEffectID, durableFields.IntentID, durableSHA256,
		durableFields.MutationRequestSHA256,
	)
	after := exactPaidOwnerMechanicsStateV1(
		"after", root, handleEffectID, durableFields.IntentID, durableSHA256,
		durableFields.MutationRequestSHA256,
	)
	if before == after || !validExactPaidDigestV1(before) || !validExactPaidDigestV1(after) {
		return exactPaidOwnerMechanicsV1{}, errExactPaidOwnerMechanicsV1
	}
	return exactPaidOwnerMechanicsV1{
		effectID: handleEffectID, intentID: durableFields.IntentID,
		operationID:                  exactPaidOwnerMechanicsOperationV1,
		targetAggregateID:            target,
		expectedAggregateVersion:     1,
		expectedAggregateStateSHA256: before,
		nextAggregateVersion:         2,
		nextAggregateStateSHA256:     after,
	}, nil
}

func buildExactPaidOwnerPayloadV1(
	handle workflow.EffectHandleV2,
	durable intent.DurableIntentV2,
) (workflow.EffectPayloadV2, exactPaidOwnerMechanicsV1, error) {
	root, effectID, handleErr := handle.FieldsV2()
	durableFields, durableErr := durable.FieldsV2()
	durableSHA256, durableSHAErr := durable.SHA256V2()
	mechanics, mechanicsErr := deriveExactPaidOwnerMechanicsV1(handle, durable)
	if handleErr != nil || durableErr != nil || durableSHAErr != nil || mechanicsErr != nil {
		return workflow.EffectPayloadV2{}, exactPaidOwnerMechanicsV1{}, errExactPaidOwnerMechanicsV1
	}
	payload, err := workflow.NewEffectPayloadV2(workflow.EffectPayloadFieldsV2{
		Schema: workflow.EffectPayloadSchemaV2, BusinessRootID: root,
		EffectID: effectID, IntentID: durableFields.IntentID,
		DurableIntentSHA256: durableSHA256, MutationRequestSHA256: durableFields.MutationRequestSHA256,
		OperationID: mechanics.operationID, OperationKind: workflow.EffectOperationV2,
		TargetAggregateID:            mechanics.targetAggregateID,
		ExpectedAggregateVersion:     mechanics.expectedAggregateVersion,
		ExpectedAggregateStateSHA256: mechanics.expectedAggregateStateSHA256,
		NextAggregateVersion:         mechanics.nextAggregateVersion,
		NextAggregateStateSHA256:     mechanics.nextAggregateStateSHA256,
	})
	if err != nil || validateExactPaidOwnerPayloadV1(handle, durable, payload, mechanics) != nil {
		return workflow.EffectPayloadV2{}, exactPaidOwnerMechanicsV1{}, errExactPaidOwnerMechanicsV1
	}
	return payload, mechanics, nil
}

func validateExactPaidOwnerPayloadV1(
	handle workflow.EffectHandleV2,
	durable intent.DurableIntentV2,
	payload workflow.EffectPayloadV2,
	mechanics exactPaidOwnerMechanicsV1,
) error {
	root, effectID, handleErr := handle.FieldsV2()
	durableFields, durableErr := durable.FieldsV2()
	durableSHA256, durableSHAErr := durable.SHA256V2()
	payloadFields, payloadErr := payload.FieldsV2()
	if handleErr != nil || durableErr != nil || durableSHAErr != nil || payloadErr != nil ||
		mechanics.expectedAggregateVersion == 0 ||
		mechanics.expectedAggregateVersion >= exactPaidOwnerMechanicsMaxVersionV1 ||
		mechanics.nextAggregateVersion != mechanics.expectedAggregateVersion+1 ||
		mechanics.nextAggregateVersion > exactPaidOwnerMechanicsMaxVersionV1 ||
		!exactPaidConstantStringV1(mechanics.expectedAggregateStateSHA256, payloadFields.ExpectedAggregateStateSHA256) ||
		!exactPaidConstantStringV1(mechanics.nextAggregateStateSHA256, payloadFields.NextAggregateStateSHA256) ||
		exactPaidConstantStringV1(mechanics.expectedAggregateStateSHA256, mechanics.nextAggregateStateSHA256) {
		return errExactPaidOwnerMechanicsV1
	}
	if payloadFields.Schema != workflow.EffectPayloadSchemaV2 ||
		payloadFields.OperationKind != workflow.EffectOperationV2 ||
		payloadFields.BusinessRootID != root ||
		!exactPaidConstantStringV1(payloadFields.EffectID, effectID) ||
		!exactPaidConstantStringV1(payloadFields.EffectID, durableFields.EffectID) ||
		!exactPaidConstantStringV1(payloadFields.EffectID, mechanics.effectID) ||
		payloadFields.IntentID != durableFields.IntentID || payloadFields.IntentID != mechanics.intentID ||
		!exactPaidConstantStringV1(payloadFields.DurableIntentSHA256, durableSHA256) ||
		!exactPaidConstantStringV1(payloadFields.MutationRequestSHA256, durableFields.MutationRequestSHA256) ||
		payloadFields.OperationID != mechanics.operationID ||
		payloadFields.TargetAggregateID != mechanics.targetAggregateID ||
		payloadFields.ExpectedAggregateVersion != mechanics.expectedAggregateVersion ||
		payloadFields.NextAggregateVersion != mechanics.nextAggregateVersion {
		return errExactPaidOwnerMechanicsV1
	}
	return nil
}

func sameExactPaidOwnerMechanicsV1(left, right exactPaidOwnerMechanicsV1) bool {
	return left.expectedAggregateVersion == right.expectedAggregateVersion &&
		left.nextAggregateVersion == right.nextAggregateVersion &&
		exactPaidConstantStringV1(left.effectID, right.effectID) &&
		exactPaidConstantStringV1(left.intentID, right.intentID) &&
		exactPaidConstantStringV1(left.operationID, right.operationID) &&
		exactPaidConstantStringV1(left.targetAggregateID, right.targetAggregateID) &&
		exactPaidConstantStringV1(left.expectedAggregateStateSHA256, right.expectedAggregateStateSHA256) &&
		exactPaidConstantStringV1(left.nextAggregateStateSHA256, right.nextAggregateStateSHA256)
}

func exactPaidOwnerMechanicsStateV1(label string, fields ...string) string {
	hash := sha256.New()
	exactPaidOwnerMechanicsWriteV1(hash, exactPaidOwnerMechanicsDomainV1)
	exactPaidOwnerMechanicsWriteV1(hash, label)
	for _, field := range fields {
		exactPaidOwnerMechanicsWriteV1(hash, field)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

type exactPaidOwnerMechanicsHashV1 interface {
	Write([]byte) (int, error)
}

func exactPaidOwnerMechanicsWriteV1(hash exactPaidOwnerMechanicsHashV1, value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = hash.Write(length[:])
	_, _ = hash.Write([]byte(value))
}

func exactPaidConstantStringV1(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
