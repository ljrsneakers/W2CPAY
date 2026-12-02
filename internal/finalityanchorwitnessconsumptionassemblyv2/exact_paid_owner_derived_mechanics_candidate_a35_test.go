package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"

	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const (
	exactPaidOwnerDerivedMechanicsCandidateA35V1          = "A35_TEST_ONLY_EFFECT_SCOPED_CODE_OWNED_GENERIC_MECHANICS_V1"
	exactPaidOwnerDerivedMechanicsOperationCandidateA35V1 = "operation.v28.exact-paid"
	exactPaidOwnerDerivedMechanicsTargetPrefixA35V1       = "effect.v28."
	exactPaidOwnerDerivedMechanicsDomainCandidateA35V1    = "W2CPAY_V28_EXACT_PAID_OWNER_DERIVED_GENERIC_MECHANICS_A35\x00"
)

var errExactPaidOwnerDerivedMechanicsCandidateA35V1 = errors.New("exact-paid A35 owner-derived mechanics invariant")

// deriveExactPaidOwnerMechanicsCandidateA35V1 creates an isolated generic
// Workflow aggregate for one effect. The aggregate is evidence-only: it is not
// an Invoice locator, Invoice version, payment state digest or money authority.
// Every variable input is read from the sealed handle and durable intent.
func deriveExactPaidOwnerMechanicsCandidateA35V1(
	handle workflow.EffectHandleV2,
	durable intent.DurableIntentV2,
) (exactPaidA1MechanicsObservationV1, error) {
	root, handleEffectID, handleErr := handle.FieldsV2()
	durableFields, durableErr := durable.FieldsV2()
	durableSHA256, durableSHAErr := durable.SHA256V2()
	if handleErr != nil || durableErr != nil || durableSHAErr != nil ||
		!exactPaidIdentifierV1.MatchString(root) ||
		!exactPaidA1ConstantStringV1(handleEffectID, durableFields.EffectID) {
		return exactPaidA1MechanicsObservationV1{}, errExactPaidOwnerDerivedMechanicsCandidateA35V1
	}
	target := exactPaidOwnerDerivedMechanicsTargetPrefixA35V1 + handleEffectID
	if !exactPaidIdentifierV1.MatchString(target) {
		return exactPaidA1MechanicsObservationV1{}, errExactPaidOwnerDerivedMechanicsCandidateA35V1
	}
	before := exactPaidOwnerDerivedMechanicsStateCandidateA35V1(
		"before", root, handleEffectID, durableFields.IntentID, durableSHA256, durableFields.MutationRequestSHA256,
	)
	after := exactPaidOwnerDerivedMechanicsStateCandidateA35V1(
		"after", root, handleEffectID, durableFields.IntentID, durableSHA256, durableFields.MutationRequestSHA256,
	)
	if before == after || !validExactPaidDigestV1(before) || !validExactPaidDigestV1(after) {
		return exactPaidA1MechanicsObservationV1{}, errExactPaidOwnerDerivedMechanicsCandidateA35V1
	}
	return exactPaidA1MechanicsObservationV1{
		EffectID: handleEffectID, IntentID: durableFields.IntentID,
		OperationID:       exactPaidOwnerDerivedMechanicsOperationCandidateA35V1,
		TargetAggregateID: target, ExpectedAggregateVersion: 1,
		ExpectedAggregateStateSHA256: before, NextAggregateVersion: 2,
		NextAggregateStateSHA256: after, Active: true,
	}, nil
}

func exactPaidOwnerDerivedMechanicsStateCandidateA35V1(label string, fields ...string) string {
	hash := sha256.New()
	exactPaidOwnerDerivedMechanicsWriteCandidateA35V1(hash, exactPaidOwnerDerivedMechanicsDomainCandidateA35V1)
	exactPaidOwnerDerivedMechanicsWriteCandidateA35V1(hash, label)
	for _, field := range fields {
		exactPaidOwnerDerivedMechanicsWriteCandidateA35V1(hash, field)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

type exactPaidOwnerDerivedMechanicsHashCandidateA35V1 interface {
	Write([]byte) (int, error)
}

func exactPaidOwnerDerivedMechanicsWriteCandidateA35V1(
	hash exactPaidOwnerDerivedMechanicsHashCandidateA35V1,
	value string,
) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = hash.Write(length[:])
	_, _ = hash.Write([]byte(value))
}

func buildExactPaidOwnerDerivedPayloadCandidateA35V1(
	handle workflow.EffectHandleV2,
	durable intent.DurableIntentV2,
) (workflow.EffectPayloadV2, exactPaidA1MechanicsObservationV1, error) {
	root, effectID, handleErr := handle.FieldsV2()
	durableFields, durableErr := durable.FieldsV2()
	durableSHA256, durableSHAErr := durable.SHA256V2()
	mechanics, mechanicsErr := deriveExactPaidOwnerMechanicsCandidateA35V1(handle, durable)
	if handleErr != nil || durableErr != nil || durableSHAErr != nil || mechanicsErr != nil {
		return workflow.EffectPayloadV2{}, exactPaidA1MechanicsObservationV1{}, errExactPaidOwnerDerivedMechanicsCandidateA35V1
	}
	payload, err := workflow.NewEffectPayloadV2(workflow.EffectPayloadFieldsV2{
		Schema: workflow.EffectPayloadSchemaV2, BusinessRootID: root,
		EffectID: effectID, IntentID: durableFields.IntentID,
		DurableIntentSHA256: durableSHA256, MutationRequestSHA256: durableFields.MutationRequestSHA256,
		OperationID: mechanics.OperationID, OperationKind: workflow.EffectOperationV2,
		TargetAggregateID:            mechanics.TargetAggregateID,
		ExpectedAggregateVersion:     mechanics.ExpectedAggregateVersion,
		ExpectedAggregateStateSHA256: mechanics.ExpectedAggregateStateSHA256,
		NextAggregateVersion:         mechanics.NextAggregateVersion,
		NextAggregateStateSHA256:     mechanics.NextAggregateStateSHA256,
	})
	if err != nil || validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(handle, durable, payload, mechanics) != nil {
		return workflow.EffectPayloadV2{}, exactPaidA1MechanicsObservationV1{}, errExactPaidOwnerDerivedMechanicsCandidateA35V1
	}
	return payload, mechanics, nil
}

func TestExactPaidOwnerDerivedMechanicsCandidateA35DeterministicFreshReplayV1(t *testing.T) {
	fixture := exactPaidA1ConformanceFixture(t, "intent.candidate.a35", strings.Repeat("e", 64))
	freshPayload, freshMechanics, err := buildExactPaidOwnerDerivedPayloadCandidateA35V1(fixture.handle, fixture.durable)
	if err != nil {
		t.Fatal(err)
	}
	replayPayload, replayMechanics, err := buildExactPaidOwnerDerivedPayloadCandidateA35V1(fixture.handle, fixture.durable)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateV28ExactPaidOwnerDerivedPayloadCandidateA1FreshReplayParityV1(
		fixture.handle, fixture.durable,
		freshPayload, freshMechanics, replayPayload, replayMechanics,
	); err != nil {
		t.Fatal(err)
	}
	fields, _ := freshPayload.FieldsV2()
	if fields.OperationID != exactPaidOwnerDerivedMechanicsOperationCandidateA35V1 ||
		fields.TargetAggregateID != exactPaidOwnerDerivedMechanicsTargetPrefixA35V1+strings.Repeat("e", 64) ||
		fields.ExpectedAggregateVersion != 1 || fields.NextAggregateVersion != 2 {
		t.Fatalf("unexpected owner-derived mechanics: %+v", fields)
	}
	if strings.Contains(fields.TargetAggregateID, "invoice") || fields.NextAggregateVersion == 4 {
		t.Fatal("generic mechanics acquired Invoice transition semantics")
	}
}

func TestExactPaidOwnerDerivedMechanicsCandidateA35RejectsCrossAuthoritySplicesV1(t *testing.T) {
	fixture := exactPaidA1ConformanceFixture(t, "intent.candidate.a35", strings.Repeat("e", 64))
	other := exactPaidA1ConformanceFixture(t, "intent.other.a35", strings.Repeat("d", 64))
	if _, err := deriveExactPaidOwnerMechanicsCandidateA35V1(fixture.handle, other.durable); !errors.Is(err, errExactPaidOwnerDerivedMechanicsCandidateA35V1) {
		t.Fatalf("cross-effect durable intent accepted: %v", err)
	}

	baseline, err := deriveExactPaidOwnerMechanicsCandidateA35V1(fixture.handle, fixture.durable)
	if err != nil {
		t.Fatal(err)
	}
	otherRootHandle, err := workflow.NewEffectHandleV2("root.other.a35", strings.Repeat("e", 64))
	if err != nil {
		t.Fatal(err)
	}
	otherRoot, err := deriveExactPaidOwnerMechanicsCandidateA35V1(otherRootHandle, fixture.durable)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.ExpectedAggregateStateSHA256 == otherRoot.ExpectedAggregateStateSHA256 ||
		baseline.NextAggregateStateSHA256 == otherRoot.NextAggregateStateSHA256 {
		t.Fatal("business-root splice preserved mechanics state digests")
	}
}

func TestExactPaidOwnerDerivedMechanicsCandidateA35HasNoCallerOrInvoiceSurfaceV1(t *testing.T) {
	functionType := reflect.TypeOf(deriveExactPaidOwnerMechanicsCandidateA35V1)
	if functionType.NumIn() != 2 || functionType.NumOut() != 2 ||
		functionType.In(0) != reflect.TypeOf(workflow.EffectHandleV2{}) ||
		functionType.In(1) != reflect.TypeOf(intent.DurableIntentV2{}) {
		t.Fatalf("A35 derivation surface drifted: %s", functionType)
	}
	if !errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) {
		t.Fatal("A35 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_OWNER_DERIVED_MECHANICS_A35_OK|1")
}
