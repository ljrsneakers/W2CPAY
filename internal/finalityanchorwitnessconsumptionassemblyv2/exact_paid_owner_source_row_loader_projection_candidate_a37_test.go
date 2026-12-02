package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const exactPaidOwnerSourceRowLoaderProjectionCandidateA37V1 = "A37_TEST_ONLY_A2_RAW_A35_DERIVED_OWNER_SOURCE_PROJECTION_V1"

var errExactPaidOwnerSourceRowLoaderProjectionCandidateA37V1 = errors.New("exact-paid A37 owner-source row-loader projection invariant")

// projectExactPaidOwnerSourceRowCandidateA37V1 consumes only the fixed A2 raw
// observation and the seal-revalidated handle. It reconstructs DurableIntent,
// rejects every duplicated-cell drift, and compares all six stored mechanics
// cells to A35 before returning the derived source used by A36.
func projectExactPaidOwnerSourceRowCandidateA37V1(
	handle workflow.EffectHandleV2,
	raw exactPaidOwnerSourceRawCandidateA2V1,
) (exactPaidOwnerProvisionerCandidateA1SourceV1, error) {
	root, effectID, handleErr := handle.FieldsV2()
	durable, durableErr := intent.ParseCanonicalDurableIntentV2(raw.DurableCanonicalRaw)
	durableFields, fieldsErr := durable.FieldsV2()
	durableSHA256, shaErr := durable.SHA256V2()
	if handleErr != nil || durableErr != nil || fieldsErr != nil || shaErr != nil ||
		!exactPaidIdentifierV1.MatchString(root) || raw.DurableCreatedAt.IsZero() ||
		raw.EffectPolicyRevision <= 0 || raw.DurablePolicyRevision <= 0 ||
		!raw.EffectActive ||
		!exactPaidA1ConstantStringV1(raw.EffectID, effectID) ||
		!exactPaidA1ConstantStringV1(raw.DurableEffectID, effectID) ||
		raw.EffectIntentID != durableFields.IntentID || raw.DurableIntentID != durableFields.IntentID ||
		raw.EffectPrincipalID != durableFields.PrincipalID || raw.DurablePrincipalID != durableFields.PrincipalID ||
		raw.EffectStateNamespace != durableFields.StateNamespace || raw.DurableStateNamespace != durableFields.StateNamespace ||
		raw.EffectOperation != durableFields.Operation || raw.DurableOperation != durableFields.Operation ||
		raw.EffectIdempotencyKey != durableFields.IdempotencyKey || raw.DurableIdempotencyKey != durableFields.IdempotencyKey ||
		!exactPaidA1ConstantStringV1(raw.EffectMutationRequestSHA256, durableFields.MutationRequestSHA256) ||
		!exactPaidA1ConstantStringV1(raw.DurableMutationRequestSHA, durableFields.MutationRequestSHA256) ||
		!bytes.Equal(raw.EffectCanonicalRequestRaw, durableFields.CanonicalRequestRaw) ||
		!bytes.Equal(raw.DurableCanonicalRequestRaw, durableFields.CanonicalRequestRaw) ||
		!exactPaidA1ConstantStringV1(raw.EffectEndpointManifestSHA, durableFields.WitnessEndpointManifestSHA256) ||
		!exactPaidA1ConstantStringV1(raw.DurableEndpointManifestSHA, durableFields.WitnessEndpointManifestSHA256) ||
		raw.EffectPolicyRevision != int64(durableFields.WitnessPolicyRevision) ||
		raw.DurablePolicyRevision != int64(durableFields.WitnessPolicyRevision) ||
		raw.DurablePhase != durableFields.Phase ||
		!exactPaidA1ConstantStringV1(raw.DurableCanonicalSHA256, durableSHA256) {
		return exactPaidOwnerProvisionerCandidateA1SourceV1{}, errExactPaidOwnerSourceRowLoaderProjectionCandidateA37V1
	}
	storedMechanics := exactPaidA1MechanicsObservationV1{
		EffectID: raw.EffectID, IntentID: raw.EffectIntentID,
		OperationID: raw.MechanicsOperationID, TargetAggregateID: raw.MechanicsTargetAggregateID,
		ExpectedAggregateVersion:     uint64(raw.MechanicsExpectedVersion),
		ExpectedAggregateStateSHA256: raw.MechanicsExpectedStateSHA,
		NextAggregateVersion:         uint64(raw.MechanicsNextVersion),
		NextAggregateStateSHA256:     raw.MechanicsNextStateSHA, Active: raw.EffectActive,
	}
	derived, deriveErr := deriveExactPaidOwnerMechanicsCandidateA35V1(handle, durable)
	if raw.MechanicsExpectedVersion <= 0 || raw.MechanicsNextVersion <= 0 || deriveErr != nil ||
		!exactPaidA1SameMechanicsObservationV1(storedMechanics, derived) {
		return exactPaidOwnerProvisionerCandidateA1SourceV1{}, errExactPaidOwnerSourceRowLoaderProjectionCandidateA37V1
	}
	return exactPaidOwnerProvisionerCandidateA1SourceV1{Durable: durable, Mechanics: derived}, nil
}

func exactPaidOwnerSourceRowFixtureCandidateA37V1(
	t *testing.T,
) (workflow.EffectHandleV2, exactPaidOwnerSourceRawCandidateA2V1) {
	t.Helper()
	fixture := exactPaidA1ConformanceFixture(t, "intent.candidate.a37", strings.Repeat("e", 64))
	durableFields, err := fixture.durable.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	durableRaw, err := fixture.durable.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	durableSHA, err := fixture.durable.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	mechanics, err := deriveExactPaidOwnerMechanicsCandidateA35V1(fixture.handle, fixture.durable)
	if err != nil {
		t.Fatal(err)
	}
	return fixture.handle, exactPaidOwnerSourceRawCandidateA2V1{
		EffectID: fixture.mechanics.EffectID, EffectIntentID: durableFields.IntentID,
		EffectPrincipalID: durableFields.PrincipalID, EffectStateNamespace: durableFields.StateNamespace,
		EffectOperation: durableFields.Operation, EffectIdempotencyKey: durableFields.IdempotencyKey,
		EffectMutationRequestSHA256: durableFields.MutationRequestSHA256,
		EffectCanonicalRequestRaw:   append([]byte(nil), durableFields.CanonicalRequestRaw...),
		EffectPolicyRevision:        int64(durableFields.WitnessPolicyRevision),
		EffectEndpointManifestSHA:   durableFields.WitnessEndpointManifestSHA256,
		MechanicsOperationID:        mechanics.OperationID, MechanicsTargetAggregateID: mechanics.TargetAggregateID,
		MechanicsExpectedVersion:  int64(mechanics.ExpectedAggregateVersion),
		MechanicsExpectedStateSHA: mechanics.ExpectedAggregateStateSHA256,
		MechanicsNextVersion:      int64(mechanics.NextAggregateVersion), MechanicsNextStateSHA: mechanics.NextAggregateStateSHA256,
		EffectActive:    true,
		DurableIntentID: durableFields.IntentID, DurableEffectID: durableFields.EffectID,
		DurablePrincipalID: durableFields.PrincipalID, DurableStateNamespace: durableFields.StateNamespace,
		DurableOperation: durableFields.Operation, DurableIdempotencyKey: durableFields.IdempotencyKey,
		DurableMutationRequestSHA:  durableFields.MutationRequestSHA256,
		DurableCanonicalRequestRaw: append([]byte(nil), durableFields.CanonicalRequestRaw...),
		DurableEndpointManifestSHA: durableFields.WitnessEndpointManifestSHA256,
		DurablePolicyRevision:      int64(durableFields.WitnessPolicyRevision), DurablePhase: durableFields.Phase,
		DurableCanonicalSHA256: durableSHA, DurableCanonicalRaw: durableRaw,
		DurableCreatedAt: time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC),
	}
}

func TestExactPaidOwnerSourceRowLoaderProjectionCandidateA37AcceptsExactA2A35BindingV1(t *testing.T) {
	handle, raw := exactPaidOwnerSourceRowFixtureCandidateA37V1(t)
	source, err := projectExactPaidOwnerSourceRowCandidateA37V1(handle, raw)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := deriveExactPaidOwnerMechanicsCandidateA35V1(handle, source.Durable)
	if err != nil || !exactPaidA1SameMechanicsObservationV1(source.Mechanics, derived) {
		t.Fatalf("A37 source lost A35 binding: %+v err=%v", source.Mechanics, err)
	}
}

func TestExactPaidOwnerSourceRowLoaderProjectionCandidateA37RejectsEverySourceFamilyDriftV1(t *testing.T) {
	mutations := map[string]func(*exactPaidOwnerSourceRawCandidateA2V1){
		"effect":        func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.EffectID = strings.Repeat("d", 64) },
		"intent":        func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.DurableIntentID = "intent.other.a37" },
		"principal":     func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.EffectPrincipalID = "principal.other" },
		"request bytes": func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.EffectCanonicalRequestRaw = []byte("{}") },
		"policy":        func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.DurablePolicyRevision++ },
		"durable digest": func(value *exactPaidOwnerSourceRawCandidateA2V1) {
			value.DurableCanonicalSHA256 = strings.Repeat("1", 64)
		},
		"operation mechanics": func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.MechanicsOperationID = "operation.caller" },
		"target mechanics":    func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.MechanicsTargetAggregateID = "journal.caller" },
		"version mechanics":   func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.MechanicsNextVersion = 8 },
		"state mechanics": func(value *exactPaidOwnerSourceRawCandidateA2V1) {
			value.MechanicsNextStateSHA = strings.Repeat("2", 64)
		},
		"inactive":     func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.EffectActive = false },
		"zero created": func(value *exactPaidOwnerSourceRawCandidateA2V1) { value.DurableCreatedAt = time.Time{} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			handle, raw := exactPaidOwnerSourceRowFixtureCandidateA37V1(t)
			mutate(&raw)
			if _, err := projectExactPaidOwnerSourceRowCandidateA37V1(handle, raw); !errors.Is(err, errExactPaidOwnerSourceRowLoaderProjectionCandidateA37V1) {
				t.Fatalf("drift accepted: %v", err)
			}
		})
	}
}

func TestExactPaidOwnerSourceRowLoaderProjectionCandidateA37RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) {
		t.Fatal("A37 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_OWNER_SOURCE_ROW_LOADER_PROJECTION_A37_OK|1")
}
