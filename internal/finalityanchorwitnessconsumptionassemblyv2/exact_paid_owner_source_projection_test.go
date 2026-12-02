package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func productionExactPaidOwnerSourceRawFixtureV1(
	t *testing.T,
) (exactPaidOwnerSourceRawV1, exactPaidOwnerSourceRawCandidateA2V1) {
	t.Helper()
	_, candidate := exactPaidOwnerSourceRowFixtureCandidateA37V1(t)
	return exactPaidOwnerSourceRawV1{
		effectID: candidate.EffectID, effectIntentID: candidate.EffectIntentID,
		effectPrincipalID: candidate.EffectPrincipalID, effectStateNamespace: candidate.EffectStateNamespace,
		effectOperation: candidate.EffectOperation, effectIdempotencyKey: candidate.EffectIdempotencyKey,
		effectMutationRequestSHA256: candidate.EffectMutationRequestSHA256,
		effectCanonicalRequestRaw:   append([]byte(nil), candidate.EffectCanonicalRequestRaw...),
		effectPolicyRevision:        candidate.EffectPolicyRevision, effectEndpointManifestSHA: candidate.EffectEndpointManifestSHA,
		mechanicsOperationID: candidate.MechanicsOperationID, mechanicsTargetAggregateID: candidate.MechanicsTargetAggregateID,
		mechanicsExpectedVersion: candidate.MechanicsExpectedVersion, mechanicsExpectedStateSHA: candidate.MechanicsExpectedStateSHA,
		mechanicsNextVersion: candidate.MechanicsNextVersion, mechanicsNextStateSHA: candidate.MechanicsNextStateSHA,
		effectActive: candidate.EffectActive, durableIntentID: candidate.DurableIntentID,
		durableEffectID: candidate.DurableEffectID, durablePrincipalID: candidate.DurablePrincipalID,
		durableStateNamespace: candidate.DurableStateNamespace, durableOperation: candidate.DurableOperation,
		durableIdempotencyKey: candidate.DurableIdempotencyKey, durableMutationRequestSHA: candidate.DurableMutationRequestSHA,
		durableCanonicalRequestRaw: append([]byte(nil), candidate.DurableCanonicalRequestRaw...),
		durableEndpointManifestSHA: candidate.DurableEndpointManifestSHA, durablePolicyRevision: candidate.DurablePolicyRevision,
		durablePhase: candidate.DurablePhase, durableCanonicalSHA256: candidate.DurableCanonicalSHA256,
		durableCanonicalRaw: append([]byte(nil), candidate.DurableCanonicalRaw...), durableCreatedAt: candidate.DurableCreatedAt,
	}, candidate
}

func TestExactPaidProductionOwnerSourceProjectionMatchesA37V1(t *testing.T) {
	handle, candidateRaw := exactPaidOwnerSourceRowFixtureCandidateA37V1(t)
	raw, _ := productionExactPaidOwnerSourceRawFixtureV1(t)
	production, err := projectExactPaidOwnerSourceRowV1(handle, raw)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := projectExactPaidOwnerSourceRowCandidateA37V1(handle, candidateRaw)
	if err != nil {
		t.Fatal(err)
	}
	productionSHA, productionErr := production.durable.SHA256V2()
	candidateSHA, candidateErr := candidate.Durable.SHA256V2()
	if productionErr != nil || candidateErr != nil || productionSHA != candidateSHA {
		t.Fatalf("production projection durable parity failed: production=%s candidate=%s errors=%v/%v", productionSHA, candidateSHA, productionErr, candidateErr)
	}
	derived, err := deriveExactPaidOwnerMechanicsV1(handle, production.durable)
	if err != nil || !sameExactPaidOwnerMechanicsV1(production.mechanics, derived) {
		t.Fatalf("production projection lost code-owned mechanics: err=%v", err)
	}
}

func TestExactPaidProductionOwnerSourceProjectionRejectsEverySourceFamilyDriftV1(t *testing.T) {
	mutations := map[string]func(*exactPaidOwnerSourceRawV1){
		"effect":              func(value *exactPaidOwnerSourceRawV1) { value.effectID = strings.Repeat("d", 64) },
		"intent":              func(value *exactPaidOwnerSourceRawV1) { value.durableIntentID = "intent.other.production" },
		"principal":           func(value *exactPaidOwnerSourceRawV1) { value.effectPrincipalID = "principal.other" },
		"request bytes":       func(value *exactPaidOwnerSourceRawV1) { value.effectCanonicalRequestRaw = []byte("{}") },
		"policy":              func(value *exactPaidOwnerSourceRawV1) { value.durablePolicyRevision++ },
		"durable digest":      func(value *exactPaidOwnerSourceRawV1) { value.durableCanonicalSHA256 = strings.Repeat("1", 64) },
		"operation mechanics": func(value *exactPaidOwnerSourceRawV1) { value.mechanicsOperationID = "operation.caller" },
		"target mechanics":    func(value *exactPaidOwnerSourceRawV1) { value.mechanicsTargetAggregateID = "effect.caller" },
		"version mechanics":   func(value *exactPaidOwnerSourceRawV1) { value.mechanicsNextVersion = 8 },
		"state mechanics":     func(value *exactPaidOwnerSourceRawV1) { value.mechanicsNextStateSHA = strings.Repeat("2", 64) },
		"inactive":            func(value *exactPaidOwnerSourceRawV1) { value.effectActive = false },
		"zero created":        func(value *exactPaidOwnerSourceRawV1) { value.durableCreatedAt = time.Time{} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			handle, _ := exactPaidOwnerSourceRowFixtureCandidateA37V1(t)
			raw, _ := productionExactPaidOwnerSourceRawFixtureV1(t)
			mutate(&raw)
			if _, err := projectExactPaidOwnerSourceRowV1(handle, raw); !errors.Is(err, errExactPaidOwnerSourceProjectionV1) {
				t.Fatalf("drift accepted: %v", err)
			}
		})
	}
}
