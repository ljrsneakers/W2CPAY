package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"
	"time"

	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

var errExactPaidOwnerSourceProjectionV1 = errors.New("exact-paid owner-source projection invariant")

// exactPaidOwnerSourceRawV1 is the typed, post-lock observation accepted by
// the owner projection. It has no query, clock, identifier generation or
// write capability; the PostgreSQL loader must populate every physical cell.
type exactPaidOwnerSourceRawV1 struct {
	effectID                    string
	effectIntentID              string
	effectPrincipalID           string
	effectStateNamespace        string
	effectOperation             string
	effectIdempotencyKey        string
	effectMutationRequestSHA256 string
	effectCanonicalRequestRaw   []byte
	effectPolicyRevision        int64
	effectEndpointManifestSHA   string
	mechanicsOperationID        string
	mechanicsTargetAggregateID  string
	mechanicsExpectedVersion    int64
	mechanicsExpectedStateSHA   string
	mechanicsNextVersion        int64
	mechanicsNextStateSHA       string
	effectActive                bool
	durableIntentID             string
	durableEffectID             string
	durablePrincipalID          string
	durableStateNamespace       string
	durableOperation            string
	durableIdempotencyKey       string
	durableMutationRequestSHA   string
	durableCanonicalRequestRaw  []byte
	durableEndpointManifestSHA  string
	durablePolicyRevision       int64
	durablePhase                string
	durableCanonicalSHA256      string
	durableCanonicalRaw         []byte
	durableCreatedAt            time.Time
}

type exactPaidOwnerSourceV1 struct {
	durable   intent.DurableIntentV2
	mechanics exactPaidOwnerMechanicsV1
}

// projectExactPaidOwnerSourceRowV1 reconstructs the canonical durable intent,
// rejects drift in every duplicated physical cell, and requires the six
// stored mechanics cells to equal the code-owned derivation.
func projectExactPaidOwnerSourceRowV1(
	handle workflow.EffectHandleV2,
	raw exactPaidOwnerSourceRawV1,
) (exactPaidOwnerSourceV1, error) {
	root, effectID, handleErr := handle.FieldsV2()
	durable, durableErr := intent.ParseCanonicalDurableIntentV2(raw.durableCanonicalRaw)
	durableFields, fieldsErr := durable.FieldsV2()
	durableSHA256, shaErr := durable.SHA256V2()
	if handleErr != nil || durableErr != nil || fieldsErr != nil || shaErr != nil ||
		!exactPaidIdentifierV1.MatchString(root) || raw.durableCreatedAt.IsZero() ||
		raw.effectPolicyRevision <= 0 || raw.durablePolicyRevision <= 0 ||
		!raw.effectActive ||
		!exactPaidConstantStringV1(raw.effectID, effectID) ||
		!exactPaidConstantStringV1(raw.durableEffectID, effectID) ||
		raw.effectIntentID != durableFields.IntentID || raw.durableIntentID != durableFields.IntentID ||
		raw.effectPrincipalID != durableFields.PrincipalID || raw.durablePrincipalID != durableFields.PrincipalID ||
		raw.effectStateNamespace != durableFields.StateNamespace || raw.durableStateNamespace != durableFields.StateNamespace ||
		raw.effectOperation != durableFields.Operation || raw.durableOperation != durableFields.Operation ||
		raw.effectIdempotencyKey != durableFields.IdempotencyKey || raw.durableIdempotencyKey != durableFields.IdempotencyKey ||
		!exactPaidConstantStringV1(raw.effectMutationRequestSHA256, durableFields.MutationRequestSHA256) ||
		!exactPaidConstantStringV1(raw.durableMutationRequestSHA, durableFields.MutationRequestSHA256) ||
		!bytes.Equal(raw.effectCanonicalRequestRaw, durableFields.CanonicalRequestRaw) ||
		!bytes.Equal(raw.durableCanonicalRequestRaw, durableFields.CanonicalRequestRaw) ||
		!exactPaidConstantStringV1(raw.effectEndpointManifestSHA, durableFields.WitnessEndpointManifestSHA256) ||
		!exactPaidConstantStringV1(raw.durableEndpointManifestSHA, durableFields.WitnessEndpointManifestSHA256) ||
		raw.effectPolicyRevision != int64(durableFields.WitnessPolicyRevision) ||
		raw.durablePolicyRevision != int64(durableFields.WitnessPolicyRevision) ||
		raw.durablePhase != durableFields.Phase ||
		!exactPaidConstantStringV1(raw.durableCanonicalSHA256, durableSHA256) {
		return exactPaidOwnerSourceV1{}, errExactPaidOwnerSourceProjectionV1
	}
	if raw.mechanicsExpectedVersion <= 0 || raw.mechanicsNextVersion <= 0 {
		return exactPaidOwnerSourceV1{}, errExactPaidOwnerSourceProjectionV1
	}
	stored := exactPaidOwnerMechanicsV1{
		effectID: effectID, intentID: durableFields.IntentID,
		operationID: raw.mechanicsOperationID, targetAggregateID: raw.mechanicsTargetAggregateID,
		expectedAggregateVersion:     uint64(raw.mechanicsExpectedVersion),
		expectedAggregateStateSHA256: raw.mechanicsExpectedStateSHA,
		nextAggregateVersion:         uint64(raw.mechanicsNextVersion),
		nextAggregateStateSHA256:     raw.mechanicsNextStateSHA,
	}
	derived, deriveErr := deriveExactPaidOwnerMechanicsV1(handle, durable)
	if deriveErr != nil || !sameExactPaidOwnerMechanicsV1(stored, derived) {
		return exactPaidOwnerSourceV1{}, errExactPaidOwnerSourceProjectionV1
	}
	return exactPaidOwnerSourceV1{durable: durable, mechanics: derived}, nil
}
