package finalityanchorwitnessadmissionpgv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"math"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type admissionSnapshotRowV2 struct {
	durableIntentSHA256, intentID, effectID, principalID, stateNamespace string
	operation, idempotencyKey                                            string
	canonicalIntentRaw, canonicalRequestRaw                              []byte
	mutationRequestSHA256                                                string
	observedRecordRaw                                                    []byte
	observedRecordSHA256, endpointManifestSHA256, endpointPolicySHA256   string
	policyRevision                                                       int64
	principalBindingSHA256                                               string
	authorizationGeneration, minimumAnchorTrustSequence                  int64
	minimumStateSequence                                                 int64
	trustRaw                                                             []byte
	trustPin                                                             string
	stateRaw                                                             []byte
}

func scanAdmissionSnapshotV2(row interface{ Scan(...any) error }) (admissionSnapshotRowV2, error) {
	var value admissionSnapshotRowV2
	err := row.Scan(
		&value.durableIntentSHA256, &value.intentID, &value.effectID, &value.principalID,
		&value.stateNamespace, &value.operation, &value.idempotencyKey, &value.canonicalIntentRaw,
		&value.canonicalRequestRaw, &value.mutationRequestSHA256, &value.observedRecordRaw,
		&value.observedRecordSHA256, &value.endpointManifestSHA256, &value.endpointPolicySHA256, &value.policyRevision,
		&value.principalBindingSHA256, &value.authorizationGeneration,
		&value.minimumAnchorTrustSequence, &value.minimumStateSequence, &value.trustRaw,
		&value.trustPin, &value.stateRaw,
	)
	return value, err
}

func (value admissionSnapshotRowV2) valuesV2() (
	finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2,
	finalityanchorwitnessadmissionv2.ProtectedPolicyV2,
	finalityanchorexactledgerv2.StateV2,
	error,
) {
	if value.policyRevision <= 0 || value.authorizationGeneration <= 0 ||
		value.minimumAnchorTrustSequence <= 0 || value.minimumStateSequence <= 0 ||
		value.policyRevision > math.MaxInt64 || value.authorizationGeneration > math.MaxInt64 ||
		value.minimumAnchorTrustSequence > math.MaxInt64 || value.minimumStateSequence > math.MaxInt64 ||
		!validDigestV2(value.durableIntentSHA256) || !validDigestV2(value.observedRecordSHA256) ||
		!validDigestV2(value.endpointManifestSHA256) || !validDigestV2(value.endpointPolicySHA256) ||
		!validDigestV2(value.principalBindingSHA256) ||
		!validDigestV2(value.trustPin) || !constantStringV2(value.trustPin, sha256V2(value.trustRaw)) {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, finalityanchorwitnessadmissionv2.ProtectedPolicyV2{}, finalityanchorexactledgerv2.StateV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	durable, err := finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(value.canonicalIntentRaw)
	if err != nil {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, finalityanchorwitnessadmissionv2.ProtectedPolicyV2{}, finalityanchorexactledgerv2.StateV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	durableRaw, rawErr := durable.CanonicalCopyV2()
	durableSHA, shaErr := durable.SHA256V2()
	durableFields, fieldsErr := durable.FieldsV2()
	if rawErr != nil || shaErr != nil || fieldsErr != nil || !bytes.Equal(durableRaw, value.canonicalIntentRaw) ||
		!constantStringV2(durableSHA, value.durableIntentSHA256) || durableFields.IntentID != value.intentID ||
		!constantStringV2(durableFields.EffectID, value.effectID) || durableFields.PrincipalID != value.principalID ||
		durableFields.StateNamespace != value.stateNamespace || durableFields.Operation != value.operation ||
		durableFields.IdempotencyKey != value.idempotencyKey ||
		!bytes.Equal(durableFields.CanonicalRequestRaw, value.canonicalRequestRaw) ||
		!constantStringV2(durableFields.MutationRequestSHA256, value.mutationRequestSHA256) ||
		!constantStringV2(durableFields.WitnessEndpointManifestSHA256, value.endpointManifestSHA256) ||
		durableFields.WitnessPolicyRevision != uint64(value.policyRevision) {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, finalityanchorwitnessadmissionv2.ProtectedPolicyV2{}, finalityanchorexactledgerv2.StateV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	intent, err := finalityanchorwitnessadmissionv2.NewResolveOnlyIntentV2(finalityanchorwitnessadmissionv2.ResolveOnlyIntentFieldsV2{
		IntentID: value.intentID, DurableIntentSHA256: value.durableIntentSHA256,
		EffectID: value.effectID, PrincipalID: value.principalID, StateNamespace: value.stateNamespace,
		Operation: value.operation, IdempotencyKey: value.idempotencyKey,
		CanonicalRequestRaw: value.canonicalRequestRaw, MutationRequestSHA256: value.mutationRequestSHA256,
		ObservedRecordRaw: value.observedRecordRaw, ObservedRecordSHA256: value.observedRecordSHA256,
		Phase:                       finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2,
		WitnessEndpointPolicySHA256: value.endpointPolicySHA256,
		WitnessPolicyRevision:       uint64(value.policyRevision),
	})
	if err != nil {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, finalityanchorwitnessadmissionv2.ProtectedPolicyV2{}, finalityanchorexactledgerv2.StateV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	policy, err := finalityanchorwitnessadmissionv2.NewProtectedPolicyV2(finalityanchorwitnessadmissionv2.ProtectedPolicyFieldsV2{
		PrincipalID: value.principalID, AuthorizedStateNamespace: value.stateNamespace,
		AuthorizedPrincipalBindingSHA256: value.principalBindingSHA256,
		WitnessEndpointPolicySHA256:      value.endpointPolicySHA256,
		CurrentPolicyRevision:            uint64(value.policyRevision),
		CurrentAuthorizationGeneration:   uint64(value.authorizationGeneration),
		MinimumAnchorTrustSequence:       uint64(value.minimumAnchorTrustSequence),
		MinimumStateSequence:             uint64(value.minimumStateSequence), TrustRaw: value.trustRaw, TrustPin: value.trustPin,
	})
	state, stateErr := finalityanchorexactledgerv2.ParseCanonicalStateV2(value.stateRaw)
	if err != nil || stateErr != nil {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, finalityanchorwitnessadmissionv2.ProtectedPolicyV2{}, finalityanchorexactledgerv2.StateV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	stateRaw, stateRawErr := state.CanonicalCopyV2()
	stateFields, stateFieldsErr := state.FieldsV2()
	if stateRawErr != nil || stateFieldsErr != nil || !bytes.Equal(stateRaw, value.stateRaw) || stateFields.StateNamespace != value.stateNamespace {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, finalityanchorwitnessadmissionv2.ProtectedPolicyV2{}, finalityanchorexactledgerv2.StateV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	return intent, policy, state, nil
}

func validDigestV2(value string) bool {
	return digestV2.MatchString(value) && value != string(bytes.Repeat([]byte{'0'}, 64))
}
func sha256V2(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func constantStringV2(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func parseDurableV2(raw []byte) (finalityanchorwitnessintentv2.DurableIntentV2, error) {
	return finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(raw)
}
