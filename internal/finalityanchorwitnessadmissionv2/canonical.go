package finalityanchorwitnessadmissionv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

var identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var zeroDigestV2 = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))

func NewIntentHandleV2(intentID string) (IntentHandleV2, error) {
	if !validIdentifierV2(intentID) {
		return IntentHandleV2{}, failV2(FailureIntentV2)
	}
	binding := &intentHandleBindingV2{intentID: intentID}
	binding.seal = sealV2([]byte(intentID))
	return IntentHandleV2{binding: binding}, nil
}

func (value IntentHandleV2) IntentIDV2() (string, error) {
	if value.binding == nil || !validIdentifierV2(value.binding.intentID) ||
		!constantStringV2(value.binding.seal, sealV2([]byte(value.binding.intentID))) {
		return "", failV2(FailureIntentV2)
	}
	return value.binding.intentID, nil
}

func NewResolveOnlyIntentV2(fields ResolveOnlyIntentFieldsV2) (ResolveOnlyIntentV2, error) {
	requestRaw := cloneBytesV2(fields.CanonicalRequestRaw)
	recordRaw := cloneBytesV2(fields.ObservedRecordRaw)
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	requestDigest, digestErr := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	record, recordErr := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	recordDigest, recordDigestErr := record.SHA256V2()
	recordKey, recordKeyErr := record.KeyV2()
	recordKeyFields, recordKeyFieldsErr := recordKey.FieldsV2()
	recordOperation, recordOperationErr := record.OperationV2()
	recordRequestDigest, recordRequestDigestErr := record.RequestSHA256V2()
	recordInputs, recordInputsErr := record.VerificationInputsV2()
	recordRequestRaw, recordRequestErr := recordInputs.CanonicalRequestCopyV2()
	if err != nil || digestErr != nil || len(requestRaw) == 0 || len(requestRaw) > MaximumDocumentV2 ||
		recordErr != nil || recordDigestErr != nil || recordKeyErr != nil || recordKeyFieldsErr != nil ||
		recordOperationErr != nil || recordRequestDigestErr != nil || recordInputsErr != nil || recordRequestErr != nil ||
		len(recordRaw) == 0 || len(recordRaw) > MaximumDocumentV2 ||
		!validIdentifierV2(fields.IntentID) || !validIdentifierV2(fields.EffectID) ||
		!validNonzeroDigestV2(fields.DurableIntentSHA256) ||
		!validIdentifierV2(fields.PrincipalID) || !validNonzeroDigestV2(fields.WitnessEndpointPolicySHA256) ||
		!validNonzeroDigestV2(fields.ObservedRecordSHA256) ||
		fields.Phase != IntentPhaseResolveOnlyV2 || !validCounterV2(fields.WitnessPolicyRevision) ||
		fields.StateNamespace != request.StateNamespace || fields.Operation != request.Operation ||
		fields.IdempotencyKey != request.IdempotencyKey ||
		!constantStringV2(fields.MutationRequestSHA256, requestDigest) ||
		!constantStringV2(fields.ObservedRecordSHA256, recordDigest) ||
		recordKeyFields.PrincipalID != fields.PrincipalID || recordKeyFields.IdempotencyKey != fields.IdempotencyKey ||
		recordOperation != fields.Operation || !constantStringV2(recordRequestDigest, requestDigest) ||
		!bytes.Equal(recordRequestRaw, requestRaw) {
		return ResolveOnlyIntentV2{}, failV2(FailureIntentV2)
	}
	fields.CanonicalRequestRaw = nil
	fields.ObservedRecordRaw = nil
	binding := &resolveOnlyIntentBindingV2{fields: fields, requestRaw: requestRaw, record: record}
	binding.seal = sealV2(mustJSONV2(fields), requestRaw, recordRaw)
	return ResolveOnlyIntentV2{binding: binding}, nil
}

func (value ResolveOnlyIntentV2) snapshotV2() (ResolveOnlyIntentFieldsV2, []byte, error) {
	if value.binding == nil {
		return ResolveOnlyIntentFieldsV2{}, nil, failV2(FailureIntentV2)
	}
	recordRaw, recordErr := value.binding.record.CanonicalCopyV2()
	if recordErr != nil ||
		!constantStringV2(value.binding.seal, sealV2(mustJSONV2(value.binding.fields), value.binding.requestRaw, recordRaw)) {
		return ResolveOnlyIntentFieldsV2{}, nil, failV2(FailureIntentV2)
	}
	fields := value.binding.fields
	fields.CanonicalRequestRaw = nil
	fields.ObservedRecordRaw = nil
	return fields, cloneBytesV2(value.binding.requestRaw), nil
}

func (value ResolveOnlyIntentV2) observedRecordV2() (finalityanchorexactledgerv2.RecordV2, error) {
	if _, _, err := value.snapshotV2(); err != nil {
		return finalityanchorexactledgerv2.RecordV2{}, err
	}
	raw, err := value.binding.record.CanonicalCopyV2()
	if err != nil {
		return finalityanchorexactledgerv2.RecordV2{}, failV2(FailureIntentV2)
	}
	return finalityanchorexactledgerv2.ParseCanonicalRecordV2(raw)
}

// DurableIntentSHA256V2 returns the independently loaded canonical base
// DurableIntentV2 identity. It is not the LockedConsumptionIntentV2 seal.
func (value ResolveOnlyIntentV2) DurableIntentSHA256V2() (string, error) {
	fields, _, err := value.snapshotV2()
	if err != nil {
		return "", err
	}
	return fields.DurableIntentSHA256, nil
}

// LockedConsumptionIntentSHA256V2 returns the canonical resolver-domain seal
// for this complete locked intent. It includes the set-once observed Record
// and is deliberately distinct from the base DurableIntentV2 digest.
func (value ResolveOnlyIntentV2) LockedConsumptionIntentSHA256V2() (string, error) {
	locked, err := value.lockedConsumptionIntentV2()
	if err != nil {
		return "", err
	}
	return locked.SHA256V2()
}

func (value ResolveOnlyIntentV2) lockedConsumptionIntentV2() (LockedConsumptionIntentV2, error) {
	fields, requestRaw, err := value.snapshotV2()
	if err != nil {
		return LockedConsumptionIntentV2{}, err
	}
	record, err := value.observedRecordV2()
	if err != nil {
		return LockedConsumptionIntentV2{}, err
	}
	recordRaw, err := record.CanonicalCopyV2()
	if err != nil {
		return LockedConsumptionIntentV2{}, failV2(FailureInternalV2)
	}
	return NewLockedConsumptionIntentV2(LockedConsumptionIntentFieldsV2{
		IntentID: fields.IntentID, DurableIntentSHA256: fields.DurableIntentSHA256,
		EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
		StateNamespace: fields.StateNamespace, Operation: fields.Operation,
		IdempotencyKey: fields.IdempotencyKey, CanonicalRequestRaw: requestRaw,
		MutationRequestSHA256: fields.MutationRequestSHA256,
		ObservedRecordRaw:     recordRaw, ObservedRecordSHA256: fields.ObservedRecordSHA256,
		Phase: fields.Phase, WitnessEndpointPolicySHA256: fields.WitnessEndpointPolicySHA256,
		WitnessPolicyRevision: fields.WitnessPolicyRevision,
	})
}

// NewProtectedPolicyV2 is intended for a TransactionV2 Store adapter after it
// reads protected rows under lock. The resulting value cannot be supplied to
// EngineV2.Admit and therefore is not caller-owned request authority.
func NewProtectedPolicyV2(fields ProtectedPolicyFieldsV2) (ProtectedPolicyV2, error) {
	trustRaw := cloneBytesV2(fields.TrustRaw)
	if !validIdentifierV2(fields.PrincipalID) || !validIdentifierV2(fields.AuthorizedStateNamespace) ||
		!validNonzeroDigestV2(fields.WitnessEndpointPolicySHA256) ||
		!validNonzeroDigestV2(fields.AuthorizedPrincipalBindingSHA256) ||
		!validCounterV2(fields.CurrentPolicyRevision) ||
		!validCounterV2(fields.CurrentAuthorizationGeneration) ||
		!validCounterV2(fields.MinimumAnchorTrustSequence) || !validCounterV2(fields.MinimumStateSequence) ||
		len(trustRaw) == 0 || len(trustRaw) > MaximumDocumentV2 ||
		!validNonzeroDigestV2(fields.TrustPin) || !constantStringV2(sha256V2(trustRaw), fields.TrustPin) {
		return ProtectedPolicyV2{}, failV2(FailurePolicyV2)
	}
	if _, err := finalityflooranchor.ParseCanonicalTrustV1(trustRaw); err != nil {
		return ProtectedPolicyV2{}, failV2(FailurePolicyV2)
	}
	fields.TrustRaw = nil
	binding := &protectedPolicyBindingV2{fields: fields, trustRaw: trustRaw}
	binding.seal = sealV2(mustJSONV2(fields), trustRaw)
	return ProtectedPolicyV2{binding: binding}, nil
}

func (value ProtectedPolicyV2) snapshotV2() (ProtectedPolicyFieldsV2, []byte, error) {
	if value.binding == nil ||
		!constantStringV2(value.binding.seal, sealV2(mustJSONV2(value.binding.fields), value.binding.trustRaw)) {
		return ProtectedPolicyFieldsV2{}, nil, failV2(FailureInternalV2)
	}
	fields := value.binding.fields
	fields.TrustRaw = nil
	return fields, cloneBytesV2(value.binding.trustRaw), nil
}

func newVerifiedAdmissionV2(
	record finalityanchorexactledgerv2.RecordV2,
	intent ResolveOnlyIntentV2,
	verified finalityanchorsignedresultv2.VerifiedExactResultV2,
	before finalityanchorexactledgerv2.StateV2,
	after finalityanchorexactledgerv2.StateV2,
	verifiedAt time.Time,
	policyRevision uint64,
) (VerifiedAdmissionV2, error) {
	recordRaw, recordErr := record.CanonicalCopyV2()
	intentFields, intentRaw, intentErr := intent.snapshotV2()
	beforeRaw, beforeErr := before.CanonicalCopyV2()
	afterRaw, afterErr := after.CanonicalCopyV2()
	claims, claimsErr := verified.ClaimsV2()
	artifact, artifactErr := verified.ArtifactCopyV2()
	validThrough, validThroughOK := parseTimeV2(claims.ValidThrough)
	verifiedAt = verifiedAt.UTC().Truncate(time.Microsecond)
	if recordErr != nil || intentErr != nil || beforeErr != nil || afterErr != nil || claimsErr != nil || artifactErr != nil ||
		!validThroughOK || verifiedAt.IsZero() || !verifiedAt.Before(validThrough) ||
		!validCounterV2(policyRevision) || intentFields.WitnessPolicyRevision != policyRevision ||
		len(artifact) == 0 || len(artifact) > MaximumDocumentV2 {
		return VerifiedAdmissionV2{}, failV2(FailureInternalV2)
	}
	binding := &verifiedAdmissionBindingV2{
		record: record, intent: intent, claims: claims, artifactRaw: cloneBytesV2(artifact), before: before, after: after,
		verifiedAt: verifiedAt, validThrough: validThrough, policyRevision: policyRevision,
	}
	binding.seal = sealV2(
		recordRaw, mustJSONV2(intentFields), intentRaw, mustJSONV2(claims), artifact, beforeRaw, afterRaw,
		[]byte(verifiedAt.Format(timeLayoutV2)), []byte(validThrough.Format(timeLayoutV2)), counterBytesV2(policyRevision),
	)
	return VerifiedAdmissionV2{binding: binding}, nil
}

func (value VerifiedAdmissionV2) validateSealV2() error {
	if value.binding == nil {
		return failV2(FailureInternalV2)
	}
	recordRaw, recordErr := value.binding.record.CanonicalCopyV2()
	intentFields, intentRaw, intentErr := value.binding.intent.snapshotV2()
	beforeRaw, beforeErr := value.binding.before.CanonicalCopyV2()
	afterRaw, afterErr := value.binding.after.CanonicalCopyV2()
	if recordErr != nil || intentErr != nil || beforeErr != nil || afterErr != nil || value.binding.verifiedAt.IsZero() ||
		value.binding.validThrough.IsZero() || !value.binding.verifiedAt.Before(value.binding.validThrough) ||
		!constantStringV2(value.binding.claims.ValidThrough, value.binding.validThrough.Format(timeLayoutV2)) ||
		intentFields.WitnessPolicyRevision != value.binding.policyRevision ||
		!validCounterV2(value.binding.policyRevision) ||
		len(value.binding.artifactRaw) == 0 || len(value.binding.artifactRaw) > MaximumDocumentV2 {
		return failV2(FailureInternalV2)
	}
	expected := sealV2(
		recordRaw, mustJSONV2(intentFields), intentRaw, mustJSONV2(value.binding.claims), value.binding.artifactRaw, beforeRaw, afterRaw,
		[]byte(value.binding.verifiedAt.Format(timeLayoutV2)), []byte(value.binding.validThrough.Format(timeLayoutV2)),
		counterBytesV2(value.binding.policyRevision),
	)
	if !constantStringV2(value.binding.seal, expected) {
		return failV2(FailureInternalV2)
	}
	return nil
}

func (value VerifiedAdmissionV2) RecordV2() (finalityanchorexactledgerv2.RecordV2, error) {
	if err := value.validateSealV2(); err != nil {
		return finalityanchorexactledgerv2.RecordV2{}, err
	}
	raw, _ := value.binding.record.CanonicalCopyV2()
	return finalityanchorexactledgerv2.ParseCanonicalRecordV2(raw)
}

func (value VerifiedAdmissionV2) ClaimsV2() (finalityanchorsignedresultv2.ClaimsV2, error) {
	if err := value.validateSealV2(); err != nil {
		return finalityanchorsignedresultv2.ClaimsV2{}, err
	}
	return value.binding.claims, nil
}

func (value VerifiedAdmissionV2) IntentIDV2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	fields, _, _ := value.binding.intent.snapshotV2()
	return fields.IntentID, nil
}

func (value VerifiedAdmissionV2) EffectIDV2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	fields, _, _ := value.binding.intent.snapshotV2()
	return fields.EffectID, nil
}

// DurableIntentSHA256V2 lets the atomic Store persist the original canonical
// DurableIntentV2 identity into StoredConsumptionV2 without accepting it from
// the consumer or reconstructing it from the observed Record.
func (value VerifiedAdmissionV2) DurableIntentSHA256V2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	fields, _, _ := value.binding.intent.snapshotV2()
	return fields.DurableIntentSHA256, nil
}

// LockedConsumptionIntentSHA256V2 returns the independently sealed complete
// locked-intent identity that ConsumeVerified must persist as
// StoredConsumptionV2.IntentSHA256. It is derived only from the protected
// intent embedded in this verified admission.
func (value VerifiedAdmissionV2) LockedConsumptionIntentSHA256V2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.binding.intent.LockedConsumptionIntentSHA256V2()
}

func (value VerifiedAdmissionV2) WitnessEndpointPolicySHA256V2() (string, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	fields, _, _ := value.binding.intent.snapshotV2()
	return fields.WitnessEndpointPolicySHA256, nil
}

func (value VerifiedAdmissionV2) ArtifactCopyV2() ([]byte, error) {
	if err := value.validateSealV2(); err != nil {
		return nil, err
	}
	return cloneBytesV2(value.binding.artifactRaw), nil
}

func (value VerifiedAdmissionV2) BeforeStateV2() (finalityanchorexactledgerv2.StateV2, error) {
	if err := value.validateSealV2(); err != nil {
		return finalityanchorexactledgerv2.StateV2{}, err
	}
	raw, _ := value.binding.before.CanonicalCopyV2()
	return finalityanchorexactledgerv2.ParseCanonicalStateV2(raw)
}

func (value VerifiedAdmissionV2) AfterStateV2() (finalityanchorexactledgerv2.StateV2, error) {
	if err := value.validateSealV2(); err != nil {
		return finalityanchorexactledgerv2.StateV2{}, err
	}
	raw, _ := value.binding.after.CanonicalCopyV2()
	return finalityanchorexactledgerv2.ParseCanonicalStateV2(raw)
}

func (value VerifiedAdmissionV2) ValidThroughV2() (time.Time, error) {
	if err := value.validateSealV2(); err != nil {
		return time.Time{}, err
	}
	return value.binding.validThrough, nil
}

func (value VerifiedAdmissionV2) VerifiedAtV2() (time.Time, error) {
	if err := value.validateSealV2(); err != nil {
		return time.Time{}, err
	}
	return value.binding.verifiedAt, nil
}

func (value VerifiedAdmissionV2) PolicyRevisionV2() (uint64, error) {
	if err := value.validateSealV2(); err != nil {
		return 0, err
	}
	return value.binding.policyRevision, nil
}

const timeLayoutV2 = "2006-01-02T15:04:05.000000Z"

func validIdentifierV2(value string) bool { return identifierV2.MatchString(value) }
func validDigestV2(value string) bool     { return digestV2.MatchString(value) }
func validNonzeroDigestV2(value string) bool {
	return validDigestV2(value) && value != zeroDigestV2
}
func validCounterV2(value uint64) bool { return value > 0 && value <= math.MaxInt64 }

func parseTimeV2(value string) (time.Time, bool) {
	parsed, err := time.Parse(timeLayoutV2, value)
	return parsed, err == nil && parsed.Format(timeLayoutV2) == value
}

func sha256V2(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func constantStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func sealV2(parts ...[]byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("W2CPAY_FINALITY_ANCHOR_WITNESS_ADMISSION_V2"))
	for _, part := range parts {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		_, _ = hash.Write(size[:])
		_, _ = hash.Write(part)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func counterBytesV2(value uint64) []byte {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], value)
	return raw[:]
}

func mustJSONV2(value any) []byte {
	raw, _ := json.Marshal(value)
	return raw
}

func cloneBytesV2(raw []byte) []byte { return append([]byte(nil), raw...) }
