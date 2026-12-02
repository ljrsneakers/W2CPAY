package finalityanchorsignedresultv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

var identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var zeroDigestV2 = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))
var strictBase64URLV2 = base64.RawURLEncoding.Strict()

func CanonicalSignedResultReceiptV2(value SignedResultReceiptV2) ([]byte, error) {
	value = cloneReceiptV2(value)
	if validateReceiptV2(value, true) != nil {
		return nil, fail(FailureCanonical)
	}
	return marshalBoundedV2(value)
}

func ParseCanonicalSignedResultReceiptV2(raw []byte) (SignedResultReceiptV2, error) {
	snapshot, err := snapshotV2(raw)
	if err != nil {
		return SignedResultReceiptV2{}, err
	}
	value, err := parseCanonicalV2[SignedResultReceiptV2](snapshot)
	if err != nil || validateReceiptV2(value, true) != nil {
		return SignedResultReceiptV2{}, fail(FailureCanonical)
	}
	return value, nil
}

// SigningPreimageV2 returns the independent receipt signature domain followed
// by the canonical receipt with signatures exactly equal to [].
func SigningPreimageV2(value SignedResultReceiptV2) ([]byte, error) {
	value = cloneReceiptV2(value)
	if validateReceiptV2(value, false) != nil {
		return nil, fail(FailureCanonical)
	}
	value.Signatures = []SignedResultReceiptSignatureV2{}
	raw, err := marshalBoundedV2(value)
	if err != nil {
		return nil, err
	}
	preimage := make([]byte, 0, len(ReceiptDomainV2)+1+len(raw))
	preimage = append(preimage, ReceiptDomainV2...)
	preimage = append(preimage, 0)
	preimage = append(preimage, raw...)
	return preimage, nil
}

func cloneReceiptV2(value SignedResultReceiptV2) SignedResultReceiptV2 {
	value.Signatures = append([]SignedResultReceiptSignatureV2(nil), value.Signatures...)
	return value
}

func validateReceiptV2(value SignedResultReceiptV2, requireSignatures bool) error {
	completed, completedOK := parseTimeV2(value.CompletedAt)
	_ = completed
	if value.Schema != ReceiptSchemaV2 || value.VerificationPolicyVersion != VerificationPolicyVersionV2 ||
		value.VerificationPolicyVersion > math.MaxInt64 ||
		!validIdentifierV2(value.WitnessSetID) || !validNonzeroDigestV2(value.AnchorTrustStoreSHA256) ||
		value.AnchorTrustSequence == 0 || value.AnchorTrustSequence > math.MaxInt64 || !validIdentifierV2(value.StateNamespace) ||
		!validNonzeroDigestV2(value.PrincipalBindingSHA256) || value.AuthorizationGeneration == 0 ||
		value.AuthorizationGeneration > math.MaxInt64 ||
		!validIdentifierV2(value.RequestID) || !validIdentifierV2(value.IdempotencyKey) ||
		!validMutationOperationV2(value.MutationOperation) || !validTransitionOperationV2(value.TransitionOperation) ||
		!validNonzeroDigestV2(value.MutationRequestSHA256) || !validIdentifierV2(value.RequestEvidenceSchema) ||
		!validNonzeroDigestV2(value.RequestEvidenceSHA256) || !validArtifactTypeV2(value.ArtifactType) ||
		!validNonzeroDigestV2(value.ArtifactSHA256) || value.BeforeStateSequence == 0 ||
		value.BeforeStateSequence > math.MaxInt64 || value.AfterStateSequence > math.MaxInt64 ||
		value.AfterStateSequence != value.BeforeStateSequence+1 || value.AfterStateSequence == 0 ||
		!validNonzeroDigestV2(value.BeforeCurrentCheckpointSHA256) || !validDigestV2(value.BeforePendingPrepareSHA256) ||
		!validDigestV2(value.BeforePendingStateSHA256) ||
		!validNonzeroDigestV2(value.AfterCurrentCheckpointSHA256) || !validDigestV2(value.AfterPendingPrepareSHA256) ||
		!validDigestV2(value.AfterPendingStateSHA256) ||
		!completedOK || len(value.Signatures) > 16 {
		return fail(FailureCanonical)
	}
	if requireSignatures && len(value.Signatures) == 0 {
		return fail(FailureCanonical)
	}
	previous := ""
	for _, signature := range value.Signatures {
		raw, err := strictBase64URLV2.DecodeString(signature.Signature)
		if !validIdentifierV2(signature.KeyID) || signature.KeyID <= previous || err != nil || len(raw) != 64 ||
			strictBase64URLV2.EncodeToString(raw) != signature.Signature {
			return fail(FailureCanonical)
		}
		previous = signature.KeyID
	}
	switch value.MutationOperation {
	case finalityanchorexactresultv2.OperationPrepare:
		if value.ArtifactType != finalityflooranchor.PrepareSchemaV1 || value.BeforePendingPrepareSHA256 != zeroDigestV2 ||
			value.BeforePendingStateSHA256 != zeroDigestV2 || value.BeforePendingTransitionOperation != "" ||
			!constantStringV2(value.AfterPendingPrepareSHA256, value.ArtifactSHA256) ||
			!validNonzeroDigestV2(value.AfterPendingStateSHA256) ||
			value.AfterPendingTransitionOperation != value.TransitionOperation ||
			!constantStringV2(value.BeforeCurrentCheckpointSHA256, value.AfterCurrentCheckpointSHA256) {
			return fail(FailureTransition)
		}
	case finalityanchorexactresultv2.OperationFinalize:
		if value.ArtifactType != finalityflooranchor.CheckpointSchemaV1 || value.BeforePendingPrepareSHA256 == zeroDigestV2 ||
			!validNonzeroDigestV2(value.BeforePendingStateSHA256) ||
			value.BeforePendingTransitionOperation != value.TransitionOperation ||
			value.AfterPendingPrepareSHA256 != zeroDigestV2 ||
			value.AfterPendingStateSHA256 != zeroDigestV2 || value.AfterPendingTransitionOperation != "" ||
			!constantStringV2(value.AfterCurrentCheckpointSHA256, value.ArtifactSHA256) {
			return fail(FailureTransition)
		}
	default:
		return fail(FailureCanonical)
	}
	return nil
}

func validateAudienceV2(value AudienceV2, mutationOperation string) error {
	if !validIdentifierV2(value.StateNamespace) || !validNonzeroDigestV2(value.PrincipalBindingSHA256) ||
		value.AuthorizationGeneration == 0 || value.AuthorizationGeneration > math.MaxInt64 ||
		value.MinimumAnchorTrustSequence == 0 || value.MinimumAnchorTrustSequence > math.MaxInt64 ||
		value.BeforeStateSequence == 0 || value.BeforeStateSequence > math.MaxInt64 ||
		!validNonzeroDigestV2(value.BeforeCurrentCheckpointSHA256) || !validDigestV2(value.BeforePendingPrepareSHA256) ||
		!validDigestV2(value.BeforePendingStateSHA256) || !validDigestV2(value.AfterPendingStateSHA256) ||
		!validTransitionOperationV2(value.TransitionOperation) {
		return fail(FailureBinding)
	}
	if mutationOperation == finalityanchorexactresultv2.OperationPrepare {
		if value.BeforePendingPrepareSHA256 != zeroDigestV2 || value.BeforePendingStateSHA256 != zeroDigestV2 ||
			value.BeforePendingTransitionOperation != "" || !validNonzeroDigestV2(value.AfterPendingStateSHA256) ||
			value.AfterPendingTransitionOperation != value.TransitionOperation {
			return fail(FailureBinding)
		}
	} else if mutationOperation == finalityanchorexactresultv2.OperationFinalize {
		if value.BeforePendingPrepareSHA256 == zeroDigestV2 || !validNonzeroDigestV2(value.BeforePendingStateSHA256) ||
			value.BeforePendingTransitionOperation != value.TransitionOperation ||
			value.AfterPendingStateSHA256 != zeroDigestV2 || value.AfterPendingTransitionOperation != "" {
			return fail(FailureBinding)
		}
	} else {
		return fail(FailureBinding)
	}
	return nil
}

func snapshotV2(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaximumDocumentV2 {
		return nil, fail(FailureCanonical)
	}
	return append([]byte(nil), raw...), nil
}

func parseCanonicalV2[T any](raw []byte) (T, error) {
	var value T
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return value, fail(FailureCanonical)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, fail(FailureCanonical)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return value, fail(FailureCanonical)
	}
	return value, nil
}

func marshalBoundedV2[T any](value T) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > MaximumDocumentV2 {
		return nil, fail(FailureCanonical)
	}
	return raw, nil
}

func validIdentifierV2(value string) bool { return identifierV2.MatchString(value) }
func validDigestV2(value string) bool     { return digestV2.MatchString(value) }
func validNonzeroDigestV2(value string) bool {
	return validDigestV2(value) && value != zeroDigestV2
}
func validMutationOperationV2(value string) bool {
	return value == finalityanchorexactresultv2.OperationPrepare || value == finalityanchorexactresultv2.OperationFinalize
}
func validTransitionOperationV2(value string) bool {
	switch value {
	case "commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery":
		return true
	default:
		return false
	}
}
func validArtifactTypeV2(value string) bool {
	return value == finalityflooranchor.PrepareSchemaV1 || value == finalityflooranchor.CheckpointSchemaV1
}
func parseTimeV2(value string) (time.Time, bool) {
	parsed, err := time.Parse("2006-01-02T15:04:05.000000Z", value)
	return parsed, err == nil && parsed.Format("2006-01-02T15:04:05.000000Z") == value
}
func ordinarySHA256V2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func constantStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
func sealV2(parts ...[]byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("W2CPAY_FINALITY_ANCHOR_VERIFIED_EXACT_RESULT_V2"))
	for _, part := range parts {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write(part)
	}
	return hex.EncodeToString(hash.Sum(nil))
}
