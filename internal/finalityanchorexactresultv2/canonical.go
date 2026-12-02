package finalityanchorexactresultv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"regexp"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

var identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var digestV2 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var zeroDigestV2 = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))
var strictBase64URLV2 = base64.RawURLEncoding.Strict()

// CanonicalRequestV2 builds only the candidate canonical wire representation.
// It does not authorize or submit the request.
func CanonicalRequestV2(value RequestV2) ([]byte, error) {
	value.Evidence = cloneBytesV2(value.Evidence)
	if validateRequestV2(value) != nil {
		return nil, fail(FailureCanonical)
	}
	return marshalCanonicalV2(value)
}

func ParseCanonicalRequestV2(raw []byte) (RequestV2, error) {
	snapshot := cloneBytesV2(raw)
	value, err := parseCanonicalV2[RequestV2](snapshot)
	if err != nil || validateRequestV2(value) != nil {
		return RequestV2{}, fail(FailureCanonical)
	}
	return value, nil
}

func CanonicalPrepareEvidenceV2(value PrepareEvidenceV2) ([]byte, error) {
	if validatePrepareEvidenceV2(value) != nil {
		return nil, fail(FailureCanonical)
	}
	return marshalCanonicalV2(value)
}

func ParseCanonicalPrepareEvidenceV2(raw []byte) (PrepareEvidenceV2, error) {
	snapshot := cloneBytesV2(raw)
	value, err := parseCanonicalV2[PrepareEvidenceV2](snapshot)
	if err != nil || validatePrepareEvidenceV2(value) != nil {
		return PrepareEvidenceV2{}, fail(FailureCanonical)
	}
	return value, nil
}

func CanonicalFinalizeEvidenceV2(value FinalizeEvidenceV2) ([]byte, error) {
	if validateFinalizeEvidenceV2(value) != nil {
		return nil, fail(FailureCanonical)
	}
	return marshalCanonicalV2(value)
}

func ParseCanonicalFinalizeEvidenceV2(raw []byte) (FinalizeEvidenceV2, error) {
	snapshot := cloneBytesV2(raw)
	value, err := parseCanonicalV2[FinalizeEvidenceV2](snapshot)
	if err != nil || validateFinalizeEvidenceV2(value) != nil {
		return FinalizeEvidenceV2{}, fail(FailureCanonical)
	}
	return value, nil
}

// CanonicalResponseV2 validates the response's artifact and operation shape,
// but only VerifyResponseAgainstRequest binds it to a particular request.
func CanonicalResponseV2(value ResponseV2) ([]byte, error) {
	if validateResponseV2(value) != nil {
		return nil, fail(FailureCanonical)
	}
	return marshalCanonicalV2(value)
}

func ParseCanonicalResponseV2(raw []byte) (ResponseV2, error) {
	snapshot := cloneBytesV2(raw)
	value, err := parseCanonicalV2[ResponseV2](snapshot)
	if err != nil {
		return ResponseV2{}, fail(FailureCanonical)
	}
	if err := validateResponseV2(value); err != nil {
		return ResponseV2{}, err
	}
	return value, nil
}

func canonicalResultQueryV1(value ResultQueryV1) ([]byte, error) {
	if validateResultQueryV1(value) != nil {
		return nil, fail(FailureCanonical)
	}
	return marshalCanonicalV2(value)
}

// ParseCanonicalResultQueryV1 checks syntax only. A resolver boundary must use
// VerifyResultQueryAgainstCanonicalRequest before treating identities as bound.
func ParseCanonicalResultQueryV1(raw []byte) (ResultQueryV1, error) {
	snapshot := cloneBytesV2(raw)
	value, err := parseCanonicalV2[ResultQueryV1](snapshot)
	if err != nil || validateResultQueryV1(value) != nil {
		return ResultQueryV1{}, fail(FailureCanonical)
	}
	return value, nil
}

// MutationRequestSHA256 derives the request identity from exact canonical
// request bytes. The operation is parsed from those bytes rather than supplied
// independently by the caller.
func MutationRequestSHA256(canonicalRequest []byte) (string, error) {
	snapshot := cloneBytesV2(canonicalRequest)
	request, err := ParseCanonicalRequestV2(snapshot)
	if err != nil {
		return "", err
	}
	return mutationRequestSHA256SnapshotV2(snapshot, request.Operation), nil
}

func mutationRequestSHA256SnapshotV2(canonicalRequest []byte, operation string) string {
	preimage := make([]byte, 0, len(RequestDigestDomainV2)+len(operation)+len(canonicalRequest)+2)
	preimage = append(preimage, RequestDigestDomainV2...)
	preimage = append(preimage, 0)
	preimage = append(preimage, operation...)
	preimage = append(preimage, 0)
	preimage = append(preimage, canonicalRequest...)
	return ordinarySHA256V2(preimage)
}

// MutationResponseSHA256 is the ordinary SHA-256 of exact canonical stored
// response bytes. It refuses alternate or malformed encodings.
func MutationResponseSHA256(canonicalResponse []byte) (string, error) {
	snapshot := cloneBytesV2(canonicalResponse)
	if _, err := ParseCanonicalResponseV2(snapshot); err != nil {
		return "", err
	}
	return ordinarySHA256V2(snapshot), nil
}

// BuildResultQueryFromCanonicalRequest prevents a caller from independently
// reporting namespace, principal, operation, key, or mutation-request digest.
func BuildResultQueryFromCanonicalRequest(canonicalRequest []byte) ([]byte, error) {
	snapshot := cloneBytesV2(canonicalRequest)
	request, err := ParseCanonicalRequestV2(snapshot)
	if err != nil {
		return nil, err
	}
	return canonicalResultQueryV1(ResultQueryV1{
		Schema:                 ResultQuerySchemaV1,
		StateNamespace:         request.StateNamespace,
		PrincipalBindingSHA256: request.PrincipalBindingSHA256,
		Operation:              request.Operation,
		IdempotencyKey:         request.IdempotencyKey,
		MutationRequestSHA256:  mutationRequestSHA256SnapshotV2(snapshot, request.Operation),
	})
}

// VerifyResultQueryAgainstCanonicalRequest accepts a query only when every
// identity member was derived from the same immutable canonical request.
func VerifyResultQueryAgainstCanonicalRequest(canonicalRequest, canonicalQuery []byte) (ResultQueryV1, error) {
	requestSnapshot := cloneBytesV2(canonicalRequest)
	querySnapshot := cloneBytesV2(canonicalQuery)
	request, err := ParseCanonicalRequestV2(requestSnapshot)
	if err != nil {
		return ResultQueryV1{}, err
	}
	query, err := ParseCanonicalResultQueryV1(querySnapshot)
	if err != nil {
		return ResultQueryV1{}, err
	}
	requestDigest := mutationRequestSHA256SnapshotV2(requestSnapshot, request.Operation)
	if query.StateNamespace != request.StateNamespace ||
		!constantStringV2(query.PrincipalBindingSHA256, request.PrincipalBindingSHA256) ||
		query.Operation != request.Operation || query.IdempotencyKey != request.IdempotencyKey ||
		!constantStringV2(query.MutationRequestSHA256, requestDigest) {
		return ResultQueryV1{}, fail(FailureBinding)
	}
	return query, nil
}

// VerifyResponseAgainstRequest proves only canonical byte and digest binding.
// It performs no signature threshold verification and grants no mutation,
// replay, Store, database, workflow, or payment authority.
func VerifyResponseAgainstRequest(canonicalRequest, canonicalResponse []byte) (ResponseV2, error) {
	requestSnapshot := cloneBytesV2(canonicalRequest)
	responseSnapshot := cloneBytesV2(canonicalResponse)
	request, err := ParseCanonicalRequestV2(requestSnapshot)
	if err != nil {
		return ResponseV2{}, err
	}
	response, err := ParseCanonicalResponseV2(responseSnapshot)
	if err != nil {
		return ResponseV2{}, err
	}
	requestDigest := mutationRequestSHA256SnapshotV2(requestSnapshot, request.Operation)
	if response.RequestID != request.RequestID ||
		response.IdempotencyKey != request.IdempotencyKey ||
		response.Operation != request.Operation ||
		request.ExpectedStateSequence >= math.MaxInt64 ||
		response.WitnessStateSequence != request.ExpectedStateSequence+1 ||
		constantStringV2(response.MutationRequestSHA256, requestDigest) == false {
		return ResponseV2{}, fail(FailureBinding)
	}

	artifact, err := decodeArtifactV2(response)
	if err != nil {
		return ResponseV2{}, err
	}
	switch request.Operation {
	case OperationPrepare:
		prepare := artifact.prepare
		evidence, evidenceErr := ParseCanonicalPrepareEvidenceV2(request.Evidence)
		if evidenceErr != nil || prepare == nil ||
			!constantStringV2(prepare.CurrentCheckpointSHA256, request.ExpectedCheckpointSHA256) ||
			prepare.CurrentEpoch != evidence.CurrentEpoch || prepare.NextEpoch != evidence.NextEpoch ||
			!constantStringV2(prepare.CurrentFloorSHA256, evidence.CurrentFloorSHA256) ||
			!constantStringV2(prepare.NextFloorSHA256, evidence.NextFloorSHA256) ||
			!constantStringV2(prepare.HandoffReceiptSHA256, evidence.HandoffReceiptSHA256) ||
			prepare.Operation != evidence.TransitionOperation {
			return ResponseV2{}, fail(FailureBinding)
		}
	case OperationFinalize:
		checkpoint := artifact.checkpoint
		evidence, evidenceErr := ParseCanonicalFinalizeEvidenceV2(request.Evidence)
		if evidenceErr != nil || checkpoint == nil ||
			!constantStringV2(checkpoint.PreviousCheckpointSHA256, request.ExpectedCheckpointSHA256) ||
			!constantStringV2(checkpoint.PrepareSHA256, evidence.ExpectedPrepareSHA256) ||
			checkpoint.Epoch != evidence.NextEpoch ||
			!constantStringV2(checkpoint.FloorSHA256, evidence.NextFloorSHA256) {
			return ResponseV2{}, fail(FailureBinding)
		}
	default:
		return ResponseV2{}, fail(FailureBinding)
	}
	return response, nil
}

func validateRequestV2(value RequestV2) error {
	if value.Schema != RequestSchemaV2 || !validIdentifierV2(value.RequestID) ||
		!validIdentifierV2(value.IdempotencyKey) || !validOperationV2(value.Operation) ||
		!validIdentifierV2(value.StateNamespace) ||
		!validNonzeroDigestV2(value.PrincipalBindingSHA256) || value.ExpectedStateSequence == 0 ||
		value.ExpectedStateSequence > math.MaxInt64 ||
		!validNonzeroDigestV2(value.ExpectedCheckpointSHA256) ||
		!validDigestV2(value.ExpectedPendingPrepareSHA256) ||
		!validNonzeroDigestV2(value.EvidenceSHA256) ||
		ordinarySHA256V2(value.Evidence) != value.EvidenceSHA256 {
		return fail(FailureCanonical)
	}
	switch value.Operation {
	case OperationPrepare:
		if value.ExpectedPendingPrepareSHA256 != zeroDigestV2 || value.EvidenceSchema != PrepareEvidenceSchemaV2 {
			return fail(FailureCanonical)
		}
		if _, err := ParseCanonicalPrepareEvidenceV2(value.Evidence); err != nil {
			return fail(FailureCanonical)
		}
	case OperationFinalize:
		if value.ExpectedPendingPrepareSHA256 == zeroDigestV2 || value.EvidenceSchema != FinalizeEvidenceSchemaV2 {
			return fail(FailureCanonical)
		}
		evidence, err := ParseCanonicalFinalizeEvidenceV2(value.Evidence)
		if err != nil || !constantStringV2(value.ExpectedPendingPrepareSHA256, evidence.ExpectedPrepareSHA256) {
			return fail(FailureCanonical)
		}
	default:
		return fail(FailureCanonical)
	}
	return nil
}

func validatePrepareEvidenceV2(value PrepareEvidenceV2) error {
	if value.Schema != PrepareEvidenceSchemaV2 || value.CurrentEpoch == 0 ||
		value.CurrentEpoch > math.MaxInt64 || value.NextEpoch > math.MaxInt64 ||
		value.NextEpoch != value.CurrentEpoch+1 ||
		!validNonzeroDigestV2(value.CurrentFloorSHA256) ||
		!validNonzeroDigestV2(value.NextFloorSHA256) ||
		constantStringV2(value.CurrentFloorSHA256, value.NextFloorSHA256) ||
		!validNonzeroDigestV2(value.HandoffReceiptSHA256) ||
		!validNonzeroDigestV2(value.PendingStateSHA256) ||
		!validTransitionOperationV2(value.TransitionOperation) {
		return fail(FailureCanonical)
	}
	return nil
}

func validateFinalizeEvidenceV2(value FinalizeEvidenceV2) error {
	if value.Schema != FinalizeEvidenceSchemaV2 ||
		!validNonzeroDigestV2(value.ExpectedPrepareSHA256) ||
		!validNonzeroDigestV2(value.PendingStateSHA256) || value.NextEpoch < 2 || value.NextEpoch > math.MaxInt64 ||
		!validNonzeroDigestV2(value.NextFloorSHA256) {
		return fail(FailureCanonical)
	}
	return nil
}

func validateResponseV2(value ResponseV2) error {
	if value.Schema != ResponseSchemaV2 || !validIdentifierV2(value.RequestID) ||
		!validIdentifierV2(value.IdempotencyKey) || !validOperationV2(value.Operation) ||
		!validNonzeroDigestV2(value.MutationRequestSHA256) || value.Status != StatusOK ||
		!validNonzeroDigestV2(value.ArtifactSHA256) || value.WitnessStateSequence == 0 ||
		value.WitnessStateSequence > math.MaxInt64 ||
		!validDigestV2(value.CurrentCheckpointSHA256) || !validDigestV2(value.PendingPrepareSHA256) {
		return fail(FailureCanonical)
	}
	artifact, err := decodeArtifactV2(value)
	if err != nil {
		return err
	}
	switch value.Operation {
	case OperationPrepare:
		if value.ArtifactType != finalityflooranchor.PrepareSchemaV1 || artifact.prepare == nil ||
			!validNonzeroDigestV2(value.CurrentCheckpointSHA256) ||
			!constantStringV2(value.CurrentCheckpointSHA256, artifact.prepare.CurrentCheckpointSHA256) ||
			!constantStringV2(value.PendingPrepareSHA256, value.ArtifactSHA256) {
			return fail(FailureBinding)
		}
	case OperationFinalize:
		if value.ArtifactType != finalityflooranchor.CheckpointSchemaV1 || artifact.checkpoint == nil ||
			!constantStringV2(value.CurrentCheckpointSHA256, value.ArtifactSHA256) ||
			value.PendingPrepareSHA256 != zeroDigestV2 {
			return fail(FailureBinding)
		}
	default:
		return fail(FailureCanonical)
	}
	return nil
}

func validateResultQueryV1(value ResultQueryV1) error {
	if value.Schema != ResultQuerySchemaV1 || !validIdentifierV2(value.StateNamespace) ||
		!validNonzeroDigestV2(value.PrincipalBindingSHA256) || !validOperationV2(value.Operation) ||
		!validIdentifierV2(value.IdempotencyKey) || !validNonzeroDigestV2(value.MutationRequestSHA256) {
		return fail(FailureCanonical)
	}
	return nil
}

type decodedArtifactV2 struct {
	prepare    *finalityflooranchor.PrepareV1
	checkpoint *finalityflooranchor.CheckpointV1
}

func decodeArtifactV2(value ResponseV2) (decodedArtifactV2, error) {
	if value.ArtifactBase64 == "" || len(value.ArtifactBase64) > MaximumDocumentV2*2 {
		return decodedArtifactV2{}, fail(FailureArtifact)
	}
	raw, err := strictBase64URLV2.DecodeString(value.ArtifactBase64)
	if err != nil || len(raw) == 0 || len(raw) > MaximumDocumentV2 ||
		strictBase64URLV2.EncodeToString(raw) != value.ArtifactBase64 {
		return decodedArtifactV2{}, fail(FailureArtifact)
	}
	if !constantStringV2(ordinarySHA256V2(raw), value.ArtifactSHA256) {
		return decodedArtifactV2{}, fail(FailureDigest)
	}
	switch value.ArtifactType {
	case finalityflooranchor.PrepareSchemaV1:
		prepare, parseErr := finalityflooranchor.ParseCanonicalPrepareV1(raw)
		if parseErr != nil {
			return decodedArtifactV2{}, fail(FailureArtifact)
		}
		return decodedArtifactV2{prepare: &prepare}, nil
	case finalityflooranchor.CheckpointSchemaV1:
		checkpoint, parseErr := finalityflooranchor.ParseCanonicalCheckpointV1(raw)
		if parseErr != nil {
			return decodedArtifactV2{}, fail(FailureArtifact)
		}
		return decodedArtifactV2{checkpoint: &checkpoint}, nil
	default:
		return decodedArtifactV2{}, fail(FailureArtifact)
	}
}

func parseCanonicalV2[T any](raw []byte) (T, error) {
	var value T
	if len(raw) == 0 || len(raw) > MaximumDocumentV2 {
		return value, fail(FailureCanonical)
	}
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

func marshalCanonicalV2[T any](value T) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > MaximumDocumentV2 {
		return nil, fail(FailureCanonical)
	}
	return raw, nil
}

func validOperationV2(value string) bool {
	return value == OperationPrepare || value == OperationFinalize
}

func validTransitionOperationV2(value string) bool {
	switch value {
	case "commit-bundle", "commit-rotation", "commit-revocation", "commit-recovery":
		return true
	default:
		return false
	}
}

func validIdentifierV2(value string) bool    { return identifierV2.MatchString(value) }
func validDigestV2(value string) bool        { return digestV2.MatchString(value) }
func validNonzeroDigestV2(value string) bool { return validDigestV2(value) && value != zeroDigestV2 }

func ordinarySHA256V2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func constantStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func cloneBytesV2(raw []byte) []byte { return append([]byte(nil), raw...) }
