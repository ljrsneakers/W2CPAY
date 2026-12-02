package finalityanchorsignedresultv2

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"sort"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

// VerifyPrepareExactResultV2 verifies the signed exact-result receipt and the
// full signed Prepare transition at the receipt's historical completion time.
// The returned sealed value is consistency evidence only.
func VerifyPrepareExactResultV2(
	trustRaw, currentCheckpointRaw, canonicalRequest, canonicalResponse, canonicalReceipt []byte,
	trustPin string,
	audience AudienceV2,
	observedNow time.Time,
) (VerifiedExactResultV2, error) {
	inputs, err := snapshotInputsV2(trustRaw, currentCheckpointRaw, nil, canonicalRequest, canonicalResponse, canonicalReceipt)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	common, err := verifyCommonV2(inputs, trustPin, audience, observedNow, finalityanchorexactresultv2.OperationPrepare)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	evidence, err := finalityanchorexactresultv2.ParseCanonicalPrepareEvidenceV2(common.request.Evidence)
	if err != nil || common.request.EvidenceSchema != finalityanchorexactresultv2.PrepareEvidenceSchemaV2 ||
		common.receipt.RequestEvidenceSchema != finalityanchorexactresultv2.PrepareEvidenceSchemaV2 {
		return VerifiedExactResultV2{}, fail(FailureBinding)
	}
	if evidence.TransitionOperation != audience.TransitionOperation ||
		common.receipt.TransitionOperation != evidence.TransitionOperation ||
		!constantStringV2(evidence.PendingStateSHA256, audience.AfterPendingStateSHA256) ||
		!constantStringV2(common.receipt.AfterPendingStateSHA256, evidence.PendingStateSHA256) ||
		common.receipt.AfterPendingTransitionOperation != evidence.TransitionOperation ||
		audience.AfterPendingTransitionOperation != evidence.TransitionOperation {
		return VerifiedExactResultV2{}, fail(FailureBinding)
	}
	current, err := finalityflooranchor.ParseCanonicalCheckpointV1(inputs.currentCheckpointRaw)
	if err != nil || evidence.CurrentEpoch != current.Epoch || evidence.NextEpoch != evidence.CurrentEpoch+1 {
		return VerifiedExactResultV2{}, fail(FailureTransition)
	}
	prepare, err := finalityflooranchor.VerifyPrepare(
		inputs.trustRaw,
		trustPin,
		inputs.currentCheckpointRaw,
		common.artifactRaw,
		evidence.CurrentFloorSHA256,
		evidence.NextFloorSHA256,
		evidence.HandoffReceiptSHA256,
		evidence.TransitionOperation,
		common.completedAt,
	)
	if err != nil {
		return VerifiedExactResultV2{}, fail(FailureArtifact)
	}
	if prepare.CurrentEpoch != evidence.CurrentEpoch || prepare.NextEpoch != evidence.NextEpoch ||
		prepare.CurrentFloorSHA256 != evidence.CurrentFloorSHA256 || prepare.NextFloorSHA256 != evidence.NextFloorSHA256 ||
		prepare.HandoffReceiptSHA256 != evidence.HandoffReceiptSHA256 || prepare.Operation != evidence.TransitionOperation {
		return VerifiedExactResultV2{}, fail(FailureTransition)
	}
	return sealVerifiedV2(common)
}

// VerifyFinalizeExactResultV2 verifies the signed exact-result receipt and the
// full previous-Checkpoint, exact-Prepare, next-Checkpoint chain at the
// receipt's historical completion time.
func VerifyFinalizeExactResultV2(
	trustRaw, currentCheckpointRaw, prepareRaw, canonicalRequest, canonicalResponse, canonicalReceipt []byte,
	trustPin string,
	audience AudienceV2,
	observedNow time.Time,
) (VerifiedExactResultV2, error) {
	inputs, err := snapshotInputsV2(trustRaw, currentCheckpointRaw, prepareRaw, canonicalRequest, canonicalResponse, canonicalReceipt)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	common, err := verifyCommonV2(inputs, trustPin, audience, observedNow, finalityanchorexactresultv2.OperationFinalize)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	evidence, err := finalityanchorexactresultv2.ParseCanonicalFinalizeEvidenceV2(common.request.Evidence)
	if err != nil || common.request.EvidenceSchema != finalityanchorexactresultv2.FinalizeEvidenceSchemaV2 ||
		common.receipt.RequestEvidenceSchema != finalityanchorexactresultv2.FinalizeEvidenceSchemaV2 {
		return VerifiedExactResultV2{}, fail(FailureBinding)
	}
	prepareDigest := ordinarySHA256V2(inputs.prepareRaw)
	if common.receipt.TransitionOperation != audience.TransitionOperation ||
		!constantStringV2(evidence.ExpectedPrepareSHA256, prepareDigest) ||
		!constantStringV2(evidence.ExpectedPrepareSHA256, audience.BeforePendingPrepareSHA256) ||
		!constantStringV2(evidence.PendingStateSHA256, audience.BeforePendingStateSHA256) ||
		!constantStringV2(common.receipt.BeforePendingStateSHA256, evidence.PendingStateSHA256) {
		return VerifiedExactResultV2{}, fail(FailureBinding)
	}
	prepare, err := finalityflooranchor.ParseCanonicalPrepareV1(inputs.prepareRaw)
	if err != nil || prepare.Operation != audience.TransitionOperation ||
		prepare.Operation != audience.BeforePendingTransitionOperation ||
		prepare.Operation != common.receipt.BeforePendingTransitionOperation ||
		prepare.NextEpoch != evidence.NextEpoch || prepare.NextFloorSHA256 != evidence.NextFloorSHA256 {
		return VerifiedExactResultV2{}, fail(FailureTransition)
	}
	next, err := finalityflooranchor.VerifyFinalizedCheckpoint(
		inputs.trustRaw,
		trustPin,
		inputs.currentCheckpointRaw,
		inputs.prepareRaw,
		common.artifactRaw,
		common.completedAt,
	)
	if err != nil {
		return VerifiedExactResultV2{}, fail(FailureArtifact)
	}
	if next.PrepareSHA256 != prepareDigest || next.Epoch != evidence.NextEpoch ||
		next.FloorSHA256 != evidence.NextFloorSHA256 {
		return VerifiedExactResultV2{}, fail(FailureTransition)
	}
	return sealVerifiedV2(common)
}

type inputSnapshotsV2 struct {
	trustRaw             []byte
	currentCheckpointRaw []byte
	prepareRaw           []byte
	requestRaw           []byte
	responseRaw          []byte
	receiptRaw           []byte
}

type commonVerificationV2 struct {
	inputs                       inputSnapshotsV2
	request                      finalityanchorexactresultv2.RequestV2
	response                     finalityanchorexactresultv2.ResponseV2
	receipt                      SignedResultReceiptV2
	artifactRaw                  []byte
	completedAt                  time.Time
	verifiedMinimumTrustSequence uint64
}

func snapshotInputsV2(trustRaw, currentRaw, prepareRaw, requestRaw, responseRaw, receiptRaw []byte) (inputSnapshotsV2, error) {
	trust, err := snapshotV2(trustRaw)
	if err != nil {
		return inputSnapshotsV2{}, fail(FailureTrust)
	}
	current, err := snapshotV2(currentRaw)
	if err != nil {
		return inputSnapshotsV2{}, fail(FailureArtifact)
	}
	var prepare []byte
	if len(prepareRaw) != 0 {
		prepare, err = snapshotV2(prepareRaw)
		if err != nil {
			return inputSnapshotsV2{}, fail(FailureArtifact)
		}
	}
	request, err := snapshotV2(requestRaw)
	if err != nil {
		return inputSnapshotsV2{}, err
	}
	response, err := snapshotV2(responseRaw)
	if err != nil {
		return inputSnapshotsV2{}, err
	}
	receipt, err := snapshotV2(receiptRaw)
	if err != nil {
		return inputSnapshotsV2{}, err
	}
	return inputSnapshotsV2{trustRaw: trust, currentCheckpointRaw: current, prepareRaw: prepare, requestRaw: request, responseRaw: response, receiptRaw: receipt}, nil
}

func verifyCommonV2(inputs inputSnapshotsV2, trustPin string, audience AudienceV2, observedNow time.Time, mutationOperation string) (commonVerificationV2, error) {
	if validateAudienceV2(audience, mutationOperation) != nil || observedNow.IsZero() {
		return commonVerificationV2{}, fail(FailureBinding)
	}
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(inputs.requestRaw)
	if err != nil || request.Operation != mutationOperation {
		return commonVerificationV2{}, fail(FailureCanonical)
	}
	response, err := finalityanchorexactresultv2.VerifyResponseAgainstRequest(inputs.requestRaw, inputs.responseRaw)
	if err != nil {
		return commonVerificationV2{}, fail(FailureBinding)
	}
	receipt, err := ParseCanonicalSignedResultReceiptV2(inputs.receiptRaw)
	if err != nil {
		return commonVerificationV2{}, err
	}
	completedAt, ok := parseTimeV2(receipt.CompletedAt)
	observedNow = observedNow.UTC().Truncate(time.Microsecond)
	if !ok || completedAt.After(observedNow) {
		return commonVerificationV2{}, fail(FailureTime)
	}
	requestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(inputs.requestRaw)
	if err != nil {
		return commonVerificationV2{}, fail(FailureCanonical)
	}
	currentDigest := ordinarySHA256V2(inputs.currentCheckpointRaw)
	if receipt.StateNamespace != request.StateNamespace || request.StateNamespace != audience.StateNamespace ||
		!constantStringV2(receipt.PrincipalBindingSHA256, request.PrincipalBindingSHA256) ||
		!constantStringV2(request.PrincipalBindingSHA256, audience.PrincipalBindingSHA256) ||
		receipt.AuthorizationGeneration != audience.AuthorizationGeneration ||
		receipt.AnchorTrustSequence < audience.MinimumAnchorTrustSequence ||
		receipt.BeforeStateSequence != request.ExpectedStateSequence ||
		request.ExpectedStateSequence != audience.BeforeStateSequence ||
		!constantStringV2(receipt.BeforeCurrentCheckpointSHA256, request.ExpectedCheckpointSHA256) ||
		!constantStringV2(request.ExpectedCheckpointSHA256, audience.BeforeCurrentCheckpointSHA256) ||
		!constantStringV2(receipt.BeforePendingPrepareSHA256, request.ExpectedPendingPrepareSHA256) ||
		!constantStringV2(request.ExpectedPendingPrepareSHA256, audience.BeforePendingPrepareSHA256) ||
		!constantStringV2(receipt.BeforePendingStateSHA256, audience.BeforePendingStateSHA256) ||
		receipt.BeforePendingTransitionOperation != audience.BeforePendingTransitionOperation ||
		!constantStringV2(receipt.AfterPendingStateSHA256, audience.AfterPendingStateSHA256) ||
		receipt.AfterPendingTransitionOperation != audience.AfterPendingTransitionOperation ||
		receipt.TransitionOperation != audience.TransitionOperation ||
		!constantStringV2(receipt.BeforeCurrentCheckpointSHA256, currentDigest) ||
		!constantStringV2(request.ExpectedCheckpointSHA256, currentDigest) {
		return commonVerificationV2{}, fail(FailureBinding)
	}
	if receipt.RequestID != request.RequestID || receipt.IdempotencyKey != request.IdempotencyKey ||
		receipt.MutationOperation != request.Operation ||
		!constantStringV2(receipt.MutationRequestSHA256, requestDigest) ||
		receipt.RequestEvidenceSchema != request.EvidenceSchema ||
		!constantStringV2(receipt.RequestEvidenceSHA256, request.EvidenceSHA256) ||
		response.WitnessStateSequence != receipt.AfterStateSequence ||
		!constantStringV2(response.CurrentCheckpointSHA256, receipt.AfterCurrentCheckpointSHA256) ||
		!constantStringV2(response.PendingPrepareSHA256, receipt.AfterPendingPrepareSHA256) ||
		response.ArtifactType != receipt.ArtifactType ||
		!constantStringV2(response.ArtifactSHA256, receipt.ArtifactSHA256) {
		return commonVerificationV2{}, fail(FailureBinding)
	}
	artifactRaw, err := decodeResponseArtifactV2(response)
	if err != nil {
		return commonVerificationV2{}, err
	}
	if err = verifyReceiptThresholdV2(inputs.trustRaw, trustPin, receipt, completedAt); err != nil {
		return commonVerificationV2{}, err
	}
	return commonVerificationV2{inputs: inputs, request: request, response: response, receipt: receipt, artifactRaw: artifactRaw, completedAt: completedAt, verifiedMinimumTrustSequence: audience.MinimumAnchorTrustSequence}, nil
}

func verifyReceiptThresholdV2(trustRaw []byte, trustPin string, receipt SignedResultReceiptV2, at time.Time) error {
	if !validNonzeroDigestV2(trustPin) || !constantStringV2(ordinarySHA256V2(trustRaw), trustPin) ||
		!constantStringV2(receipt.AnchorTrustStoreSHA256, trustPin) {
		return fail(FailureTrust)
	}
	trust, err := finalityflooranchor.ParseCanonicalTrustV1(trustRaw)
	if err != nil || receipt.WitnessSetID != trust.WitnessSetID || receipt.AnchorTrustSequence != trust.Sequence ||
		!activeV2(at, trust.NotBefore, trust.ExpiresAt) {
		return fail(FailureTrust)
	}
	preimage, err := SigningPreimageV2(receipt)
	if err != nil || len(receipt.Signatures) < int(trust.Threshold) || len(receipt.Signatures) > len(trust.Keys) {
		return fail(FailureSignature)
	}
	operators := map[string]struct{}{}
	roots := map[string]struct{}{}
	for _, signature := range receipt.Signatures {
		index := sort.Search(len(trust.Keys), func(index int) bool { return trust.Keys[index].KeyID >= signature.KeyID })
		if index >= len(trust.Keys) || trust.Keys[index].KeyID != signature.KeyID {
			return fail(FailureSignature)
		}
		key := trust.Keys[index]
		if key.RevocationSequence != 0 && key.RevocationSequence <= trust.Sequence || !activeV2(at, key.NotBefore, key.ExpiresAt) {
			return fail(FailureSignature)
		}
		if _, exists := operators[key.OperatorID]; exists {
			return fail(FailureSignature)
		}
		if _, exists := roots[key.TrustRootID]; exists {
			return fail(FailureSignature)
		}
		publicKey, publicErr := strictBase64URLV2.DecodeString(key.PublicKey)
		signatureRaw, signatureErr := strictBase64URLV2.DecodeString(signature.Signature)
		if publicErr != nil || signatureErr != nil || len(publicKey) != ed25519.PublicKeySize || len(signatureRaw) != ed25519.SignatureSize ||
			!ed25519.Verify(ed25519.PublicKey(publicKey), preimage, signatureRaw) {
			return fail(FailureSignature)
		}
		operators[key.OperatorID] = struct{}{}
		roots[key.TrustRootID] = struct{}{}
	}
	return nil
}

func decodeResponseArtifactV2(response finalityanchorexactresultv2.ResponseV2) ([]byte, error) {
	if response.ArtifactBase64 == "" || len(response.ArtifactBase64) > MaximumDocumentV2*2 {
		return nil, fail(FailureArtifact)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(response.ArtifactBase64)
	if err != nil || len(raw) == 0 || len(raw) > MaximumDocumentV2 ||
		base64.RawURLEncoding.EncodeToString(raw) != response.ArtifactBase64 ||
		!constantStringV2(ordinarySHA256V2(raw), response.ArtifactSHA256) {
		return nil, fail(FailureArtifact)
	}
	return raw, nil
}

func sealVerifiedV2(common commonVerificationV2) (VerifiedExactResultV2, error) {
	claims := ClaimsV2{
		StateNamespace:                   common.receipt.StateNamespace,
		PrincipalBindingSHA256:           common.receipt.PrincipalBindingSHA256,
		AuthorizationGeneration:          common.receipt.AuthorizationGeneration,
		RequestID:                        common.receipt.RequestID,
		IdempotencyKey:                   common.receipt.IdempotencyKey,
		MutationOperation:                common.receipt.MutationOperation,
		TransitionOperation:              common.receipt.TransitionOperation,
		MutationRequestSHA256:            common.receipt.MutationRequestSHA256,
		MutationResponseSHA256:           ordinarySHA256V2(common.inputs.responseRaw),
		ArtifactType:                     common.receipt.ArtifactType,
		ArtifactSHA256:                   common.receipt.ArtifactSHA256,
		SignedReceiptSHA256:              ordinarySHA256V2(common.inputs.receiptRaw),
		AnchorTrustStoreSHA256:           common.receipt.AnchorTrustStoreSHA256,
		AnchorTrustSequence:              common.receipt.AnchorTrustSequence,
		VerifiedMinimumTrustSequence:     common.verifiedMinimumTrustSequence,
		BeforeStateSequence:              common.receipt.BeforeStateSequence,
		AfterStateSequence:               common.receipt.AfterStateSequence,
		BeforeCurrentCheckpointSHA256:    common.receipt.BeforeCurrentCheckpointSHA256,
		BeforePendingPrepareSHA256:       common.receipt.BeforePendingPrepareSHA256,
		BeforePendingStateSHA256:         common.receipt.BeforePendingStateSHA256,
		BeforePendingTransitionOperation: common.receipt.BeforePendingTransitionOperation,
		AfterCurrentCheckpointSHA256:     common.receipt.AfterCurrentCheckpointSHA256,
		AfterPendingPrepareSHA256:        common.receipt.AfterPendingPrepareSHA256,
		AfterPendingStateSHA256:          common.receipt.AfterPendingStateSHA256,
		AfterPendingTransitionOperation:  common.receipt.AfterPendingTransitionOperation,
		CompletedAt:                      common.receipt.CompletedAt,
	}
	claimsRaw, err := marshalClaimsV2(claims)
	if err != nil {
		return VerifiedExactResultV2{}, fail(FailureInternal)
	}
	binding := &verifiedBindingV2{
		claims:      claims,
		artifactRaw: append([]byte(nil), common.artifactRaw...),
		receiptRaw:  append([]byte(nil), common.inputs.receiptRaw...),
		requestRaw:  append([]byte(nil), common.inputs.requestRaw...),
		responseRaw: append([]byte(nil), common.inputs.responseRaw...),
	}
	binding.seal = sealV2(claimsRaw, binding.artifactRaw, binding.receiptRaw, binding.requestRaw, binding.responseRaw)
	return VerifiedExactResultV2{binding: binding}, nil
}

func (value VerifiedExactResultV2) validateSealV2() error {
	if value.binding == nil || !validNonzeroDigestV2(value.binding.seal) {
		return fail(FailureInternal)
	}
	if value.binding.claims.ValidThrough != "" {
		if _, ok := parseTimeV2(value.binding.claims.ValidThrough); !ok {
			return fail(FailureInternal)
		}
	}
	claimsRaw, err := marshalClaimsV2(value.binding.claims)
	if err != nil {
		return fail(FailureInternal)
	}
	expected := sealV2(claimsRaw, value.binding.artifactRaw, value.binding.receiptRaw, value.binding.requestRaw, value.binding.responseRaw)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(value.binding.seal)) != 1 {
		return fail(FailureInternal)
	}
	return nil
}

func marshalClaimsV2(claims ClaimsV2) ([]byte, error) {
	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, fail(FailureInternal)
	}
	return raw, nil
}

func (value VerifiedExactResultV2) ClaimsV2() (ClaimsV2, error) {
	if err := value.validateSealV2(); err != nil {
		return ClaimsV2{}, err
	}
	return value.binding.claims, nil
}

func (value VerifiedExactResultV2) ArtifactCopyV2() ([]byte, error) {
	if err := value.validateSealV2(); err != nil {
		return nil, err
	}
	return append([]byte(nil), value.binding.artifactRaw...), nil
}

func activeV2(at time.Time, notBefore, expiresAt string) bool {
	from, fromOK := parseTimeV2(notBefore)
	until, untilOK := parseTimeV2(expiresAt)
	return fromOK && untilOK && !at.Before(from) && at.Before(until)
}
