package finalityanchorsignedresultv2

import (
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

// VerifyPrepareExactResultAtAdmissionV2 is the current-admission companion to
// VerifyPrepareExactResultV2. admissionNow must be sampled by the caller after
// the mutation factory returns; a factory-controlled start time is not an
// authoritative admission time.
//
// The historical receipt and transition are first verified normally, while
// also requiring CompletedAt <= admissionNow. The same immutable input
// snapshots are then reverified at admissionNow so expired Trust, receipt
// signing keys, Checkpoint, Prepare, or anchor signing keys cannot authorize a
// new mutation. Existing replay callers must continue to use
// VerifyPrepareExactResultV2.
func VerifyPrepareExactResultAtAdmissionV2(
	trustRaw, currentCheckpointRaw, canonicalRequest, canonicalResponse, canonicalReceipt []byte,
	trustPin string,
	audience AudienceV2,
	admissionNow time.Time,
) (VerifiedExactResultV2, error) {
	if admissionNow.IsZero() {
		return VerifiedExactResultV2{}, fail(FailureTime)
	}
	inputs, err := snapshotInputsV2(trustRaw, currentCheckpointRaw, nil, canonicalRequest, canonicalResponse, canonicalReceipt)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	admissionNow = admissionNow.UTC().Truncate(time.Microsecond)
	verified, err := VerifyPrepareExactResultV2(
		inputs.trustRaw,
		inputs.currentCheckpointRaw,
		inputs.requestRaw,
		inputs.responseRaw,
		inputs.receiptRaw,
		trustPin,
		audience,
		admissionNow,
	)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	if err := verifyReceiptAtAdmissionV2(inputs, trustPin, admissionNow); err != nil {
		return VerifiedExactResultV2{}, err
	}
	prepareRaw, err := verified.ArtifactCopyV2()
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	prepare, err := finalityflooranchor.ParseCanonicalPrepareV1(prepareRaw)
	if err != nil {
		return VerifiedExactResultV2{}, fail(FailureArtifact)
	}
	if _, err := finalityflooranchor.VerifyPrepare(
		inputs.trustRaw,
		trustPin,
		inputs.currentCheckpointRaw,
		prepareRaw,
		prepare.CurrentFloorSHA256,
		prepare.NextFloorSHA256,
		prepare.HandoffReceiptSHA256,
		prepare.Operation,
		admissionNow,
	); err != nil {
		return VerifiedExactResultV2{}, admissionAnchorFailureV2(err)
	}
	return sealAdmissionValidThroughV2(verified, inputs, prepareRaw, false)
}

// VerifyFinalizeExactResultAtAdmissionV2 is the current-admission companion
// to VerifyFinalizeExactResultV2. It additionally requires the retained
// Prepare and both Checkpoints in the finalized chain to remain valid at the
// authoritative post-factory admissionNow. Historical replay intentionally
// retains the older API's completion-time semantics.
func VerifyFinalizeExactResultAtAdmissionV2(
	trustRaw, currentCheckpointRaw, prepareRaw, canonicalRequest, canonicalResponse, canonicalReceipt []byte,
	trustPin string,
	audience AudienceV2,
	admissionNow time.Time,
) (VerifiedExactResultV2, error) {
	if admissionNow.IsZero() {
		return VerifiedExactResultV2{}, fail(FailureTime)
	}
	inputs, err := snapshotInputsV2(trustRaw, currentCheckpointRaw, prepareRaw, canonicalRequest, canonicalResponse, canonicalReceipt)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	admissionNow = admissionNow.UTC().Truncate(time.Microsecond)
	verified, err := VerifyFinalizeExactResultV2(
		inputs.trustRaw,
		inputs.currentCheckpointRaw,
		inputs.prepareRaw,
		inputs.requestRaw,
		inputs.responseRaw,
		inputs.receiptRaw,
		trustPin,
		audience,
		admissionNow,
	)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	if err := verifyReceiptAtAdmissionV2(inputs, trustPin, admissionNow); err != nil {
		return VerifiedExactResultV2{}, err
	}
	prepare, err := finalityflooranchor.ParseCanonicalPrepareV1(inputs.prepareRaw)
	if err != nil {
		return VerifiedExactResultV2{}, fail(FailureArtifact)
	}
	if _, err := finalityflooranchor.VerifyPrepare(
		inputs.trustRaw,
		trustPin,
		inputs.currentCheckpointRaw,
		inputs.prepareRaw,
		prepare.CurrentFloorSHA256,
		prepare.NextFloorSHA256,
		prepare.HandoffReceiptSHA256,
		prepare.Operation,
		admissionNow,
	); err != nil {
		return VerifiedExactResultV2{}, admissionAnchorFailureV2(err)
	}
	nextRaw, err := verified.ArtifactCopyV2()
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	if _, err := finalityflooranchor.VerifyFinalizedCheckpoint(
		inputs.trustRaw,
		trustPin,
		inputs.currentCheckpointRaw,
		inputs.prepareRaw,
		nextRaw,
		admissionNow,
	); err != nil {
		return VerifiedExactResultV2{}, admissionAnchorFailureV2(err)
	}
	return sealAdmissionValidThroughV2(verified, inputs, nextRaw, true)
}

func verifyReceiptAtAdmissionV2(inputs inputSnapshotsV2, trustPin string, admissionNow time.Time) error {
	receipt, err := ParseCanonicalSignedResultReceiptV2(inputs.receiptRaw)
	if err != nil {
		return err
	}
	return verifyReceiptThresholdV2(inputs.trustRaw, trustPin, receipt, admissionNow)
}

func admissionAnchorFailureV2(err error) error {
	switch finalityflooranchor.ClassOf(err) {
	case finalityflooranchor.FailureTrust:
		return fail(FailureTrust)
	case finalityflooranchor.FailureThreshold:
		return fail(FailureSignature)
	case finalityflooranchor.FailureTime:
		return fail(FailureTime)
	default:
		return fail(FailureArtifact)
	}
}
