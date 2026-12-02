package finalityprotectedimport

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

// SemanticConfig contains protected-runner inputs, not package-supplied trust.
// HandoffChallenge and HandoffAttestation are the exact canonical journal
// evidence used to replay the Ed25519 handoff. CurrentCheckpoint must be the
// exact canonical checkpoint already held by the authoritative import boundary.
type SemanticConfig struct {
	AnchorTrust        []byte
	HandoffTrust       []byte
	HandoffChallenge   []byte
	HandoffAttestation []byte
	CurrentCheckpoint  []byte
}

// VerifiedCoreV1 is a read-only projection. It deliberately contains no
// settlement, payment, production-admission, or second-send authorization.
type VerifiedCoreV1 struct {
	ImportID                 string
	PackageSHA256            string
	IndependenceBundleSHA256 string
	Stage1ReceiptSHA256      string
	TrustBundleSHA256        string
	HandoffReceiptSHA256     string
	PreviousStateSHA256      string
	StateSHA256              string
	PreviousCheckpointSHA256 string
	CheckpointSHA256         string
	PreviousEpoch            uint64
	Epoch                    uint64
	WitnessSetID             string
	FloorSHA256              string
	MinimumBundleSequence    uint64
	CurrentBundleSHA256      string
	RotationSequence         uint64
	CurrentRotationSHA256    string
	RevocationSequence       uint64
	CurrentRevocationSHA256  string
	RevokedTargetsJSON       string
	ValidUntil               time.Time
	projectionSeal           [sha256.Size]byte
}

const verifiedCoreSealDomainV1 = "W2CPAY_FINALITY_PROTECTED_IMPORT_VERIFIED_CORE_V1"

func verifiedCoreSealV1(value VerifiedCoreV1) ([sha256.Size]byte, bool) {
	payload, err := json.Marshal(value)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(verifiedCoreSealDomainV1))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(payload)
	var result [sha256.Size]byte
	copy(result[:], hasher.Sum(nil))
	return result, true
}

// VerifyCanonicalCoreV1 is the safe public entry point: semantic verification
// can never be reached with an envelope that skipped exact package validation.
func VerifyCanonicalCoreV1(raw []byte, config SemanticConfig, now time.Time) (VerifiedCoreV1, error) {
	value, err := ParseCanonicalV1(raw, now)
	if err != nil {
		return VerifiedCoreV1{}, err
	}
	return verifyCoreV1(value, config, now)
}

// verifyCoreV1 validates the protected stage, trust, handoff and anchor chains
// after the package envelope has been parsed. A later transactional boundary
// performs durable replay consumption and database projection.
func verifyCoreV1(value PackageV1, config SemanticConfig, now time.Time) (VerifiedCoreV1, error) {
	var zero VerifiedCoreV1
	now = now.UTC().Truncate(time.Microsecond)
	packageUntil, packageTimeOK := parseTime(value.ExpiresAt)
	if !packageTimeOK || !packageUntil.After(now.Add(minimumValidity)) {
		return zero, fail(FailureTime)
	}
	stages, err := VerifyAdmissionStagesV1(value, now)
	if err != nil {
		return zero, err
	}
	artifacts, err := decodeCore(value)
	if err != nil {
		return zero, err
	}
	if shaHex(config.AnchorTrust) != value.AnchorTrustStoreSHA256 ||
		shaHex(config.HandoffTrust) != value.HandoffTrustStoreSHA256 {
		return zero, fail(FailureTrust)
	}
	anchorTrust, err := finalityflooranchor.ParseCanonicalTrustV1(config.AnchorTrust)
	if err != nil {
		return zero, fail(FailureTrust)
	}
	bundle, err := finalityadmission.ParseCanonicalBundleV1(artifacts.bundle)
	if err != nil {
		return zero, fail(FailureBinding)
	}
	stage1, err := finalityadmission.ParseCanonicalReceiptV1(artifacts.stage1)
	if err != nil || stage1.BundleSHA256 != value.IndependenceBundleSHA256 ||
		stage1.VerificationPolicyVersion != value.VerificationPolicyVersion ||
		stage1.BundleID != bundle.BundleID || stage1.VerifierBuildSHA256 != value.VerifierBuildSHA256 {
		return zero, fail(FailureBinding)
	}
	stage1Until, ok := parseTime(stage1.ValidUntil)
	if !ok || !stage1Until.After(now.Add(minimumValidity)) {
		return zero, fail(FailureTime)
	}
	handoff, err := finalityhandoff.Verify(config.HandoffTrust,
		value.HandoffTrustStoreSHA256, config.HandoffChallenge,
		config.HandoffAttestation, artifacts.composed, "commit-bundle",
		value.VerifierBuildSHA256, now)
	if err != nil {
		switch finalityhandoff.ClassOf(err) {
		case finalityhandoff.FailureTime:
			return zero, fail(FailureTime)
		case finalityhandoff.FailureTrust, finalityhandoff.FailureSignature:
			return zero, fail(FailureTrust)
		default:
			return zero, fail(FailureBinding)
		}
	}
	canonicalHandoff, err := finalityhandoff.CanonicalReceiptV1(handoff)
	if err != nil || !bytes.Equal(canonicalHandoff, artifacts.handoff) {
		return zero, fail(FailureBinding)
	}
	if handoff.VerificationPolicyVersion != value.VerificationPolicyVersion ||
		handoff.TrustStoreSHA256 != value.HandoffTrustStoreSHA256 ||
		handoff.ReceiptFileSHA256 != value.ComposedReceiptFileSHA256 ||
		handoff.VerifierBuildSHA256 != value.VerifierBuildSHA256 || handoff.Operation != "commit-bundle" {
		return zero, fail(FailureBinding)
	}
	handoffUntil, ok := parseTime(handoff.ValidUntil)
	if !ok || !handoffUntil.After(now.Add(minimumValidity)) {
		return zero, fail(FailureTrust)
	}
	trustReceipt, err := finalitytrust.ParseCanonicalReceiptV1(artifacts.composed)
	if err != nil || trustReceipt.VerificationPolicyVersion != value.VerificationPolicyVersion ||
		trustReceipt.VerifierBuildSHA256 != value.VerifierBuildSHA256 {
		return zero, fail(FailureBinding)
	}
	manifest, err := ParseAdmissionManifestV1(artifacts.manifest, now)
	if err != nil || trustReceipt.ObserverManifestSHA256 != manifest.ManifestSHA256 ||
		manifest.VerificationPolicyVersion != value.VerificationPolicyVersion ||
		manifest.IndependenceBundleSHA256 != value.IndependenceBundleSHA256 ||
		manifest.Stage1ReceiptSHA256 != value.Stage1ReceiptSHA256 ||
		manifest.LiveBindingReceiptSHA256 != value.LiveBindingReceiptSHA256 ||
		manifest.NetworkProvenanceReceiptSHA256 != value.NetworkProvenanceReceiptSHA256 ||
		manifest.SecondRoutingReceiptSHA256 != value.SecondRoutingReceiptSHA256 ||
		manifest.SignedControlReceiptSHA256 != value.SignedControlReceiptSHA256 ||
		manifest.RuntimeBindingReceiptSHA256 != value.RuntimeBindingReceiptSHA256 ||
		manifest.EgressReceiptSHA256 != value.EgressReceiptSHA256 ||
		manifest.EgressNetworkReceiptSHA256 != value.EgressNetworkReceiptSHA256 ||
		manifest.Stage1Nonce != bundle.Nonce {
		return zero, fail(FailureBinding)
	}
	manifestUntil, ok := parseTime(manifest.ValidUntil)
	if !ok || !manifestUntil.After(now.Add(minimumValidity)) {
		return zero, fail(FailureTime)
	}
	trustUntil, ok := parseTime(trustReceipt.ValidUntil)
	if !ok || !trustUntil.After(now.Add(minimumValidity)) {
		return zero, fail(FailureTime)
	}
	previous, err := finalitytrustfloor.ParseCanonicalStateV5(artifacts.previousState)
	if err != nil {
		return zero, fail(FailureBinding)
	}
	next, err := finalitytrustfloor.ParseCanonicalStateV5(artifacts.state)
	if err != nil || next.PendingPrepareSHA256 != strings.Repeat("0", 64) {
		return zero, fail(FailureBinding)
	}
	if !monotonicStateV5(previous, next) {
		return zero, fail(FailureBinding)
	}
	currentCheckpoint, err := finalityflooranchor.ParseCanonicalCheckpointV1(config.CurrentCheckpoint)
	if err != nil || previous.AnchorCheckpointSHA256 != shaHex(config.CurrentCheckpoint) ||
		previous.AnchorEpoch != currentCheckpoint.Epoch {
		return zero, fail(FailureBinding)
	}
	if handoff.ExpectedFloorSHA256 != value.PreviousFloorStateV5SHA256 ||
		next.AnchorEpoch != previous.AnchorEpoch+1 ||
		next.CurrentBundleSHA256 != trustReceipt.BundleSHA256 ||
		next.MinimumBundleSequence != trustReceipt.Sequence ||
		trustReceipt.PreviousBundleSHA256 != previous.CurrentBundleSHA256 ||
		next.RootSHA256 != trustReceipt.RootSHA256 ||
		!containsConsumedHandoff(next, handoff.ChallengeSHA256, handoff.ValidUntil) {
		return zero, fail(FailureBinding)
	}
	if trustBundleReceiptRevokedV1(next, trustReceipt) {
		return zero, fail(FailureTrust)
	}
	currentFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(previous)
	if err != nil {
		return zero, fail(FailureBinding)
	}
	nextFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(next)
	if err != nil {
		return zero, fail(FailureBinding)
	}
	prepare, err := finalityflooranchor.VerifyPrepare(config.AnchorTrust, value.AnchorTrustStoreSHA256,
		config.CurrentCheckpoint, artifacts.prepare, currentFloor, nextFloor,
		value.HandoffReceiptSHA256, "commit-bundle", now)
	if err != nil {
		return zero, fail(FailureTrust)
	}
	checkpoint, err := finalityflooranchor.VerifyFinalizedCheckpoint(config.AnchorTrust,
		value.AnchorTrustStoreSHA256, config.CurrentCheckpoint, artifacts.prepare,
		artifacts.checkpoint, now)
	if err != nil || next.AnchorCheckpointSHA256 != value.AnchorCheckpointSHA256 ||
		checkpoint.Epoch != next.AnchorEpoch || checkpoint.FloorSHA256 != nextFloor {
		return zero, fail(FailureTrust)
	}
	anchorUntil, anchorTimeOK := anchorValidUntil(anchorTrust, currentCheckpoint, prepare, checkpoint)
	if !anchorTimeOK {
		return zero, fail(FailureTime)
	}
	validUntil := packageUntil
	for _, candidate := range []time.Time{stage1Until, stages.ValidUntil, manifestUntil, handoffUntil, trustUntil, anchorUntil} {
		if candidate.Before(validUntil) {
			validUntil = candidate
		}
	}
	if !validUntil.After(now.Add(minimumValidity)) {
		return zero, fail(FailureTime)
	}
	revokedTargetsRaw, err := json.Marshal(next.RevokedTargets)
	if err != nil {
		return zero, fail(FailureBinding)
	}
	result := VerifiedCoreV1{
		ImportID: value.ImportID, PackageSHA256: value.PackageSHA256,
		IndependenceBundleSHA256: value.IndependenceBundleSHA256,
		Stage1ReceiptSHA256:      value.Stage1ReceiptSHA256,
		TrustBundleSHA256:        trustReceipt.BundleSHA256,
		HandoffReceiptSHA256:     value.HandoffReceiptSHA256,
		PreviousStateSHA256:      value.PreviousFloorStateV5SHA256,
		StateSHA256:              value.FloorStateV5SHA256,
		PreviousCheckpointSHA256: shaHex(config.CurrentCheckpoint),
		CheckpointSHA256:         value.AnchorCheckpointSHA256,
		PreviousEpoch:            previous.AnchorEpoch, Epoch: next.AnchorEpoch,
		WitnessSetID: checkpoint.WitnessSetID, FloorSHA256: nextFloor,
		MinimumBundleSequence: next.MinimumBundleSequence, CurrentBundleSHA256: next.CurrentBundleSHA256,
		RotationSequence: next.RotationSequence, CurrentRotationSHA256: next.CurrentRotationSHA256,
		RevocationSequence: next.RevocationSequence, CurrentRevocationSHA256: next.CurrentRevocationSHA256,
		RevokedTargetsJSON: string(revokedTargetsRaw), ValidUntil: validUntil,
	}
	seal, sealed := verifiedCoreSealV1(result)
	if !sealed || seal == ([sha256.Size]byte{}) {
		return zero, fail(FailureCanonical)
	}
	result.projectionSeal = seal
	return result, nil
}

func monotonicStateV5(previous, next finalitytrustfloor.StateV5) bool {
	if next.MinimumBundleSequence < previous.MinimumBundleSequence ||
		next.RotationSequence < previous.RotationSequence ||
		next.RevocationSequence < previous.RevocationSequence ||
		(next.MinimumBundleSequence == previous.MinimumBundleSequence &&
			next.CurrentBundleSHA256 != previous.CurrentBundleSHA256) ||
		(next.MinimumBundleSequence > previous.MinimumBundleSequence &&
			next.CurrentBundleSHA256 == previous.CurrentBundleSHA256) ||
		(next.RotationSequence == previous.RotationSequence &&
			next.CurrentRotationSHA256 != previous.CurrentRotationSHA256) ||
		(next.RotationSequence > previous.RotationSequence &&
			next.CurrentRotationSHA256 == previous.CurrentRotationSHA256) ||
		(next.RevocationSequence == previous.RevocationSequence &&
			(next.CurrentRevocationSHA256 != previous.CurrentRevocationSHA256 ||
				len(next.RevokedTargets) != len(previous.RevokedTargets))) ||
		(next.RevocationSequence > previous.RevocationSequence &&
			next.CurrentRevocationSHA256 == previous.CurrentRevocationSHA256) {
		return false
	}
	nextTargets := make(map[finalitytrustfloor.RevokedTargetV3]struct{}, len(next.RevokedTargets))
	for _, target := range next.RevokedTargets {
		nextTargets[target] = struct{}{}
	}
	for _, target := range previous.RevokedTargets {
		if _, present := nextTargets[target]; !present {
			return false
		}
	}
	return true
}

type coreArtifacts struct {
	bundle, stage1, manifest, handoff, composed, previousState, state, prepare, checkpoint []byte
}

func decodeCore(value PackageV1) (coreArtifacts, error) {
	decode := func(encoded string) ([]byte, error) {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err != nil || len(raw) == 0 || base64.RawURLEncoding.EncodeToString(raw) != encoded {
			return nil, fail(FailureCanonical)
		}
		return raw, nil
	}
	encoded := []string{value.IndependenceBundle, value.Stage1Receipt, value.AdmissionManifest, value.HandoffReceipt,
		value.ComposedReceiptFile, value.PreviousFloorStateV5, value.FloorStateV5,
		value.AnchorPrepare, value.AnchorCheckpoint}
	raw := make([][]byte, len(encoded))
	for index := range encoded {
		var err error
		raw[index], err = decode(encoded[index])
		if err != nil {
			return coreArtifacts{}, err
		}
	}
	return coreArtifacts{raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8]}, nil
}

func anchorValidUntil(trust finalityflooranchor.TrustV1, documents ...any) (time.Time, bool) {
	until, ok := parseTime(trust.ExpiresAt)
	if !ok {
		return time.Time{}, false
	}
	for _, document := range documents {
		var expiresAt string
		var signatures []finalityflooranchor.SignatureV1
		switch value := document.(type) {
		case finalityflooranchor.CheckpointV1:
			expiresAt, signatures = value.ExpiresAt, value.Signatures
		case finalityflooranchor.PrepareV1:
			expiresAt, signatures = value.ExpiresAt, value.Signatures
		default:
			return time.Time{}, false
		}
		documentUntil, valid := parseTime(expiresAt)
		if !valid || len(signatures) == 0 {
			return time.Time{}, false
		}
		if documentUntil.Before(until) {
			until = documentUntil
		}
		for _, signature := range signatures {
			index := sort.Search(len(trust.Keys), func(i int) bool { return trust.Keys[i].KeyID >= signature.KeyID })
			if index >= len(trust.Keys) || trust.Keys[index].KeyID != signature.KeyID {
				return time.Time{}, false
			}
			keyUntil, valid := parseTime(trust.Keys[index].ExpiresAt)
			if !valid {
				return time.Time{}, false
			}
			if keyUntil.Before(until) {
				until = keyUntil
			}
		}
	}
	return until, true
}

func containsConsumedHandoff(state finalitytrustfloor.StateV5, challenge, expires string) bool {
	index := sort.Search(len(state.ConsumedHandoffs), func(i int) bool {
		return state.ConsumedHandoffs[i].ChallengeSHA256 >= challenge
	})
	return index < len(state.ConsumedHandoffs) &&
		state.ConsumedHandoffs[index].ChallengeSHA256 == challenge &&
		state.ConsumedHandoffs[index].ExpiresAt == expires
}

func trustBundleReceiptRevokedV1(state finalitytrustfloor.StateV5, receipt finalitytrust.ReceiptV1) bool {
	for _, target := range []finalitytrustfloor.RevokedTargetV3{
		{Kind: "ROOT", Value: receipt.RootSHA256},
		{Kind: "TRUST_BUNDLE", Value: receipt.BundleSHA256},
		{Kind: "VERIFIER_BUILD", Value: receipt.VerifierBuildSHA256},
		{Kind: "OBSERVER_MANIFEST", Value: receipt.ObserverManifestSHA256},
	} {
		if containsRevokedTargetV1(state.RevokedTargets, target) {
			return true
		}
	}
	for _, keyID := range receipt.SignerKeyIDs {
		if containsRevokedTargetV1(state.RevokedTargets,
			finalitytrustfloor.RevokedTargetV3{Kind: "ROOT_KEY", Value: keyID}) {
			return true
		}
	}
	return false
}

func containsRevokedTargetV1(values []finalitytrustfloor.RevokedTargetV3,
	target finalitytrustfloor.RevokedTargetV3) bool {
	wanted := target.Kind + "\x00" + target.Value
	index := sort.Search(len(values), func(i int) bool {
		return values[i].Kind+"\x00"+values[i].Value >= wanted
	})
	return index < len(values) &&
		values[index].Kind == target.Kind && values[index].Value == target.Value
}

func shaHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
