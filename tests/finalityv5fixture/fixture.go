package finalityv5fixture

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Fixture struct {
	FloorRaw, CurrentCheckpointRaw, PrepareRaw, NextCheckpointRaw      []byte
	NextFloorRaw, AnchorTrustRaw, HandoffTrustRaw, HandoffReceiptRaw   []byte
	HandoffChallengeRaw, HandoffAttestationRaw, ReceiptRaw             []byte
	FloorPath, PolicyPath, ReceiptPath, ChallengePath, AttestationPath string
}
type policy struct {
	Schema                  string `json:"schema"`
	HandoffTrustStorePath   string `json:"handoff_trust_store_path"`
	HandoffTrustStoreSHA256 string `json:"handoff_trust_store_sha256"`
	VerifierBuildSHA256     string `json:"verifier_build_sha256"`
	AnchorTrustStorePath    string `json:"anchor_trust_store_path"`
	AnchorTrustStoreSHA256  string `json:"anchor_trust_store_sha256"`
}

func Build(directory string, now time.Time) (Fixture, error) {
	return BuildWithObserverManifest(directory, now, digest("manifest"))
}

func BuildWithObserverManifest(directory string, now time.Time, observerManifestSHA256 string) (Fixture, error) {
	return BuildWithStateMutations(directory, now, observerManifestSHA256, nil, nil)
}

// BuildWithStateMutations creates a fully re-signed anchor chain around
// caller-selected StateV5 mutations. It is test-only and exists so consumers
// can prove semantic rollback rejection rather than merely breaking a digest.
func BuildWithStateMutations(directory string, now time.Time, observerManifestSHA256 string,
	mutatePrevious func(*finalitytrustfloor.StateV5), mutateNext func(*finalitytrustfloor.StateV5)) (Fixture, error) {
	return buildWithMutations(directory, now, observerManifestSHA256, mutatePrevious, mutateNext, nil)
}

// BuildWithHandoffTrustMutation creates a fully rebound package tail after a
// test mutates the trust store that authorized an already-issued receipt.
func BuildWithHandoffTrustMutation(directory string, now time.Time, observerManifestSHA256 string,
	mutate func(*finalityhandoff.TrustStoreV1, finalityhandoff.ReceiptV1)) (Fixture, error) {
	return buildWithMutations(directory, now, observerManifestSHA256, nil, nil, mutate)
}

func buildWithMutations(directory string, now time.Time, observerManifestSHA256 string,
	mutatePrevious func(*finalitytrustfloor.StateV5), mutateNext func(*finalitytrustfloor.StateV5),
	mutateHandoffTrust func(*finalityhandoff.TrustStoreV1, finalityhandoff.ReceiptV1)) (Fixture, error) {
	now = now.UTC().Truncate(time.Microsecond)
	z := strings.Repeat("0", 64)
	state := finalitytrustfloor.StateV5{Schema: finalitytrustfloor.SchemaV5, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), CurrentRotationSHA256: z, CurrentRevocationSHA256: z, RevokedTargets: []finalitytrustfloor.RevokedTargetV3{}, ConsumedHandoffs: []finalitytrustfloor.ConsumedHandoffV4{}, AnchorEpoch: 1, AnchorCheckpointSHA256: digest("placeholder"), PendingPrepareSHA256: z}
	if mutatePrevious != nil {
		mutatePrevious(&state)
	}
	anchorTrust, anchorPin, keys := anchor(now)
	projection, _ := finalitytrustfloor.AnchorFloorSHA256V5(state)
	current := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 1, FloorSHA256: projection, PreviousCheckpointSHA256: z, PrepareSHA256: z, IssuedAt: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(30 * time.Minute))}
	signCheckpoint(&current, keys)
	currentRaw, _ := json.Marshal(current)
	state.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(currentRaw)
	floorRaw, _ := finalitytrustfloor.CanonicalStateV5(state)
	receipt := finalitytrust.ReceiptV1{Schema: finalitytrust.ReceiptSchemaV1, VerificationPolicyVersion: 1, RootSHA256: state.RootSHA256, BundleSHA256: digest("bundle-8"), Sequence: 8, PreviousBundleSHA256: state.CurrentBundleSHA256, ObserverManifestSHA256: observerManifestSHA256, VerifierBuildSHA256: digest("build"), SignerKeyIDs: []string{"key-a", "key-b"}, ValidUntil: stamp(now.Add(time.Hour))}
	receiptRaw := hashDocument(receipt, finalitytrust.ReceiptDomainV1, "receipt_sha256")
	handoffTrust, challengeRaw, attestationRaw, build := handoff(floorRaw, receiptRaw, now)
	handoffPin := sha(handoffTrust)
	verified, err := finalityhandoff.Verify(handoffTrust, handoffPin, challengeRaw, attestationRaw, receiptRaw, "commit-bundle", build, now)
	if err != nil {
		return Fixture{}, err
	}
	var handoffRaw []byte
	if mutateHandoffTrust == nil {
		handoffRaw, err = finalityhandoff.CanonicalReceiptV1(verified)
	} else {
		trust, trustErr := finalityhandoff.ParseCanonicalTrustStoreV1(handoffTrust)
		if trustErr != nil {
			return Fixture{}, trustErr
		}
		mutateHandoffTrust(&trust, verified)
		handoffTrust, trustErr = finalityhandoff.CanonicalTrustStoreV1(trust)
		if trustErr != nil {
			return Fixture{}, trustErr
		}
		handoffPin = sha(handoffTrust)
		verified.TrustStoreSHA256 = handoffPin
		verified.ReceiptSHA256 = ""
		handoffRaw = hashDocument(verified, finalityhandoff.ReceiptDomainV1, "receipt_sha256")
		if _, trustErr = finalityhandoff.ParseCanonicalReceiptV1(handoffRaw); trustErr != nil {
			return Fixture{}, trustErr
		}
	}
	if err != nil {
		return Fixture{}, err
	}
	predicted := state
	predicted.MinimumBundleSequence = 8
	predicted.CurrentBundleSHA256 = digest("bundle-8")
	predicted.AnchorEpoch = 2
	predicted.ConsumedHandoffs = []finalitytrustfloor.ConsumedHandoffV4{{ChallengeSHA256: verified.ChallengeSHA256, ExpiresAt: verified.ValidUntil}}
	if mutateNext != nil {
		mutateNext(&predicted)
	}
	nextProjection, _ := finalitytrustfloor.AnchorFloorSHA256V5(predicted)
	prepare := finalityflooranchor.PrepareV1{Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", CurrentCheckpointSHA256: finalityflooranchor.SHA256(currentRaw), CurrentEpoch: 1, CurrentFloorSHA256: projection, NextEpoch: 2, NextFloorSHA256: nextProjection, HandoffReceiptSHA256: finalityflooranchor.SHA256(handoffRaw), Operation: "commit-bundle", Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), IssuedAt: stamp(now.Add(-30 * time.Second)), ExpiresAt: stamp(now.Add(2 * time.Minute))}
	signPrepare(&prepare, keys)
	prepareRaw, _ := json.Marshal(prepare)
	next := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 2, FloorSHA256: nextProjection, PreviousCheckpointSHA256: finalityflooranchor.SHA256(currentRaw), PrepareSHA256: finalityflooranchor.SHA256(prepareRaw), IssuedAt: stamp(now.Add(-10 * time.Second)), ExpiresAt: stamp(now.Add(30 * time.Minute))}
	signCheckpoint(&next, keys)
	nextRaw, _ := json.Marshal(next)
	predicted.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(nextRaw)
	nextFloorRaw, _ := finalitytrustfloor.CanonicalStateV5(predicted)
	write := func(name string, raw []byte) (string, error) {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return "", err
		}
		return path, nil
	}
	floorPath, err := write("floor.json", floorRaw)
	if err != nil {
		return Fixture{}, err
	}
	receiptPath, _ := write("receipt.json", receiptRaw)
	handoffPath, _ := write("handoff-trust.json", handoffTrust)
	anchorPath, _ := write("anchor-trust.json", anchorTrust)
	challengePath, _ := write("challenge.json", challengeRaw)
	attestationPath, _ := write("attestation.json", attestationRaw)
	p := policy{Schema: "w2cpay.finality-floor-operator-policy.v2", HandoffTrustStorePath: handoffPath, HandoffTrustStoreSHA256: handoffPin, VerifierBuildSHA256: build, AnchorTrustStorePath: anchorPath, AnchorTrustStoreSHA256: anchorPin}
	policyRaw, _ := json.Marshal(p)
	policyPath, _ := write("policy.json", policyRaw)
	return Fixture{
		FloorRaw: floorRaw, CurrentCheckpointRaw: currentRaw, PrepareRaw: prepareRaw,
		NextCheckpointRaw: nextRaw, NextFloorRaw: nextFloorRaw, AnchorTrustRaw: anchorTrust,
		HandoffTrustRaw: handoffTrust, HandoffReceiptRaw: handoffRaw, ReceiptRaw: receiptRaw,
		HandoffChallengeRaw: challengeRaw, HandoffAttestationRaw: attestationRaw,
		FloorPath: floorPath, PolicyPath: policyPath, ReceiptPath: receiptPath,
		ChallengePath: challengePath, AttestationPath: attestationPath,
	}, nil
}
func anchor(now time.Time) ([]byte, string, []ed25519.PrivateKey) {
	keys := make([]ed25519.PrivateKey, 2)
	entries := make([]finalityflooranchor.WitnessKeyV1, 2)
	for i, name := range []string{"a", "b"} {
		seed := sha256.Sum256([]byte("fixture-anchor-" + name))
		keys[i] = ed25519.NewKeyFromSeed(seed[:])
		entries[i] = finalityflooranchor.WitnessKeyV1{KeyID: "key." + name, OperatorID: "operator." + name, TrustRootID: "trust." + name, Algorithm: finalityflooranchor.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(keys[i].Public().(ed25519.PublicKey)), NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(time.Hour))}
	}
	trust := finalityflooranchor.TrustV1{Schema: finalityflooranchor.TrustSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Sequence: 1, Threshold: 2, IssuedAt: stamp(now.Add(-2 * time.Hour)), NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(time.Hour)), Keys: entries}
	raw, _ := json.Marshal(trust)
	return raw, sha(raw), keys
}
func handoff(floor, receipt []byte, now time.Time) ([]byte, []byte, []byte, string) {
	seed := sha256.Sum256([]byte("fixture-handoff"))
	key := ed25519.NewKeyFromSeed(seed[:])
	build := digest("build")
	trust := finalityhandoff.TrustStoreV1{Schema: finalityhandoff.TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1, IssuedAt: stamp(now.Add(-2 * time.Hour)), NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(time.Hour)), Keys: []finalityhandoff.VerifierKeyV1{{KeyID: "key.verifier", VerifierID: "verifier.primary", TrustRootID: "root.verifier", Algorithm: finalityhandoff.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), AllowedBuildSHA256: []string{build}, AllowedOperations: []string{"commit-bundle"}, NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(time.Hour))}}}
	trustRaw, _ := json.Marshal(trust)
	challenge := finalityhandoff.ChallengeV1{Schema: finalityhandoff.ChallengeSchemaV1, VerificationPolicyVersion: 1, ChallengeID: "challenge.fixture", Nonce: base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("n", 32))), Operation: "commit-bundle", ExpectedFloorSHA256: sha(floor), IssuedAt: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(3 * time.Minute))}
	challengeRaw, _ := json.Marshal(challenge)
	att := finalityhandoff.AttestationV1{Schema: finalityhandoff.AttestationSchemaV1, VerificationPolicyVersion: 1, ChallengeSHA256: sha(challengeRaw), ReceiptFileSHA256: sha(receipt), Operation: "commit-bundle", ExpectedFloorSHA256: challenge.ExpectedFloorSHA256, VerifierBuildSHA256: build, VerifierID: "verifier.primary", TrustRootID: "root.verifier", KeyID: "key.verifier", Algorithm: finalityhandoff.AlgorithmV1, SignedAt: stamp(now.Add(-30 * time.Second)), ExpiresAt: stamp(now.Add(2 * time.Minute))}
	unsigned, _ := json.Marshal(att)
	att.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, append(append([]byte(finalityhandoff.SignatureDomainV1), 0), unsigned...)))
	attRaw, _ := json.Marshal(att)
	return trustRaw, challengeRaw, attRaw, build
}
func signCheckpoint(v *finalityflooranchor.CheckpointV1, keys []ed25519.PrivateKey) {
	copy := *v
	copy.Signatures = []finalityflooranchor.SignatureV1{}
	raw, _ := json.Marshal(copy)
	v.Signatures = sign(keys, append(append([]byte(finalityflooranchor.CheckpointDomainV1), 0), raw...))
}
func signPrepare(v *finalityflooranchor.PrepareV1, keys []ed25519.PrivateKey) {
	copy := *v
	copy.Signatures = []finalityflooranchor.SignatureV1{}
	raw, _ := json.Marshal(copy)
	v.Signatures = sign(keys, append(append([]byte(finalityflooranchor.PrepareDomainV1), 0), raw...))
}
func sign(keys []ed25519.PrivateKey, message []byte) []finalityflooranchor.SignatureV1 {
	out := make([]finalityflooranchor.SignatureV1, len(keys))
	for i, key := range keys {
		out[i] = finalityflooranchor.SignatureV1{KeyID: "key." + string(rune('a'+i)), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message))}
	}
	return out
}
func hashDocument(v any, domain, field string) []byte {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(append(append([]byte(domain), 0), raw...))
	return []byte(strings.Replace(string(raw), `"`+field+`":""`, `"`+field+`":"`+hex.EncodeToString(sum[:])+`"`, 1))
}
func sha(raw []byte) string  { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func digest(v string) string { return sha([]byte(v)) }
func stamp(v time.Time) string {
	return v.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}
