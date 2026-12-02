package finalityprotectedimportv2

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

type trustDistributionFixtureV2 struct {
	now         time.Time
	evidence    TrustDistributionEvidenceV2
	authority   TrustDistributionAuthorityV2
	rootKeys    []finalitytrust.RootKeyV1
	privateKeys []ed25519.PrivateKey
}

func newTrustDistributionFixtureV2(t *testing.T) trustDistributionFixtureV2 {
	t.Helper()
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	privateKeys := make([]ed25519.PrivateKey, 3)
	rootKeys := make([]finalitytrust.RootKeyV1, 3)
	for index, suffix := range []string{"a", "b", "c"} {
		seed := sha256.Sum256([]byte("trust-distribution-v2-" + suffix))
		privateKeys[index] = ed25519.NewKeyFromSeed(seed[:])
		rootKeys[index] = finalitytrust.RootKeyV1{
			KeyID: "key-" + suffix, OperatorID: "operator-" + suffix,
			TrustRootID: "root-" + suffix, Algorithm: finalitytrust.AlgorithmV1,
			PublicKey: base64.RawURLEncoding.EncodeToString(privateKeys[index].Public().(ed25519.PublicKey)),
			NotBefore: formatTimeV2(now.Add(-time.Hour)), ExpiresAt: formatTimeV2(now.Add(time.Hour)),
		}
	}
	root := finalitytrust.RootV1{Schema: finalitytrust.RootSchemaV1, VerificationPolicyVersion: 1, RootID: "root.offline", Threshold: 2, Keys: rootKeys}
	rootRaw, err := finalitytrust.CanonicalRootV1(root)
	if err != nil {
		t.Fatal(err)
	}
	currentBundle := shaHexV2([]byte("current-bundle-7"))
	manifest := shaHexV2([]byte("observer-manifest"))
	build := shaHexV2([]byte("trust-verifier-build"))
	statement := finalitytrust.BundleStatementV1{
		Schema: finalitytrust.BundleSchemaV1, VerificationPolicyVersion: 1,
		BundleID: "bundle-008", Sequence: 8, PreviousBundleSHA256: currentBundle,
		ObserverManifestSHA256: manifest, VerifierBuildSHA256: build,
		IssuedAt: formatTimeV2(now.Add(-time.Minute)), NotBefore: formatTimeV2(now.Add(-time.Minute)),
		ExpiresAt: formatTimeV2(now.Add(2 * time.Minute)),
	}
	bundleRaw := signedTrustBundleV2(t, statement, rootKeys, privateKeys)
	zero := strings.Repeat("0", 64)
	floor := finalitytrustfloor.StateV5{
		Schema: finalitytrustfloor.SchemaV5, RootSHA256: shaHexV2(rootRaw),
		EmergencyRootSHA256:   shaHexV2([]byte("emergency-root")),
		MinimumBundleSequence: 7, CurrentBundleSHA256: currentBundle,
		CurrentRotationSHA256: zero, CurrentRevocationSHA256: zero,
		RevokedTargets:   []finalitytrustfloor.RevokedTargetV3{},
		ConsumedHandoffs: []finalitytrustfloor.ConsumedHandoffV4{},
		AnchorEpoch:      1, AnchorCheckpointSHA256: shaHexV2([]byte("anchor-checkpoint")),
		PendingPrepareSHA256: zero,
	}
	floorRaw, err := finalitytrustfloor.CanonicalStateV5(floor)
	if err != nil {
		t.Fatal(err)
	}
	authority := TrustDistributionAuthorityV2{
		RootRaw: string(rootRaw), TrustFloorState: string(floorRaw), TrustFloorStateSHA256: shaHexV2(floorRaw),
		ExpectedObserverManifestSHA256: manifest,
		ExpectedVerifierBuildSHA256:    build,
	}
	derived, err := finalitytrust.Verify(rootRaw, floor.RootSHA256, []byte(bundleRaw),
		finalitytrust.FloorV1{MinimumSequence: 7, CurrentBundleSHA256: currentBundle}, now)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := finalitytrust.CanonicalReceiptV1(derived)
	if err != nil {
		t.Fatal(err)
	}
	return trustDistributionFixtureV2{
		now: now, evidence: TrustDistributionEvidenceV2{Bundle: bundleRaw, Receipt: string(receiptRaw)},
		authority: authority, rootKeys: rootKeys, privateKeys: privateKeys,
	}
}

func TestVerifyTrustDistributionV2DerivesSealedClaims(t *testing.T) {
	fixture := newTrustDistributionFixtureV2(t)
	verified, err := VerifyTrustDistributionV2(fixture.evidence, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := verified.Claims()
	if !ok || claims.RootSHA256 != shaHexV2([]byte(fixture.authority.RootRaw)) ||
		claims.TrustFloorStateSHA256 != fixture.authority.TrustFloorStateSHA256 ||
		claims.AuthorityMinimumSequence != 7 || claims.RevocationSequence != 0 ||
		claims.BundleSHA256 != shaHexV2([]byte(fixture.evidence.Bundle)) || claims.Sequence != 8 ||
		claims.SignerKeyIDsJSON != `["key-a","key-b"]` ||
		claims.ObserverManifestSHA256 != fixture.authority.ExpectedObserverManifestSHA256 {
		t.Fatalf("claims=%#v valid=%v", claims, ok)
	}
	var zero VerifiedTrustDistributionV2
	if _, ok := zero.Claims(); ok {
		t.Fatal("zero trust proof accepted")
	}
	verified.claims.Sequence++
	if _, ok := verified.Claims(); ok {
		t.Fatal("mutated trust proof seal accepted")
	}
}

func TestVerifyTrustDistributionV2RejectsUntrustedEvidence(t *testing.T) {
	tests := []struct {
		name     string
		expected FailureClassV2
		mutate   func(*testing.T, *trustDistributionFixtureV2)
	}{
		{name: "missing bundle", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) { f.evidence.Bundle = "" }},
		{name: "missing floor state", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) { f.authority.TrustFloorState = "" }},
		{name: "all-zero floor pin", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) {
			f.authority.TrustFloorStateSHA256 = strings.Repeat("0", 64)
		}},
		{name: "wrong floor pin", expected: FailureTrustV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) {
			f.authority.TrustFloorStateSHA256 = shaHexV2([]byte("wrong-floor"))
		}},
		{name: "missing receipt", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) { f.evidence.Receipt = "" }},
		{name: "missing root", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) { f.authority.RootRaw = "" }},
		{name: "zero now", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) { f.now = time.Time{} }},
		{name: "noncanonical floor state", expected: FailureTrustV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) {
			f.authority.TrustFloorState += " "
			f.authority.TrustFloorStateSHA256 = shaHexV2([]byte(f.authority.TrustFloorState))
		}},
		{name: "zero current bundle", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			writeUnvalidatedTrustFloorV2(t, f, func(state *finalitytrustfloor.StateV5) { state.CurrentBundleSHA256 = strings.Repeat("0", 64) })
		}},
		{name: "zero advanced rotation pointer", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			writeUnvalidatedTrustFloorV2(t, f, func(state *finalitytrustfloor.StateV5) { state.RotationSequence = 1 })
		}},
		{name: "zero advanced revocation pointer", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			writeUnvalidatedTrustFloorV2(t, f, func(state *finalitytrustfloor.StateV5) { state.RevocationSequence = 1 })
		}},
		{name: "wrong root pin", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			updateTrustFloorV2(t, f, func(state *finalitytrustfloor.StateV5) { state.RootSHA256 = shaHexV2([]byte("wrong-root")) })
		}},
		{name: "wrong floor bundle", expected: FailureBindingV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			updateTrustFloorV2(t, f, func(state *finalitytrustfloor.StateV5) { state.CurrentBundleSHA256 = shaHexV2([]byte("wrong-current")) })
		}},
		{name: "rollback floor", expected: FailureRollbackV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			updateTrustFloorV2(t, f, func(state *finalitytrustfloor.StateV5) { state.MinimumBundleSequence = 9 })
		}},
		{name: "equal current bundle replay", expected: FailureRollbackV2, mutate: makeCurrentBundleReplayV2},
		{name: "wrong observer manifest", expected: FailureBindingV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) {
			f.authority.ExpectedObserverManifestSHA256 = shaHexV2([]byte("wrong-manifest"))
		}},
		{name: "wrong verifier build", expected: FailureBindingV2, mutate: func(_ *testing.T, f *trustDistributionFixtureV2) {
			f.authority.ExpectedVerifierBuildSHA256 = shaHexV2([]byte("wrong-build"))
		}},
		{name: "invalid threshold signature", expected: FailureSignatureV2, mutate: corruptTrustBundleSignatureV2},
		{name: "self-consistent forged receipt", expected: FailureBindingV2, mutate: forgeTrustReceiptV2},
		{name: "revoked root", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			revokeTrustTargetV2(t, f, "ROOT", shaHexV2([]byte(f.authority.RootRaw)))
		}},
		{name: "revoked bundle", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			revokeTrustTargetV2(t, f, "TRUST_BUNDLE", shaHexV2([]byte(f.evidence.Bundle)))
		}},
		{name: "revoked build", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			revokeTrustTargetV2(t, f, "VERIFIER_BUILD", f.authority.ExpectedVerifierBuildSHA256)
		}},
		{name: "revoked manifest", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			revokeTrustTargetV2(t, f, "OBSERVER_MANIFEST", f.authority.ExpectedObserverManifestSHA256)
		}},
		{name: "revoked signer key a", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			revokeTrustTargetV2(t, f, "ROOT_KEY", "key-a")
		}},
		{name: "revoked signer key b", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustDistributionFixtureV2) {
			revokeTrustTargetV2(t, f, "ROOT_KEY", "key-b")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTrustDistributionFixtureV2(t)
			test.mutate(t, &fixture)
			_, err := VerifyTrustDistributionV2(fixture.evidence, fixture.authority, fixture.now)
			if ClassOfV2(err) != test.expected {
				t.Fatalf("got %#v (%s), want %s", err, ClassOfV2(err), test.expected)
			}
		})
	}
}

func TestVerifyTrustDistributionV2IgnoresUnrelatedRevokedKey(t *testing.T) {
	fixture := newTrustDistributionFixtureV2(t)
	revokeTrustTargetV2(t, &fixture, "ROOT_KEY", "key-c")
	verified, err := VerifyTrustDistributionV2(fixture.evidence, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := verified.Claims()
	if !ok || claims.RevocationSequence != 1 || claims.CurrentRevocationSHA256 == strings.Repeat("0", 64) {
		t.Fatalf("claims=%#v valid=%v", claims, ok)
	}
}

func signedTrustBundleV2(t *testing.T, statement finalitytrust.BundleStatementV1, rootKeys []finalitytrust.RootKeyV1, privateKeys []ed25519.PrivateKey) string {
	t.Helper()
	statementRaw, err := finalitytrust.CanonicalStatementV1(statement)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append(append([]byte(finalitytrust.SignatureDomainV1), 0), statementRaw...)
	bundle := finalitytrust.BundleV1{Statement: statement}
	for index := 0; index < 2; index++ {
		bundle.Signatures = append(bundle.Signatures, finalitytrust.SignatureV1{
			KeyID:     rootKeys[index].KeyID,
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKeys[index], preimage)),
		})
	}
	bundleRaw, err := finalitytrust.CanonicalBundleV1(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return string(bundleRaw)
}

func updateTrustFloorV2(t *testing.T, fixture *trustDistributionFixtureV2, mutate func(*finalitytrustfloor.StateV5)) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(fixture.authority.TrustFloorState))
	if err != nil {
		t.Fatal(err)
	}
	mutate(&state)
	stateRaw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	fixture.authority.TrustFloorState = string(stateRaw)
	fixture.authority.TrustFloorStateSHA256 = shaHexV2(stateRaw)
}

func writeUnvalidatedTrustFloorV2(t *testing.T, fixture *trustDistributionFixtureV2, mutate func(*finalitytrustfloor.StateV5)) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(fixture.authority.TrustFloorState))
	if err != nil {
		t.Fatal(err)
	}
	mutate(&state)
	stateRaw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	fixture.authority.TrustFloorState = string(stateRaw)
	fixture.authority.TrustFloorStateSHA256 = shaHexV2(stateRaw)
}

func makeCurrentBundleReplayV2(t *testing.T, fixture *trustDistributionFixtureV2) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(fixture.authority.TrustFloorState))
	if err != nil {
		t.Fatal(err)
	}
	statement := finalitytrust.BundleStatementV1{
		Schema: finalitytrust.BundleSchemaV1, VerificationPolicyVersion: 1,
		BundleID: "bundle-007", Sequence: state.MinimumBundleSequence,
		PreviousBundleSHA256:   shaHexV2([]byte("bundle-006")),
		ObserverManifestSHA256: fixture.authority.ExpectedObserverManifestSHA256,
		VerifierBuildSHA256:    fixture.authority.ExpectedVerifierBuildSHA256,
		IssuedAt:               formatTimeV2(fixture.now.Add(-time.Minute)), NotBefore: formatTimeV2(fixture.now.Add(-time.Minute)),
		ExpiresAt: formatTimeV2(fixture.now.Add(2 * time.Minute)),
	}
	fixture.evidence.Bundle = signedTrustBundleV2(t, statement, fixture.rootKeys, fixture.privateKeys)
	updateTrustFloorV2(t, fixture, func(state *finalitytrustfloor.StateV5) {
		state.CurrentBundleSHA256 = shaHexV2([]byte(fixture.evidence.Bundle))
	})
	derived, err := finalitytrust.Verify([]byte(fixture.authority.RootRaw), state.RootSHA256, []byte(fixture.evidence.Bundle),
		finalitytrust.FloorV1{MinimumSequence: state.MinimumBundleSequence, CurrentBundleSHA256: shaHexV2([]byte(fixture.evidence.Bundle))}, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := finalitytrust.CanonicalReceiptV1(derived)
	if err != nil {
		t.Fatal(err)
	}
	fixture.evidence.Receipt = string(receiptRaw)
}

func revokeTrustTargetV2(t *testing.T, fixture *trustDistributionFixtureV2, kind, value string) {
	t.Helper()
	updateTrustFloorV2(t, fixture, func(state *finalitytrustfloor.StateV5) {
		state.RevocationSequence = 1
		state.CurrentRevocationSHA256 = shaHexV2([]byte("revocation-001"))
		state.RevokedTargets = append(state.RevokedTargets, finalitytrustfloor.RevokedTargetV3{Kind: kind, Value: value})
		sort.Slice(state.RevokedTargets, func(i, j int) bool {
			left := state.RevokedTargets[i].Kind + "\x00" + state.RevokedTargets[i].Value
			right := state.RevokedTargets[j].Kind + "\x00" + state.RevokedTargets[j].Value
			return left < right
		})
	})
}

func TestVerifyTrustDistributionV2StrictValidityMargin(t *testing.T) {
	fixture := newTrustDistributionFixtureV2(t)
	if _, err := VerifyTrustDistributionV2(fixture.evidence, fixture.authority, fixture.now.Add(90*time.Second)); ClassOfV2(err) != FailureTimeV2 {
		t.Fatalf("exact margin got %#v", err)
	}
	if _, err := VerifyTrustDistributionV2(fixture.evidence, fixture.authority, fixture.now.Add(90*time.Second-time.Microsecond)); err != nil {
		t.Fatalf("one microsecond beyond margin rejected: %v", err)
	}
}

func corruptTrustBundleSignatureV2(t *testing.T, fixture *trustDistributionFixtureV2) {
	t.Helper()
	bundle, err := finalitytrust.ParseCanonicalBundleV1([]byte(fixture.evidence.Bundle))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(bundle.Signatures[0].Signature)
	if err != nil || len(signature) == 0 {
		t.Fatal("invalid fixture signature")
	}
	signature[0] ^= 1
	bundle.Signatures[0].Signature = base64.RawURLEncoding.EncodeToString(signature)
	bundleRaw, err := finalitytrust.CanonicalBundleV1(bundle)
	if err != nil {
		t.Fatal(err)
	}
	fixture.evidence.Bundle = string(bundleRaw)
}

func forgeTrustReceiptV2(t *testing.T, fixture *trustDistributionFixtureV2) {
	t.Helper()
	receipt, err := finalitytrust.ParseCanonicalReceiptV1([]byte(fixture.evidence.Receipt))
	if err != nil {
		t.Fatal(err)
	}
	receipt.SignerKeyIDs = []string{"key-a", "key-c"}
	receipt.ReceiptSHA256 = ""
	payload, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	digestInput := append(append([]byte(finalitytrust.ReceiptDomainV1), 0), payload...)
	receipt.ReceiptSHA256 = shaHexV2(digestInput)
	receiptRaw, err := finalitytrust.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	fixture.evidence.Receipt = string(receiptRaw)
}

func formatTimeV2(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(canonicalLayoutV2)
}
