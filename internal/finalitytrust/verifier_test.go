package finalitytrust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"
)

type keyFixture struct {
	id      string
	private ed25519.PrivateKey
}

func TestVerifyThresholdAndRollbackChain(t *testing.T) {
	now := time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)
	root, keys := fixtureRoot(now)
	rootRaw, _ := CanonicalRootV1(root)
	rootPin := shaHex(rootRaw)
	current := signedBundle(t, now, 7, digest("previous"), keys[:2])
	currentRaw, _ := CanonicalBundleV1(current)
	receipt, err := Verify(rootRaw, rootPin, currentRaw, FloorV1{MinimumSequence: 7, CurrentBundleSHA256: shaHex(currentRaw)}, now)
	if err != nil || receipt.Sequence != 7 || len(receipt.SignerKeyIDs) != 2 || receipt.ObserverManifestSHA256 != digest("manifest") {
		t.Fatalf("receipt=%#v err=%v", receipt, err)
	}
	receiptRaw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseCanonicalReceiptV1(receiptRaw); err != nil {
		t.Fatal(err)
	}
	receipt.ReceiptSHA256 = digest("tampered")
	if _, err = CanonicalReceiptV1(receipt); ClassOf(err) != FailureInternal {
		t.Fatalf("receipt tamper=%v", err)
	}
	next := signedBundle(t, now, 8, shaHex(currentRaw), keys[1:])
	nextRaw, _ := CanonicalBundleV1(next)
	if _, err := Verify(rootRaw, rootPin, nextRaw, FloorV1{MinimumSequence: 7, CurrentBundleSHA256: shaHex(currentRaw)}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(rootRaw, rootPin, currentRaw, FloorV1{MinimumSequence: 8, CurrentBundleSHA256: shaHex(nextRaw)}, now); ClassOf(err) != FailureRollback {
		t.Fatalf("rollback=%v", err)
	}
	next.Statement.PreviousBundleSHA256 = digest("wrong")
	next = resign(t, next, keys[1:])
	nextRaw, _ = CanonicalBundleV1(next)
	if _, err := Verify(rootRaw, rootPin, nextRaw, FloorV1{MinimumSequence: 7, CurrentBundleSHA256: shaHex(currentRaw)}, now); ClassOf(err) != FailureBinding {
		t.Fatalf("chain=%v", err)
	}
}

func TestVerifyOversizedRawFailureClasses(t *testing.T) {
	now := time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)
	root, keys := fixtureRoot(now)
	rootRaw, _ := CanonicalRootV1(root)
	bundle := signedBundle(t, now, 7, digest("previous"), keys[:2])
	bundleRaw, _ := CanonicalBundleV1(bundle)
	floor := FloorV1{MinimumSequence: 7, CurrentBundleSHA256: shaHex(bundleRaw)}
	oversized := bytes.Repeat([]byte{'x'}, maxDocument+1)

	if _, err := Verify(oversized, shaHex(rootRaw), bundleRaw, floor, now); ClassOf(err) != FailureRoot {
		t.Fatalf("oversized root class=%s err=%v", ClassOf(err), err)
	}
	if _, err := Verify(rootRaw, shaHex(rootRaw), oversized, floor, now); ClassOf(err) != FailureCanonical {
		t.Fatalf("oversized bundle class=%s err=%v", ClassOf(err), err)
	}
}

func TestVerifyReceiptDigestsBindInvocationSnapshot(t *testing.T) {
	now := time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)
	root, keys := fixtureRoot(now)
	rootRaw, _ := CanonicalRootV1(root)
	bundle := signedBundle(t, now, 7, digest("previous"), keys[:2])
	bundleRaw, _ := CanonicalBundleV1(bundle)
	rootSnapshot := bytes.Clone(rootRaw)
	bundleSnapshot := bytes.Clone(bundleRaw)

	receipt, err := Verify(rootRaw, shaHex(rootSnapshot), bundleRaw, FloorV1{
		MinimumSequence:     7,
		CurrentBundleSHA256: shaHex(bundleSnapshot),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	rootRaw[0] ^= 0xff
	bundleRaw[0] ^= 0xff

	if receipt.RootSHA256 != shaHex(rootSnapshot) || receipt.BundleSHA256 != shaHex(bundleSnapshot) {
		t.Fatalf("receipt digests do not bind the invocation snapshot: %#v", receipt)
	}
	if receipt.RootSHA256 == shaHex(rootRaw) || receipt.BundleSHA256 == shaHex(bundleRaw) {
		t.Fatal("receipt digest followed a caller buffer mutation")
	}
	if _, err = CanonicalReceiptV1(receipt); err != nil {
		t.Fatalf("snapshot-bound receipt lost its valid self digest: %v", err)
	}
}

func TestFailClosedRootSignatureTimeRevocationAndOrdering(t *testing.T) {
	now := time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)
	root, keys := fixtureRoot(now)
	rootRaw, _ := CanonicalRootV1(root)
	pin := shaHex(rootRaw)
	bundle := signedBundle(t, now, 7, digest("previous"), keys[:2])
	raw, _ := CanonicalBundleV1(bundle)
	floor := FloorV1{7, shaHex(raw)}
	if _, err := Verify(rootRaw, digest("bad"), raw, floor, now); ClassOf(err) != FailureRoot {
		t.Fatalf("root pin=%v", err)
	}
	tampered := bundle
	tampered.Statement.VerifierBuildSHA256 = digest("other")
	tamperedRaw, _ := CanonicalBundleV1(tampered)
	if _, err := Verify(rootRaw, pin, tamperedRaw, FloorV1{7, shaHex(tamperedRaw)}, now); ClassOf(err) != FailureSignature {
		t.Fatalf("signature=%v", err)
	}
	if _, err := Verify(rootRaw, pin, raw, floor, now.Add(2*time.Hour)); ClassOf(err) != FailureTime {
		t.Fatalf("time=%v", err)
	}
	revoked := root
	revoked.Keys[0].RevocationSequence = 7
	revokedRaw, _ := CanonicalRootV1(revoked)
	if _, err := Verify(revokedRaw, shaHex(revokedRaw), raw, floor, now); ClassOf(err) != FailureSignature {
		t.Fatalf("revocation=%v", err)
	}
	reversed := bundle
	reversed.Signatures[0], reversed.Signatures[1] = reversed.Signatures[1], reversed.Signatures[0]
	reversedRaw, _ := CanonicalBundleV1(reversed)
	if _, err := Verify(rootRaw, pin, reversedRaw, FloorV1{7, shaHex(reversedRaw)}, now); ClassOf(err) != FailureCanonical {
		t.Fatalf("order=%v", err)
	}
}

func TestCanonicalRejectsDuplicateMemberAndRootKeyOrder(t *testing.T) {
	now := time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)
	root, _ := fixtureRoot(now)
	raw, _ := CanonicalRootV1(root)
	duplicate := append([]byte(`{"schema":"duplicate",`), raw[1:]...)
	if _, err := ParseCanonicalRootV1(duplicate); ClassOf(err) != FailureRoot {
		t.Fatalf("duplicate=%v", err)
	}
	root.Keys[0], root.Keys[1] = root.Keys[1], root.Keys[0]
	raw, _ = CanonicalRootV1(root)
	if _, err := Verify(raw, shaHex(raw), []byte(`{}`), FloorV1{}, now); ClassOf(err) != FailureRoot {
		t.Fatalf("key order=%v", err)
	}
}

func TestThresholdIdentityAndFloorFailures(t *testing.T) {
	now := time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)
	root, keys := fixtureRoot(now)
	root.Keys[1].OperatorID = root.Keys[0].OperatorID
	root.Keys[1].TrustRootID = root.Keys[0].TrustRootID
	rootRaw, _ := CanonicalRootV1(root)
	bundle := signedBundle(t, now, 7, digest("previous"), keys[:2])
	bundleRaw, _ := CanonicalBundleV1(bundle)
	if _, err := Verify(rootRaw, shaHex(rootRaw), bundleRaw, FloorV1{7, shaHex(bundleRaw)}, now); ClassOf(err) != FailureSignature {
		t.Fatalf("identity threshold=%v", err)
	}
	root, _ = fixtureRoot(now)
	rootRaw, _ = CanonicalRootV1(root)
	if _, err := Verify(rootRaw, shaHex(rootRaw), bundleRaw, FloorV1{}, now); ClassOf(err) != FailureRollback {
		t.Fatalf("empty floor=%v", err)
	}
	if _, err := Verify(rootRaw, shaHex(rootRaw), []byte("{}"), FloorV1{7, digest("x")}, now); ClassOf(err) != FailureCanonical {
		t.Fatalf("malformed bundle=%v", err)
	}
}

func TestRootRejectsDuplicateCryptographicKey(t *testing.T) {
	now := time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)
	root, keys := fixtureRoot(now)
	root.Keys[1].PublicKey = root.Keys[0].PublicKey
	rootRaw, _ := CanonicalRootV1(root)
	bundle := signedBundle(t, now, 7, digest("previous"), []keyFixture{keys[0], keyFixture{id: keys[1].id, private: keys[0].private}})
	bundleRaw, _ := CanonicalBundleV1(bundle)
	if _, err := Verify(rootRaw, shaHex(rootRaw), bundleRaw, FloorV1{7, shaHex(bundleRaw)}, now); ClassOf(err) != FailureRoot {
		t.Fatalf("duplicate public key=%v", err)
	}
}

func TestStableFailureExits(t *testing.T) {
	classes := []FailureClass{FailureRoot, FailureCanonical, FailureSignature, FailureTime, FailureRollback, FailureBinding, FailureInternal}
	for index, class := range classes {
		if class.ExitCode() != 100+index {
			t.Fatalf("%s=%d", class, class.ExitCode())
		}
		err := fail(class)
		if ClassOf(err) != class || err.Error() == "" {
			t.Fatalf("class=%s err=%v", ClassOf(err), err)
		}
	}
	if ClassOf(nil) != FailureInternal {
		t.Fatal("nil error did not fail closed")
	}
}

func fixtureRoot(now time.Time) (RootV1, []keyFixture) {
	keys := make([]keyFixture, 3)
	rootKeys := make([]RootKeyV1, 3)
	for i := range keys {
		seed := sha256.Sum256([]byte{byte(i + 1)})
		private := ed25519.NewKeyFromSeed(seed[:])
		id := string(rune('a' + i))
		keys[i] = keyFixture{"key-" + id, private}
		rootKeys[i] = RootKeyV1{KeyID: "key-" + id, OperatorID: "operator-" + id, TrustRootID: "root-" + id, Algorithm: AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)), NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(24 * time.Hour))}
	}
	return RootV1{Schema: RootSchemaV1, VerificationPolicyVersion: 1, RootID: "offline-root", Threshold: 2, Keys: rootKeys}, keys
}
func signedBundle(t *testing.T, now time.Time, sequence uint64, previous string, keys []keyFixture) BundleV1 {
	t.Helper()
	value := BundleV1{Statement: BundleStatementV1{Schema: BundleSchemaV1, VerificationPolicyVersion: 1, BundleID: "bundle-007", Sequence: sequence, PreviousBundleSHA256: previous, ObserverManifestSHA256: digest("manifest"), VerifierBuildSHA256: digest("build"), IssuedAt: stamp(now.Add(-time.Minute)), NotBefore: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(time.Hour))}}
	return resign(t, value, keys)
}
func resign(t *testing.T, value BundleV1, keys []keyFixture) BundleV1 {
	t.Helper()
	preimage, err := signaturePreimage(value.Statement)
	if err != nil {
		t.Fatal(err)
	}
	value.Signatures = nil
	for _, key := range keys {
		value.Signatures = append(value.Signatures, SignatureV1{KeyID: key.id, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key.private, preimage))})
	}
	return value
}
func stamp(v time.Time) string { return v.UTC().Format("2006-01-02T15:04:05.000000Z") }
func digest(v string) string   { sum := sha256.Sum256([]byte(v)); return hex.EncodeToString(sum[:]) }
