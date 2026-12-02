package finalitytrustrevocation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"testing"
	"time"
)

type fixtureKey struct {
	id      string
	private ed25519.PrivateKey
}

func TestEmergencyRevocationAndReceipt(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	active, _ := rootFixture(now, "active", 'a')
	emergency, keys := rootFixture(now, "emergency", 'c')
	activeRaw, _ := finalitytrust.CanonicalRootV1(active)
	emergencyRaw, _ := finalitytrust.CanonicalRootV1(emergency)
	floor := FloorV1{ActiveRootSHA256: shaHex(activeRaw), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle"), CurrentRevocationSHA256: zeroDigest()}
	envelope := envelopeFixture(t, now, floor, keys)
	raw, _ := CanonicalEnvelopeV1(envelope)
	receipt, err := Verify(activeRaw, shaHex(activeRaw), emergencyRaw, raw, floor, now)
	if err != nil || receipt.EmergencyRootSHA256 != shaHex(emergencyRaw) || len(receipt.Targets) != 1 {
		t.Fatalf("receipt=%#v err=%v", receipt, err)
	}
	receiptRaw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseCanonicalReceiptV1(receiptRaw); err != nil {
		t.Fatal(err)
	}
	receipt.ReceiptSHA256 = digest("bad")
	if _, err = CanonicalReceiptV1(receipt); ClassOf(err) != FailureInternal {
		t.Fatalf("receipt tamper=%v", err)
	}
}
func TestRevocationFailClosedMatrix(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	active, _ := rootFixture(now, "active", 'a')
	emergency, keys := rootFixture(now, "emergency", 'c')
	activeRaw, _ := finalitytrust.CanonicalRootV1(active)
	emergencyRaw, _ := finalitytrust.CanonicalRootV1(emergency)
	floor := FloorV1{ActiveRootSHA256: shaHex(activeRaw), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle"), CurrentRevocationSHA256: zeroDigest()}
	base := envelopeFixture(t, now, floor, keys)
	tests := []struct {
		name   string
		mutate func(*EnvelopeV1)
		class  FailureClass
		at     time.Time
		resign bool
	}{{"binding", func(v *EnvelopeV1) { v.Statement.CurrentBundleSHA256 = digest("wrong") }, FailureBinding, now, true}, {"rollback", func(v *EnvelopeV1) { v.Statement.RevocationSequence = 2 }, FailureRollback, now, true}, {"bad-target", func(v *EnvelopeV1) { v.Statement.Targets = []TargetV1{{Kind: "UNKNOWN", Value: digest("x")}} }, FailureCanonical, now, true}, {"signature", func(v *EnvelopeV1) { v.EmergencySignatures[0].Signature = v.EmergencySignatures[1].Signature }, FailureThreshold, now, false}, {"expired", func(_ *EnvelopeV1) {}, FailureTime, now.Add(2 * time.Hour), false}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := base
			value.EmergencySignatures = append([]SignatureV1(nil), base.EmergencySignatures...)
			test.mutate(&value)
			if test.resign {
				value = resign(t, value, keys)
			}
			raw, _ := CanonicalEnvelopeV1(value)
			if _, err := Verify(activeRaw, shaHex(activeRaw), emergencyRaw, raw, floor, test.at); ClassOf(err) != test.class {
				t.Fatalf("got %v want %s", err, test.class)
			}
		})
	}
	if _, err := Verify(activeRaw, digest("bad"), emergencyRaw, []byte("{}"), floor, now); ClassOf(err) != FailureActiveRoot {
		t.Fatalf("active=%v", err)
	}
	if _, err := Verify(activeRaw, shaHex(activeRaw), activeRaw, []byte("{}"), floor, now); ClassOf(err) != FailureEmergencyRoot {
		t.Fatalf("emergency collision=%v", err)
	}
}
func TestTargetsAndStableExits(t *testing.T) {
	if validateTargets([]TargetV1{{Kind: "ROOT_KEY", Value: "key-a"}}) != nil {
		t.Fatal("valid key target rejected")
	}
	if validateTargets([]TargetV1{{Kind: "VERIFIER_BUILD", Value: digest("b")}, {Kind: "OBSERVER_MANIFEST", Value: digest("a")}}) == nil {
		t.Fatal("unordered targets accepted")
	}
	if _, err := ParseCanonicalEnvelopeV1([]byte(`{"schema":"a","schema":"b"}`)); ClassOf(err) != FailureCanonical {
		t.Fatalf("duplicate=%v", err)
	}
	classes := []FailureClass{FailureActiveRoot, FailureEmergencyRoot, FailureCanonical, FailureThreshold, FailureTime, FailureRollback, FailureBinding, FailureInternal}
	for index, class := range classes {
		if class.ExitCode() != 121+index {
			t.Fatalf("%s=%d", class, class.ExitCode())
		}
		err := fail(class)
		if ClassOf(err) != class || err.Error() == "" {
			t.Fatalf("class=%s", class)
		}
	}
}
func TestEmergencyRootRejectsSharedOperatorControl(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	active, _ := rootFixture(now, "active", 'a')
	emergency, _ := rootFixture(now, "emergency", 'c')
	emergency.Keys[0].OperatorID = active.Keys[0].OperatorID
	activeRaw, _ := finalitytrust.CanonicalRootV1(active)
	emergencyRaw, _ := finalitytrust.CanonicalRootV1(emergency)
	floor := FloorV1{ActiveRootSHA256: shaHex(activeRaw), MinimumBundleSequence: 1, CurrentBundleSHA256: digest("bundle"), CurrentRevocationSHA256: zeroDigest()}
	if _, err := Verify(activeRaw, shaHex(activeRaw), emergencyRaw, []byte("{}"), floor, now); ClassOf(err) != FailureEmergencyRoot {
		t.Fatalf("shared operator=%v", err)
	}
}
func rootFixture(now time.Time, name string, start rune) (finalitytrust.RootV1, []fixtureKey) {
	rootKeys := make([]finalitytrust.RootKeyV1, 2)
	keys := make([]fixtureKey, 2)
	for i := range keys {
		suffix := string(start + rune(i))
		seed := sha256.Sum256([]byte(name + suffix))
		private := ed25519.NewKeyFromSeed(seed[:])
		keys[i] = fixtureKey{"key-" + suffix, private}
		rootKeys[i] = finalitytrust.RootKeyV1{KeyID: "key-" + suffix, OperatorID: "operator-" + suffix, TrustRootID: "trust-" + suffix, Algorithm: finalitytrust.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)), NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(24 * time.Hour))}
	}
	return finalitytrust.RootV1{Schema: finalitytrust.RootSchemaV1, VerificationPolicyVersion: 1, RootID: name + "-root", Threshold: 2, Keys: rootKeys}, keys
}
func envelopeFixture(t *testing.T, now time.Time, floor FloorV1, keys []fixtureKey) EnvelopeV1 {
	value := EnvelopeV1{Schema: EnvelopeSchemaV1, Statement: StatementV1{Schema: StatementSchemaV1, VerificationPolicyVersion: 1, RevocationID: "revocation-001", RevocationSequence: floor.RevocationSequence + 1, PreviousRevocationSHA256: floor.CurrentRevocationSHA256, ActiveRootSHA256: floor.ActiveRootSHA256, CurrentBundleSHA256: floor.CurrentBundleSHA256, MinimumBundleSequence: floor.MinimumBundleSequence, Targets: []TargetV1{{Kind: "VERIFIER_BUILD", Value: digest("build")}}, IssuedAt: stamp(now.Add(-time.Minute)), EffectiveAt: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(time.Hour))}}
	return resign(t, value, keys)
}
func resign(t *testing.T, value EnvelopeV1, keys []fixtureKey) EnvelopeV1 {
	t.Helper()
	message, err := preimage(value.Statement)
	if err != nil {
		t.Fatal(err)
	}
	value.EmergencySignatures = nil
	for _, key := range keys {
		value.EmergencySignatures = append(value.EmergencySignatures, SignatureV1{KeyID: key.id, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key.private, message))})
	}
	return value
}
func stamp(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000000Z") }
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func zeroDigest() string { return "0000000000000000000000000000000000000000000000000000000000000000" }
