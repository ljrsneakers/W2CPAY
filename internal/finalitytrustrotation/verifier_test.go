package finalitytrustrotation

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

func TestDualThresholdRotationAndReceipt(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	oldRoot, oldKeys := rootFixture(now, "old", 'a')
	newRoot, newKeys := rootFixture(now, "new", 'c')
	oldRaw, _ := finalitytrust.CanonicalRootV1(oldRoot)
	newRaw, _ := finalitytrust.CanonicalRootV1(newRoot)
	floor := FloorV1{RootSHA256: shaHex(oldRaw), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle"), CurrentRotationSHA256: zeroDigest()}
	envelope := rotationFixture(t, now, floor, shaHex(newRaw), oldKeys, newKeys)
	envelopeRaw, _ := CanonicalEnvelopeV1(envelope)
	receipt, err := Verify(oldRaw, shaHex(oldRaw), newRaw, envelopeRaw, floor, now)
	if err != nil || receipt.NewRootSHA256 != shaHex(newRaw) || len(receipt.OldSignerKeyIDs) != 2 {
		t.Fatalf("receipt=%#v err=%v", receipt, err)
	}
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseCanonicalReceiptV1(raw); err != nil {
		t.Fatal(err)
	}
	receipt.ReceiptSHA256 = digest("bad")
	if _, err = CanonicalReceiptV1(receipt); ClassOf(err) != FailureInternal {
		t.Fatalf("tampered receipt=%v", err)
	}
}

func TestRotationFailClosedMatrix(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	oldRoot, oldKeys := rootFixture(now, "old", 'a')
	newRoot, newKeys := rootFixture(now, "new", 'c')
	oldRaw, _ := finalitytrust.CanonicalRootV1(oldRoot)
	newRaw, _ := finalitytrust.CanonicalRootV1(newRoot)
	floor := FloorV1{RootSHA256: shaHex(oldRaw), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle"), CurrentRotationSHA256: zeroDigest()}
	base := rotationFixture(t, now, floor, shaHex(newRaw), oldKeys, newKeys)
	tests := []struct {
		name   string
		mutate func(*EnvelopeV1)
		class  FailureClass
		at     time.Time
		resign bool
	}{{"binding", func(v *EnvelopeV1) { v.Statement.CurrentBundleSHA256 = digest("wrong") }, FailureBinding, now, true}, {"rollback-sequence", func(v *EnvelopeV1) { v.Statement.RotationSequence = 2 }, FailureRollback, now, true}, {"rollback-previous", func(v *EnvelopeV1) { v.Statement.PreviousRotationSHA256 = digest("wrong") }, FailureRollback, now, true}, {"old-signature", func(v *EnvelopeV1) { v.OldRootSignatures[0].Signature = v.NewRootSignatures[0].Signature }, FailureOldThreshold, now, false}, {"new-signature", func(v *EnvelopeV1) { v.NewRootSignatures[0].Signature = v.OldRootSignatures[0].Signature }, FailureNewThreshold, now, false}, {"expired", func(_ *EnvelopeV1) {}, FailureTime, now.Add(2 * time.Hour), false}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := base
			value.OldRootSignatures = append([]SignatureV1(nil), base.OldRootSignatures...)
			value.NewRootSignatures = append([]SignatureV1(nil), base.NewRootSignatures...)
			test.mutate(&value)
			if test.resign {
				value = resignEnvelope(t, value, oldKeys, newKeys)
			}
			raw, _ := CanonicalEnvelopeV1(value)
			if _, err := Verify(oldRaw, shaHex(oldRaw), newRaw, raw, floor, test.at); ClassOf(err) != test.class {
				t.Fatalf("got %v want %s", err, test.class)
			}
		})
	}
	if _, err := Verify(oldRaw, digest("wrong"), newRaw, []byte("{}"), floor, now); ClassOf(err) != FailureOldRoot {
		t.Fatalf("old root=%v", err)
	}
	collidingRaw, _ := finalitytrust.CanonicalRootV1(oldRoot)
	if _, err := Verify(oldRaw, shaHex(oldRaw), collidingRaw, []byte("{}"), floor, now); ClassOf(err) != FailureNewRoot {
		t.Fatalf("new root collision=%v", err)
	}
}

func TestCanonicalDuplicateAndStableExits(t *testing.T) {
	if _, err := ParseCanonicalEnvelopeV1([]byte(`{"schema":"a","schema":"b"}`)); ClassOf(err) != FailureCanonical {
		t.Fatalf("duplicate=%v", err)
	}
	classes := []FailureClass{FailureOldRoot, FailureNewRoot, FailureCanonical, FailureOldThreshold, FailureNewThreshold, FailureTime, FailureRollback, FailureBinding, FailureInternal}
	for index, class := range classes {
		if class.ExitCode() != 112+index {
			t.Fatalf("%s=%d", class, class.ExitCode())
		}
		err := fail(class)
		if ClassOf(err) != class || err.Error() == "" {
			t.Fatalf("class=%s", class)
		}
	}
}

func TestRejectsDuplicatePublicKeyWithinRoot(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	oldRoot, _ := rootFixture(now, "old", 'a')
	newRoot, _ := rootFixture(now, "new", 'c')
	newRoot.Keys[1].PublicKey = newRoot.Keys[0].PublicKey
	oldRaw, _ := finalitytrust.CanonicalRootV1(oldRoot)
	newRaw, _ := finalitytrust.CanonicalRootV1(newRoot)
	floor := FloorV1{RootSHA256: shaHex(oldRaw), MinimumBundleSequence: 1, CurrentBundleSHA256: digest("bundle"), CurrentRotationSHA256: zeroDigest()}
	if _, err := Verify(oldRaw, shaHex(oldRaw), newRaw, []byte("{}"), floor, now); ClassOf(err) != FailureNewRoot {
		t.Fatalf("duplicate key=%v", err)
	}
}

func TestVerifyRejectsOversizedDocumentsBeforeSnapshot(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	oldRoot, _ := rootFixture(now, "old", 'a')
	newRoot, _ := rootFixture(now, "new", 'c')
	oldRaw, _ := finalitytrust.CanonicalRootV1(oldRoot)
	newRaw, _ := finalitytrust.CanonicalRootV1(newRoot)
	floor := FloorV1{RootSHA256: shaHex(oldRaw), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle"), CurrentRotationSHA256: zeroDigest()}
	oversized := make([]byte, maximumDocument+1)
	if _, err := Verify(oversized, shaHex(oldRaw), newRaw, []byte("{}"), floor, now); ClassOf(err) != FailureOldRoot {
		t.Fatalf("oversized old root=%v", err)
	}
	if _, err := Verify(oldRaw, shaHex(oldRaw), oversized, []byte("{}"), floor, now); ClassOf(err) != FailureNewRoot {
		t.Fatalf("oversized new root=%v", err)
	}
	if _, err := Verify(oldRaw, shaHex(oldRaw), newRaw, oversized, floor, now); ClassOf(err) != FailureCanonical {
		t.Fatalf("oversized envelope=%v", err)
	}
}

func TestVerifyRejectsZeroAdvancedFloorPointers(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	oldRoot, oldKeys := rootFixture(now, "old", 'a')
	newRoot, newKeys := rootFixture(now, "new", 'c')
	oldRaw, _ := finalitytrust.CanonicalRootV1(oldRoot)
	newRaw, _ := finalitytrust.CanonicalRootV1(newRoot)

	zeroBundleFloor := FloorV1{RootSHA256: shaHex(oldRaw), MinimumBundleSequence: 7, CurrentBundleSHA256: zeroDigest(), CurrentRotationSHA256: zeroDigest()}
	zeroBundleEnvelope := rotationFixture(t, now, zeroBundleFloor, shaHex(newRaw), oldKeys, newKeys)
	zeroBundleRaw, _ := CanonicalEnvelopeV1(zeroBundleEnvelope)
	if _, err := Verify(oldRaw, shaHex(oldRaw), newRaw, zeroBundleRaw, zeroBundleFloor, now); ClassOf(err) != FailureBinding {
		t.Fatalf("zero current bundle=%v", err)
	}

	zeroRotationFloor := FloorV1{RootSHA256: shaHex(oldRaw), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle"), RotationSequence: 1, CurrentRotationSHA256: zeroDigest()}
	zeroRotationEnvelope := rotationFixture(t, now, zeroRotationFloor, shaHex(newRaw), oldKeys, newKeys)
	zeroRotationRaw, _ := CanonicalEnvelopeV1(zeroRotationEnvelope)
	if _, err := Verify(oldRaw, shaHex(oldRaw), newRaw, zeroRotationRaw, zeroRotationFloor, now); ClassOf(err) != FailureRollback {
		t.Fatalf("zero advanced rotation pointer=%v", err)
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
func rotationFixture(t *testing.T, now time.Time, floor FloorV1, newRoot string, oldKeys, newKeys []fixtureKey) EnvelopeV1 {
	value := EnvelopeV1{Schema: EnvelopeSchemaV1, Statement: StatementV1{Schema: StatementSchemaV1, VerificationPolicyVersion: 1, RotationID: "rotation-001", RotationSequence: floor.RotationSequence + 1, PreviousRotationSHA256: floor.CurrentRotationSHA256, OldRootSHA256: floor.RootSHA256, NewRootSHA256: newRoot, CurrentBundleSHA256: floor.CurrentBundleSHA256, MinimumBundleSequence: floor.MinimumBundleSequence, IssuedAt: stamp(now.Add(-time.Minute)), EffectiveAt: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(time.Hour))}}
	return resignEnvelope(t, value, oldKeys, newKeys)
}
func resignEnvelope(t *testing.T, value EnvelopeV1, oldKeys, newKeys []fixtureKey) EnvelopeV1 {
	t.Helper()
	message, err := preimage(value.Statement)
	if err != nil {
		t.Fatal(err)
	}
	value.OldRootSignatures = signatures(message, oldKeys)
	value.NewRootSignatures = signatures(message, newKeys)
	return value
}
func signatures(message []byte, keys []fixtureKey) []SignatureV1 {
	values := make([]SignatureV1, 0, len(keys))
	for _, key := range keys {
		values = append(values, SignatureV1{KeyID: key.id, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key.private, message))})
	}
	return values
}
func stamp(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000000Z") }
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func zeroDigest() string { return "0000000000000000000000000000000000000000000000000000000000000000" }
