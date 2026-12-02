package finalitytrustrecovery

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

func TestEmergencyRecoveryInstallsNewRootAndBundle(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	compromised, _ := rootFixture(now, "compromised", 'a')
	emergency, emergencyKeys := rootFixture(now, "emergency", 'c')
	newRoot, newKeys := rootFixture(now, "new", 'e')
	compromisedRaw, _ := finalitytrust.CanonicalRootV1(compromised)
	emergencyRaw, _ := finalitytrust.CanonicalRootV1(emergency)
	newRaw, _ := finalitytrust.CanonicalRootV1(newRoot)
	floor := validFloor(shaHex(compromisedRaw), shaHex(emergencyRaw))
	bundleRaw := newBundle(t, now, shaHex(newRaw), floor, newKeys)
	envelope := recoveryEnvelope(t, now, floor, shaHex(newRaw), shaHex(bundleRaw), emergencyKeys)
	envelopeRaw, _ := CanonicalEnvelopeV1(envelope)
	receipt, err := Verify(compromisedRaw, shaHex(compromisedRaw), emergencyRaw, shaHex(emergencyRaw), newRaw, envelopeRaw, bundleRaw, floor, now)
	if err != nil || receipt.NewRootSHA256 != shaHex(newRaw) || receipt.NewBundleSequence != 8 || len(receipt.NewRootSignerKeyIDs) != 2 {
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
		t.Fatalf("receipt tamper=%v", err)
	}
}
func TestRecoveryFailClosed(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	compromised, _ := rootFixture(now, "compromised", 'a')
	emergency, emergencyKeys := rootFixture(now, "emergency", 'c')
	newRoot, newKeys := rootFixture(now, "new", 'e')
	compromisedRaw, _ := finalitytrust.CanonicalRootV1(compromised)
	emergencyRaw, _ := finalitytrust.CanonicalRootV1(emergency)
	newRaw, _ := finalitytrust.CanonicalRootV1(newRoot)
	floor := validFloor(shaHex(compromisedRaw), shaHex(emergencyRaw))
	bundleRaw := newBundle(t, now, shaHex(newRaw), floor, newKeys)
	base := recoveryEnvelope(t, now, floor, shaHex(newRaw), shaHex(bundleRaw), emergencyKeys)
	tests := []struct {
		name   string
		mutate func(*EnvelopeV1, *FloorV1)
		class  FailureClass
		at     time.Time
		resign bool
	}{{"binding", func(v *EnvelopeV1, _ *FloorV1) { v.Statement.CurrentRevocationSHA256 = digest("wrong") }, FailureBinding, now, true}, {"rollback", func(v *EnvelopeV1, _ *FloorV1) { v.Statement.RotationSequence = 2 }, FailureRollback, now, true}, {"not-revoked", func(_ *EnvelopeV1, f *FloorV1) { f.RevokedTargets = nil }, FailureBinding, now, false}, {"emergency-signature", func(v *EnvelopeV1, _ *FloorV1) {
		v.EmergencySignatures[0].Signature = v.EmergencySignatures[1].Signature
	}, FailureEmergencyThreshold, now, false}, {"expired", func(_ *EnvelopeV1, _ *FloorV1) {}, FailureTime, now.Add(2 * time.Hour), false}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := base
			value.EmergencySignatures = append([]SignatureV1(nil), base.EmergencySignatures...)
			candidateFloor := floor
			candidateFloor.RevokedTargets = append([]TargetV1(nil), floor.RevokedTargets...)
			test.mutate(&value, &candidateFloor)
			if test.resign {
				value = resign(t, value, emergencyKeys)
			}
			raw, _ := CanonicalEnvelopeV1(value)
			if _, err := Verify(compromisedRaw, shaHex(compromisedRaw), emergencyRaw, shaHex(emergencyRaw), newRaw, raw, bundleRaw, candidateFloor, test.at); ClassOf(err) != test.class {
				t.Fatalf("got %v want %s", err, test.class)
			}
		})
	}
	tampered := append([]byte(nil), bundleRaw...)
	tampered[len(tampered)-2] ^= 1
	if _, err := Verify(compromisedRaw, shaHex(compromisedRaw), emergencyRaw, shaHex(emergencyRaw), newRaw, mustEnvelope(base), tampered, floor, now); ClassOf(err) != FailureNewBundle {
		t.Fatalf("bundle=%v", err)
	}
	if _, err := Verify(compromisedRaw, digest("bad"), emergencyRaw, shaHex(emergencyRaw), newRaw, []byte("{}"), nil, floor, now); ClassOf(err) != FailureCompromisedRoot {
		t.Fatalf("compromised=%v", err)
	}
	if _, err := Verify(compromisedRaw, shaHex(compromisedRaw), compromisedRaw, shaHex(compromisedRaw), newRaw, []byte("{}"), nil, floor, now); ClassOf(err) != FailureEmergencyRoot {
		t.Fatalf("emergency=%v", err)
	}
	if _, err := Verify(compromisedRaw, shaHex(compromisedRaw), emergencyRaw, shaHex(emergencyRaw), emergencyRaw, []byte("{}"), nil, floor, now); ClassOf(err) != FailureNewRoot {
		t.Fatalf("new=%v", err)
	}
}
func TestCanonicalAndStableExits(t *testing.T) {
	if _, err := ParseCanonicalEnvelopeV1([]byte(`{"schema":"a","schema":"b"}`)); ClassOf(err) != FailureCanonical {
		t.Fatalf("duplicate=%v", err)
	}
	classes := []FailureClass{FailureCompromisedRoot, FailureEmergencyRoot, FailureNewRoot, FailureCanonical, FailureEmergencyThreshold, FailureNewBundle, FailureTime, FailureRollback, FailureBinding, FailureInternal}
	for index, class := range classes {
		if class.ExitCode() != 129+index {
			t.Fatalf("%s=%d", class, class.ExitCode())
		}
		err := fail(class)
		if ClassOf(err) != class || err.Error() == "" {
			t.Fatalf("class=%s", class)
		}
	}
}
func TestRecoveryCannotReenableRevokedBuild(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	compromised, _ := rootFixture(now, "compromised", 'a')
	emergency, emergencyKeys := rootFixture(now, "emergency", 'c')
	newRoot, newKeys := rootFixture(now, "new", 'e')
	compromisedRaw, _ := finalitytrust.CanonicalRootV1(compromised)
	emergencyRaw, _ := finalitytrust.CanonicalRootV1(emergency)
	newRaw, _ := finalitytrust.CanonicalRootV1(newRoot)
	floor := validFloor(shaHex(compromisedRaw), shaHex(emergencyRaw))
	floor.RevokedTargets = append(floor.RevokedTargets, TargetV1{Kind: "VERIFIER_BUILD", Value: digest("build")})
	bundleRaw := newBundle(t, now, shaHex(newRaw), floor, newKeys)
	envelope := recoveryEnvelope(t, now, floor, shaHex(newRaw), shaHex(bundleRaw), emergencyKeys)
	if _, err := Verify(compromisedRaw, shaHex(compromisedRaw), emergencyRaw, shaHex(emergencyRaw), newRaw, mustEnvelope(envelope), bundleRaw, floor, now); ClassOf(err) != FailureNewBundle {
		t.Fatalf("revoked build=%v", err)
	}
}
func validFloor(compromised, emergency string) FloorV1 {
	return FloorV1{CompromisedRootSHA256: compromised, EmergencyRootSHA256: emergency, MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), RotationSequence: 0, CurrentRotationSHA256: zeroDigest(), RevocationSequence: 1, CurrentRevocationSHA256: digest("revocation-1"), RevokedTargets: []TargetV1{{Kind: "ROOT", Value: compromised}}}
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
func newBundle(t *testing.T, now time.Time, newRoot string, floor FloorV1, keys []fixtureKey) []byte {
	statement := finalitytrust.BundleStatementV1{Schema: finalitytrust.BundleSchemaV1, VerificationPolicyVersion: 1, BundleID: "recovery-bundle", Sequence: 8, PreviousBundleSHA256: floor.CurrentBundleSHA256, ObserverManifestSHA256: digest("manifest"), VerifierBuildSHA256: digest("build"), IssuedAt: stamp(now.Add(-time.Minute)), NotBefore: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(time.Hour))}
	raw, _ := finalitytrust.CanonicalStatementV1(statement)
	message := append(append([]byte(finalitytrust.SignatureDomainV1), 0), raw...)
	bundle := finalitytrust.BundleV1{Statement: statement}
	for _, key := range keys {
		bundle.Signatures = append(bundle.Signatures, finalitytrust.SignatureV1{KeyID: key.id, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key.private, message))})
	}
	result, _ := finalitytrust.CanonicalBundleV1(bundle)
	return result
}
func recoveryEnvelope(t *testing.T, now time.Time, floor FloorV1, newRoot, newBundle string, keys []fixtureKey) EnvelopeV1 {
	value := EnvelopeV1{Schema: EnvelopeSchemaV1, Statement: StatementV1{Schema: StatementSchemaV1, VerificationPolicyVersion: 1, RecoveryID: "recovery-001", RotationSequence: floor.RotationSequence + 1, PreviousRotationSHA256: floor.CurrentRotationSHA256, RevocationSequence: floor.RevocationSequence, CurrentRevocationSHA256: floor.CurrentRevocationSHA256, CompromisedRootSHA256: floor.CompromisedRootSHA256, EmergencyRootSHA256: floor.EmergencyRootSHA256, NewRootSHA256: newRoot, PreviousBundleSHA256: floor.CurrentBundleSHA256, PreviousBundleSequence: floor.MinimumBundleSequence, NewBundleSHA256: newBundle, NewBundleSequence: 8, IssuedAt: stamp(now.Add(-time.Minute)), EffectiveAt: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(time.Hour))}}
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
func mustEnvelope(value EnvelopeV1) []byte { raw, _ := CanonicalEnvelopeV1(value); return raw }
func stamp(value time.Time) string         { return value.UTC().Format("2006-01-02T15:04:05.000000Z") }
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
