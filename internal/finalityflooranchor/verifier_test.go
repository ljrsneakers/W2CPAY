package finalityflooranchor

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type anchorFixture struct {
	now        time.Time
	keys       []ed25519.PrivateKey
	trustRaw   []byte
	trustPin   string
	current    CheckpointV1
	currentRaw []byte
	prepare    PrepareV1
	prepareRaw []byte
	next       CheckpointV1
	nextRaw    []byte
}

func anchorDigest(seed string) string { sum := sha256.Sum256([]byte(seed)); return SHA256(sum[:]) }
func anchorTime(v time.Time) string   { return v.UTC().Format("2006-01-02T15:04:05.000000Z") }
func newAnchorFixture(t *testing.T) anchorFixture {
	t.Helper()
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	keys := make([]ed25519.PrivateKey, 3)
	witness := make([]WitnessKeyV1, 3)
	for i, name := range []string{"a", "b", "c"} {
		seed := sha256.Sum256([]byte("anchor-key-" + name))
		keys[i] = ed25519.NewKeyFromSeed(seed[:])
		witness[i] = WitnessKeyV1{KeyID: "key." + name, OperatorID: "operator." + name, TrustRootID: "trust." + name, Algorithm: AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(keys[i].Public().(ed25519.PublicKey)), NotBefore: anchorTime(now.Add(-time.Hour)), ExpiresAt: anchorTime(now.Add(time.Hour))}
	}
	trust := TrustV1{Schema: TrustSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Sequence: 3, Threshold: 2, IssuedAt: anchorTime(now.Add(-2 * time.Hour)), NotBefore: anchorTime(now.Add(-time.Hour)), ExpiresAt: anchorTime(now.Add(time.Hour)), Keys: witness}
	trustRaw, _ := json.Marshal(trust)
	current := CheckpointV1{Schema: CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID, Epoch: 1, FloorSHA256: anchorDigest("floor-1"), PreviousCheckpointSHA256: zeroDigest, PrepareSHA256: zeroDigest, IssuedAt: anchorTime(now.Add(-time.Minute)), ExpiresAt: anchorTime(now.Add(30 * time.Minute))}
	signCheckpoint(t, &current, keys[:2])
	currentRaw, _ := json.Marshal(current)
	prepare := PrepareV1{Schema: PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID, CurrentCheckpointSHA256: SHA256(currentRaw), CurrentEpoch: 1, CurrentFloorSHA256: current.FloorSHA256, NextEpoch: 2, NextFloorSHA256: anchorDigest("floor-2"), HandoffReceiptSHA256: anchorDigest("handoff"), Operation: "commit-bundle", Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), IssuedAt: anchorTime(now.Add(-30 * time.Second)), ExpiresAt: anchorTime(now.Add(2 * time.Minute))}
	signPrepare(t, &prepare, keys[:2])
	prepareRaw, _ := json.Marshal(prepare)
	next := CheckpointV1{Schema: CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID, Epoch: 2, FloorSHA256: prepare.NextFloorSHA256, PreviousCheckpointSHA256: SHA256(currentRaw), PrepareSHA256: SHA256(prepareRaw), IssuedAt: anchorTime(now.Add(-10 * time.Second)), ExpiresAt: anchorTime(now.Add(30 * time.Minute))}
	signCheckpoint(t, &next, keys[:2])
	nextRaw, _ := json.Marshal(next)
	return anchorFixture{now: now, keys: keys, trustRaw: trustRaw, trustPin: SHA256(trustRaw), current: current, currentRaw: currentRaw, prepare: prepare, prepareRaw: prepareRaw, next: next, nextRaw: nextRaw}
}
func signCheckpoint(t *testing.T, v *CheckpointV1, keys []ed25519.PrivateKey) {
	t.Helper()
	message, err := checkpointPreimage(*v)
	if err != nil {
		t.Fatal(err)
	}
	v.Signatures = signatures(keys, message)
}
func signPrepare(t *testing.T, v *PrepareV1, keys []ed25519.PrivateKey) {
	t.Helper()
	message, err := preparePreimage(*v)
	if err != nil {
		t.Fatal(err)
	}
	v.Signatures = signatures(keys, message)
}
func signatures(keys []ed25519.PrivateKey, message []byte) []SignatureV1 {
	out := make([]SignatureV1, len(keys))
	for i, key := range keys {
		out[i] = SignatureV1{KeyID: "key." + string(rune('a'+i)), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message))}
	}
	return out
}
func expectAnchor(t *testing.T, class FailureClass, err error) {
	t.Helper()
	if err == nil || ClassOf(err) != class {
		t.Fatalf("expected %s got %v (%s)", class, err, ClassOf(err))
	}
}

func TestPrepareAndFinalizeRoundTrip(t *testing.T) {
	f := newAnchorFixture(t)
	current, err := VerifyCheckpoint(f.trustRaw, f.trustPin, f.currentRaw, 1, "", f.now)
	if err != nil || current.Epoch != 1 {
		t.Fatalf("current %v", err)
	}
	prepare, err := VerifyPrepare(f.trustRaw, f.trustPin, f.currentRaw, f.prepareRaw, f.current.FloorSHA256, f.next.FloorSHA256, f.prepare.HandoffReceiptSHA256, "commit-bundle", f.now)
	if err != nil || prepare.NextEpoch != 2 {
		t.Fatalf("prepare %v", err)
	}
	next, err := VerifyFinalizedCheckpoint(f.trustRaw, f.trustPin, f.currentRaw, f.prepareRaw, f.nextRaw, f.now)
	if err != nil || next.Epoch != 2 {
		t.Fatalf("next %v", err)
	}
	if _, err = VerifyFinalizedCheckpoint(f.trustRaw, f.trustPin, f.currentRaw, f.prepareRaw, f.nextRaw, f.now.Add(3*time.Minute)); err != nil {
		t.Fatalf("expired prepare blocked signed finalization recovery: %v", err)
	}
	for _, raw := range [][]byte{f.trustRaw, f.currentRaw, f.prepareRaw} {
		if len(raw) == 0 {
			t.Fatal("empty")
		}
	}
}

func TestFinalizeRejectsCheckpointIssuedAtPrepareExpiry(t *testing.T) {
	f := newAnchorFixture(t)
	prepareExpires, err := time.Parse("2006-01-02T15:04:05.000000Z", f.prepare.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	next := f.next
	next.IssuedAt = f.prepare.ExpiresAt
	next.ExpiresAt = anchorTime(prepareExpires.Add(30 * time.Minute))
	signCheckpoint(t, &next, f.keys[:2])
	nextRaw, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyFinalizedCheckpoint(f.trustRaw, f.trustPin, f.currentRaw, f.prepareRaw, nextRaw, prepareExpires)
	expectAnchor(t, FailureTime, err)
}

func TestAnchorRejectsRollbackBindingThresholdAndTime(t *testing.T) {
	f := newAnchorFixture(t)
	_, err := VerifyCheckpoint(f.trustRaw, f.trustPin, f.currentRaw, 2, "", f.now)
	expectAnchor(t, FailureRollback, err)
	_, err = VerifyCheckpoint(f.trustRaw, anchorDigest("wrong"), f.currentRaw, 1, "", f.now)
	expectAnchor(t, FailureTrust, err)
	_, err = VerifyPrepare(f.trustRaw, f.trustPin, f.currentRaw, f.prepareRaw, anchorDigest("wrong-floor"), f.next.FloorSHA256, f.prepare.HandoffReceiptSHA256, "commit-bundle", f.now)
	expectAnchor(t, FailureBinding, err)
	bad := f.prepare
	bad.NextEpoch = 3
	signPrepare(t, &bad, f.keys[:2])
	raw, _ := json.Marshal(bad)
	_, err = VerifyPrepare(f.trustRaw, f.trustPin, f.currentRaw, raw, f.current.FloorSHA256, f.next.FloorSHA256, f.prepare.HandoffReceiptSHA256, "commit-bundle", f.now)
	expectAnchor(t, FailureTransition, err)
	bad = f.prepare
	signPrepare(t, &bad, f.keys[:1])
	raw, _ = json.Marshal(bad)
	_, err = VerifyPrepare(f.trustRaw, f.trustPin, f.currentRaw, raw, f.current.FloorSHA256, f.next.FloorSHA256, f.prepare.HandoffReceiptSHA256, "commit-bundle", f.now)
	expectAnchor(t, FailureThreshold, err)
	_, err = VerifyPrepare(f.trustRaw, f.trustPin, f.currentRaw, f.prepareRaw, f.current.FloorSHA256, f.next.FloorSHA256, f.prepare.HandoffReceiptSHA256, "commit-bundle", f.now.Add(3*time.Minute))
	expectAnchor(t, FailureTime, err)
	tampered := append([]byte(nil), f.nextRaw...)
	tampered[len(tampered)-3] ^= 1
	_, err = VerifyFinalizedCheckpoint(f.trustRaw, f.trustPin, f.currentRaw, f.prepareRaw, tampered, f.now)
	if err == nil {
		t.Fatal("tamper accepted")
	}
}
func TestCanonicalTrustAndStableFailures(t *testing.T) {
	f := newAnchorFixture(t)
	if _, err := ParseCanonicalCheckpointV1(append(f.currentRaw, '\n')); ClassOf(err) != FailureCanonical {
		t.Fatal("noncanonical accepted")
	}
	trust, _ := ParseCanonicalTrustV1(f.trustRaw)
	trust.Keys[1].PublicKey = trust.Keys[0].PublicKey
	raw, _ := json.Marshal(trust)
	if _, err := ParseCanonicalTrustV1(raw); ClassOf(err) != FailureTrust {
		t.Fatal("duplicate public key accepted")
	}
	bad := f.prepare
	bad.Nonce = "AB"
	raw, _ = json.Marshal(bad)
	if _, err := ParseCanonicalPrepareV1(raw); ClassOf(err) != FailureCanonical {
		t.Fatal("bad nonce accepted")
	}
	exits := []int{146, 147, 148, 149, 150, 151, 152, 153}
	classes := []FailureClass{FailureTrust, FailureCanonical, FailureThreshold, FailureTime, FailureRollback, FailureBinding, FailureTransition, FailureInternal}
	for i, class := range classes {
		if class.ExitCode() != exits[i] {
			t.Fatalf("exit %s", class)
		}
	}
	if ClassOf(nil) != FailureInternal {
		t.Fatal("nil classification")
	}
	if zeroDigest != strings.Repeat("0", 64) {
		t.Fatal("zero digest")
	}
}
