package finalityegress

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"
)

func TestPinnedTrustStoreAndSignedObservation(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	seed := sha256.Sum256([]byte("egress-observer-key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	public := private.Public().(ed25519.PublicKey)
	store := TrustStoreV1{Schema: TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1, IssuedAt: formatTime(now.Add(-time.Hour)), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(time.Hour)), Keys: []ObserverKeyV1{{KeyID: "observer-key-a", ObserverID: "observer-a", ObserverControlID: "operator-a", ObserverTrustRootID: "root-a", AllowedSourceSlots: []string{"A"}, Algorithm: SignatureAlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(public), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(time.Hour)), RevocationSequence: 1, State: "ACTIVE"}}}
	storeRaw, _ := CanonicalTrustStoreV1(store)
	verifier, err := NewVerifier(storeRaw, Config{PinnedTrustStoreSHA256: shaHex(storeRaw), VerifierBuildSHA256: shaHex([]byte("build"))})
	if err != nil {
		t.Fatal(err)
	}
	value := EvidenceV1{Schema: EvidenceSchemaV1, VerificationPolicyVersion: 1, EvidenceID: "egress-evidence-a", SourceSlot: "A", ChallengeNonce: base64.RawURLEncoding.EncodeToString([]byte("12345678901234567890123456789012")), Stage2CReceiptSHA256: shaHex([]byte("runtime")), Stage2CSourceSHA256: shaHex([]byte("source")), ObserverID: "observer-a", ObserverControlID: "operator-a", ObserverTrustRootID: "root-a", KeyID: "observer-key-a", RequestID: "request-a", TLSListenerIdentitySHA256: shaHex([]byte("listener")), ObservedPeerHostPrefix: "8.8.8.8/32", ConnectionAcceptedAt: formatTime(now.Add(-time.Minute)), Algorithm: SignatureAlgorithmV1, IssuedAt: formatTime(now.Add(-time.Minute)), NotBefore: formatTime(now.Add(-time.Minute)), ExpiresAt: formatTime(now.Add(time.Minute))}
	message, _ := signatureMessage(value)
	value.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
	raw, _ := CanonicalEvidenceV1(value)
	if _, err := verifier.verifyEvidence(now, raw, value); err != nil {
		t.Fatal(err)
	}
	value.ObservedPeerHostPrefix = "10.0.0.1/32"
	message, _ = signatureMessage(func() EvidenceV1 { value.Signature = ""; return value }())
	value.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
	raw, _ = CanonicalEvidenceV1(value)
	if _, err := verifier.verifyEvidence(now, raw, value); ClassOf(err) != FailureAddress {
		t.Fatalf("private address: %v", err)
	}
}

func TestTrustStorePinFailsClosed(t *testing.T) {
	if _, err := NewVerifier([]byte(`{}`), Config{}); ClassOf(err) != FailureTrust {
		t.Fatalf("got %v", err)
	}
}

func TestAggregateFailsClosedForCancellationAndMalformedStage2C(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	verifier := &Verifier{notBefore: now.Add(-time.Hour), expiresAt: now.Add(time.Hour)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := verifier.Verify(ctx, now, nil, [2][2][]byte{}); ClassOf(err) != FailureInternal {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := verifier.Verify(context.Background(), now, []byte(`{}`), [2][2][]byte{}); ClassOf(err) != FailureStage2C {
		t.Fatalf("stage2c: %v", err)
	}
}

func TestReceiptRoundTripTamperAndObserverCollision(t *testing.T) {
	receipt := testReceipt(t)
	if validationErr := validateReceipt(receipt); validationErr != nil {
		t.Fatalf("fixture validation: %#v", validationErr)
	}
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCanonicalReceiptV1(raw); err != nil {
		t.Fatal(err)
	}

	tampered := receipt
	tampered.Sources[0].Observations[0].RequestID = "request-forged"
	if _, err := CanonicalReceiptV1(tampered); err == nil {
		t.Fatal("tampered receipt accepted")
	}

	colliding := receipt
	colliding.Sources[0].Observations[1].ObserverControlID = colliding.Sources[0].Observations[0].ObserverControlID
	colliding = sealReceipt(t, colliding)
	if _, err := CanonicalReceiptV1(colliding); err == nil {
		t.Fatal("observer collision accepted")
	}

	duplicate := receipt
	duplicate.Sources[1].Observations[1].ChallengeNonce = duplicate.Sources[0].Observations[0].ChallengeNonce
	duplicate = sealReceipt(t, duplicate)
	if _, err := CanonicalReceiptV1(duplicate); err == nil {
		t.Fatal("duplicate nonce accepted")
	}
}

func TestObserverCollisionDimensions(t *testing.T) {
	left := EvidenceV1{ObserverID: "observer-a", ObserverControlID: "operator-a", ObserverTrustRootID: "root-a", KeyID: "key-a", TLSListenerIdentitySHA256: shaHex([]byte("listener-a")), RequestID: "request-a", ChallengeNonce: "nonce-a"}
	right := EvidenceV1{ObserverID: "observer-b", ObserverControlID: "operator-b", ObserverTrustRootID: "root-b", KeyID: "key-b", TLSListenerIdentitySHA256: shaHex([]byte("listener-b")), RequestID: "request-b", ChallengeNonce: "nonce-b"}
	if observerCollides(left, right) {
		t.Fatal("independent observers collided")
	}
	tests := []func(*EvidenceV1){func(v *EvidenceV1) { v.ObserverID = left.ObserverID }, func(v *EvidenceV1) { v.ObserverControlID = left.ObserverControlID }, func(v *EvidenceV1) { v.ObserverTrustRootID = left.ObserverTrustRootID }, func(v *EvidenceV1) { v.KeyID = left.KeyID }, func(v *EvidenceV1) { v.TLSListenerIdentitySHA256 = left.TLSListenerIdentitySHA256 }, func(v *EvidenceV1) { v.RequestID = left.RequestID }, func(v *EvidenceV1) { v.ChallengeNonce = left.ChallengeNonce }}
	for index, mutate := range tests {
		candidate := right
		mutate(&candidate)
		if !observerCollides(left, candidate) {
			t.Fatalf("collision %d missed", index)
		}
	}
}

func testReceipt(t *testing.T) ReceiptV1 {
	t.Helper()
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	makeObservation := func(source, observer int, prefix string) ObservationReceiptV1 {
		suffix := string(rune('a' + source*2 + observer))
		nonce := base64.RawURLEncoding.EncodeToString([]byte("1234567890123456789012345678901" + suffix))
		return ObservationReceiptV1{EvidenceID: "evidence-" + suffix, ObserverID: "observer-" + suffix, ObserverControlID: "operator-" + suffix, ObserverTrustRootID: "root-" + suffix, KeyID: "key-" + suffix, ChallengeNonce: nonce, RequestID: "request-" + suffix, TLSListenerIdentitySHA256: shaHex([]byte("listener-" + suffix)), ObservedPeerHostPrefix: prefix, ConnectionAcceptedAt: formatTime(now.Add(-time.Minute)), StatementSHA256: shaHex([]byte("statement-" + suffix)), SignatureSHA256: shaHex([]byte("signature-" + suffix)), ValidFrom: formatTime(now.Add(-time.Minute)), ValidUntil: formatTime(now.Add(time.Minute))}
	}
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage2CReceiptSHA256: shaHex([]byte("runtime")), Stage2CTrustStoreSHA256: shaHex([]byte("runtime-trust")), Stage2CVerifierBuildSHA256: shaHex([]byte("runtime-build")), ObserverTrustStoreSHA256: shaHex([]byte("observer-trust")), VerifierBuildSHA256: shaHex([]byte("build")), ObservedAt: formatTime(now), ValidFrom: formatTime(now), ValidUntil: formatTime(now.Add(45 * time.Second))}
	receipt.Sources[0] = SourceReceiptV1{SourceSlot: "A", Stage2CSourceSHA256: shaHex([]byte("source-a")), ObservedPeerHostPrefix: "8.8.8.8/32", Observations: [2]ObservationReceiptV1{makeObservation(0, 0, "8.8.8.8/32"), makeObservation(0, 1, "8.8.8.8/32")}}
	receipt.Sources[1] = SourceReceiptV1{SourceSlot: "B", Stage2CSourceSHA256: shaHex([]byte("source-b")), ObservedPeerHostPrefix: "1.1.1.1/32", Observations: [2]ObservationReceiptV1{makeObservation(1, 0, "1.1.1.1/32"), makeObservation(1, 1, "1.1.1.1/32")}}
	return sealReceipt(t, receipt)
}
func sealReceipt(t *testing.T, receipt ReceiptV1) ReceiptV1 {
	t.Helper()
	for index := range receipt.Sources {
		receipt.Sources[index].SourceSHA256 = ""
		digest, err := sourceDigest(receipt.Sources[index])
		if err != nil {
			t.Fatal(err)
		}
		receipt.Sources[index].SourceSHA256 = digest
	}
	receipt.ReceiptSHA256 = ""
	digest, err := receiptDigest(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receipt.ReceiptSHA256 = digest
	return receipt
}
