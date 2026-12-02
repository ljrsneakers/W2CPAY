package finalityegress

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
)

func TestAggregateAcceptsValidStage2CSelfDigest(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	raw := runtimeReceiptDocument(t, now)
	verifier := &Verifier{notBefore: now.Add(-time.Hour), expiresAt: now.Add(time.Hour), keys: map[string]verifiedKey{}}
	_, err := verifier.Verify(context.Background(), now, raw, [2][2][]byte{})
	if ClassOf(err) != FailureCanonical {
		t.Fatalf("valid Stage 2c did not reach evidence parsing: %#v", err)
	}
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-2] ^= 1
	if _, err := verifier.Verify(context.Background(), now, tampered, [2][2][]byte{}); ClassOf(err) != FailureStage2C {
		t.Fatalf("tampered Stage 2c: %#v", err)
	}
}

func TestAggregateFourIndependentSignedObservers(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	runtimeRaw := runtimeReceiptDocument(t, now)
	runtimeReceipt, err := finalityruntime.ParseCanonicalReceiptV1(runtimeRaw)
	if err != nil {
		t.Fatal(err)
	}
	store := TrustStoreV1{Schema: TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1, IssuedAt: formatTime(now.Add(-time.Hour)), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(time.Hour))}
	var private [4]ed25519.PrivateKey
	for index := 0; index < 4; index++ {
		suffix := string(rune('a' + index))
		seed := sha256.Sum256([]byte("egress-key-" + suffix))
		private[index] = ed25519.NewKeyFromSeed(seed[:])
		slot := "A"
		if index >= 2 {
			slot = "B"
		}
		store.Keys = append(store.Keys, ObserverKeyV1{KeyID: "key-" + suffix, ObserverID: "observer-" + suffix, ObserverControlID: "operator-" + suffix, ObserverTrustRootID: "observer-root-" + suffix, AllowedSourceSlots: []string{slot}, Algorithm: SignatureAlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(private[index].Public().(ed25519.PublicKey)), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(time.Hour)), RevocationSequence: 1, State: "ACTIVE"})
	}
	storeRaw, _ := CanonicalTrustStoreV1(store)
	verifier, err := NewVerifier(storeRaw, Config{PinnedTrustStoreSHA256: shaHex(storeRaw), VerifierBuildSHA256: shaHex([]byte("egress-build"))})
	if err != nil {
		t.Fatal(err)
	}
	var statements [2][2][]byte
	for sourceIndex := 0; sourceIndex < 2; sourceIndex++ {
		for observerIndex := 0; observerIndex < 2; observerIndex++ {
			index := sourceIndex*2 + observerIndex
			suffix := string(rune('a' + index))
			slot := "A"
			if sourceIndex == 1 {
				slot = "B"
			}
			value := EvidenceV1{Schema: EvidenceSchemaV1, VerificationPolicyVersion: 1, EvidenceID: "evidence-" + suffix, SourceSlot: slot, ChallengeNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(index + 1)}, 32)), Stage2CReceiptSHA256: runtimeReceipt.ReceiptSHA256, Stage2CSourceSHA256: runtimeReceipt.Sources[sourceIndex].SourceSHA256, ObserverID: "observer-" + suffix, ObserverControlID: "operator-" + suffix, ObserverTrustRootID: "observer-root-" + suffix, KeyID: "key-" + suffix, RequestID: "request-" + suffix, TLSListenerIdentitySHA256: shaHex([]byte("listener-" + suffix)), ObservedPeerHostPrefix: runtimeReceipt.Sources[sourceIndex].ObservedEgressHostPrefix, ConnectionAcceptedAt: formatTime(now), Algorithm: SignatureAlgorithmV1, IssuedAt: formatTime(now), NotBefore: formatTime(now.Add(-time.Minute)), ExpiresAt: formatTime(now.Add(time.Minute))}
			message, signErr := signatureMessage(value)
			if signErr != nil {
				t.Fatal(signErr)
			}
			value.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private[index], message))
			statements[sourceIndex][observerIndex], err = CanonicalEvidenceV1(value)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	receipt, err := verifier.Verify(context.Background(), now, runtimeRaw, statements)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalReceiptV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Sources[0].Observations[0].ObserverID != "observer-a" || parsed.Sources[1].Observations[1].ObserverID != "observer-d" {
		t.Fatalf("unexpected receipt: %#v", parsed.Sources)
	}

	swapped := statements
	swapped[0][0], swapped[1][0] = swapped[1][0], swapped[0][0]
	if _, err := verifier.Verify(context.Background(), now, runtimeRaw, swapped); ClassOf(err) != FailureCanonical {
		t.Fatalf("slot swap: %#v", err)
	}
}

func runtimeReceiptDocument(t *testing.T, now time.Time) []byte {
	t.Helper()
	makeSource := func(slot, suffix, prefix, server, cluster string, port uint16, oid uint32, pid int32) finalityruntime.SourceReceiptV1 {
		value := finalityruntime.SourceReceiptV1{SourceSlot: slot, EvidenceID: "runtime-evidence-" + suffix, AttestorID: "runtime-attestor-" + suffix, AttestorTrustRootID: "runtime-root-" + suffix, KeyID: "runtime-key-" + suffix, ChallengeNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte(suffix), 32)), CollectorHostID: "host-" + suffix, DeploymentControllerID: "controller-" + suffix, ReleaseDeploymentID: "release-" + suffix, ReleaseImageSHA256: testDigest("image"), CollectorBuildSHA256: testDigest("collector"), InfrastructureControlID: "infra-" + suffix, RuntimeNamespaceID: "namespace-" + suffix, OutboundEgressID: "egress-" + suffix, ObservedEgressHostPrefix: prefix, EgressOriginASN: map[string]uint32{"a": 15169, "b": 13335}[suffix], EgressNetworkOwnerID: "rir:example.net:egress-" + suffix, PostgresClusterSystemIdentifier: cluster, DatabaseOID: oid, SessionUser: "session-" + suffix, BackendPID: pid, BackendStartedAt: runtimeTime(now.Add(-30 * time.Minute)), PostgresTLSServerSPKISHA256: testDigest("spki-" + suffix), ServerAddress: server, ServerPort: port, FinalityAttestationID: "attestation-" + suffix, ProviderObservationSHA256: testDigest("observation-" + suffix), StatementSHA256: testDigest("statement-" + suffix), SignatureSHA256: testDigest("signature-" + suffix), ObservedAt: runtimeTime(now.Add(-time.Minute)), ValidFrom: runtimeTime(now.Add(-time.Minute)), ValidUntil: runtimeTime(now.Add(5 * time.Minute))}
		value.SourceSHA256 = testDomainDigest(finalityruntime.SourceDomainV1, value, `,"source_sha256":""}`)
		return value
	}
	receipt := finalityruntime.ReceiptV1{Schema: finalityruntime.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: testDigest("bundle"), Stage2B1ReceiptSHA256: testDigest("network"), Stage2B1BReceiptSHA256: testDigest("second"), Stage2B2AReceiptSHA256: testDigest("control"), Stage1Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), TrustStoreSHA256: testDigest("runtime-trust"), VerifierBuildSHA256: testDigest("runtime-build"), CorrelatedReleaseImage: true, CorrelatedCollectorBuild: true, Sources: [2]finalityruntime.SourceReceiptV1{makeSource("A", "a", "8.8.8.8/32", "8.8.4.4", "7523456789012345678", 5432, 100, 1001), makeSource("B", "b", "1.1.1.1/32", "1.0.0.1", "7523456789012345679", 5433, 101, 1002)}, ObservedAt: runtimeTime(now), ValidFrom: runtimeTime(now), ValidUntil: runtimeTime(now.Add(2 * time.Minute))}
	receipt.ReceiptSHA256 = testDomainDigest(finalityruntime.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityruntime.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testDomainDigest(domain string, value any, suffixText string) string {
	raw, _ := json.Marshal(value)
	suffix := []byte(suffixText)
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}
func testDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}
func runtimeTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}
