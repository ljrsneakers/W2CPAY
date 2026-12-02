package finalityegressnetwork

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegress"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
)

type fixtureObserver struct{ now time.Time }
type fixedVerifierClock struct{ now time.Time }

func (clock fixedVerifierClock) Now() time.Time { return clock.now }

func (o fixtureObserver) ObserveRIPEStat(_ context.Context, prefix string) (RouteObservation, error) {
	_, _, v := validSourceFixture(o.now, slotForPrefix(prefix))
	return v.ripe, nil
}
func (o fixtureObserver) ObserveRouteViews(_ context.Context, prefix string) (RouteViewsObservation, error) {
	_, _, v := validSourceFixture(o.now, slotForPrefix(prefix))
	return v.views, nil
}
func (o fixtureObserver) ValidateRPKI(_ context.Context, prefix string, _ uint32) (RPKIObservation, error) {
	_, _, v := validSourceFixture(o.now, slotForPrefix(prefix))
	return v.rpki, nil
}
func (o fixtureObserver) LookupRDAP(_ context.Context, prefix string) (RDAPObservation, error) {
	_, _, v := validSourceFixture(o.now, slotForPrefix(prefix))
	return v.rdap, nil
}
func slotForPrefix(prefix string) string {
	if prefix == "1.1.1.1/32" || prefix == "1.1.1.0/24" {
		return "B"
	}
	return "A"
}

func TestVerifyEndToEndWithCanonicalPredecessors(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	runtimeRaw, runtimeReceipt := runtimePredecessor(t, now)
	egressRaw, egressReceipt := egressPredecessor(t, now, runtimeReceipt)
	config := Config{VerifierBuildSHA256: digest("build"), IANAIPv4BootstrapSHA256: digest("v4"), IANAIPv6BootstrapSHA256: digest("v6"), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: digest("r-build"), RoutinatorTALSetSHA256: digest("tal"), RoutinatorSPKISHA256: digest("spki")}
	config = bindTestManifest(config, now)
	verifier, err := newVerifier(fixtureObserver{now}, config, fixedVerifierClock{now})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := verifier.Verify(context.Background(), now, runtimeRaw, egressRaw)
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
	if parsed.ObserverManifestSHA256 != config.ObserverManifestSHA256 {
		t.Fatalf("manifest receipt binding=%q want %q", parsed.ObserverManifestSHA256, config.ObserverManifestSHA256)
	}
	if parsed.Stage2CReceiptSHA256 != runtimeReceipt.ReceiptSHA256 || parsed.Stage2D1ReceiptSHA256 != egressReceipt.ReceiptSHA256 || parsed.Sources[0].OriginASN != 15169 || parsed.Sources[1].OriginASN != 13335 {
		t.Fatalf("unexpected receipt: %#v", parsed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := verifier.Verify(ctx, now, runtimeRaw, egressRaw); ClassOf(err) != FailureInternal {
		t.Fatalf("cancel: %#v", err)
	}
	tampered := append([]byte{}, egressRaw...)
	tampered[len(tampered)-2] ^= 1
	if _, err := verifier.Verify(context.Background(), now, runtimeRaw, tampered); ClassOf(err) != FailurePredecessor {
		t.Fatalf("tamper: %#v", err)
	}
}

func TestVerifyObserverManifestValidityBoundsReceipt(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	runtimeRaw, runtimeReceipt := runtimePredecessor(t, now)
	egressRaw, _ := egressPredecessor(t, now, runtimeReceipt)
	base := Config{VerifierBuildSHA256: digest("build"), IANAIPv4BootstrapSHA256: digest("v4"), IANAIPv6BootstrapSHA256: digest("v6"), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: digest("r-build"), RoutinatorTALSetSHA256: digest("tal"), RoutinatorSPKISHA256: digest("spki")}

	for _, test := range []struct {
		name      string
		remaining time.Duration
		accepted  bool
	}{
		{name: "exact minimum is rejected", remaining: minimumReceiptValidityV1},
		{name: "one microsecond beyond minimum is accepted", remaining: minimumReceiptValidityV1 + time.Microsecond, accepted: true},
		{name: "manifest caps receipt", remaining: 45 * time.Second, accepted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := base
			config.ObserverManifest = testManifest(now)
			config.ObserverManifest.ExpiresAt = formatTime(now.Add(test.remaining))
			raw, err := CanonicalObserverManifestV1(config.ObserverManifest)
			if err != nil {
				t.Fatal(err)
			}
			config.ObserverManifestSHA256 = shaHex(raw)
			verifier, err := newVerifier(fixtureObserver{now}, config, fixedVerifierClock{now})
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := verifier.Verify(context.Background(), now, runtimeRaw, egressRaw)
			if !test.accepted {
				if ClassOf(err) != FailureTrust {
					t.Fatalf("got %#v, want trust time failure", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if receipt.ValidUntil != formatTime(now.Add(test.remaining)) {
				t.Fatalf("valid_until=%q want %q", receipt.ValidUntil, formatTime(now.Add(test.remaining)))
			}
		})
	}
}

func TestVerifyUsesCompletionTimeAndObservationDeadline(t *testing.T) {
	startedNow := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	runtimeRaw, runtimeReceipt := runtimePredecessor(t, startedNow)
	egressRaw, _ := egressPredecessor(t, startedNow, runtimeReceipt)
	base := Config{VerifierBuildSHA256: digest("build"), IANAIPv4BootstrapSHA256: digest("v4"), IANAIPv6BootstrapSHA256: digest("v6"), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: digest("r-build"), RoutinatorTALSetSHA256: digest("tal"), RoutinatorSPKISHA256: digest("spki")}
	base = bindTestManifest(base, startedNow)

	completedNow := startedNow.Add(5 * time.Second)
	verifier, err := newVerifier(fixtureObserver{completedNow}, base, fixedVerifierClock{completedNow})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := verifier.Verify(context.Background(), startedNow, runtimeRaw, egressRaw)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ObservedAt != formatTime(completedNow) || receipt.ValidFrom != formatTime(completedNow) {
		t.Fatalf("completion time not bound: %#v", receipt)
	}
	if receipt.ValidUntil != formatTime(startedNow.Add(time.Minute)) {
		t.Fatalf("predecessor cap=%q", receipt.ValidUntil)
	}

	evidenceNow := startedNow.Add(-4*time.Minute - 15*time.Second)
	verifier, err = newVerifier(fixtureObserver{evidenceNow}, base, fixedVerifierClock{startedNow})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err = verifier.Verify(context.Background(), startedNow, runtimeRaw, egressRaw)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ValidUntil != formatTime(evidenceNow.Add(5*time.Minute)) {
		t.Fatalf("observation cap=%q want %q", receipt.ValidUntil, formatTime(evidenceNow.Add(5*time.Minute)))
	}
}

func TestVerifyRechecksAuthorityAtCompletion(t *testing.T) {
	startedNow := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	runtimeRaw, runtimeReceipt := runtimePredecessor(t, startedNow)
	egressRaw, _ := egressPredecessor(t, startedNow, runtimeReceipt)
	config := Config{VerifierBuildSHA256: digest("build"), IANAIPv4BootstrapSHA256: digest("v4"), IANAIPv6BootstrapSHA256: digest("v6"), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: digest("r-build"), RoutinatorTALSetSHA256: digest("tal"), RoutinatorSPKISHA256: digest("spki")}
	config.ObserverManifest = testManifest(startedNow)
	config.ObserverManifest.ExpiresAt = formatTime(startedNow.Add(45 * time.Second))
	manifestRaw, err := CanonicalObserverManifestV1(config.ObserverManifest)
	if err != nil {
		t.Fatal(err)
	}
	config.ObserverManifestSHA256 = shaHex(manifestRaw)
	completedNow := startedNow.Add(15 * time.Second)
	verifier, err := newVerifier(fixtureObserver{completedNow}, config, fixedVerifierClock{completedNow})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(context.Background(), startedNow, runtimeRaw, egressRaw); ClassOf(err) != FailureTrust {
		t.Fatalf("completion expiry got %#v", err)
	}

	config = bindTestManifest(config, startedNow)
	verifier, err = newVerifier(fixtureObserver{startedNow}, config, fixedVerifierClock{startedNow.Add(-time.Microsecond)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(context.Background(), startedNow, runtimeRaw, egressRaw); ClassOf(err) != FailureTime {
		t.Fatalf("clock rollback got %#v", err)
	}
}

func TestVerifyRejectsFuturePredecessorValidity(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	runtimeRaw, runtimeReceipt := runtimePredecessor(t, now)
	runtimeReceipt.ObservedAt = testTimestamp(now.Add(time.Microsecond))
	runtimeReceipt.ValidFrom = runtimeReceipt.ObservedAt
	runtimeReceipt.ReceiptSHA256 = ""
	runtimeReceipt.ReceiptSHA256 = testObjectDigest(finalityruntime.ReceiptDomainV1, runtimeReceipt, `,"receipt_sha256":""}`)
	runtimeRaw, err := finalityruntime.CanonicalReceiptV1(runtimeReceipt)
	if err != nil {
		t.Fatal(err)
	}
	egressRaw, _ := egressPredecessor(t, now, runtimeReceipt)
	config := Config{VerifierBuildSHA256: digest("build"), IANAIPv4BootstrapSHA256: digest("v4"), IANAIPv6BootstrapSHA256: digest("v6"), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: digest("r-build"), RoutinatorTALSetSHA256: digest("tal"), RoutinatorSPKISHA256: digest("spki")}
	config = bindTestManifest(config, now)
	verifier, err := newVerifier(fixtureObserver{now}, config, fixedVerifierClock{now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(context.Background(), now, runtimeRaw, egressRaw); ClassOf(err) != FailureTime {
		t.Fatalf("future predecessor got %#v", err)
	}
}

func runtimePredecessor(t *testing.T, now time.Time) ([]byte, finalityruntime.ReceiptV1) {
	t.Helper()
	makeSource := func(slot, suffix, prefix, server, cluster string, port uint16, oid uint32, pid int32) finalityruntime.SourceReceiptV1 {
		value := finalityruntime.SourceReceiptV1{SourceSlot: slot, EvidenceID: "runtime-evidence-" + suffix, AttestorID: "runtime-attestor-" + suffix, AttestorTrustRootID: "runtime-root-" + suffix, KeyID: "runtime-key-" + suffix, ChallengeNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte(suffix), 32)), CollectorHostID: "host-" + suffix, DeploymentControllerID: "controller-" + suffix, ReleaseDeploymentID: "release-" + suffix, ReleaseImageSHA256: digest("image"), CollectorBuildSHA256: digest("collector"), InfrastructureControlID: "infra-" + suffix, RuntimeNamespaceID: "namespace-" + suffix, OutboundEgressID: "egress-" + suffix, ObservedEgressHostPrefix: prefix, EgressOriginASN: map[string]uint32{"a": 15169, "b": 13335}[suffix], EgressNetworkOwnerID: map[string]string{"a": "rir:arin.net:net-a", "b": "rir:apnic.net:net-b"}[suffix], PostgresClusterSystemIdentifier: cluster, DatabaseOID: oid, SessionUser: "session-" + suffix, BackendPID: pid, BackendStartedAt: testTimestamp(now.Add(-30 * time.Minute)), PostgresTLSServerSPKISHA256: digest("spki-" + suffix), ServerAddress: server, ServerPort: port, FinalityAttestationID: "attestation-" + suffix, ProviderObservationSHA256: digest("observation-" + suffix), StatementSHA256: digest("statement-" + suffix), SignatureSHA256: digest("signature-" + suffix), ObservedAt: testTimestamp(now.Add(-time.Minute)), ValidFrom: testTimestamp(now.Add(-time.Minute)), ValidUntil: testTimestamp(now.Add(5 * time.Minute))}
		value.SourceSHA256 = testObjectDigest(finalityruntime.SourceDomainV1, value, `,"source_sha256":""}`)
		return value
	}
	receipt := finalityruntime.ReceiptV1{Schema: finalityruntime.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: digest("bundle"), Stage2B1ReceiptSHA256: digest("network"), Stage2B1BReceiptSHA256: digest("second"), Stage2B2AReceiptSHA256: digest("control"), Stage1Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), TrustStoreSHA256: digest("runtime-trust"), VerifierBuildSHA256: digest("runtime-build"), CorrelatedReleaseImage: true, CorrelatedCollectorBuild: true, Sources: [2]finalityruntime.SourceReceiptV1{makeSource("A", "a", "8.8.8.8/32", "8.8.4.4", "7523456789012345678", 5432, 100, 1001), makeSource("B", "b", "1.1.1.1/32", "1.0.0.1", "7523456789012345679", 5433, 101, 1002)}, ObservedAt: testTimestamp(now), ValidFrom: testTimestamp(now), ValidUntil: testTimestamp(now.Add(2 * time.Minute))}
	receipt.ReceiptSHA256 = testObjectDigest(finalityruntime.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityruntime.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}

func egressPredecessor(t *testing.T, now time.Time, runtimeReceipt finalityruntime.ReceiptV1) ([]byte, finalityegress.ReceiptV1) {
	t.Helper()
	makeObservation := func(index int, prefix string) finalityegress.ObservationReceiptV1 {
		suffix := string(rune('a' + index))
		return finalityegress.ObservationReceiptV1{EvidenceID: "egress-evidence-" + suffix, ObserverID: "observer-" + suffix, ObserverControlID: "operator-" + suffix, ObserverTrustRootID: "observer-root-" + suffix, KeyID: "observer-key-" + suffix, ChallengeNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(index + 1)}, 32)), RequestID: "request-" + suffix, TLSListenerIdentitySHA256: digest("listener-" + suffix), ObservedPeerHostPrefix: prefix, ConnectionAcceptedAt: testTimestamp(now), StatementSHA256: digest("egress-statement-" + suffix), SignatureSHA256: digest("egress-signature-" + suffix), ValidFrom: testTimestamp(now.Add(-time.Minute)), ValidUntil: testTimestamp(now.Add(time.Minute))}
	}
	receipt := finalityegress.ReceiptV1{Schema: finalityegress.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage2CReceiptSHA256: runtimeReceipt.ReceiptSHA256, Stage2CTrustStoreSHA256: runtimeReceipt.TrustStoreSHA256, Stage2CVerifierBuildSHA256: runtimeReceipt.VerifierBuildSHA256, ObserverTrustStoreSHA256: digest("observer-trust"), VerifierBuildSHA256: digest("egress-build"), ObservedAt: testTimestamp(now), ValidFrom: testTimestamp(now), ValidUntil: testTimestamp(now.Add(time.Minute))}
	for index := 0; index < 2; index++ {
		prefix := runtimeReceipt.Sources[index].ObservedEgressHostPrefix
		source := finalityegress.SourceReceiptV1{SourceSlot: runtimeReceipt.Sources[index].SourceSlot, Stage2CSourceSHA256: runtimeReceipt.Sources[index].SourceSHA256, ObservedPeerHostPrefix: prefix, Observations: [2]finalityegress.ObservationReceiptV1{makeObservation(index*2, prefix), makeObservation(index*2+1, prefix)}}
		source.SourceSHA256 = testObjectDigest(finalityegress.SourceDomainV1, source, `,"source_sha256":""}`)
		receipt.Sources[index] = source
	}
	receipt.ReceiptSHA256 = testObjectDigest(finalityegress.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityegress.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}
func testObjectDigest(domain string, value any, suffixText string) string {
	raw, _ := json.Marshal(value)
	suffix := []byte(suffixText)
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}
func testTimestamp(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}
