package finalitynetwork

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitylive"
)

func TestVerifierBindsStage1Stage2AAndLiveNetworkProvenance(t *testing.T) {
	fixture := newNetworkFixture(t)
	receipt, err := fixture.verifier(t).Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.stage2aJSON)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Stage1BundleSHA256 != fixture.stage2a.Stage1BundleSHA256 ||
		receipt.Stage2AReceiptSHA256 != fixture.stage2a.ReceiptSHA256 ||
		receipt.Sources[0].OriginASN != 15169 || receipt.Sources[1].OriginASN != 13335 ||
		!receipt.SingleRoutingObserverLimit {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	canonical, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalReceiptV1(canonical)
	if err != nil || parsed.ReceiptSHA256 != receipt.ReceiptSHA256 {
		t.Fatalf("round trip failed: %+v %v", parsed, err)
	}
}

func TestVerifierFailsClosedOnBindingObservationAndPanic(t *testing.T) {
	tests := []struct {
		name      string
		wantClass FailureClass
		mutate    func(*networkFixture)
	}{
		{"stage2a bundle drift", FailureStage2A, func(f *networkFixture) { f.stage2a.Stage1BundleSHA256 = digest("other"); f.rehashStage2A(t) }},
		{"stage2a endpoint drift", FailureStage2A, func(f *networkFixture) { f.stage2a.Sources[0].EndpointID = testUUID(90); f.rehashStage2A(t) }},
		{"signed ASN mismatch", FailureMismatch, func(f *networkFixture) {
			f.bundle.Sources[0].Network.OriginASN = 6447
			f.rebuildBundle(t)
			f.bindStage2AToBundle(t)
		}},
		{"signed owner mismatch", FailureMismatch, func(f *networkFixture) {
			f.bundle.Sources[0].Network.NetworkOwnerID = "rir:arin.net:other"
			f.rebuildBundle(t)
			f.bindStage2AToBundle(t)
		}},
		{"observer error", FailureUnavailable, func(f *networkFixture) { f.observer.err = errors.New("provider secret") }},
		{"observer panic", FailureUnavailable, func(f *networkFixture) { f.observer.panicNow = true }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newNetworkFixture(t)
			test.mutate(&fixture)
			receipt, err := fixture.verifier(t).Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.stage2aJSON)
			if err == nil || receipt.ReceiptSHA256 != "" || ClassOf(err) != test.wantClass ||
				bytes.Contains([]byte(err.Error()), []byte("secret")) {
				t.Fatalf("class=%s receipt=%+v err=%v", ClassOf(err), receipt, err)
			}
		})
	}
}

func TestNetworkReceiptRejectsSemanticTamperAfterSelfRehash(t *testing.T) {
	fixture := newNetworkFixture(t)
	receipt, err := fixture.verifier(t).Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.stage2aJSON)
	if err != nil {
		t.Fatal(err)
	}
	receipt.SingleRoutingObserverLimit = false
	receipt.ReceiptSHA256, err = receiptDigest(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CanonicalReceiptV1(receipt); err == nil {
		t.Fatal("removed limitation marker accepted")
	}
}

type networkFixture struct {
	now         time.Time
	bundle      finalityadmission.BundleV1
	bundleJSON  []byte
	stage2a     finalitylive.ReceiptV1
	stage2aJSON []byte
	observer    *mapObserver
}

func newNetworkFixture(t *testing.T) networkFixture {
	t.Helper()
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	sourceA := minimalSignedSource("A", testUUID(13), "node-a.example.com", "edge-a.example.net", "8.8.8.8/32", 15169, "rir:arin.net:net-a")
	sourceB := minimalSignedSource("B", testUUID(33), "node-b.example.org", "edge-b.example.org", "1.1.1.1/32", 13335, "rir:apnic.net:net-b")
	bundle := finalityadmission.BundleV1{
		Schema: finalityadmission.BundleSchemaV1, VerificationPolicyVersion: finalityadmission.PolicyVersionV1,
		Nonce:   base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32)),
		Sources: [2]finalityadmission.SourceV1{sourceA, sourceB},
	}
	bundleJSON, err := finalityadmission.CanonicalBundleV1(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundleHash := sha256.Sum256(bundleJSON)
	liveA := liveReceiptSource(t, sourceA, "a", now)
	liveB := liveReceiptSource(t, sourceB, "b", now)
	stage2a := finalitylive.ReceiptV1{
		Schema: finalitylive.ReceiptSchemaV1, VerificationPolicyVersion: finalitylive.PolicyVersionV1,
		Stage1BundleSHA256: hex.EncodeToString(bundleHash[:]), Stage1ReceiptSHA256: digest("stage1"),
		Stage1SourceSetSHA256: digest("source-set"), Stage1Nonce: bundle.Nonce,
		ResolverOperators: [2]string{finalitylive.ResolverCloudflareV1, finalitylive.ResolverGoogleV1},
		Sources:           [2]finalitylive.SourceReceiptV1{liveA, liveB}, VerifierBuildSHA256: digest("live-build"),
		ObservedAt: liveTime(now), ValidFrom: liveTime(now), ValidUntil: liveTime(now.Add(5 * time.Minute)),
	}
	stage2a.ReceiptSHA256 = liveReceiptDigest(t, stage2a)
	stage2aJSON, err := finalitylive.CanonicalReceiptV1(stage2a)
	if err != nil {
		t.Fatal(err)
	}
	return networkFixture{
		now: now, bundle: bundle, bundleJSON: bundleJSON, stage2a: stage2a, stage2aJSON: stage2aJSON,
		observer: &mapObserver{values: map[string]Observation{
			"8.8.8.8/32": validObservation("8.8.8.8/32", "8.8.8.0/24", 15169, "arin.net", "net-a", "8.8.8.0", "8.8.8.255", now),
			"1.1.1.1/32": validObservation("1.1.1.1/32", "1.1.1.0/24", 13335, "apnic.net", "net-b", "1.1.1.0", "1.1.1.255", now),
		}},
	}
}

func (fixture *networkFixture) verifier(t *testing.T) *Verifier {
	t.Helper()
	verifier, err := newVerifier(fixture.observer, Config{
		VerifierBuildSHA256:     digest("network-build"),
		IANAIPv4BootstrapSHA256: IANAIPv4BootstrapSHA256V1,
		IANAIPv6BootstrapSHA256: IANAIPv6BootstrapSHA256V1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func (fixture *networkFixture) rebuildBundle(t *testing.T) {
	t.Helper()
	raw, err := finalityadmission.CanonicalBundleV1(fixture.bundle)
	if err != nil {
		t.Fatal(err)
	}
	fixture.bundleJSON = raw
}

func (fixture *networkFixture) bindStage2AToBundle(t *testing.T) {
	t.Helper()
	hash := sha256.Sum256(fixture.bundleJSON)
	fixture.stage2a.Stage1BundleSHA256 = hex.EncodeToString(hash[:])
	fixture.rehashStage2A(t)
}

func (fixture *networkFixture) rehashStage2A(t *testing.T) {
	t.Helper()
	for index := range fixture.stage2a.Sources {
		fixture.stage2a.Sources[index].SourceSHA256 = liveSourceDigest(t, fixture.stage2a.Sources[index])
	}
	fixture.stage2a.ReceiptSHA256 = liveReceiptDigest(t, fixture.stage2a)
	fixture.rebuildStage2A(t)
}

func (fixture *networkFixture) rebuildStage2A(t *testing.T) {
	t.Helper()
	raw, err := finalitylive.CanonicalReceiptV1(fixture.stage2a)
	if err != nil {
		t.Fatal(err)
	}
	fixture.stage2aJSON = raw
}

type mapObserver struct {
	values   map[string]Observation
	err      error
	panicNow bool
}

func (observer *mapObserver) Observe(_ context.Context, prefix string) (Observation, error) {
	if observer.panicNow {
		panic("secret observer panic")
	}
	if observer.err != nil {
		return Observation{}, observer.err
	}
	return observer.values[prefix], nil
}

func minimalSignedSource(slot, endpointID, hostname, terminal, prefix string, asn uint32, owner string) finalityadmission.SourceV1 {
	chain := []string{hostname, terminal}
	return finalityadmission.SourceV1{
		Slot: slot, EndpointID: endpointID,
		DNS: finalityadmission.DNSV1{
			Hostname: hostname, CNAMEChain: chain,
			ResolverObservations: []finalityadmission.ResolverObservationV1{
				{CNAMEChain: chain, PublicIPPrefixes: []string{prefix}},
				{CNAMEChain: chain, PublicIPPrefixes: []string{prefix}},
			},
		},
		Network: finalityadmission.NetworkV1{PublicIPPrefixes: []string{prefix}, OriginASN: asn, NetworkOwnerID: owner},
	}
}

func liveReceiptSource(t *testing.T, source finalityadmission.SourceV1, label string, now time.Time) finalitylive.SourceReceiptV1 {
	t.Helper()
	prefix := source.Network.PublicIPPrefixes[0]
	result := finalitylive.SourceReceiptV1{
		Slot: source.Slot, EndpointID: source.EndpointID, EndpointOrigin: "https://" + source.DNS.Hostname,
		Hostname: source.DNS.Hostname, CNAMEChain: source.DNS.CNAMEChain, PublicPrefixes: []string{prefix},
		Resolvers: [2]finalitylive.ResolverReceiptV1{
			{OperatorID: finalitylive.ResolverCloudflareV1, EvidenceSHA256: digest("cf-" + label), ObservedAt: liveTime(now)},
			{OperatorID: finalitylive.ResolverGoogleV1, EvidenceSHA256: digest("google-" + label), ObservedAt: liveTime(now)},
		},
		TLSProbes: []finalitylive.TLSProbeReceiptV1{{
			IPPrefix: prefix, RemoteIPPrefix: prefix, TLSVersion: "TLS1.3", NegotiatedProtocol: "h2",
			LeafCertificateSHA256: digest("cert-" + label), LeafSPKISHA256: digest("spki-" + label), IssuerSHA256: digest("issuer-" + label),
			NotBefore: liveTime(now.Add(-time.Hour)), NotAfter: liveTime(now.Add(time.Hour)), ObservedAt: liveTime(now),
		}},
	}
	result.SourceSHA256 = liveSourceDigest(t, result)
	return result
}

func liveSourceDigest(t *testing.T, source finalitylive.SourceReceiptV1) string {
	t.Helper()
	payload := struct {
		Slot           string                            `json:"slot"`
		EndpointID     string                            `json:"endpoint_id"`
		EndpointOrigin string                            `json:"endpoint_origin"`
		Hostname       string                            `json:"hostname"`
		CNAMEChain     []string                          `json:"cname_chain"`
		PublicPrefixes []string                          `json:"public_prefixes"`
		Resolvers      [2]finalitylive.ResolverReceiptV1 `json:"resolvers"`
		TLSProbes      []finalitylive.TLSProbeReceiptV1  `json:"tls_probes"`
	}{source.Slot, source.EndpointID, source.EndpointOrigin, source.Hostname, source.CNAMEChain, source.PublicPrefixes, source.Resolvers, source.TLSProbes}
	return testDigestPayload(t, finalitylive.SourceDomainV1, payload)
}

func liveReceiptDigest(t *testing.T, receipt finalitylive.ReceiptV1) string {
	t.Helper()
	payload := struct {
		Schema                    string                          `json:"schema"`
		VerificationPolicyVersion uint64                          `json:"verification_policy_version"`
		Stage1BundleSHA256        string                          `json:"stage1_bundle_sha256"`
		Stage1ReceiptSHA256       string                          `json:"stage1_receipt_sha256"`
		Stage1SourceSetSHA256     string                          `json:"stage1_source_set_sha256"`
		Stage1Nonce               string                          `json:"stage1_nonce"`
		ResolverOperators         [2]string                       `json:"resolver_operators"`
		Sources                   [2]finalitylive.SourceReceiptV1 `json:"sources"`
		VerifierBuildSHA256       string                          `json:"verifier_build_sha256"`
		ObservedAt                string                          `json:"observed_at"`
		ValidFrom                 string                          `json:"valid_from"`
		ValidUntil                string                          `json:"valid_until"`
	}{receipt.Schema, receipt.VerificationPolicyVersion, receipt.Stage1BundleSHA256, receipt.Stage1ReceiptSHA256, receipt.Stage1SourceSetSHA256, receipt.Stage1Nonce, receipt.ResolverOperators, receipt.Sources, receipt.VerifierBuildSHA256, receipt.ObservedAt, receipt.ValidFrom, receipt.ValidUntil}
	return testDigestPayload(t, finalitylive.ReceiptDomainV1, payload)
}

func testDigestPayload(t *testing.T, domain string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}

func liveTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}

func testUUID(value int) string {
	return "20000000-0000-7000-8000-" + leftPad12(value)
}

func leftPad12(value int) string {
	digits := []byte("000000000000")
	for index := len(digits) - 1; value > 0 && index >= 0; index-- {
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits)
}
