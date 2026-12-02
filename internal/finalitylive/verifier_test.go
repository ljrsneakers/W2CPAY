package finalitylive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

type stage1VerifierFunc func(
	context.Context,
	time.Time,
	[]byte,
	[]byte,
	[]byte,
) (finalityadmission.ReceiptV1, error)

func (function stage1VerifierFunc) Verify(
	ctx context.Context,
	now time.Time,
	bundle []byte,
	signatureA []byte,
	signatureB []byte,
) (finalityadmission.ReceiptV1, error) {
	return function(ctx, now, bundle, signatureA, signatureB)
}

type fakeResolver struct {
	operator string
	values   map[string]DNSObservation
	err      error
	panicNow bool
}

func (resolver *fakeResolver) OperatorID() string { return resolver.operator }

func (resolver *fakeResolver) Resolve(
	_ context.Context,
	hostname string,
) (DNSObservation, error) {
	if resolver.panicNow {
		panic("resolver secret")
	}
	if resolver.err != nil {
		return DNSObservation{}, resolver.err
	}
	value, exists := resolver.values[hostname]
	if !exists {
		return DNSObservation{}, errors.New("not found")
	}
	value.OperatorID = resolver.operator
	value.EvidenceSHA256 = digestText(resolver.operator + ":" + hostname)
	return value, nil
}

type fakeTLSProber struct {
	values map[string]TLSObservation
	err    error
}

func (prober *fakeTLSProber) Probe(
	_ context.Context,
	_ string,
	prefix string,
) (TLSObservation, error) {
	if prober.err != nil {
		return TLSObservation{}, prober.err
	}
	value, exists := prober.values[prefix]
	if !exists {
		return TLSObservation{}, errors.New("not found")
	}
	return value, nil
}

type liveFixture struct {
	now        time.Time
	bundle     finalityadmission.BundleV1
	bundleJSON []byte
	stage1     finalityadmission.ReceiptV1
	cloudflare *fakeResolver
	google     *fakeResolver
	tls        *fakeTLSProber
}

func TestVerifierBindsStage1DNSAndTLS(t *testing.T) {
	fixture := newLiveFixture(t)
	verifier := fixture.verifier(t)
	receipt, err := verifier.Verify(
		context.Background(),
		fixture.now,
		fixture.bundleJSON,
		[]byte("signature-a"),
		[]byte("signature-b"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Schema != ReceiptSchemaV1 ||
		receipt.Stage1BundleSHA256 != fixture.stage1.BundleSHA256 ||
		receipt.Stage1ReceiptSHA256 != fixture.stage1.ReceiptSHA256 ||
		receipt.ResolverOperators != [2]string{ResolverCloudflareV1, ResolverGoogleV1} ||
		receipt.Sources[0].Slot != "A" || receipt.Sources[1].Slot != "B" ||
		!validDigest(receipt.ReceiptSHA256) {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	canonical, err := CanonicalReceiptV1(receipt)
	if err != nil || len(canonical) == 0 || bytes.ContainsAny(canonical, "\r\n") {
		t.Fatalf("canonical receipt=%q err=%v", canonical, err)
	}
}

func TestVerifierFailsClosedOnStage1AndLiveDrift(t *testing.T) {
	t.Run("stage1 failure", func(t *testing.T) {
		fixture := newLiveFixture(t)
		verifier, err := newVerifier(
			stage1VerifierFunc(func(context.Context, time.Time, []byte, []byte, []byte) (finalityadmission.ReceiptV1, error) {
				return finalityadmission.ReceiptV1{}, errors.New("invalid signature")
			}),
			fixture.cloudflare,
			fixture.google,
			fixture.tls,
			Config{VerifierBuildSHA256: digestText("build")},
		)
		if err != nil {
			t.Fatal(err)
		}
		if receipt, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, nil, nil); err == nil || receipt.ReceiptSHA256 != "" || ClassOf(err) != FailureStage1 {
			t.Fatalf("stage1 failure accepted: %+v %v", receipt, err)
		}
	})

	tests := []struct {
		name      string
		wantClass FailureClass
		mutate    func(*liveFixture)
	}{
		{
			name:      "resolver disagreement",
			wantClass: FailureDNSMismatch,
			mutate: func(fixture *liveFixture) {
				value := fixture.google.values["node-a.example.com"]
				value.PublicPrefixes = []string{"9.9.9.9/32"}
				fixture.google.values["node-a.example.com"] = value
			},
		},
		{
			name:      "signed live drift",
			wantClass: FailureDNSMismatch,
			mutate: func(fixture *liveFixture) {
				fixture.bundle.Sources[0].Network.PublicIPPrefixes = []string{"9.9.9.9/32"}
				for index := range fixture.bundle.Sources[0].DNS.ResolverObservations {
					fixture.bundle.Sources[0].DNS.ResolverObservations[index].PublicIPPrefixes = []string{"9.9.9.9/32"}
				}
				fixture.rebuildBundle(t)
			},
		},
		{
			name:      "TLS failure",
			wantClass: FailureTLSInvalid,
			mutate: func(fixture *liveFixture) {
				fixture.tls.err = errors.New("certificate invalid")
			},
		},
		{
			name:      "shared TLS SPKI",
			wantClass: FailureCollision,
			mutate: func(fixture *liveFixture) {
				left := fixture.tls.values["8.8.8.8/32"]
				right := fixture.tls.values["1.1.1.1/32"]
				right.LeafSPKISHA256 = left.LeafSPKISHA256
				fixture.tls.values["1.1.1.1/32"] = right
			},
		},
		{
			name:      "resolver panic",
			wantClass: FailureUnavailable,
			mutate: func(fixture *liveFixture) {
				fixture.cloudflare.panicNow = true
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLiveFixture(t)
			test.mutate(&fixture)
			verifier := fixture.verifier(t)
			receipt, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, nil, nil)
			if err == nil || receipt.ReceiptSHA256 != "" || ClassOf(err) != test.wantClass {
				t.Fatalf("wrong failure: class=%s receipt=%+v err=%v", ClassOf(err), receipt, err)
			}
		})
	}
}

func TestReceiptRejectsSemanticTamperEvenAfterSelfRehash(t *testing.T) {
	fixture := newLiveFixture(t)
	receipt, err := fixture.verifier(t).Verify(context.Background(), fixture.now, fixture.bundleJSON, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt.ValidUntil = formatTime(fixture.now.Add(receiptLifetime + time.Microsecond))
	receipt.ReceiptSHA256, err = receiptDigestV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CanonicalReceiptV1(receipt); err == nil || ClassOf(err) != FailureTime {
		t.Fatalf("overlong receipt accepted: %v", err)
	}
}

func TestNewVerifierRejectsSubstitutedDependenciesAndBuild(t *testing.T) {
	fixture := newLiveFixture(t)
	badResolver := *fixture.cloudflare
	badResolver.operator = "attacker"
	if verifier, err := newVerifier(
		fixture.stage1Verifier(),
		&badResolver,
		fixture.google,
		fixture.tls,
		Config{VerifierBuildSHA256: digestText("build")},
	); err == nil || verifier != nil {
		t.Fatalf("substituted resolver accepted: %#v %v", verifier, err)
	}
	if verifier, err := newVerifier(
		fixture.stage1Verifier(),
		fixture.cloudflare,
		fixture.google,
		fixture.tls,
		Config{VerifierBuildSHA256: string(make([]byte, 64))},
	); err == nil || verifier != nil {
		t.Fatalf("invalid build accepted: %#v %v", verifier, err)
	}
}

func newLiveFixture(t *testing.T) liveFixture {
	t.Helper()
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	sources := [2]finalityadmission.SourceV1{
		liveSource("A", 10, "node-a.example.com", "backend-a.example.net", "8.8.8.8/32", now),
		liveSource("B", 30, "node-b.example.org", "backend-b.example.org", "1.1.1.1/32", now),
	}
	bundle := finalityadmission.BundleV1{
		Schema:                    finalityadmission.BundleSchemaV1,
		VerificationPolicyVersion: finalityadmission.PolicyVersionV1,
		BundleID:                  testUUID(1),
		IssuedAt:                  formatTime(now.Add(-time.Minute)),
		NotBefore:                 formatTime(now.Add(-time.Minute)),
		ExpiresAt:                 formatTime(now.Add(time.Hour)),
		Nonce:                     base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 32)),
		Sources:                   sources,
	}
	bundleJSON, err := finalityadmission.CanonicalBundleV1(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundleDigest := sha256.Sum256(bundleJSON)
	stage1 := finalityadmission.ReceiptV1{
		BundleSHA256:    hex.EncodeToString(bundleDigest[:]),
		SourceSetSHA256: digestText("source-set"),
		Nonce:           bundle.Nonce,
		ReceiptSHA256:   digestText("stage1-receipt"),
	}
	resolverValues := map[string]DNSObservation{
		"node-a.example.com": liveDNSObservation(sources[0], now),
		"node-b.example.org": liveDNSObservation(sources[1], now),
	}
	cloudflareValues := cloneDNSValues(resolverValues)
	googleValues := cloneDNSValues(resolverValues)
	tlsValues := map[string]TLSObservation{
		"8.8.8.8/32": liveTLSObservation("8.8.8.8/32", "a", now),
		"1.1.1.1/32": liveTLSObservation("1.1.1.1/32", "b", now),
	}
	return liveFixture{
		now:        now,
		bundle:     bundle,
		bundleJSON: bundleJSON,
		stage1:     stage1,
		cloudflare: &fakeResolver{operator: ResolverCloudflareV1, values: cloudflareValues},
		google:     &fakeResolver{operator: ResolverGoogleV1, values: googleValues},
		tls:        &fakeTLSProber{values: tlsValues},
	}
}

func (fixture *liveFixture) verifier(t *testing.T) *Verifier {
	t.Helper()
	verifier, err := newVerifier(
		fixture.stage1Verifier(),
		fixture.cloudflare,
		fixture.google,
		fixture.tls,
		Config{VerifierBuildSHA256: digestText("live-build")},
	)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func (fixture *liveFixture) stage1Verifier() Stage1Verifier {
	return stage1VerifierFunc(func(
		_ context.Context,
		_ time.Time,
		bundle []byte,
		_ []byte,
		_ []byte,
	) (finalityadmission.ReceiptV1, error) {
		digest := sha256.Sum256(bundle)
		result := fixture.stage1
		result.BundleSHA256 = hex.EncodeToString(digest[:])
		result.Nonce = fixture.bundle.Nonce
		return result, nil
	})
}

func (fixture *liveFixture) rebuildBundle(t *testing.T) {
	t.Helper()
	raw, err := finalityadmission.CanonicalBundleV1(fixture.bundle)
	if err != nil {
		t.Fatal(err)
	}
	fixture.bundleJSON = raw
}

func liveSource(
	slot string,
	offset int,
	hostname string,
	terminal string,
	prefix string,
	now time.Time,
) finalityadmission.SourceV1 {
	chain := []string{hostname, terminal}
	return finalityadmission.SourceV1{
		Slot:           slot,
		EndpointID:     testUUID(offset),
		EndpointOrigin: "https://" + hostname,
		DNS: finalityadmission.DNSV1{
			Hostname:       hostname,
			CNAMEChain:     append([]string(nil), chain...),
			TerminalName:   terminal,
			ObservedAt:     formatTime(now.Add(-time.Minute)),
			EvidenceSHA256: digestText("signed-dns-" + slot),
			ResolverObservations: []finalityadmission.ResolverObservationV1{
				{
					ResolverID:         "resolver-" + slot + "-a",
					ResolverOperatorID: ResolverCloudflareV1,
					ObservedAt:         formatTime(now.Add(-time.Minute)),
					QueryName:          hostname,
					CNAMEChain:         append([]string(nil), chain...),
					PublicIPPrefixes:   []string{prefix},
				},
				{
					ResolverID:         "resolver-" + slot + "-b",
					ResolverOperatorID: ResolverGoogleV1,
					ObservedAt:         formatTime(now.Add(-time.Minute)),
					QueryName:          hostname,
					CNAMEChain:         append([]string(nil), chain...),
					PublicIPPrefixes:   []string{prefix},
				},
			},
		},
		Network: finalityadmission.NetworkV1{
			PublicIPPrefixes: []string{prefix},
		},
	}
}

func liveDNSObservation(
	source finalityadmission.SourceV1,
	now time.Time,
) DNSObservation {
	return DNSObservation{
		Hostname:       source.DNS.Hostname,
		CNAMEChain:     append([]string(nil), source.DNS.CNAMEChain...),
		PublicPrefixes: append([]string(nil), source.Network.PublicIPPrefixes...),
		ObservedAt:     now,
	}
}

func liveTLSObservation(prefix string, label string, now time.Time) TLSObservation {
	return TLSObservation{
		IPPrefix:              prefix,
		RemoteIPPrefix:        prefix,
		TLSVersion:            "TLS1.3",
		NegotiatedProtocol:    "h2",
		LeafCertificateSHA256: digestText("certificate-" + label),
		LeafSPKISHA256:        digestText("spki-" + label),
		IssuerSHA256:          digestText("issuer"),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		ObservedAt:            now,
	}
}

func cloneDNSValues(values map[string]DNSObservation) map[string]DNSObservation {
	result := make(map[string]DNSObservation, len(values))
	for key, value := range values {
		value.CNAMEChain = append([]string(nil), value.CNAMEChain...)
		value.PublicPrefixes = append([]string(nil), value.PublicPrefixes...)
		result[key] = value
	}
	return result
}

func digestText(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func testUUID(value int) string {
	return fmt.Sprintf("20000000-0000-7000-8000-%012d", value)
}
