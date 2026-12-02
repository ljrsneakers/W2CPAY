package finalityadmission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

type verifierFixture struct {
	now           time.Time
	bundle        BundleV1
	bundleJSON    []byte
	trustStore    TrustStoreV1
	trustJSON     []byte
	signatureA    []byte
	signatureB    []byte
	securityKey   ed25519.PrivateKey
	operationsKey ed25519.PrivateKey
	config        Config
}

func TestVerifierAcceptsCanonicalIndependentDoubleSignature(t *testing.T) {
	fixture := newVerifierFixture(t)
	verifier, err := NewVerifier(fixture.trustJSON, fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := verifier.Verify(
		context.Background(),
		fixture.now,
		fixture.bundleJSON,
		fixture.signatureA,
		fixture.signatureB,
	)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Schema != ReceiptSchemaV1 ||
		receipt.ActivationEvidenceSHA256 != fixture.bundle.Activation.ActivationEvidenceSHA256 ||
		receipt.SecurityApprovalEvidenceSHA256 != fixture.bundle.Activation.SecurityApprovalEvidenceSHA256 ||
		receipt.OperationsApprovalEvidenceSHA256 != fixture.bundle.Activation.OperationsApprovalEvidenceSHA256 ||
		receipt.Reviewers[0].ReviewerDuty != "SECURITY" ||
		receipt.Reviewers[1].ReviewerDuty != "OPERATIONS" ||
		!validNonzeroSHA256(receipt.SourceSetSHA256) ||
		!validNonzeroSHA256(receipt.ReceiptSHA256) {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	canonical, err := CanonicalReceiptV1(receipt)
	if err != nil || len(canonical) == 0 || bytes.ContainsAny(canonical, "\r\n") {
		t.Fatalf("canonical receipt=%q err=%v", canonical, err)
	}
	expectedDigest, err := receiptDigestV1(receipt)
	if err != nil || expectedDigest != receipt.ReceiptSHA256 {
		t.Fatalf("receipt digest=%s expected=%s err=%v", receipt.ReceiptSHA256, expectedDigest, err)
	}
}

func TestVerifierIsOfflineAndStatelessAboutNonce(t *testing.T) {
	fixture := newVerifierFixture(t)
	verifier, err := NewVerifier(fixture.trustJSON, fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	first, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.signatureA, fixture.signatureB)
	if err != nil {
		t.Fatal(err)
	}
	second, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.signatureA, fixture.signatureB)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("same explicit time and bytes did not produce one deterministic offline receipt")
	}
	// This positive replay is a deliberate limitation assertion: durable nonce
	// replay prevention belongs to a future atomic admission journal.
}

func TestCanonicalParsersRejectAmbiguousBytes(t *testing.T) {
	fixture := newVerifierFixture(t)
	tests := []struct {
		name string
		raw  []byte
	}{
		{"whitespace", append([]byte(" "), fixture.bundleJSON...)},
		{"trailing", append(append([]byte(nil), fixture.bundleJSON...), '\n')},
		{"bom", append([]byte{0xef, 0xbb, 0xbf}, fixture.bundleJSON...)},
		{"invalid_utf8", []byte{'{', '"', 0xff, '"', ':', '1', '}'}},
		{"unknown", replaceOnce(t, fixture.bundleJSON, `"schema":`, `"unknown":"x","schema":`)},
		{"duplicate", replaceOnce(t, fixture.bundleJSON, `"schema":`, `"schema":"x","schema":`)},
		{"member_order", replaceOnce(t, fixture.bundleJSON, `{"schema":"`+BundleSchemaV1+`","verification_policy_version":1`, `{"verification_policy_version":1,"schema":"`+BundleSchemaV1+`"`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParseCanonicalBundleV1(test.raw); err == nil || ClassOf(err) != FailureInput {
				t.Fatalf("ambiguous bytes accepted: %v", err)
			}
		})
	}
	deep := []byte(strings.Repeat("[", maxJSONDepth+2) + "0" + strings.Repeat("]", maxJSONDepth+2))
	if _, err := ParseCanonicalBundleV1(deep); err == nil {
		t.Fatal("over-depth JSON accepted")
	}

	nullArrayBundle := fixture.bundle
	nullArrayBundle.Sources[0].DNS.CNAMEChain = nil
	nullArrayJSON, err := CanonicalBundleV1(nullArrayBundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCanonicalBundleV1(nullArrayJSON); err == nil {
		t.Fatal("null required bundle array accepted")
	}
	nullKeyStore := fixture.trustStore
	nullKeyStore.Keys = nil
	nullKeyJSON, err := CanonicalTrustStoreV1(nullKeyStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCanonicalTrustStoreV1(nullKeyJSON); err == nil {
		t.Fatal("null reviewer key array accepted")
	}
}

func TestNewVerifierRejectsTrustBoundaryDrift(t *testing.T) {
	fixture := newVerifierFixture(t)
	tests := []struct {
		name   string
		trust  []byte
		config Config
	}{
		{"pin_mismatch", fixture.trustJSON, Config{PinnedTrustStoreSHA256: digestText("other"), VerifierBuildSHA256: fixture.config.VerifierBuildSHA256}},
		{"zero_pin", fixture.trustJSON, Config{PinnedTrustStoreSHA256: strings.Repeat("0", 64), VerifierBuildSHA256: fixture.config.VerifierBuildSHA256}},
		{"zero_build", fixture.trustJSON, Config{PinnedTrustStoreSHA256: fixture.config.PinnedTrustStoreSHA256, VerifierBuildSHA256: strings.Repeat("0", 64)}},
		{"noncanonical", append(append([]byte(nil), fixture.trustJSON...), '\n'), fixture.config},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewVerifier(test.trust, test.config); err == nil ||
				ClassOf(err) != FailureTrustedPolicy {
				t.Fatalf("trust drift accepted: %v", err)
			}
		})
	}

	store := fixture.trustStore
	store.Keys[1].PublicKey = store.Keys[0].PublicKey
	raw, err := CanonicalTrustStoreV1(store)
	if err != nil {
		t.Fatal(err)
	}
	config := fixture.config
	config.PinnedTrustStoreSHA256 = shaText(raw)
	if _, err := NewVerifier(raw, config); err == nil {
		t.Fatal("duplicate public key accepted")
	}

	store = fixture.trustStore
	store.Keys[0].PublicKey = noncanonicalRawURLAlias(t, store.Keys[0].PublicKey)
	raw, err = CanonicalTrustStoreV1(store)
	if err != nil {
		t.Fatal(err)
	}
	config.PinnedTrustStoreSHA256 = shaText(raw)
	if _, err := NewVerifier(raw, config); err == nil || ClassOf(err) != FailureTrustedPolicy {
		t.Fatalf("noncanonical reviewer key encoding accepted: %v", err)
	}
}

func TestVerifierRejectsSignatureAndReviewerCollisions(t *testing.T) {
	fixture := newVerifierFixture(t)
	verifier, err := NewVerifier(fixture.trustJSON, fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("tampered signature", func(t *testing.T) {
		envelope, err := ParseCanonicalSignatureEnvelopeV1(fixture.signatureA)
		if err != nil {
			t.Fatal(err)
		}
		rawSignature, _ := base64.RawURLEncoding.DecodeString(envelope.Signature)
		rawSignature[0] ^= 1
		envelope.Signature = base64.RawURLEncoding.EncodeToString(rawSignature)
		bad, _ := CanonicalSignatureEnvelopeV1(envelope)
		if _, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, bad, fixture.signatureB); err == nil || ClassOf(err) != FailureSignature {
			t.Fatalf("tampered signature accepted: %v", err)
		}
	})
	t.Run("same envelope twice", func(t *testing.T) {
		if _, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.signatureA, fixture.signatureA); err == nil || ClassOf(err) != FailureSignature {
			t.Fatalf("same reviewer accepted twice: %v", err)
		}
	})
	t.Run("mutable signed_at", func(t *testing.T) {
		envelope, err := ParseCanonicalSignatureEnvelopeV1(fixture.signatureA)
		if err != nil {
			t.Fatal(err)
		}
		envelope.SignedAt = formatTimeV1(fixture.now.Add(-time.Minute))
		bad, err := CanonicalSignatureEnvelopeV1(envelope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, bad, fixture.signatureB); err == nil || ClassOf(err) != FailureSignature {
			t.Fatalf("unsigned signed_at mutation accepted: %v", err)
		}
	})
	t.Run("noncanonical signature encoding", func(t *testing.T) {
		envelope, err := ParseCanonicalSignatureEnvelopeV1(fixture.signatureA)
		if err != nil {
			t.Fatal(err)
		}
		envelope.Signature = noncanonicalRawURLAlias(t, envelope.Signature)
		bad, err := CanonicalSignatureEnvelopeV1(envelope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, bad, fixture.signatureB); err == nil || ClassOf(err) != FailureSignature {
			t.Fatalf("noncanonical signature encoding accepted: %v", err)
		}
	})
	t.Run("wrong bundle digest", func(t *testing.T) {
		envelope, _ := ParseCanonicalSignatureEnvelopeV1(fixture.signatureA)
		envelope.BundleSHA256 = digestText("wrong")
		bad, _ := CanonicalSignatureEnvelopeV1(envelope)
		if _, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, bad, fixture.signatureB); err == nil {
			t.Fatal("wrong bundle digest accepted")
		}
	})
}

func TestVerifierRejectsEveryControlCollision(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*BundleV1)
	}{
		{"provider_group", func(b *BundleV1) { b.Sources[1].ProviderGroupID = b.Sources[0].ProviderGroupID }},
		{"manifest", func(b *BundleV1) { b.Sources[1].ProviderManifestID = b.Sources[0].ProviderManifestID }},
		{"principal", func(b *BundleV1) { b.Sources[1].DatabasePrincipal = b.Sources[0].DatabasePrincipal }},
		{"credential", func(b *BundleV1) { b.Sources[1].CredentialFingerprintSHA256 = b.Sources[0].CredentialFingerprintSHA256 }},
		{"source_evidence_nonce", func(b *BundleV1) { b.Sources[1].EvidenceNonce = b.Sources[0].EvidenceNonce }},
		{"dns_evidence", func(b *BundleV1) { b.Sources[1].DNS.EvidenceSHA256 = b.Sources[0].DNS.EvidenceSHA256 }},
		{"legal_entity", func(b *BundleV1) { b.Sources[1].LegalEntity.EntityID = b.Sources[0].LegalEntity.EntityID }},
		{"legal_controller", func(b *BundleV1) {
			b.Sources[1].LegalEntity.ControllingEntityID = b.Sources[0].LegalEntity.ControllingEntityID
		}},
		{"asn", func(b *BundleV1) { b.Sources[1].Network.OriginASN = b.Sources[0].Network.OriginASN }},
		{"network_owner", func(b *BundleV1) { b.Sources[1].Network.NetworkOwnerID = b.Sources[0].Network.NetworkOwnerID }},
		{"region", func(b *BundleV1) { b.Sources[1].Network.Region = b.Sources[0].Network.Region }},
		{"egress", func(b *BundleV1) { b.Sources[1].Network.OutboundEgressID = b.Sources[0].Network.OutboundEgressID }},
		{"cloud_tenant", func(b *BundleV1) {
			b.Sources[1].CloudControl.AccountOrTenantControlID = b.Sources[0].CloudControl.AccountOrTenantControlID
		}},
		{"cloud_admin", func(b *BundleV1) {
			b.Sources[1].CloudControl.ControllingAdminID = b.Sources[0].CloudControl.ControllingAdminID
		}},
		{"backend", func(b *BundleV1) { b.Sources[1].Backend.DeploymentID = b.Sources[0].Backend.DeploymentID }},
		{"cluster", func(b *BundleV1) {
			b.Sources[1].Backend.ClusterOrControlPlaneID = b.Sources[0].Backend.ClusterOrControlPlaneID
		}},
		{"subscription", func(b *BundleV1) {
			b.Sources[1].SubscriptionControl.APISubscriptionID = b.Sources[0].SubscriptionControl.APISubscriptionID
		}},
		{"credential_admin", func(b *BundleV1) {
			b.Sources[1].SubscriptionControl.CredentialAdministratorID = b.Sources[0].SubscriptionControl.CredentialAdministratorID
		}},
		{"billing", func(b *BundleV1) {
			b.Sources[1].SubscriptionControl.BillingControlID = b.Sources[0].SubscriptionControl.BillingControlID
		}},
		{"collector_host", func(b *BundleV1) {
			b.Sources[1].CollectorControl.CollectorHostID = b.Sources[0].CollectorControl.CollectorHostID
		}},
		{"deployment_controller", func(b *BundleV1) {
			b.Sources[1].CollectorControl.DeploymentControllerID = b.Sources[0].CollectorControl.DeploymentControllerID
		}},
		{"release_deployment", func(b *BundleV1) {
			b.Sources[1].CollectorControl.ReleaseDeploymentID = b.Sources[0].CollectorControl.ReleaseDeploymentID
		}},
		{"infrastructure_control", func(b *BundleV1) {
			b.Sources[1].CollectorControl.InfrastructureControlID = b.Sources[0].CollectorControl.InfrastructureControlID
		}},
		{"deployment_control", func(b *BundleV1) {
			b.Sources[1].CollectorControl.DeploymentControlSHA256 = b.Sources[0].CollectorControl.DeploymentControlSHA256
		}},
		{"cname", func(b *BundleV1) { setSourceDNS(t, &b.Sources[1], b.Sources[0].DNS.CNAMEChain[1], "9.9.9.9/32") }},
		{"ip", func(b *BundleV1) {
			setSourceDNS(t, &b.Sources[1], "backend-b.example.org", b.Sources[0].Network.PublicIPPrefixes[0])
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newVerifierFixture(t)
			test.mutate(&fixture.bundle)
			bundleJSON, signatureA, signatureB := signBundle(t, fixture.bundle, fixture.securityKey, fixture.operationsKey, fixture.now.Add(-2*time.Minute))
			verifier, err := NewVerifier(fixture.trustJSON, fixture.config)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifier.Verify(context.Background(), fixture.now, bundleJSON, signatureA, signatureB); err == nil || ClassOf(err) != FailureIndependence {
				t.Fatalf("collision accepted: class=%s err=%v", ClassOf(err), err)
			}
		})
	}
}

func TestVerifierRejectsDNSAndTimeFailures(t *testing.T) {
	tests := []struct {
		name      string
		wantClass FailureClass
		mutate    func(*BundleV1, time.Time)
	}{
		{"private_ip", FailureDNSEvidence, func(b *BundleV1, _ time.Time) { setSourceDNS(t, &b.Sources[0], "backend-a.example.net", "10.0.0.1/32") }},
		{"documentation_ip", FailureDNSEvidence, func(b *BundleV1, _ time.Time) {
			setSourceDNS(t, &b.Sources[0], "backend-a.example.net", "192.0.2.1/32")
		}},
		{"nat64_ipv6", FailureDNSEvidence, func(b *BundleV1, _ time.Time) {
			setSourceDNS(t, &b.Sources[0], "backend-a.example.net", "64:ff9b::808:808/128")
		}},
		{"deprecated_site_local_ipv6", FailureDNSEvidence, func(b *BundleV1, _ time.Time) {
			setSourceDNS(t, &b.Sources[0], "backend-a.example.net", "fec0::1/128")
		}},
		{"unassigned_ipv6_space", FailureDNSEvidence, func(b *BundleV1, _ time.Time) {
			setSourceDNS(t, &b.Sources[0], "backend-a.example.net", "4000::1/128")
		}},
		{"reserved_global_unicast_space", FailureDNSEvidence, func(b *BundleV1, _ time.Time) {
			setSourceDNS(t, &b.Sources[0], "backend-a.example.net", "3000::1/128")
		}},
		{"punycode_hostname", FailureInput, func(b *BundleV1, _ time.Time) {
			b.Sources[0].EndpointOrigin = "https://xn--a.example.com"
			b.Sources[0].DNS.Hostname = "xn--a.example.com"
			b.Sources[0].DNS.CNAMEChain[0] = "xn--a.example.com"
			for index := range b.Sources[0].DNS.ResolverObservations {
				b.Sources[0].DNS.ResolverObservations[index].QueryName = "xn--a.example.com"
				b.Sources[0].DNS.ResolverObservations[index].CNAMEChain[0] = "xn--a.example.com"
			}
		}},
		{"resolver_disagreement", FailureDNSEvidence, func(b *BundleV1, _ time.Time) {
			b.Sources[0].DNS.ResolverObservations[1].PublicIPPrefixes = []string{"9.9.9.9/32"}
		}},
		{"resolver_operator_reused", FailureDNSEvidence, func(b *BundleV1, _ time.Time) {
			b.Sources[0].DNS.ResolverObservations[1].ResolverOperatorID = b.Sources[0].DNS.ResolverObservations[0].ResolverOperatorID
		}},
		{"stale_dns_observation", FailureTimeNonce, func(b *BundleV1, now time.Time) {
			setDNSObservedAt(&b.Sources[0], now.Add(-maximumDNSAgeV1-time.Microsecond))
		}},
		{"stale_source_evidence", FailureTimeNonce, func(b *BundleV1, now time.Time) {
			b.Sources[0].EvidenceIssuedAt = formatTimeV1(now.Add(-maximumEvidenceAgeV1 - time.Microsecond))
		}},
		{"source_evidence_expiry_margin", FailureTimeNonce, func(b *BundleV1, now time.Time) {
			b.Sources[0].EvidenceExpiresAt = formatTimeV1(now.Add(minimumValidityV1))
		}},
		{"source_nonce_equals_bundle", FailureTimeNonce, func(b *BundleV1, _ time.Time) {
			b.Sources[0].EvidenceNonce = b.Nonce
		}},
		{"dns_after_bundle_issue", FailureTimeNonce, func(b *BundleV1, _ time.Time) {
			issuedAt, _ := parseTimeV1(b.IssuedAt)
			setDNSObservedAt(&b.Sources[0], issuedAt.Add(maximumClockSkewV1+time.Microsecond))
		}},
		{"cname_loop", FailureDNSEvidence, func(b *BundleV1, _ time.Time) {
			b.Sources[0].DNS.CNAMEChain = []string{b.Sources[0].DNS.Hostname, b.Sources[0].DNS.Hostname}
			for i := range b.Sources[0].DNS.ResolverObservations {
				b.Sources[0].DNS.ResolverObservations[i].CNAMEChain = append([]string(nil), b.Sources[0].DNS.CNAMEChain...)
			}
		}},
		{"exact_margin", FailureTimeNonce, func(b *BundleV1, now time.Time) {
			b.ExpiresAt = formatTimeV1(now.Add(minimumValidityV1))
			b.Activation.ValidUntil = formatTimeV1(now.Add(2 * time.Hour))
		}},
		{"future_issue", FailureTimeNonce, func(b *BundleV1, now time.Time) {
			b.IssuedAt = formatTimeV1(now.Add(maximumClockSkewV1 + time.Microsecond))
			b.NotBefore = b.IssuedAt
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newVerifierFixture(t)
			test.mutate(&fixture.bundle, fixture.now)
			bundleJSON, signatureA, signatureB := signBundle(t, fixture.bundle, fixture.securityKey, fixture.operationsKey, fixture.now.Add(-2*time.Minute))
			verifier, err := NewVerifier(fixture.trustJSON, fixture.config)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifier.Verify(context.Background(), fixture.now, bundleJSON, signatureA, signatureB); err == nil || ClassOf(err) != test.wantClass {
				t.Fatalf("failure accepted/wrong class: got=%s want=%s err=%v", ClassOf(err), test.wantClass, err)
			}
		})
	}
}

func TestPublicPrefixSetAcceptsAllocatedPublicIPv6(t *testing.T) {
	if _, err := parsePublicPrefixSetV1([]string{"2606:4700:4700::1111/128"}); err != nil {
		t.Fatalf("allocated public IPv6 rejected: %v", err)
	}
}

func TestVerifierRejectsCancelledContextAndReceiptTamper(t *testing.T) {
	fixture := newVerifierFixture(t)
	verifier, err := NewVerifier(fixture.trustJSON, fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if receipt, err := verifier.Verify(ctx, fixture.now, fixture.bundleJSON, fixture.signatureA, fixture.signatureB); err == nil || receipt != (ReceiptV1{}) {
		t.Fatalf("cancelled verification succeeded: %+v %v", receipt, err)
	}
	receipt, err := verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.signatureA, fixture.signatureB)
	if err != nil {
		t.Fatal(err)
	}
	receipt.BundleSHA256 = digestText("tampered")
	if _, err := CanonicalReceiptV1(receipt); err == nil {
		t.Fatal("tampered receipt serialized")
	}
	receipt, err = verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.signatureA, fixture.signatureB)
	if err != nil {
		t.Fatal(err)
	}
	receipt.SecurityApprovalEvidenceSHA256 = receipt.OperationsApprovalEvidenceSHA256
	receipt.ReceiptSHA256, err = receiptDigestV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CanonicalReceiptV1(receipt); err == nil {
		t.Fatal("semantically invalid self-rehashed receipt serialized")
	}
	receipt, err = verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.signatureA, fixture.signatureB)
	if err != nil {
		t.Fatal(err)
	}
	receipt.ValidUntil = formatTimeV1(fixture.now.Add(receiptLifetimeV1 + time.Microsecond))
	receipt.ReceiptSHA256, err = receiptDigestV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CanonicalReceiptV1(receipt); err == nil {
		t.Fatal("overlong self-rehashed receipt serialized")
	}
}

func newVerifierFixture(t *testing.T) verifierFixture {
	t.Helper()
	now := time.Date(2026, 8, 4, 6, 0, 0, 0, time.UTC)
	securityKey := privateKey("security-reviewer-seed")
	operationsKey := privateKey("operations-reviewer-seed")
	store := TrustStoreV1{
		Schema:                    TrustStoreSchemaV1,
		VerificationPolicyVersion: PolicyVersionV1,
		Sequence:                  7,
		IssuedAt:                  formatTimeV1(now.Add(-2 * time.Hour)),
		NotBefore:                 formatTimeV1(now.Add(-time.Hour)),
		ExpiresAt:                 formatTimeV1(now.Add(4 * time.Hour)),
		Keys: []ReviewerKeyV1{
			reviewerKey("key-operations-v1", "reviewer-operations", "OPERATIONS", "root-operations", operationsKey, now),
			reviewerKey("key-security-v1", "reviewer-security", "SECURITY", "root-security", securityKey, now),
		},
	}
	trustJSON, err := CanonicalTrustStoreV1(store)
	if err != nil {
		t.Fatal(err)
	}
	bundle := BundleV1{
		Schema:                    BundleSchemaV1,
		VerificationPolicyVersion: PolicyVersionV1,
		BundleID:                  testUUID(1),
		IssuedAt:                  formatTimeV1(now.Add(-7 * time.Minute)),
		NotBefore:                 formatTimeV1(now.Add(-6 * time.Minute)),
		ExpiresAt:                 formatTimeV1(now.Add(time.Hour)),
		Nonce:                     base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32)),
		Activation: ActivationV1{
			RequestID:                        testUUID(2),
			RequestFingerprintSHA256:         digestText("request"),
			AttestationID:                    testUUID(3),
			ActivationEvidenceSHA256:         digestText("activation"),
			SecurityApprovalEvidenceSHA256:   digestText("security-approval"),
			OperationsApprovalEvidenceSHA256: digestText("operations-approval"),
			ValidFrom:                        formatTimeV1(now.Add(-time.Hour)),
			ValidUntil:                       formatTimeV1(now.Add(2 * time.Hour)),
			RequiredIndependentGroups:        2,
		},
		Sources: [2]SourceV1{
			testSource(t, "A", 10, "node-a.example.com", "backend-a.example.net", "8.8.8.8/32", 15169, now),
			testSource(t, "B", 30, "node-b.example.org", "backend-b.example.org", "1.1.1.1/32", 13335, now),
		},
	}
	bundleJSON, signatureA, signatureB := signBundle(t, bundle, securityKey, operationsKey, now.Add(-2*time.Minute))
	return verifierFixture{
		now:           now,
		bundle:        bundle,
		bundleJSON:    bundleJSON,
		trustStore:    store,
		trustJSON:     trustJSON,
		signatureA:    signatureA,
		signatureB:    signatureB,
		securityKey:   securityKey,
		operationsKey: operationsKey,
		config: Config{
			PinnedTrustStoreSHA256: shaText(trustJSON),
			VerifierBuildSHA256:    digestText("verifier-build"),
		},
	}
}

func reviewerKey(keyID, reviewerID, duty, root string, key ed25519.PrivateKey, now time.Time) ReviewerKeyV1 {
	return ReviewerKeyV1{
		KeyID:               keyID,
		ReviewerID:          reviewerID,
		ReviewerDuty:        duty,
		ReviewerTrustRootID: root,
		Algorithm:           SignatureAlgorithmV1,
		PublicKey:           base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		NotBefore:           formatTimeV1(now.Add(-time.Hour)),
		ExpiresAt:           formatTimeV1(now.Add(3 * time.Hour)),
		State:               "ACTIVE",
	}
}

func testSource(t *testing.T, slot string, offset int, hostname, terminal, prefix string, asn uint32, now time.Time) SourceV1 {
	t.Helper()
	lower := strings.ToLower(slot)
	source := SourceV1{
		Slot:                        slot,
		ProviderGroupID:             testUUID(offset),
		ProviderGroupConfigVersion:  uint64(offset),
		ProviderManifestID:          testUUID(offset + 1),
		ProviderManifestVersion:     uint64(offset + 1),
		ProviderManifestSHA256:      digestText("manifest-" + lower),
		ProviderID:                  testUUID(offset + 2),
		EndpointID:                  testUUID(offset + 3),
		EndpointOrigin:              "https://" + hostname,
		CollectorBindingID:          testUUID(offset + 4),
		DatabasePrincipal:           "w2cpay_finality_" + lower + "_login",
		CredentialFingerprintSHA256: digestText("credential-" + lower),
		EvidenceIssuedAt:            formatTimeV1(now.Add(-8 * time.Minute)),
		EvidenceNotBefore:           formatTimeV1(now.Add(-8 * time.Minute)),
		EvidenceExpiresAt:           formatTimeV1(now.Add(2 * time.Hour)),
		EvidenceNonce:               base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(offset)}, 32)),
		LegalEntity: LegalEntityV1{
			EntityID:            "legal-entity-" + lower,
			Jurisdiction:        "jurisdiction-" + lower,
			ControllingEntityID: "legal-controller-" + lower,
			EvidenceIssuerID:    "issuer-" + lower,
			EvidenceSHA256:      digestText("legal-evidence-" + lower),
		},
		Network: NetworkV1{
			PublicIPPrefixes: []string{prefix},
			OriginASN:        asn,
			NetworkOwnerID:   "network-owner-" + lower,
			Region:           "region-" + lower,
			OutboundEgressID: "egress-" + lower,
			EvidenceSHA256:   digestText("network-evidence-" + lower),
		},
		CloudControl: CloudControlV1{
			ProviderName:             "cloud-" + lower,
			AccountOrTenantControlID: "tenant-" + lower,
			ControllingAdminID:       "cloud-admin-" + lower,
			EvidenceSHA256:           digestText("cloud-evidence-" + lower),
		},
		Backend: BackendV1{
			ImplementationID:        "java-tron",
			DeploymentID:            "backend-deployment-" + lower,
			ClusterOrControlPlaneID: "backend-cluster-" + lower,
			EvidenceSHA256:          digestText("backend-evidence-" + lower),
		},
		SubscriptionControl: SubscriptionControlV1{
			APISubscriptionID:         "subscription-" + lower,
			CredentialAdministratorID: "credential-admin-" + lower,
			BillingControlID:          "billing-" + lower,
			EvidenceSHA256:            digestText("subscription-evidence-" + lower),
		},
		CollectorControl: CollectorControlV1{
			CollectorHostID:         "collector-host-" + lower,
			DeploymentControllerID:  "deployment-controller-" + lower,
			ReleaseDeploymentID:     "release-deployment-" + lower,
			ReleaseImageSHA256:      digestText("collector-image-v1"),
			InfrastructureControlID: "infrastructure-control-" + lower,
			DeploymentControlSHA256: digestText("deployment-control-" + lower),
			EvidenceSHA256:          digestText("collector-evidence-" + lower),
		},
	}
	setSourceDNS(t, &source, terminal, prefix)
	source.DNS.Hostname = hostname
	source.DNS.CNAMEChain[0] = hostname
	for index := range source.DNS.ResolverObservations {
		source.DNS.ResolverObservations[index].QueryName = hostname
		source.DNS.ResolverObservations[index].CNAMEChain[0] = hostname
		source.DNS.ResolverObservations[index].ObservedAt = formatTimeV1(now.Add(-8 * time.Minute))
	}
	source.DNS.ObservedAt = formatTimeV1(now.Add(-8 * time.Minute))
	return source
}

func setSourceDNS(t *testing.T, source *SourceV1, terminal, prefix string) {
	t.Helper()
	hostname := source.DNS.Hostname
	if hostname == "" {
		hostname = "placeholder.example.com"
	}
	lower := strings.ToLower(source.Slot)
	chain := []string{hostname, terminal}
	source.Network.PublicIPPrefixes = []string{prefix}
	source.DNS = DNSV1{
		Hostname:       hostname,
		CNAMEChain:     append([]string(nil), chain...),
		TerminalName:   terminal,
		ObservedAt:     "2026-08-04T05:52:00.000000Z",
		EvidenceSHA256: digestText("dns-evidence-" + lower),
		ResolverObservations: []ResolverObservationV1{
			{ResolverID: "resolver-" + lower + "-1", ResolverOperatorID: "resolver-operator-" + lower + "-1", ObservedAt: "2026-08-04T05:52:00.000000Z", QueryName: hostname, CNAMEChain: append([]string(nil), chain...), PublicIPPrefixes: []string{prefix}},
			{ResolverID: "resolver-" + lower + "-2", ResolverOperatorID: "resolver-operator-" + lower + "-2", ObservedAt: "2026-08-04T05:52:00.000000Z", QueryName: hostname, CNAMEChain: append([]string(nil), chain...), PublicIPPrefixes: []string{prefix}},
		},
	}
}

func setDNSObservedAt(source *SourceV1, observedAt time.Time) {
	formatted := formatTimeV1(observedAt)
	source.DNS.ObservedAt = formatted
	for index := range source.DNS.ResolverObservations {
		source.DNS.ResolverObservations[index].ObservedAt = formatted
	}
}

func signBundle(t *testing.T, bundle BundleV1, securityKey, operationsKey ed25519.PrivateKey, signedAt time.Time) ([]byte, []byte, []byte) {
	t.Helper()
	bundleJSON, err := CanonicalBundleV1(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundleDigest := sha256.Sum256(bundleJSON)
	securityEnvelope := SignatureEnvelopeV1{
		Schema: SignatureEnvelopeSchemaV1, VerificationPolicyVersion: PolicyVersionV1,
		BundleSHA256: hex.EncodeToString(bundleDigest[:]), ReviewerID: "reviewer-security",
		ReviewerDuty: "SECURITY", ReviewerTrustRootID: "root-security", KeyID: "key-security-v1",
		Algorithm: SignatureAlgorithmV1, SignedAt: formatTimeV1(signedAt),
	}
	operationsEnvelope := SignatureEnvelopeV1{
		Schema: SignatureEnvelopeSchemaV1, VerificationPolicyVersion: PolicyVersionV1,
		BundleSHA256: hex.EncodeToString(bundleDigest[:]), ReviewerID: "reviewer-operations",
		ReviewerDuty: "OPERATIONS", ReviewerTrustRootID: "root-operations", KeyID: "key-operations-v1",
		Algorithm: SignatureAlgorithmV1, SignedAt: formatTimeV1(signedAt),
	}
	securityMessage, err := signatureMessageV1(securityEnvelope, bundleDigest)
	if err != nil {
		t.Fatal(err)
	}
	operationsMessage, err := signatureMessageV1(operationsEnvelope, bundleDigest)
	if err != nil {
		t.Fatal(err)
	}
	securityEnvelope.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(securityKey, securityMessage))
	operationsEnvelope.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(operationsKey, operationsMessage))
	securityJSON, err := CanonicalSignatureEnvelopeV1(securityEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	operationsJSON, err := CanonicalSignatureEnvelopeV1(operationsEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	return bundleJSON, securityJSON, operationsJSON
}

func privateKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func digestText(label string) string {
	digest := sha256.Sum256([]byte(label))
	return hex.EncodeToString(digest[:])
}

func shaText(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func noncanonicalRawURLAlias(t *testing.T, canonical string) string {
	t.Helper()
	want, err := base64.RawURLEncoding.DecodeString(canonical)
	if err != nil {
		t.Fatal(err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for index := range alphabet {
		candidate := canonical[:len(canonical)-1] + string(alphabet[index])
		if candidate == canonical {
			continue
		}
		decoded, err := base64.RawURLEncoding.DecodeString(candidate)
		if err == nil && bytes.Equal(decoded, want) {
			return candidate
		}
	}
	t.Fatal("could not construct noncanonical raw base64url alias")
	return ""
}

func testUUID(value int) string {
	return fmt.Sprintf("10000000-0000-7000-8000-%012d", value)
}

func replaceOnce(t *testing.T, raw []byte, old, replacement string) []byte {
	t.Helper()
	if !bytes.Contains(raw, []byte(old)) {
		t.Fatalf("fixture does not contain %q", old)
	}
	return bytes.Replace(raw, []byte(old), []byte(replacement), 1)
}
