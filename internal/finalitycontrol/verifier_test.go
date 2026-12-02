package finalitycontrol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
)

func TestVerifierAcceptsEightBoundSignedStatements(t *testing.T) {
	fixture := newControlFixture(t)
	receipt, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON, fixture.statements)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Schema != ReceiptSchemaV1 || receipt.ReceiptSHA256 == "" || receipt.Sources[0].Slot != "A" || receipt.Sources[1].Slot != "B" {
		t.Fatalf("unexpected receipt: %#v", receipt)
	}
	if _, err := CanonicalReceiptV1(receipt); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierRejectsSignatureReplayAndOrderFailures(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*controlFixture)
		class  FailureClass
	}{
		{"signature mutation", func(f *controlFixture) {
			raw := append([]byte{}, f.statements[0]...)
			raw[len(raw)-3] ^= 1
			f.statements[0] = raw
		}, FailureSignature},
		{"duplicate nonce", func(f *controlFixture) {
			first, _ := ParseCanonicalEvidenceV1(f.statements[0])
			second, _ := ParseCanonicalEvidenceV1(f.statements[1])
			second.ChallengeNonce = first.ChallengeNonce
			f.statements[1] = f.sign(t, second)
		}, FailureTimeNonce},
		{"reordered dimensions", func(f *controlFixture) { f.statements[0], f.statements[1] = f.statements[1], f.statements[0] }, FailureCanonical},
		{"unauthorized slot", func(f *controlFixture) {
			key := f.store.Keys[0]
			key.AllowedSourceSlots = []string{"A"}
			f.store.Keys[0] = key
			f.rebuildVerifier(t)
		}, FailureSignature},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newControlFixture(t)
			test.mutate(&fixture)
			_, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON, fixture.statements)
			if err == nil || ClassOf(err) != test.class {
				t.Fatalf("got %v (%s), want %s", err, ClassOf(err), test.class)
			}
		})
	}
}

func TestVerifierRejectsClaimMismatchAndControlCollision(t *testing.T) {
	fixture := newControlFixture(t)
	value, _ := ParseCanonicalEvidenceV1(fixture.statements[1])
	value.CloudClaims.ControllingAdminID = "wrong-admin"
	fixture.statements[1] = fixture.sign(t, value)
	if _, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON, fixture.statements); ClassOf(err) != FailureClaim {
		t.Fatalf("want claim failure, got %v", err)
	}

	collisions := []struct {
		name   string
		mutate func(*finalityadmission.SourceV1, finalityadmission.SourceV1)
	}{
		{"legal entity", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.LegalEntity.EntityID = a.LegalEntity.EntityID
		}},
		{"legal controller", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.LegalEntity.ControllingEntityID = a.LegalEntity.ControllingEntityID
		}},
		{"cloud tenant", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.CloudControl.AccountOrTenantControlID = a.CloudControl.AccountOrTenantControlID
		}},
		{"cloud admin", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.CloudControl.ControllingAdminID = a.CloudControl.ControllingAdminID
		}},
		{"subscription", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.SubscriptionControl.APISubscriptionID = a.SubscriptionControl.APISubscriptionID
		}},
		{"credential admin", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.SubscriptionControl.CredentialAdministratorID = a.SubscriptionControl.CredentialAdministratorID
		}},
		{"billing", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.SubscriptionControl.BillingControlID = a.SubscriptionControl.BillingControlID
		}},
		{"deployment", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.Backend.DeploymentID = a.Backend.DeploymentID
		}},
		{"cluster", func(b *finalityadmission.SourceV1, a finalityadmission.SourceV1) {
			b.Backend.ClusterOrControlPlaneID = a.Backend.ClusterOrControlPlaneID
		}},
	}
	for _, collision := range collisions {
		t.Run(collision.name, func(t *testing.T) {
			fixture := newControlFixture(t)
			collision.mutate(&fixture.bundle.Sources[1], fixture.bundle.Sources[0])
			fixture.rebind(t)
			if _, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON, fixture.statements); ClassOf(err) != FailureCollision {
				t.Fatalf("want collision, got %v", err)
			}
		})
	}
}

func TestVerifierRejectsTimeKeyAndEncodingFailures(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*controlFixture)
		class  FailureClass
	}{
		{"stale observation", func(f *controlFixture) {
			value, _ := ParseCanonicalEvidenceV1(f.statements[0])
			value.ObservedAt = formatTime(f.now.Add(-16 * time.Minute))
			f.statements[0] = f.sign(t, value)
		}, FailureTimeNonce},
		{"expired evidence", func(f *controlFixture) {
			value, _ := ParseCanonicalEvidenceV1(f.statements[0])
			value.ExpiresAt = formatTime(f.now.Add(30 * time.Second))
			f.statements[0] = f.sign(t, value)
		}, FailureTimeNonce},
		{"unknown key", func(f *controlFixture) {
			value, _ := ParseCanonicalEvidenceV1(f.statements[0])
			value.KeyID = "unknown-key"
			f.statements[0] = f.sign(t, value)
		}, FailureSignature},
		{"expired key", func(f *controlFixture) {
			f.store.Keys[0].ExpiresAt = formatTime(f.now.Add(-time.Second))
			f.rebuildVerifier(t)
		}, FailureTimeNonce},
		{"padded signature", func(f *controlFixture) {
			value, _ := ParseCanonicalEvidenceV1(f.statements[0])
			value.Signature += "="
			raw, _ := CanonicalEvidenceV1(value)
			f.statements[0] = raw
		}, FailureSignature},
		{"duplicate evidence id", func(f *controlFixture) {
			first, _ := ParseCanonicalEvidenceV1(f.statements[0])
			second, _ := ParseCanonicalEvidenceV1(f.statements[1])
			second.EvidenceID = first.EvidenceID
			f.statements[1] = f.sign(t, second)
		}, FailureTimeNonce},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newControlFixture(t)
			test.mutate(&fixture)
			_, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON, fixture.statements)
			if err == nil || ClassOf(err) != test.class {
				t.Fatalf("got %v (%s), want %s", err, ClassOf(err), test.class)
			}
		})
	}
}

func TestReceiptRejectsCanonicalTamperAndContextCancellation(t *testing.T) {
	fixture := newControlFixture(t)
	receipt, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON, fixture.statements)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCanonicalReceiptV1(raw); err != nil {
		t.Fatal(err)
	}
	receipt.CorrelatedIssuer = !receipt.CorrelatedIssuer
	tampered, _ := json.Marshal(receipt)
	if _, err := ParseCanonicalReceiptV1(tampered); err == nil {
		t.Fatal("receipt tamper accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.verifier.Verify(ctx, fixture.now, fixture.bundleJSON, fixture.networkJSON, fixture.statements); ClassOf(err) != FailureInternal {
		t.Fatalf("cancelled context: %v", err)
	}
}

func TestNewVerifierRejectsTrustStorePinAndNoncanonicalPublicKey(t *testing.T) {
	fixture := newControlFixture(t)
	raw, _ := CanonicalTrustStoreV1(fixture.store)
	if _, err := NewVerifier(raw, Config{PinnedTrustStoreSHA256: digestBytes([]byte("wrong")), VerifierBuildSHA256: digestBytes([]byte("build"))}); ClassOf(err) != FailureTrust {
		t.Fatalf("pin mismatch: %v", err)
	}
	fixture.store.Keys[0].PublicKey += "="
	raw, _ = CanonicalTrustStoreV1(fixture.store)
	if _, err := NewVerifier(raw, Config{PinnedTrustStoreSHA256: digestBytes(raw), VerifierBuildSHA256: digestBytes([]byte("build"))}); ClassOf(err) != FailureTrust {
		t.Fatalf("padded key: %v", err)
	}
}

type controlFixture struct {
	t           *testing.T
	now         time.Time
	private     ed25519.PrivateKey
	store       TrustStoreV1
	verifier    *Verifier
	bundle      finalityadmission.BundleV1
	bundleJSON  []byte
	network     finalitynetwork.ReceiptV1
	networkJSON []byte
	statements  [][]byte
}

func newControlFixture(t *testing.T) controlFixture {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	seed := sha256.Sum256([]byte("w2cpay-finality-control-test-key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	public := private.Public().(ed25519.PublicKey)
	store := TrustStoreV1{Schema: TrustStoreSchemaV1, VerificationPolicyVersion: PolicyVersionV1, StoreID: "control-store-1", IssuedAt: formatTime(now.Add(-time.Hour)), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(time.Hour)), Keys: []IssuerKeyV1{{KeyID: "issuer-key-1", IssuerID: "issuer-1", IssuerTrustRootID: "issuer-root-1", AllowedDimensions: []string{DimensionBackend, DimensionCloud, DimensionLegal, DimensionSubscription}, AllowedSourceSlots: []string{"A", "B"}, Algorithm: SignatureAlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(public), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(time.Hour)), State: "ACTIVE"}}}
	f := controlFixture{t: t, now: now, private: private, store: store}
	f.bundle = finalityadmission.BundleV1{Schema: finalityadmission.BundleSchemaV1, VerificationPolicyVersion: 1, Nonce: nonce(90), Sources: [2]finalityadmission.SourceV1{testControlSource("A", "a"), testControlSource("B", "b")}}
	f.rebuildVerifier(t)
	f.rebind(t)
	return f
}

func (f *controlFixture) rebuildVerifier(t *testing.T) {
	raw, err := CanonicalTrustStoreV1(f.store)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(raw, Config{PinnedTrustStoreSHA256: digestBytes(raw), VerifierBuildSHA256: digestBytes([]byte("build"))})
	if err != nil {
		t.Fatal(err)
	}
	f.verifier = verifier
}

func (f *controlFixture) rebind(t *testing.T) {
	var err error
	f.bundleJSON, err = finalityadmission.CanonicalBundleV1(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundleSHA := digestBytes(f.bundleJSON)
	f.network = testNetworkReceipt(f.now, f.bundle.Nonce, bundleSHA)
	f.networkJSON, err = finalitynetwork.CanonicalReceiptV1(f.network)
	if err != nil {
		t.Fatal(err)
	}
	f.statements = nil
	for index, order := range evidenceOrder {
		source := f.bundle.Sources[0]
		if order.slot == "B" {
			source = f.bundle.Sources[1]
		}
		value := evidenceFor(source, order.dimension, bundleSHA, f.network.ReceiptSHA256, f.now, index)
		f.statements = append(f.statements, f.sign(t, value))
	}
}

func (f *controlFixture) sign(t *testing.T, value EvidenceV1) []byte {
	value.Signature = ""
	message, err := signatureMessage(value)
	if err != nil {
		t.Fatal(err)
	}
	value.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.private, message))
	raw, err := CanonicalEvidenceV1(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testControlSource(slot, suffix string) finalityadmission.SourceV1 {
	endpoint := "20000000-0000-7000-8000-000000000013"
	if slot == "B" {
		endpoint = "20000000-0000-7000-8000-000000000033"
	}
	return finalityadmission.SourceV1{Slot: slot, ProviderGroupID: "group-" + suffix, ProviderManifestID: "manifest-" + suffix, ProviderManifestVersion: 1, EndpointID: endpoint,
		DNS:                 finalityadmission.DNSV1{CNAMEChain: []string{"node-" + suffix + ".example.com"}, ResolverObservations: []finalityadmission.ResolverObservationV1{{CNAMEChain: []string{"node-" + suffix + ".example.com"}, PublicIPPrefixes: []string{"8.8.8.8/32"}}, {CNAMEChain: []string{"node-" + suffix + ".example.com"}, PublicIPPrefixes: []string{"8.8.8.8/32"}}}},
		Network:             finalityadmission.NetworkV1{PublicIPPrefixes: []string{"8.8.8.8/32"}},
		LegalEntity:         finalityadmission.LegalEntityV1{EntityID: "entity-" + suffix, Jurisdiction: "jurisdiction-" + suffix, ControllingEntityID: "controller-" + suffix, EvidenceIssuerID: "issuer-1"},
		CloudControl:        finalityadmission.CloudControlV1{ProviderName: "cloud-" + suffix, AccountOrTenantControlID: "tenant-" + suffix, ControllingAdminID: "admin-" + suffix},
		SubscriptionControl: finalityadmission.SubscriptionControlV1{APISubscriptionID: "subscription-" + suffix, CredentialAdministratorID: "credential-admin-" + suffix, BillingControlID: "billing-" + suffix},
		Backend:             finalityadmission.BackendV1{ImplementationID: "java-tron", DeploymentID: "deployment-" + suffix, ClusterOrControlPlaneID: "cluster-" + suffix}}
}

func evidenceFor(source finalityadmission.SourceV1, dimension, bundleSHA, networkSHA string, now time.Time, index int) EvidenceV1 {
	value := EvidenceV1{Schema: EvidenceSchemaV1, VerificationPolicyVersion: 1, EvidenceID: "evidence-" + string(rune('a'+index)), Dimension: dimension, SourceSlot: source.Slot, ProviderGroupID: source.ProviderGroupID, ProviderManifestID: source.ProviderManifestID, ProviderManifestVersion: source.ProviderManifestVersion, EndpointID: source.EndpointID, Stage1BundleSHA256: bundleSHA, Stage2B1ReceiptSHA256: networkSHA, IssuerID: "issuer-1", IssuerTrustRootID: "issuer-root-1", KeyID: "issuer-key-1", Algorithm: SignatureAlgorithmV1, IssuedAt: formatTime(now.Add(-time.Minute)), NotBefore: formatTime(now.Add(-time.Minute)), ExpiresAt: formatTime(now.Add(20 * time.Minute)), ObservedAt: formatTime(now.Add(-time.Minute)), ChallengeNonce: nonce(index + 1), SourceEvidenceSHA256: digestBytes([]byte{byte(index + 1)})}
	switch dimension {
	case DimensionLegal:
		value.LegalClaims = &LegalClaimsV1{source.LegalEntity.EntityID, source.LegalEntity.Jurisdiction, source.LegalEntity.ControllingEntityID, source.LegalEntity.EvidenceIssuerID}
	case DimensionCloud:
		value.CloudClaims = &CloudClaimsV1{source.CloudControl.ProviderName, source.CloudControl.AccountOrTenantControlID, source.CloudControl.ControllingAdminID}
	case DimensionSubscription:
		value.SubscriptionClaims = &SubscriptionClaimsV1{source.SubscriptionControl.APISubscriptionID, source.SubscriptionControl.CredentialAdministratorID, source.SubscriptionControl.BillingControlID}
	case DimensionBackend:
		value.BackendClaims = &BackendClaimsV1{source.Backend.ImplementationID, source.Backend.DeploymentID, source.Backend.ClusterOrControlPlaneID}
	}
	return value
}

func testNetworkReceipt(now time.Time, stage1Nonce, bundleSHA string) finalitynetwork.ReceiptV1 {
	makeSource := func(slot, endpoint, host, ip, route, service, handle, start, end string, asn uint32) finalitynetwork.SourceReceiptV1 {
		prefix := finalitynetwork.PrefixReceiptV1{IPPrefix: ip, RoutedPrefix: route, OriginASN: asn, ASNHolderSHA256: digestBytes([]byte("holder-" + slot)), BGPEvidenceSHA256: digestBytes([]byte("bgp-" + slot)), RPKIStatus: "valid", RPKIEvidenceSHA256: digestBytes([]byte("rpki-" + slot)), RDAPServiceHost: service, RDAPHandle: handle, NetworkOwnerID: "rir:" + service + ":" + handle, RDAPStartAddress: start, RDAPEndAddress: end, RDAPEvidenceSHA256: digestBytes([]byte("rdap-" + slot)), BGPObservedAt: formatTime(now), RPKIObservedAt: formatTime(now), RDAPObservedAt: formatTime(now)}
		value := finalitynetwork.SourceReceiptV1{Slot: slot, EndpointID: endpoint, Hostname: host, OriginASN: asn, NetworkOwnerID: prefix.NetworkOwnerID, Prefixes: []finalitynetwork.PrefixReceiptV1{prefix}}
		copyValue := value
		copyValue.SourceSHA256 = ""
		raw, _ := json.Marshal(copyValue)
		value.SourceSHA256 = domainHash(finalitynetwork.SourceDomainV1, trimLastEmptyField(raw, `,"source_sha256":""}`))
		return value
	}
	receipt := finalitynetwork.ReceiptV1{Schema: finalitynetwork.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: bundleSHA, Stage2AReceiptSHA256: digestBytes([]byte("stage2a")), Stage1Nonce: stage1Nonce, ObservationOperator: finalitynetwork.ObserverRIPEStatV1, IANAIPv4BootstrapSHA256: finalitynetwork.IANAIPv4BootstrapSHA256V1, IANAIPv6BootstrapSHA256: finalitynetwork.IANAIPv6BootstrapSHA256V1, Sources: [2]finalitynetwork.SourceReceiptV1{makeSource("A", "20000000-0000-7000-8000-000000000013", "a.example.com", "8.8.8.8/32", "8.8.8.0/24", "arin.net", "net-a", "8.8.8.0", "8.8.8.255", 15169), makeSource("B", "20000000-0000-7000-8000-000000000033", "b.example.com", "1.1.1.1/32", "1.1.1.0/24", "apnic.net", "net-b", "1.1.1.0", "1.1.1.255", 13335)}, SingleRoutingObserverLimit: true, VerifierBuildSHA256: digestBytes([]byte("network-build")), ObservedAt: formatTime(now), ValidFrom: formatTime(now), ValidUntil: formatTime(now.Add(5 * time.Minute))}
	copyValue := receipt
	copyValue.ReceiptSHA256 = ""
	raw, _ := json.Marshal(copyValue)
	receipt.ReceiptSHA256 = domainHash(finalitynetwork.ReceiptDomainV1, trimLastEmptyField(raw, `,"receipt_sha256":""}`))
	return receipt
}

func nonce(value int) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(value)}, 32))
}
