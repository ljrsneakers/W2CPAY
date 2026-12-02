package finalityruntime

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
)

func TestTrustStoreAndSignedRuntimeEvidence(t *testing.T) {
	fixture := newFixture(t)
	value, err := ParseCanonicalEvidenceV1(fixture.raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := fixture.verifier.verifyEvidence(fixture.now, fixture.raw, value)
	if err != nil {
		t.Fatal(err)
	}
	if verified.statementSHA256 == "" || verified.signatureSHA256 == "" {
		t.Fatal("missing evidence digests")
	}
}
func TestRuntimeEvidenceRejectsSignatureTimeAndAuthorization(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*runtimeFixture, *EvidenceV1)
		class  FailureClass
	}{{"signature", func(_ *runtimeFixture, value *EvidenceV1) {
		value.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	}, FailureSignature}, {"stale", func(f *runtimeFixture, value *EvidenceV1) {
		value.ObservedAt = formatTime(f.now.Add(-6 * time.Minute))
		f.sign(value)
	}, FailureTimeNonce}, {"slot", func(f *runtimeFixture, value *EvidenceV1) { value.SourceSlot = "B"; f.sign(value) }, FailureSignature}, {"nonce", func(f *runtimeFixture, value *EvidenceV1) { value.ChallengeNonce = "bad"; f.sign(value) }, FailureTimeNonce}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixture(t)
			value, _ := ParseCanonicalEvidenceV1(fixture.raw)
			test.mutate(&fixture, &value)
			raw, _ := CanonicalEvidenceV1(value)
			_, err := fixture.verifier.verifyEvidence(fixture.now, raw, value)
			if err == nil || ClassOf(err) != test.class {
				t.Fatalf("got %v (%s), want %s", err, ClassOf(err), test.class)
			}
		})
	}
}
func TestTrustStoreRejectsPinAndNoncanonicalKey(t *testing.T) {
	fixture := newFixture(t)
	if _, err := NewVerifier(fixture.storeJSON, Config{PinnedTrustStoreSHA256: shaHex([]byte("wrong")), VerifierBuildSHA256: shaHex([]byte("build"))}); ClassOf(err) != FailureTrust {
		t.Fatalf("pin: %v", err)
	}
	fixture.store.Keys[0].PublicKey += "="
	raw, _ := CanonicalTrustStoreV1(fixture.store)
	if _, err := NewVerifier(raw, Config{PinnedTrustStoreSHA256: shaHex(raw), VerifierBuildSHA256: shaHex([]byte("build"))}); ClassOf(err) != FailureTrust {
		t.Fatalf("key: %v", err)
	}
}

func TestVerifyFailsClosedForCancellationAndMalformedPredecessors(t *testing.T) {
	fixture := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.verifier.Verify(ctx, fixture.now, nil, nil, nil, nil, [2][]byte{}); ClassOf(err) != FailureInternal {
		t.Fatalf("cancelled context: %v", err)
	}
	if _, err := fixture.verifier.Verify(context.Background(), fixture.now, []byte(`{}`), []byte(`{}`), []byte(`{}`), []byte(`{}`), [2][]byte{}); ClassOf(err) != FailurePredecessor {
		t.Fatalf("malformed predecessor: %v", err)
	}
}

func TestRuntimeCollisionDimensions(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	left := testEvidence(now, shaHex([]byte("image")))
	right := left
	right.CollectorHostID = "host-b"
	right.DeploymentControllerID = "controller-b"
	right.ReleaseDeploymentID = "release-b"
	right.InfrastructureControlID = "infra-b"
	right.RuntimeNamespaceID = "namespace-b"
	right.OutboundEgressID = "egress-b"
	right.ObservedEgressHostPrefix = "1.1.1.1/32"
	right.PostgresClusterSystemIdentifier = "7523456789012345679"
	right.DatabaseOID = 101
	right.SessionUser = "session-b"
	right.CurrentUser = "session-b"
	right.PostgresTLSServerSPKISHA256 = shaHex([]byte("spki-b"))
	right.ServerAddress = "1.0.0.1"
	right.BackendPID = 1002
	right.BackendStartedAt = formatTime(now.Add(-29 * time.Minute))
	right.FinalityAttestationID = "attestation-b"
	if runtimeCollides(left, right) {
		t.Fatal("independent runtimes collided")
	}
	tests := []struct {
		name   string
		mutate func(*EvidenceV1)
	}{
		{"host", func(v *EvidenceV1) { v.CollectorHostID = left.CollectorHostID }},
		{"controller", func(v *EvidenceV1) { v.DeploymentControllerID = left.DeploymentControllerID }},
		{"release", func(v *EvidenceV1) { v.ReleaseDeploymentID = left.ReleaseDeploymentID }},
		{"infrastructure", func(v *EvidenceV1) { v.InfrastructureControlID = left.InfrastructureControlID }},
		{"namespace", func(v *EvidenceV1) { v.RuntimeNamespaceID = left.RuntimeNamespaceID }},
		{"egress-id", func(v *EvidenceV1) { v.OutboundEgressID = left.OutboundEgressID }},
		{"egress-prefix", func(v *EvidenceV1) { v.ObservedEgressHostPrefix = left.ObservedEgressHostPrefix }},
		{"cluster", func(v *EvidenceV1) { v.PostgresClusterSystemIdentifier = left.PostgresClusterSystemIdentifier }},
		{"database-session", func(v *EvidenceV1) { v.DatabaseOID, v.SessionUser = left.DatabaseOID, left.SessionUser }},
		{"tls-endpoint", func(v *EvidenceV1) {
			v.PostgresTLSServerSPKISHA256, v.ServerAddress = left.PostgresTLSServerSPKISHA256, left.ServerAddress
		}},
		{"backend-session", func(v *EvidenceV1) { v.BackendPID, v.BackendStartedAt = left.BackendPID, left.BackendStartedAt }},
		{"finality", func(v *EvidenceV1) { v.FinalityAttestationID = left.FinalityAttestationID }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := right
			test.mutate(&candidate)
			if !runtimeCollides(left, candidate) {
				t.Fatal("collision accepted")
			}
		})
	}
}

func TestRuntimeEvidenceFieldValidation(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	valid := testEvidence(now, shaHex([]byte("image")))
	if !validRuntimeEvidenceFields(valid) {
		t.Fatal("valid evidence rejected")
	}
	tests := []struct {
		name   string
		mutate func(*EvidenceV1)
	}{
		{"read-only", func(v *EvidenceV1) { v.TransactionReadOnly = true }},
		{"role-drift", func(v *EvidenceV1) { v.CurrentUser = "other" }},
		{"zero-port", func(v *EvidenceV1) { v.ServerPort = 0 }},
		{"noncanonical-server", func(v *EvidenceV1) { v.ServerAddress = "008.008.004.004" }},
		{"link-local-server", func(v *EvidenceV1) { v.ServerAddress = "169.254.1.1" }},
		{"invalid-cluster", func(v *EvidenceV1) { v.PostgresClusterSystemIdentifier = "07523456789012345678" }},
		{"private-egress", func(v *EvidenceV1) { v.ObservedEgressHostPrefix = "10.0.0.1/32" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := valid
			test.mutate(&candidate)
			if validRuntimeEvidenceFields(candidate) {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
}

func TestEgressSeparatedFromEveryProviderEndpoint(t *testing.T) {
	network := finalitynetwork.ReceiptV1{Sources: [2]finalitynetwork.SourceReceiptV1{
		{Prefixes: []finalitynetwork.PrefixReceiptV1{{IPPrefix: "8.8.8.8/32"}}},
		{Prefixes: []finalitynetwork.PrefixReceiptV1{{IPPrefix: "1.1.1.1/32"}}},
	}}
	second := finalitysecondobserver.ReceiptV1{Sources: [2]finalitysecondobserver.SourceReceiptV1{
		{Prefixes: []finalitysecondobserver.PrefixReceiptV1{{HostPrefix: "8.8.8.8/32"}}},
		{Prefixes: []finalitysecondobserver.PrefixReceiptV1{{HostPrefix: "1.1.1.1/32"}}},
	}}
	if !egressSeparatedFromEndpoints("9.9.9.9/32", network, second) {
		t.Fatal("independent egress rejected")
	}
	for _, egress := range []string{"8.8.8.8/32", "1.1.1.1/32"} {
		if egressSeparatedFromEndpoints(egress, network, second) {
			t.Fatalf("provider endpoint reused as egress: %s", egress)
		}
	}
	if egressSeparatedFromEndpoints("10.0.0.1/32", network, second) {
		t.Fatal("private egress accepted")
	}
	brokenNetwork := network
	brokenNetwork.Sources[0].Prefixes[0].IPPrefix = "invalid"
	if egressSeparatedFromEndpoints("9.9.9.9/32", brokenNetwork, second) {
		t.Fatal("invalid predecessor prefix accepted")
	}
}

func TestRuntimeReceiptCanonicalRoundTripAndTamper(t *testing.T) {
	receipt := testReceipt(t)
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalReceiptV1(raw)
	if err != nil || parsed.ReceiptSHA256 != receipt.ReceiptSHA256 {
		t.Fatalf("round trip: %v", err)
	}

	tampered := receipt
	tampered.Sources[0].ServerPort++
	tamperedRaw, _ := json.Marshal(tampered)
	if _, err := ParseCanonicalReceiptV1(tamperedRaw); err == nil {
		t.Fatal("tampered source accepted")
	}

	tampered = receipt
	tampered.ReceiptSHA256 = shaHex([]byte("forged-receipt"))
	tamperedRaw, _ = json.Marshal(tampered)
	if _, err := ParseCanonicalReceiptV1(tamperedRaw); err == nil {
		t.Fatal("tampered receipt digest accepted")
	}
}

func TestRuntimeReceiptRejectsCollisionAndInvalidTime(t *testing.T) {
	receipt := testReceipt(t)
	receipt.Sources[1].ServerAddress = receipt.Sources[0].ServerAddress
	receipt.Sources[1].ServerPort = receipt.Sources[0].ServerPort
	receipt.Sources[1].PostgresTLSServerSPKISHA256 = receipt.Sources[0].PostgresTLSServerSPKISHA256
	receipt = sealTestReceipt(t, receipt)
	if _, err := CanonicalReceiptV1(receipt); err == nil {
		t.Fatal("shared PostgreSQL endpoint accepted")
	}

	receipt = testReceipt(t)
	receipt.Sources[1].EvidenceID = receipt.Sources[0].EvidenceID
	receipt = sealTestReceipt(t, receipt)
	if _, err := CanonicalReceiptV1(receipt); err == nil {
		t.Fatal("duplicate evidence ID accepted")
	}

	receipt = testReceipt(t)
	receipt.Sources[1].ChallengeNonce = receipt.Sources[0].ChallengeNonce
	receipt = sealTestReceipt(t, receipt)
	if _, err := CanonicalReceiptV1(receipt); err == nil {
		t.Fatal("duplicate nonce accepted")
	}

	receipt = testReceipt(t)
	receipt.ValidUntil = formatTime(receiptTime(t, receipt.ObservedAt).Add(3 * time.Minute))
	receipt = sealTestReceipt(t, receipt)
	if _, err := CanonicalReceiptV1(receipt); err == nil {
		t.Fatal("overlong receipt accepted")
	}
}

func testReceipt(t *testing.T) ReceiptV1 {
	t.Helper()
	fixture := newFixture(t)
	value, _ := ParseCanonicalEvidenceV1(fixture.raw)
	verified, err := fixture.verifier.verifyEvidence(fixture.now, fixture.raw, value)
	if err != nil {
		t.Fatal(err)
	}
	left := runtimeSourceReceipt(verified)
	right := left
	right.SourceSlot = "B"
	right.EvidenceID = "runtime-evidence-b"
	right.AttestorID = "runtime-attestor-2"
	right.AttestorTrustRootID = "runtime-root-2"
	right.KeyID = "runtime-key-2"
	right.ChallengeNonce = base64.RawURLEncoding.EncodeToString([]byte("abcdefghijklmnopqrstuvwxyzABCDEF"))
	right.CollectorHostID = "host-b"
	right.DeploymentControllerID = "controller-b"
	right.ReleaseDeploymentID = "release-b"
	right.InfrastructureControlID = "infra-b"
	right.RuntimeNamespaceID = "namespace-b"
	right.OutboundEgressID = "egress-b"
	right.ObservedEgressHostPrefix = "1.1.1.1/32"
	right.PostgresClusterSystemIdentifier = "7523456789012345679"
	right.DatabaseOID = 101
	right.SessionUser = "session-b"
	right.BackendPID = 1002
	right.BackendStartedAt = formatTime(fixture.now.Add(-29 * time.Minute))
	right.PostgresTLSServerSPKISHA256 = shaHex([]byte("pg-spki-b"))
	right.ServerAddress = "1.0.0.1"
	right.ServerPort = 5433
	right.FinalityAttestationID = "attestation-b"
	right.ProviderObservationSHA256 = shaHex([]byte("observation-b"))
	right.StatementSHA256 = shaHex([]byte("statement-b"))
	right.SignatureSHA256 = shaHex([]byte("signature-b"))
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: shaHex([]byte("s1")), Stage2B1ReceiptSHA256: shaHex([]byte("s2b1")), Stage2B1BReceiptSHA256: shaHex([]byte("s2b1b")), Stage2B2AReceiptSHA256: shaHex([]byte("s2b2a")), Stage1Nonce: value.ChallengeNonce, TrustStoreSHA256: fixture.verifier.trustStoreSHA256, VerifierBuildSHA256: fixture.verifier.buildSHA256, CorrelatedReleaseImage: true, CorrelatedCollectorBuild: true, Sources: [2]SourceReceiptV1{left, right}, ObservedAt: formatTime(fixture.now), ValidFrom: formatTime(fixture.now), ValidUntil: formatTime(fixture.now.Add(2 * time.Minute))}
	return sealTestReceipt(t, receipt)
}

func sealTestReceipt(t *testing.T, receipt ReceiptV1) ReceiptV1 {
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

func receiptTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, ok := parseTime(value)
	if !ok {
		t.Fatal("invalid fixture time")
	}
	return parsed
}

type runtimeFixture struct {
	now       time.Time
	private   ed25519.PrivateKey
	store     TrustStoreV1
	storeJSON []byte
	verifier  *Verifier
	raw       []byte
}

func newFixture(t *testing.T) runtimeFixture {
	t.Helper()
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	seed := sha256.Sum256([]byte("runtime-key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	public := private.Public().(ed25519.PublicKey)
	image := shaHex([]byte("image"))
	store := TrustStoreV1{Schema: TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1, IssuedAt: formatTime(now.Add(-time.Hour)), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(time.Hour)), Keys: []AttestorKeyV1{{KeyID: "runtime-key-1", AttestorID: "runtime-attestor-1", AttestorTrustRootID: "runtime-root-1", AllowedSourceSlots: []string{"A"}, AllowedDeploymentControllerIDs: []string{"controller-a"}, AllowedReleaseImageSHA256: []string{image}, Algorithm: SignatureAlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(public), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(time.Hour)), RevocationSequence: 1, State: "ACTIVE"}}}
	storeJSON, _ := CanonicalTrustStoreV1(store)
	verifier, err := NewVerifier(storeJSON, Config{PinnedTrustStoreSHA256: shaHex(storeJSON), VerifierBuildSHA256: shaHex([]byte("build"))})
	if err != nil {
		t.Fatal(err)
	}
	fixture := runtimeFixture{now: now, private: private, store: store, storeJSON: storeJSON, verifier: verifier}
	value := testEvidence(now, image)
	fixture.sign(&value)
	fixture.raw, _ = CanonicalEvidenceV1(value)
	return fixture
}
func (f *runtimeFixture) sign(value *EvidenceV1) {
	value.Signature = ""
	message, _ := signatureMessage(*value)
	value.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.private, message))
}
func testEvidence(now time.Time, image string) EvidenceV1 {
	return EvidenceV1{Schema: EvidenceSchemaV1, VerificationPolicyVersion: 1, EvidenceID: "runtime-evidence-a", SourceSlot: "A", ChallengeNonce: base64.RawURLEncoding.EncodeToString([]byte("12345678901234567890123456789012")), Stage1BundleSHA256: shaHex([]byte("s1")), Stage2B1ReceiptSHA256: shaHex([]byte("s2b1")), Stage2B1BReceiptSHA256: shaHex([]byte("s2b1b")), Stage2B2AReceiptSHA256: shaHex([]byte("s2b2a")), ProviderGroupID: "group-a", ProviderManifestID: "manifest-a", ProviderManifestVersion: 1, EndpointID: "endpoint-a", CollectorBindingID: "binding-a", CollectorHostID: "host-a", DeploymentControllerID: "controller-a", ReleaseDeploymentID: "release-a", ReleaseImageSHA256: image, InfrastructureControlID: "infra-a", ProcessExecutableSHA256: shaHex([]byte("exe")), CollectorBuildSHA256: shaHex([]byte("collector")), ProcessStartedAt: formatTime(now.Add(-time.Hour)), BootSessionID: "boot-session-a", RuntimeNamespaceID: "namespace-a", OutboundEgressID: "egress-a", ObservedEgressHostPrefix: "8.8.8.8/32", EgressOriginASN: 15169, EgressNetworkOwnerID: "rir:arin.net:net-a", PostgresTLSServerSPKISHA256: shaHex([]byte("pg-spki")), PostgresClusterSystemIdentifier: "7523456789012345678", PostgresTimelineID: 1, DatabaseOID: 100, DatabaseName: "w2cpay", SessionUser: "session-a", CurrentUser: "session-a", ApplicationName: "collector-a", BackendPID: 1001, BackendStartedAt: formatTime(now.Add(-30 * time.Minute)), ServerAddress: "8.8.4.4", ServerPort: 5432, TransactionReadOnly: false, FinalityAttestationID: "attestation-a", BlockchainTransactionID: "transaction-a", ProviderObservationSHA256: shaHex([]byte("observation")), FinalityObservedAt: formatTime(now.Add(-time.Minute)), AttestorID: "runtime-attestor-1", AttestorTrustRootID: "runtime-root-1", KeyID: "runtime-key-1", Algorithm: SignatureAlgorithmV1, IssuedAt: formatTime(now.Add(-time.Minute)), NotBefore: formatTime(now.Add(-time.Minute)), ExpiresAt: formatTime(now.Add(5 * time.Minute)), ObservedAt: formatTime(now.Add(-time.Minute))}
}
