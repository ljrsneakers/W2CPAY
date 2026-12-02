package finalityprotectedimport

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestBuildAndParseCanonicalV1(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value, raw, err := BuildV1(fixture(now), now)
	if err != nil {
		t.Fatalf("BuildV1: %v", err)
	}
	parsed, err := ParseCanonicalV1(raw, now)
	if err != nil {
		t.Fatalf("ParseCanonicalV1: %v", err)
	}
	if parsed.PackageSHA256 != value.PackageSHA256 || parsed.ImportID != value.ImportID {
		t.Fatal("canonical round trip changed identity")
	}
}

func TestPackageDigestV1OmitsSelfHashMember(t *testing.T) {
	payload := []byte(`{"schema":"x","package_sha256":""}`)
	withoutSelfHash := []byte(`{"schema":"x"}`)
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(DomainV1))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(withoutSelfHash)
	want := hex.EncodeToString(hasher.Sum(nil))
	if got := packageDigest(payload); got != want {
		t.Fatalf("package digest preimage mismatch: got %s want %s", got, want)
	}
	if got := packageDigest(withoutSelfHash); got != "" {
		t.Fatalf("package digest accepted payload without empty terminal self-hash: %s", got)
	}
}

func TestParseCanonicalV1RejectsMutations(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	_, raw, err := BuildV1(fixture(now), now)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string][]byte{
		"whitespace":      append([]byte(" "), raw...),
		"trailing":        append(append([]byte{}, raw...), '\n'),
		"unknown":         bytes.Replace(raw, []byte(`"schema":`), []byte(`"unknown":1,"schema":`), 1),
		"duplicate":       bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"x","schema":`), 1),
		"bad digest":      bytes.Replace(raw, []byte(`"independence_bundle_sha256":"`), []byte(`"independence_bundle_sha256":"0`), 1),
		"padded artifact": bytes.Replace(raw, []byte(`"independence_bundle":"`), []byte(`"independence_bundle":"=`), 1),
	}
	for name, candidate := range tests {
		t.Run(name, func(t *testing.T) {
			if _, parseErr := ParseCanonicalV1(candidate, now); parseErr == nil {
				t.Fatal("mutation accepted")
			}
		})
	}
}

func TestBuildV1RejectsTimeNonceAndArtifactFailures(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	tests := map[string]func(*PackageV1){
		"zero nonce":            func(v *PackageV1) { v.ImportNonce = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) },
		"stale":                 func(v *PackageV1) { v.CreatedAt = stamp(now.Add(-maximumPackageAge - time.Microsecond)) },
		"not active yet":        func(v *PackageV1) { v.NotBefore = stamp(now.Add(time.Microsecond)) },
		"exact margin":          func(v *PackageV1) { v.ExpiresAt = stamp(now.Add(minimumValidity)) },
		"wrong artifact digest": func(v *PackageV1) { v.Stage1ReceiptSHA256 = digest([]byte("other")) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			value := fixture(now)
			mutate(&value)
			if _, _, err := BuildV1(value, now); err == nil {
				t.Fatal("invalid package accepted")
			}
		})
	}
}

func TestVerifyCanonicalCoreV1RejectsUntrustedInputsBeforeArtifacts(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	_, raw, err := BuildV1(fixture(now), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyCanonicalCoreV1(raw, SemanticConfig{
		AnchorTrust: []byte("not-anchor-trust"), HandoffTrust: []byte("not-handoff-trust"),
		CurrentCheckpoint: []byte("not-checkpoint"),
	}, now); err == nil {
		t.Fatal("untrusted semantic inputs accepted")
	}
	tampered := append([]byte{}, raw...)
	tampered[0] = ' '
	if _, err = VerifyCanonicalCoreV1(tampered, SemanticConfig{}, now); err == nil {
		t.Fatal("noncanonical package reached semantic verification")
	}
}

func TestVerifyAdmissionStagesV1RejectsPlaceholderReceipts(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	if _, err := VerifyAdmissionStagesV1(fixture(now), now); err == nil {
		t.Fatal("placeholder stage receipts accepted")
	}
}

func fixture(now time.Time) PackageV1 {
	artifacts := [][]byte{
		[]byte(`{"schema":"bundle"}`), []byte(`{"schema":"stage1"}`),
		[]byte(`{"schema":"live"}`), []byte(`{"schema":"control"}`),
		[]byte(`{"schema":"network"}`), []byte(`{"schema":"second"}`),
		[]byte(`{"schema":"runtime"}`), []byte(`{"schema":"egress"}`),
		[]byte(`{"schema":"egress-network"}`), []byte(`{"schema":"manifest"}`),
		[]byte(`{"schema":"handoff"}`), []byte(`{"schema":"composed"}`),
		[]byte(`{"schema":"previous-floor"}`), []byte(`{"schema":"floor"}`),
		[]byte(`{"schema":"prepare"}`), []byte(`{"schema":"checkpoint"}`),
	}
	encode := func(index int) string { return base64.RawURLEncoding.EncodeToString(artifacts[index]) }
	d := func(index int) string { return digest(artifacts[index]) }
	return PackageV1{
		Schema: SchemaV1, VerificationPolicyVersion: 1, ImportID: "import.20260809.1",
		ImportNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x51}, 32)), Operation: OperationV1,
		CreatedAt: stamp(now.Add(-time.Minute)), NotBefore: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(time.Hour)),
		IndependenceBundle: encode(0), IndependenceBundleSHA256: d(0), Stage1Receipt: encode(1), Stage1ReceiptSHA256: d(1),
		LiveBindingReceipt: encode(2), LiveBindingReceiptSHA256: d(2), SignedControlReceipt: encode(3), SignedControlReceiptSHA256: d(3),
		NetworkProvenanceReceipt: encode(4), NetworkProvenanceReceiptSHA256: d(4), SecondRoutingReceipt: encode(5), SecondRoutingReceiptSHA256: d(5),
		RuntimeBindingReceipt: encode(6), RuntimeBindingReceiptSHA256: d(6), EgressReceipt: encode(7), EgressReceiptSHA256: d(7),
		EgressNetworkReceipt: encode(8), EgressNetworkReceiptSHA256: d(8), AdmissionManifest: encode(9), AdmissionManifestSHA256: d(9),
		HandoffReceipt: encode(10), HandoffReceiptSHA256: d(10), ComposedReceiptFile: encode(11), ComposedReceiptFileSHA256: d(11),
		PreviousFloorStateV5: encode(12), PreviousFloorStateV5SHA256: d(12), FloorStateV5: encode(13), FloorStateV5SHA256: d(13),
		AnchorPrepare: encode(14), AnchorPrepareSHA256: d(14), AnchorCheckpoint: encode(15), AnchorCheckpointSHA256: d(15),
		AnchorTrustStoreSHA256:  digest([]byte("anchor-trust")),
		HandoffTrustStoreSHA256: digest([]byte("handoff-trust")), VerifierBuildSHA256: digest([]byte("verifier-build")),
		ImporterBuildSHA256: digest([]byte("importer-build")), DatabaseTargetSHA256: digest([]byte("database-target")),
	}
}

func digest(value []byte) string   { sum := sha256.Sum256(value); return hex.EncodeToString(sum[:]) }
func stamp(value time.Time) string { return value.UTC().Format(canonicalLayout) }

func TestPackageDoesNotClaimProductionAdmission(t *testing.T) {
	typeText := string(mustBuild(t, fixture(time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC))))
	for _, forbidden := range []string{"payment_authorized", "production_admitted", "live_binding_verified"} {
		if strings.Contains(typeText, forbidden) {
			t.Fatalf("package contains forbidden claim %q", forbidden)
		}
	}
}

func mustBuild(t *testing.T, value PackageV1) []byte {
	t.Helper()
	_, raw, err := BuildV1(value, time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
