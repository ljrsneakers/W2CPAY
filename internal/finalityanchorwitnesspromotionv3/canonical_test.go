package finalityanchorwitnesspromotionv3

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

func manifestFixtureV3(t *testing.T) finalityanchorwitnessrestorev2.ReconciliationManifestV2 {
	t.Helper()
	d := func(c string) string { return strings.Repeat(c, 64) }
	value, err := finalityanchorwitnessrestorev2.NewReconciliationManifestV2(finalityanchorwitnessrestorev2.ReconciliationManifestFieldsV2{
		DeploymentRootID: "deployment.candidate", ExternalIncarnation: 12,
		BackupIdentitySHA256: d("1"), DatabaseClusterIdentitySHA256: d("2"), PrincipalID: "principal.candidate",
		WitnessAuthorizationGeneration: 9, WitnessPolicyRevision: 19, WitnessPolicySHA256: d("3"), EndpointManifestSHA256: d("4"),
		ServerCAGeneration: 5, ServerCABundleSHA256: d("5"), ClientMappingGeneration: 8, ClientCertificateSPKISHA256: d("6"),
		UnresolvedIntentsSHA256: d("7"), DispatchFencesSHA256: d("8"), AdmissionHighWaterSHA256: d("9"), WitnessResultsHighWaterSHA256: d("a"),
		EvidenceIssuedAtUnixMicros: 100, EvidenceValidThroughUnixMicros: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func requestFixtureV3(t *testing.T, manifest finalityanchorwitnessrestorev2.ReconciliationManifestV2) AdvanceRequestV3 {
	t.Helper()
	sha, _ := manifest.SHA256V2()
	value, err := NewAdvanceRequestV3(AdvanceRequestFieldsV3{DeploymentRootID: "deployment.candidate", PrincipalID: "principal.candidate", ExternalIncarnation: 12, PreviousClusterEpoch: 7, NewClusterEpoch: 8, PreviousAuthorizationGeneration: 8, NewAuthorizationGeneration: 9, RestoreManifestSHA256: sha, NonceSHA256: strings.Repeat("b", 64)})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestSignedAdvanceBindsExactRestoreManifestV3(t *testing.T) {
	manifest := manifestFixtureV3(t)
	request := requestFixtureV3(t, manifest)
	requestRaw, err := request.CanonicalCopyV3()
	if err != nil {
		t.Fatal(err)
	}
	parsedRequest, err := ParseCanonicalAdvanceRequestV3(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw[0] = 'x'
	defensive, _ := parsedRequest.CanonicalCopyV3()
	if !bytes.Equal(defensive, request.raw) {
		t.Fatal("request alias escaped")
	}
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	receipt, err := NewAdvanceReceiptV3(request, "witness.key.1", 200, 800, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := receipt.CanonicalCopyV3()
	parsed, err := ParseCanonicalAdvanceReceiptV3(raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyAdvanceReceiptV3(parsed, "witness.key.1", publicKey, manifest, 300)
	if err != nil {
		t.Fatal(err)
	}
	bound, key, at, through, err := verified.SnapshotV3()
	fields, _ := bound.FieldsV3()
	if err != nil || key != "witness.key.1" || at != 300 || through != 800 || fields.NewAuthorizationGeneration != 9 {
		t.Fatalf("snapshot=%+v %s %d %d %v", fields, key, at, through, err)
	}
}

func TestAdvanceRejectsTamperStaleAndWrongManifestV3(t *testing.T) {
	manifest := manifestFixtureV3(t)
	request := requestFixtureV3(t, manifest)
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	receipt, _ := NewAdvanceReceiptV3(request, "witness.key.1", 200, 800, privateKey)
	_, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	badSignature, _ := NewAdvanceReceiptV3(request, "witness.key.1", 200, 800, otherPrivateKey)
	if _, err := VerifyAdvanceReceiptV3(badSignature, "witness.key.1", publicKey, manifest, 300); err == nil {
		t.Fatal("bad signature accepted")
	}
	if _, err := VerifyAdvanceReceiptV3(receipt, "witness.key.2", publicKey, manifest, 300); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := VerifyAdvanceReceiptV3(receipt, "witness.key.1", publicKey, manifest, 800); err == nil {
		t.Fatal("expired receipt accepted")
	}
	wrong := manifestFixtureV3(t)
	raw, _ := wrong.CanonicalCopyV2()
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	doc["external_incarnation"] = float64(13)
	modified, _ := json.Marshal(doc)
	wrong, _ = finalityanchorwitnessrestorev2.ParseCanonicalReconciliationManifestV2(modified)
	if _, err := VerifyAdvanceReceiptV3(receipt, "witness.key.1", publicKey, wrong, 300); err == nil {
		t.Fatal("wrong manifest accepted")
	}
	receiptRaw, _ := receipt.CanonicalCopyV3()
	receiptRaw[len(receiptRaw)-2] ^= 1
	if _, err := ParseCanonicalAdvanceReceiptV3(receiptRaw); err == nil {
		t.Fatal("tampered receipt accepted")
	}
	requestRaw, _ := request.CanonicalCopyV3()
	requestRaw = append(requestRaw, '\n')
	if _, err := ParseCanonicalAdvanceRequestV3(requestRaw); err == nil {
		t.Fatal("noncanonical request accepted")
	}
	if _, err := NewAdvanceRequestV3(AdvanceRequestFieldsV3{DeploymentRootID: "deployment.candidate", PrincipalID: "principal.candidate", ExternalIncarnation: 12, PreviousClusterEpoch: 8, NewClusterEpoch: 8, PreviousAuthorizationGeneration: 8, NewAuthorizationGeneration: 9, RestoreManifestSHA256: strings.Repeat("a", 64), NonceSHA256: strings.Repeat("b", 64)}); err == nil {
		t.Fatal("nonmonotonic epoch accepted")
	}
}
