package finalityanchorwitnessrestorev2

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func manifestFieldsFixtureV2() ReconciliationManifestFieldsV2 {
	d := func(c string) string { return strings.Repeat(c, 64) }
	return ReconciliationManifestFieldsV2{
		DeploymentRootID: "deployment.candidate", ExternalIncarnation: 12,
		BackupIdentitySHA256: d("1"), DatabaseClusterIdentitySHA256: d("2"), PrincipalID: "principal.candidate",
		WitnessAuthorizationGeneration: 7, WitnessPolicyRevision: 19, WitnessPolicySHA256: d("3"),
		EndpointManifestSHA256: d("4"), ServerCAGeneration: 5, ServerCABundleSHA256: d("5"),
		ClientMappingGeneration: 8, ClientCertificateSPKISHA256: d("6"), UnresolvedIntentsSHA256: d("7"),
		DispatchFencesSHA256: d("8"), AdmissionHighWaterSHA256: d("9"), WitnessResultsHighWaterSHA256: d("a"),
		EvidenceIssuedAtUnixMicros: 1700000000000000, EvidenceValidThroughUnixMicros: 1700000060000000,
	}
}

func TestReconciliationManifestRoundTripAndDefensiveCopyV2(t *testing.T) {
	v, err := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := v.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := v.SHA256V2()
	if err != nil || digest != digestBytesV2(raw) {
		t.Fatalf("digest=%s err=%v", digest, err)
	}
	parsed, err := ParseCanonicalReconciliationManifestV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := parsed.FieldsV2()
	if err != nil || fields != manifestFieldsFixtureV2() {
		t.Fatalf("fields=%+v err=%v", fields, err)
	}
	raw[0] = 'x'
	copy2, err := parsed.CanonicalCopyV2()
	if err != nil || copy2[0] != '{' {
		t.Fatalf("alias escaped: %q %v", copy2, err)
	}
}

func TestReconciliationManifestRejectsNoncanonicalAndInvalidV2(t *testing.T) {
	valid, _ := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	raw, _ := valid.CanonicalCopyV2()
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	document["unknown"] = true
	unknown, _ := json.Marshal(document)
	cases := [][]byte{nil, append(bytes.Clone(raw), '\n'), unknown, []byte(`{"schema":"wrong"}`)}
	for _, candidate := range cases {
		if _, err := ParseCanonicalReconciliationManifestV2(candidate); !errors.Is(err, ErrRestoreManifestV2) {
			t.Fatalf("accepted %q: %v", candidate, err)
		}
	}
	bad := manifestFieldsFixtureV2()
	bad.ExternalIncarnation = 0
	if _, err := NewReconciliationManifestV2(bad); !errors.Is(err, ErrRestoreManifestV2) {
		t.Fatalf("zero incarnation: %v", err)
	}
	bad = manifestFieldsFixtureV2()
	bad.EvidenceValidThroughUnixMicros = bad.EvidenceIssuedAtUnixMicros
	if _, err := NewReconciliationManifestV2(bad); !errors.Is(err, ErrRestoreManifestV2) {
		t.Fatalf("invalid horizon: %v", err)
	}
}

func TestRestorePhaseIsMonotonicV2(t *testing.T) {
	order := []RestorePhaseV2{RestoreDisabledV2, RestoreReconcilingV2, RestoreReconciledV2, RestoreEnabledV2}
	for index, phase := range order {
		if string(phase) == "" || index > 0 && phase == order[index-1] {
			t.Fatalf("bad phase ordering: %v", order)
		}
	}
}
