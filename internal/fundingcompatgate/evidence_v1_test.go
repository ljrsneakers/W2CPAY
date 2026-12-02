package fundingcompatgate

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

func fixtureCandidateV1() CandidateEvidenceV1 {
	digests := make(map[string]string, len(digestKeysV1))
	for index, key := range digestKeysV1 {
		digests[key] = expectedDigestValuesV1[index]
	}
	image := ImageIdentityV1{
		OCIIndexDigest:         "sha256:" + fmt.Sprintf("%064x", 7),
		PlatformManifestDigest: "sha256:" + fmt.Sprintf("%064x", 8),
		OS:                     "linux",
		Architecture:           "amd64",
	}
	return CandidateEvidenceV1{
		CompatibilitySQLSHA256: fmt.Sprintf("%064x", 1),
		SQL086SHA256:           fmt.Sprintf("%064x", 2),
		MigrationsSHA256:       fmt.Sprintf("%064x", 3),
		RunnerSHA256:           fmt.Sprintf("%064x", 4),
		BuildManifestSHA256:    fmt.Sprintf("%064x", 5),
		RuntimeManifestSHA256:  fmt.Sprintf("%064x", 6),
		MigrationFiles:         54,
		BuildFiles:             112,
		RuntimeFiles:           23,
		ServerVersionNum:       160014,
		SchemaVersion:          54,
		PostgresImage:          image,
		BuilderImage: ImageIdentityV1{
			OCIIndexDigest:         "sha256:" + fmt.Sprintf("%064x", 9),
			PlatformManifestDigest: "sha256:" + fmt.Sprintf("%064x", 10),
			OS:                     "linux",
			Architecture:           "amd64",
		},
		ToolsImageID:       "sha256:" + fmt.Sprintf("%064x", 11),
		GoToolchainVersion: GoToolchainV1,
		Facts: FactsV1{
			Versions:     fixedVersionsV1(),
			Capabilities: fixedCapabilitiesV1(),
			Scenarios:    fixedScenariosV1(),
			Members:      RequiredMembersV1(),
		},
		Digests: digests,
	}
}

func cloneCandidateV1(in CandidateEvidenceV1) CandidateEvidenceV1 {
	out := in
	out.Facts.Members = append([]string(nil), in.Facts.Members...)
	out.Digests = make(map[string]string, len(in.Digests))
	for key, value := range in.Digests {
		out.Digests[key] = value
	}
	return out
}

func TestEvidenceV1Golden(t *testing.T) {
	candidate := fixtureCandidateV1()
	facts, err := FactsSHA256V1(candidate.Facts)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := CandidateEvidenceSHA256V1(candidate)
	if err != nil {
		t.Fatal(err)
	}
	// These constants freeze field order, domain separation and length encoding.
	const wantFacts = "a9c835ba10a3fb396c79bb50d83fe3fcb19f5c2ae887d6c5d38fec16ad8db1c3"
	const wantEvidence = "0d8f5aab13e6750fd19869084e73fa2d3d90fe9e26e6e64daf3fec447422e595"
	if facts != wantFacts || evidence != wantEvidence {
		t.Fatalf("facts=%s evidence=%s", facts, evidence)
	}
}

func TestFactsV1RejectEverySemanticDrift(t *testing.T) {
	base := fixtureCandidateV1().Facts
	cases := map[string]func(*FactsV1){
		"promoted discovery":          func(v *FactsV1) { v.Versions.PromotedDiscoveryContract = 2 },
		"pending finality":            func(v *FactsV1) { v.Versions.PendingFinalityDiscoveryContract = 3 },
		"matcher discovery":           func(v *FactsV1) { v.Versions.ExactMatcherDiscoveryContract = 3 },
		"matcher allocation":          func(v *FactsV1) { v.Versions.ExactMatcherAllocationContract = 2 },
		"reconciler allocation":       func(v *FactsV1) { v.Versions.PaidReconcilerAllocationContract = 2 },
		"reconciler additional":       func(v *FactsV1) { v.Versions.PaidReconcilerAdditionalDiscoveryContract = 3 },
		"cumulative enabled":          func(v *FactsV1) { v.Capabilities.CumulativeMatcher = "ENABLED" },
		"m29 v2 present":              func(v *FactsV1) { v.Capabilities.M29V2 = "PRESENT" },
		"v3 writer present":           func(v *FactsV1) { v.Capabilities.V3FundingWriter = "PRESENT" },
		"single writer proven":        func(v *FactsV1) { v.Capabilities.SingleWriterCutover = "PROVEN" },
		"pure v3 paid":                func(v *FactsV1) { v.Scenarios.PureV3Exact = "PAID" },
		"mixed version aggregated":    func(v *FactsV1) { v.Scenarios.MixedV2ExactV3Positive = "AGGREGATED" },
		"reconciliation found":        func(v *FactsV1) { v.Scenarios.MixedV2V3Reconciliation = "FINDING" },
		"received amount includes v3": func(v *FactsV1) { v.Scenarios.MixedV2V3ReceivedAmount = "V2_PLUS_V3" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			facts := base
			facts.Members = append([]string(nil), base.Members...)
			mutate(&facts)
			if _, err := SerializeFactsV1(facts); !errors.Is(err, ErrInvalidEvidence) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestMembersV1RejectIdentityDrift(t *testing.T) {
	cases := map[string]func([]string) []string{
		"missing": func(v []string) []string { return v[:len(v)-1] },
		"extra":   func(v []string) []string { return append(v, "FUNCTION|payments.unreviewed_v1()") },
		"swap": func(v []string) []string {
			v[0], v[1] = v[1], v[0]
			return v
		},
		"duplicate": func(v []string) []string {
			v[1] = v[0]
			return v
		},
		"same count": func(v []string) []string {
			v[3] = "FUNCTION|chain.different_v1()"
			return v
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			members := mutate(RequiredMembersV1())
			if _, err := MemberIdentitySHA256V1(members); !errors.Is(err, ErrInvalidEvidence) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if !slices.IsSorted(requiredMembersV1) {
		t.Fatal("required members are not frozen in lexical order")
	}
}

func TestCandidateEvidenceV1RejectsBoundaryAndDigestDrift(t *testing.T) {
	cases := map[string]func(*CandidateEvidenceV1){
		"schema 55":            func(v *CandidateEvidenceV1) { v.SchemaVersion = 55 },
		"dirty":                func(v *CandidateEvidenceV1) { v.SchemaDirty = true },
		"postgres minor":       func(v *CandidateEvidenceV1) { v.ServerVersionNum = 160015 },
		"migration count":      func(v *CandidateEvidenceV1) { v.MigrationFiles = 55 },
		"empty build":          func(v *CandidateEvidenceV1) { v.BuildFiles = 0 },
		"empty runtime":        func(v *CandidateEvidenceV1) { v.RuntimeFiles = 0 },
		"toolchain":            func(v *CandidateEvidenceV1) { v.GoToolchainVersion = "go1.26.6" },
		"postgres image":       func(v *CandidateEvidenceV1) { v.PostgresImage.OCIIndexDigest = "postgres:16.14" },
		"postgres windows":     func(v *CandidateEvidenceV1) { v.PostgresImage.OS = "windows" },
		"postgres arm64":       func(v *CandidateEvidenceV1) { v.PostgresImage.Architecture = "arm64" },
		"postgres variant":     func(v *CandidateEvidenceV1) { v.PostgresImage.Variant = "v8" },
		"postgres same digest": func(v *CandidateEvidenceV1) { v.PostgresImage.PlatformManifestDigest = v.PostgresImage.OCIIndexDigest },
		"builder image":        func(v *CandidateEvidenceV1) { v.BuilderImage.PlatformManifestDigest = "sha256:ABC" },
		"builder windows":      func(v *CandidateEvidenceV1) { v.BuilderImage.OS = "windows" },
		"builder arm64":        func(v *CandidateEvidenceV1) { v.BuilderImage.Architecture = "arm64" },
		"builder variant":      func(v *CandidateEvidenceV1) { v.BuilderImage.Variant = "v8" },
		"builder same digest":  func(v *CandidateEvidenceV1) { v.BuilderImage.PlatformManifestDigest = v.BuilderImage.OCIIndexDigest },
		"tools image":          func(v *CandidateEvidenceV1) { v.ToolsImageID = "latest" },
		"uppercase input hash": func(v *CandidateEvidenceV1) { v.RunnerSHA256 = fmt.Sprintf("%064X", 15) },
		"missing digest":       func(v *CandidateEvidenceV1) { delete(v.Digests, digestKeysV1[0]) },
		"extra digest":         func(v *CandidateEvidenceV1) { v.Digests["EXTRA.catalog_sha256"] = fmt.Sprintf("%064x", 77) },
		"bad digest":           func(v *CandidateEvidenceV1) { v.Digests[digestKeysV1[4]] = "bad" },
		"legal hex digest drift": func(v *CandidateEvidenceV1) {
			v.Digests[digestKeysV1[4]] = fmt.Sprintf("%064x", 42)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := cloneCandidateV1(fixtureCandidateV1())
			mutate(&candidate)
			if _, err := CandidateEvidenceSHA256V1(candidate); !errors.Is(err, ErrInvalidEvidence) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestEvidenceV1DeterministicAcrossMapInsertionOrder(t *testing.T) {
	first := fixtureCandidateV1()
	second := cloneCandidateV1(first)
	second.Digests = make(map[string]string, len(first.Digests))
	for index := len(digestKeysV1) - 1; index >= 0; index-- {
		key := digestKeysV1[index]
		second.Digests[key] = first.Digests[key]
	}
	a, err := CandidateEvidenceSHA256V1(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := CandidateEvidenceSHA256V1(second)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("map insertion order changed digest: %s != %s", a, b)
	}
}

func TestFactsAndEvidenceDomainsCannotCollide(t *testing.T) {
	candidate := fixtureCandidateV1()
	facts, err := FactsSHA256V1(candidate.Facts)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := CandidateEvidenceSHA256V1(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if facts == evidence {
		t.Fatal("facts and evidence domains unexpectedly collided")
	}
}
