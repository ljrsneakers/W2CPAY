package schema54approval

import (
	"encoding/hex"
	"fmt"
	"testing"
)

func TestEncodeLengthPrefixedGolden(t *testing.T) {
	tests := []struct {
		name   string
		fields [][]byte
		want   string
	}{
		{"empty", nil, ""},
		{"one", [][]byte{[]byte("A")}, "000000000000000141"},
		{"two", [][]byte{[]byte("A"), []byte("bc")}, "00000000000000014100000000000000026263"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hex.EncodeToString(EncodeLengthPrefixed(tt.fields...)); got != tt.want {
				t.Fatalf("got %s want %s", got, tt.want)
			}
		})
	}
}

func fixtureEvidenceV1() CandidateEvidenceV1 {
	m := make([]string, 75)
	for i := range m {
		m[i] = fmt.Sprintf("F|candidate.member.%03d", i)
	}
	d := map[string]string{}
	for i, k := range digestKeysV1 {
		d[k] = fmt.Sprintf("%064x", i+11)
	}
	return CandidateEvidenceV1{QuerySHA256: fmt.Sprintf("%064x", 1), SQL086SHA256: fmt.Sprintf("%064x", 2), MigrationsSHA256: fmt.Sprintf("%064x", 3), ServerVersionNum: 160014, SchemaVersion: 54, OCIIndexDigest: "sha256:" + fmt.Sprintf("%064x", 4), PlatformManifestDigest: "sha256:" + fmt.Sprintf("%064x", 5), OS: "linux", Architecture: "amd64", Members: m, Digests: d}
}

func TestCandidateEvidenceV1InventoryShapedGolden(t *testing.T) {
	e := fixtureEvidenceV1()
	got, err := CandidateEvidenceSHA256V1(e)
	if err != nil {
		t.Fatal(err)
	}
	const want = "894b0dd4714fb613df070678b8b3876c2df40b629109793040c6c24e3c94b890"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestCandidateEvidenceV1RejectsShapeDrift(t *testing.T) {
	e := fixtureEvidenceV1()
	e.Members = e.Members[:74]
	if _, err := CandidateEvidenceSHA256V1(e); err == nil {
		t.Fatal("missing member accepted")
	}
	e = fixtureEvidenceV1()
	e.Members[2] = e.Members[1]
	if _, err := CandidateEvidenceSHA256V1(e); err == nil {
		t.Fatal("duplicate member accepted")
	}
	e = fixtureEvidenceV1()
	delete(e.Digests, digestKeysV1[0])
	if _, err := CandidateEvidenceSHA256V1(e); err == nil {
		t.Fatal("missing digest accepted")
	}
}

func TestCandidateAndValidatorRecomputeUseOneABI(t *testing.T) {
	c := fixtureEvidenceV1()
	member, err := MemberIdentitySHA256V1(c.Members)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := CandidateEvidenceSHA256V1(c)
	if err != nil {
		t.Fatal(err)
	}
	e := Evidence{ABI: EvidenceABIV1, QuerySHA: c.QuerySHA256, SQL086SHA: c.SQL086SHA256, MigrationsSHA: c.MigrationsSHA256, MemberSHA: member, Counts: Counts{31, 23, 17, 1, 3}, Members: c.Members, Digests: c.Digests, ServerVersionNum: c.ServerVersionNum, SchemaVersion: c.SchemaVersion, SchemaDirty: c.SchemaDirty, OCIIndexDigest: c.OCIIndexDigest, PlatformManifestDigest: c.PlatformManifestDigest, OS: c.OS, Architecture: c.Architecture, Variant: c.Variant}
	viaValidator, err := recomputeEvidence(e)
	if err != nil {
		t.Fatal(err)
	}
	if direct != viaValidator {
		t.Fatalf("direct %s validator %s", direct, viaValidator)
	}
	if member == direct {
		t.Fatal("member and evidence domains unexpectedly equal")
	}
}
