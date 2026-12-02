package activationops

import (
	"strings"
	"testing"
)

func TestStrictParsers(t *testing.T) {
	if _, err := ParseUUID("49100000-0000-7000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDigest(strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseASN(64500); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseIP("198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseTTL(3600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReason("security reviewed independently"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRegion("us-east-1"); err != nil {
		t.Fatal(err)
	}
}
func TestStrictParsersRejectUnsafeValues(t *testing.T) {
	for _, v := range []string{"", "BAD", "49100000-0000-7000-0000-000000000001"} {
		if _, err := ParseUUID(v); err == nil {
			t.Fatalf("UUID %q accepted", v)
		}
	}
	for _, v := range []string{"10.0.0.1", "127.0.0.1", "::1", "not-ip"} {
		if _, err := ParseIP(v); err == nil {
			t.Fatalf("IP %q accepted", v)
		}
	}
	for _, v := range []int{0, 3599, 2592001} {
		if _, err := ParseTTL(v); err == nil {
			t.Fatalf("TTL %d accepted", v)
		}
	}
	if _, err := ParseReason("bad\nreason"); err == nil {
		t.Fatal("newline reason accepted")
	}
	for _, value := range []string{"short reason", "123456789012345\n", "123456789012345é", strings.Repeat("a", 513)} {
		if _, err := ParseReason(value); err == nil {
			t.Fatalf("reason accepted %q", value)
		}
	}
	for _, value := range []string{"us", "us-east-", "Us-east-1", strings.Repeat("a", 65)} {
		if _, err := ParseRegion(value); err == nil {
			t.Fatalf("region accepted %q", value)
		}
	}
}
func TestValidateIndependenceRejectsEveryCollision(t *testing.T) {
	base := RequestInput{GroupA: "a", GroupB: "b", ManifestA: "c", ManifestB: "d", ASNA: 1, ASNB: 2, IPA: "1.1.1.1", IPB: "8.8.8.8"}
	base.LegalA[0] = 1
	base.LegalB[0] = 2
	base.CloudA[0] = 1
	base.CloudB[0] = 2
	base.BackendA[0] = 1
	base.BackendB[0] = 2
	if err := ValidateIndependence(base); err != nil {
		t.Fatal(err)
	}
	tests := []RequestInput{base, base, base}
	tests[0].LegalB = tests[0].LegalA
	tests[1].CloudB = tests[1].CloudA
	tests[2].BackendB = tests[2].BackendA
	for _, in := range tests {
		if err := ValidateIndependence(in); err == nil {
			t.Fatal("digest collision accepted")
		}
	}
}
