package finalityprotectedimport

import (
	"bytes"
	"os"
	"testing"
	"time"
)

func TestPackageV1GoldenBytes(t *testing.T) {
	raw, err := os.ReadFile("../../tests/candidates/finality_protected_import/package_v1.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	now := time.Date(2030, 1, 2, 3, 10, 0, 0, time.UTC)
	value, err := ParseCanonicalV1(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	built, canonical, err := BuildV1(value, now)
	if err != nil {
		t.Fatal(err)
	}
	if built.PackageSHA256 != value.PackageSHA256 {
		t.Fatalf("golden semantic digest mismatch: got %s want %s", built.PackageSHA256, value.PackageSHA256)
	}
	if !bytes.Equal(canonical, raw) {
		t.Fatal("Go package ABI no longer matches the frozen golden bytes")
	}
}
