package finalityprotectedimport

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestDatabaseProjectionV1GoldenBytes(t *testing.T) {
	raw, err := os.ReadFile("../../tests/candidates/finality_protected_import/database_projection_v1.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	var projection DatabaseProjectionV1
	if err := json.Unmarshal(raw, &projection); err != nil {
		t.Fatal(err)
	}
	wantDigest := projection.ProjectionSHA256
	projection.ProjectionSHA256 = ""
	payload, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	if got := projectionDigestV1(payload); got != wantDigest {
		t.Fatalf("golden semantic digest mismatch: got %s want %s", got, wantDigest)
	}
	projection.ProjectionSHA256 = wantDigest
	canonical, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(canonical, raw) {
		t.Fatal("Go projection ABI no longer matches the frozen golden bytes")
	}
}
