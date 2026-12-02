package releaseevidence

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture() Document {
	return Document{
		SchemaVersion: SchemaV1, CandidateID: "restore_01KTEST", GeneratedAt: time.Date(2026, 8, 2, 1, 2, 3, 0, time.UTC),
		MigrationVersion: 46, Verification: StatusPass, SourceSHA256: strings.Repeat("a", 64),
		RuntimeDisposition: "RESTORE_CANDIDATE", RuntimeGeneration: 2, ManifestState: "MATCH", Verified: true,
		ObservedRPOSeconds: 10, ObservedRTOSeconds: 20,
		Checks: []Check{{Code: "ROLE_BOUNDARY", Status: StatusPass, Count: 12, EvidenceSHA256: strings.Repeat("b", 64)}, {Code: "MIGRATION_STATE", Status: StatusPass, Count: 1, EvidenceSHA256: strings.Repeat("c", 64)}},
	}
}

func TestCanonicalIsStableAndSorted(t *testing.T) {
	a := fixture()
	b := fixture()
	b.Checks[0], b.Checks[1] = b.Checks[1], b.Checks[0]
	first, err := Canonical(a)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("non-canonical output\n%s\n%s", first, second)
	}
	if bytes.Contains(first, []byte("password")) || bytes.Contains(first, []byte("@")) {
		t.Fatal("unsafe field leaked")
	}
}

func TestValidateRejectsUnsafeOrPromotingDocuments(t *testing.T) {
	tests := []func(*Document){
		func(d *Document) { d.CandidateID = "person@example.com" },
		func(d *Document) { d.PromotionExecuted = true },
		func(d *Document) { d.SourceSHA256 = strings.Repeat("A", 64) },
		func(d *Document) { d.GeneratedAt = d.GeneratedAt.Add(time.Nanosecond) },
		func(d *Document) { d.Checks = append(d.Checks, d.Checks[0]) },
	}
	for i, mutate := range tests {
		d := fixture()
		mutate(&d)
		if err := Validate(d); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestExportHonorsBoundAndAddsNewline(t *testing.T) {
	var output bytes.Buffer
	if err := Export(&output, fixture(), DefaultMaxSize); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(output.Bytes(), []byte("\n")) {
		t.Fatal("missing record delimiter")
	}
	if err := Export(&output, fixture(), 10); err == nil {
		t.Fatal("oversized document accepted")
	}
	if err := Export(&output, fixture(), DefaultMaxSize+1); err == nil {
		t.Fatal("unsafe configured bound accepted")
	}
}

func TestWriteAtomicAndCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	if err := WriteAtomic(context.Background(), path, fixture(), DefaultMaxSize); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(payload, []byte("\n")) {
		t.Fatal("invalid artifact")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WriteAtomic(ctx, path, fixture(), DefaultMaxSize); err == nil {
		t.Fatal("cancelled export accepted")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("cancelled export replaced artifact")
	}
}
