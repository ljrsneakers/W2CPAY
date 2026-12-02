package drdrill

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
	d := strings.Repeat("a", 64)
	return Document{Schema: SchemaV1, DrillID: "00000000-0000-7000-8000-000000000047", ExpectedDatabase: "w2cpay_dr_20260802", StartedAt: time.Date(2026, 8, 2, 1, 0, 0, 0, time.UTC), CompletedAt: time.Date(2026, 8, 2, 1, 2, 0, 0, time.UTC), Phase: PhaseCandidateVerified, Result: StatusPass, BackupSHA256: d, MigrationsTreeSHA256: strings.Repeat("b", 64), CandidateDisposition: "RESTORE_CANDIDATE", Inputs: []SignedArtifact{{Code: "BACKUP_METADATA", PayloadSHA256: d, SignatureSHA256: strings.Repeat("c", 64), SigningKeySHA256: strings.Repeat("d", 64), SizeBytes: 128}}, Checks: []Check{{Code: "RESTORE_VERIFIED", Status: StatusPass, Count: 1, EvidenceSHA256: d}}}
}
func TestCanonicalSorts(t *testing.T) {
	a := fixture()
	a.Checks = append(a.Checks, Check{Code: "MIGRATIONS", Status: StatusPass, Count: 46, EvidenceSHA256: strings.Repeat("e", 64)})
	b := a
	b.Checks[0], b.Checks[1] = b.Checks[1], b.Checks[0]
	x, e := Canonical(a)
	if e != nil {
		t.Fatal(e)
	}
	y, e := Canonical(b)
	if e != nil || !bytes.Equal(x, y) {
		t.Fatal("noncanonical output")
	}
}
func TestCandidateOnlyInvariant(t *testing.T) {
	for i, mutate := range []func(*Document){func(d *Document) { d.CandidateDisposition = "LIVE" }, func(d *Document) { d.ApprovalExecuted = true }, func(d *Document) { d.ProductionTrafficStarted = true }, func(d *Document) { d.ExpectedDatabase = "wrong-db" }, func(d *Document) { d.Inputs[0].SizeBytes = 64*1024*1024 + 1 }} {
		d := fixture()
		mutate(&d)
		if Validate(d) == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}
func TestRejectsRawLikeArtifact(t *testing.T) {
	d := fixture()
	d.Inputs[0].Code = "customer@example.com"
	if Validate(d) == nil {
		t.Fatal("unsafe artifact accepted")
	}
}

func TestProgressCandidateOnly(t *testing.T) {
	p := Progress{Schema: SchemaV1, DrillID: fixture().DrillID, ExpectedDatabase: fixture().ExpectedDatabase, UpdatedAt: fixture().StartedAt, Phase: PhaseRestoreCompleted, Status: StatusPass, CandidateDisposition: "RESTORE_CANDIDATE"}
	if _, err := CanonicalProgress(p); err != nil {
		t.Fatal(err)
	}
	p.ApprovalExecuted = true
	if _, err := CanonicalProgress(p); err == nil {
		t.Fatal("approved progress accepted")
	}
}

func TestAtomicEvidence(t *testing.T) {
	payload, err := Canonical(fixture())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "drill.json")
	if err := WriteAtomic(context.Background(), path, payload); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, append(payload, '\n')) {
		t.Fatal("invalid atomic artifact")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if WriteAtomic(ctx, path, payload) == nil {
		t.Fatal("cancelled write accepted")
	}
}
