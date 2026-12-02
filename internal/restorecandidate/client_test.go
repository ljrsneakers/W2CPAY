package restorecandidate

import (
	"context"
	"strings"
	"testing"
	"time"
)

func validMark() MarkInput {
	return MarkInput{
		RestoreRunID: "00000000-0000-7000-8000-000000000046", BackupID: "backup_20260802", Reason: "independent restore marker evidence",
		BackupCompletedAt: time.Date(2026, 8, 2, 1, 0, 0, 0, time.UTC), RestoreStartedAt: time.Date(2026, 8, 2, 1, 1, 0, 0, time.UTC),
		MaximumRPOSeconds: 3600, MaximumRTOSeconds: 3600, EvidenceSHA256: make([]byte, 32), IdempotencySHA256: make([]byte, 32),
	}
}

func TestValidateMark(t *testing.T) {
	if err := ValidateMark(validMark()); err != nil {
		t.Fatal(err)
	}
	tests := []func(*MarkInput){
		func(v *MarkInput) { v.BackupID = "customer@example.com" },
		func(v *MarkInput) { v.Reason = "too short" },
		func(v *MarkInput) { v.Reason = "valid restore reason\nforged" },
		func(v *MarkInput) { v.RestoreStartedAt = v.BackupCompletedAt.Add(-time.Second) },
		func(v *MarkInput) { v.MaximumRPOSeconds = 2592001 },
		func(v *MarkInput) { v.EvidenceSHA256 = make([]byte, 31) },
	}
	for index, mutate := range tests {
		value := validMark()
		mutate(&value)
		if ValidateMark(value) == nil {
			t.Fatalf("case %d accepted", index)
		}
	}
}

func TestValidateReasonBoundaries(t *testing.T) {
	if ValidateReason("independent approval evidence") != nil {
		t.Fatal("valid reason rejected")
	}
	for _, value := range []string{"short", "valid approval evidence\rforged", strings.Repeat("x", 513)} {
		if ValidateReason(value) == nil {
			t.Fatalf("reason accepted: %q", value)
		}
	}
}

func TestExpectedDatabaseBoundary(t *testing.T) {
	for _, value := range []string{"", "W2CPAY", "other-db", "postgres;drop", strings.Repeat("a", 64)} {
		if ValidDatabaseName(value) {
			t.Fatalf("unsafe database accepted: %q", value)
		}
		if _, err := OpenExporter(context.Background(), []byte("postgres://invalid"), value); err == nil {
			t.Fatalf("open accepted: %q", value)
		}
	}
	if !ValidDatabaseName("w2cpay_restore_20260802") {
		t.Fatal("safe database rejected")
	}
	if !validBoundary(0, "restore_login", "restore_login", "candidate_a", "candidate_a", true) {
		t.Fatal("valid boundary rejected")
	}
	if validBoundary(0, "restore_login", "restore_login", "candidate_b", "candidate_a", true) {
		t.Fatal("wrong database accepted")
	}
}
