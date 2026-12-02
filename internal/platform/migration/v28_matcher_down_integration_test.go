package migration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestV28EvidenceDownPreflightPreservesCleanVersion(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_TEST_V28_EVIDENCE_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_TEST_V28_EVIDENCE_DATABASE_URL is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	runner, err := Open(
		ctx,
		databaseURL,
		filepath.Join("..", "..", "..", "migrations"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := runner.Close(); closeErr != nil {
			t.Errorf("close migration runner: %v", closeErr)
		}
	})

	version, dirty, err := runner.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != 28 || dirty {
		t.Fatalf(
			"test requires evidence-bearing clean-v28, got %d dirty=%t",
			version,
			dirty,
		)
	}

	var evidenceCount int
	if err := runner.database.QueryRowContext(ctx, `
		SELECT count(*)
		FROM payments.payment_allocations
		WHERE match_contract_version = 1
	`).Scan(&evidenceCount); err != nil {
		t.Fatal(err)
	}
	if evidenceCount == 0 {
		t.Fatal("test requires at least one V28 allocation")
	}

	if err := runner.Down(1); !errors.Is(
		err,
		ErrV28SettlementEvidence,
	) {
		t.Fatalf("Down(1) error = %v, want evidence refusal", err)
	}

	version, dirty, err = runner.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != 28 || dirty {
		t.Fatalf(
			"evidence refusal changed migration state to %d dirty=%t",
			version,
			dirty,
		)
	}
}
