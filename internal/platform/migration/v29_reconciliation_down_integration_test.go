package migration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestV29EvidenceDownPreflightPreservesCleanVersion(t *testing.T) {
	databaseURL := os.Getenv(
		"W2CPAY_TEST_V29_EVIDENCE_DATABASE_URL",
	)
	if databaseURL == "" {
		t.Skip(
			"W2CPAY_TEST_V29_EVIDENCE_DATABASE_URL is not configured",
		)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)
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
	if version != 29 || dirty {
		t.Fatalf(
			"test requires evidence-bearing clean-v29, got %d dirty=%t",
			version,
			dirty,
		)
	}

	var findingCount int
	if err := runner.database.QueryRowContext(ctx, `
		SELECT count(*)
		FROM payments.payment_reconciliation_findings
	`).Scan(&findingCount); err != nil {
		t.Fatal(err)
	}
	if findingCount == 0 {
		t.Fatal("test requires at least one V29 finding")
	}

	var snapshotCount int
	if err := runner.database.QueryRowContext(ctx, `
		SELECT count(*)
		FROM chain.chain_finality_decision_policy_snapshots
	`).Scan(&snapshotCount); err != nil {
		t.Fatal(err)
	}
	if snapshotCount == 0 {
		t.Fatal("test requires at least one V29 finality policy snapshot")
	}

	tx, err := runner.database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	// This disposable, rolled-back transaction removes every other V29
	// preflight signal while retaining the immutable policy snapshot. The
	// migration owner is a superuser in this opt-in integration fixture.
	if _, err := tx.ExecContext(
		ctx,
		"SET LOCAL session_replication_role = replica",
	); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"DELETE FROM payments.payment_reconciliation_findings",
		`DELETE FROM payments.invoice_status_history
		 WHERE reason_code LIKE 'V29\_%' ESCAPE '\'`,
		`DELETE FROM infra.outbox_events
		 WHERE payload ->> 'reconciliation_contract_version' = '1'`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := preflightV29DownWithQuerier(ctx, tx); !errors.Is(
		err,
		ErrV29ReconciliationEvidence,
	) {
		t.Fatalf(
			"snapshot-only preflight error = %v, want V29 evidence refusal",
			err,
		)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	if err := runner.Down(1); !errors.Is(
		err,
		ErrV29ReconciliationEvidence,
	) {
		t.Fatalf(
			"Down(1) error = %v, want V29 evidence refusal",
			err,
		)
	}

	version, dirty, err = runner.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != 29 || dirty {
		t.Fatalf(
			"evidence refusal changed migration state to %d dirty=%t",
			version,
			dirty,
		)
	}
}
