package main

import (
	"fmt"
	"os"
	"testing"
)

// TestPostgreSQLIntegration makes the real database path cover-instrumentable.
// The pre-database compile pass has no DSNs and deliberately skips it.
func TestPostgreSQLIntegration(t *testing.T) {
	if os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_ADMIN_DSN") == "" {
		t.Skip("real disposable PostgreSQL fixture is not configured")
	}
	if os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_CASE") != "" &&
		os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_CASE") != fencedV3Case {
		t.Skip("special fault cases are executed by their dedicated runner")
	}
	if err := run(); err != nil {
		t.Fatalf("real PostgreSQL integration: %v", err)
	}
	fmt.Println("FINALITY_ANCHOR_EXACT_LEDGER_PG_V2_GO_SQL_RESOLVE_OK|1")
}
