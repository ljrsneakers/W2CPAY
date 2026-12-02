package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneImmutableMatchingWindowTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneImmutableMatchingWindowTransactionFixture) loadImmutableMatchingWindowRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability, fixture.query = capability, query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidImmutableMatchingWindowRow(eligibility string) []string {
	return []string{
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
		"44444444-4444-4444-8444-444444444444",
		strings.Repeat("41", 21),
		"2026-08-19T01:00:00.000000Z",
		"2026-08-20T01:00:00.000000Z",
		"2026-08-19T02:00:00.000000Z",
		"V2|TRON|" + strings.Repeat("a", 64) + "|0",
		eligibility,
	}
}

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneImmutableMatchingWindowAuditSQL()
	for exact, expected := range map[string]int{
		"FROM payments.payment_allocations AS allocation":        1,
		"LEFT JOIN payments.invoices AS invoice":                 1,
		"LEFT JOIN payments.invoice_amount_reservations":         1,
		"LEFT JOIN wallet.wallets AS wallet":                     1,
		"LEFT JOIN chain.chain_assets AS chain_asset":            1,
		"LEFT JOIN chain.blockchain_transactions AS transaction": 1,
		"history.created_at < allocation.created_at":             2,
		"WHEN prior_paid_count > 0 THEN 'POST_PAID'":             1,
		"WHEN prior_cancelled_count > 0 THEN 'POST_CANCELLED'":   1,
		"WHEN block_timestamp > expires_at THEN 'LATE'":          1,
		"AND block_timestamp BETWEEN created_at AND expires_at":  1,
		"ORDER BY id,exact_reservation_id":                       1,
	} {
		if actual := strings.Count(query, exact); actual != expected {
			t.Fatalf("immutable matching-window SQL count %q = %d, want %d", exact, actual, expected)
		}
	}
	for _, forbidden := range []string{"clock_timestamp()", "statement_timestamp()", "LIMIT ", "UPDATE ", "INSERT ", "DELETE "} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("immutable matching-window SQL contains %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowRowsAcceptClasses(t *testing.T) {
	t.Parallel()
	row := schema56PostgresAdminPlaneValidImmutableMatchingWindowRow("IN_WINDOW")
	digest, err := schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows([][]string{row})
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("IN_WINDOW = %x/%v", digest, err)
	}
	if digest, err := schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows(nil); err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("empty = %x/%v", digest, err)
	}
}

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	tests := map[string]func([]string) []string{
		"short":       func(row []string) []string { return row[:9] },
		"invoice":     func(row []string) []string { row[0] = "bad"; return row },
		"reservation": func(row []string) []string { row[1] = "bad"; return row },
		"wallet":      func(row []string) []string { row[2] = "bad"; return row },
		"asset":       func(row []string) []string { row[3] = "bad"; return row },
		"destination": func(row []string) []string { row[4] = "xyz"; return row },
		"opened":      func(row []string) []string { row[5] = "bad"; return row },
		"expires":     func(row []string) []string { row[6] = "2026-08-18T01:00:00.000000Z"; return row },
		"block":       func(row []string) []string { row[7] = "2026-08-21T01:00:00.000000Z"; return row },
		"authority":   func(row []string) []string { row[8] = "V2|TRON|bad|0"; return row },
		"event-index": func(row []string) []string { row[8] = "V2|TRON|" + strings.Repeat("a", 64) + "|00"; return row },
		"eligibility": func(row []string) []string { row[9] = "ELIGIBLE"; return row },
	}
	for name, mutate := range tests {
		row := mutate(schema56PostgresAdminPlaneValidImmutableMatchingWindowRow("IN_WINDOW"))
		if digest, err := schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows([][]string{row}); !errors.Is(err, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit) || digest != ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
	first := schema56PostgresAdminPlaneValidImmutableMatchingWindowRow("IN_WINDOW")
	second := append([]string(nil), first...)
	second[0] = "00000000-0000-4000-8000-000000000000"
	if _, err := schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows([][]string{first, second}); !errors.Is(err, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit) {
		t.Fatalf("ordering = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows([][]string{first, first}); !errors.Is(err, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit) {
		t.Fatalf("duplicate = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneImmutableMatchingWindowUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("immutable-matching-window"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneImmutableMatchingWindowTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) || fixture.query != schema56PostgresAdminPlaneImmutableMatchingWindowAuditSQL() || fixture.capability.state != capability.state {
		t.Fatalf("audit = %x/%v", digest, err)
	}
	fixture.err = errors.New("query")
	if _, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit) {
		t.Fatalf("query error = %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(nil, capability, fixture)
			return err
		},
		"canceled": func() error {
			_, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(canceled, capability, fixture)
			return err
		},
		"capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture)
			return err
		},
		"transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(context.Background(), capability, nil)
			return err
		},
	} {
		if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit) {
			t.Fatalf("%s = %v", name, err)
		}
	}
}
