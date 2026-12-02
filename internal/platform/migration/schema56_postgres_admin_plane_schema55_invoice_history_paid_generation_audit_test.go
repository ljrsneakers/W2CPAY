package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationTransactionFixture) loadInvoiceHistoryPaidGenerationRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidPaidHistoryGeneration(invoice string) [][]string {
	return [][]string{
		{invoice, "21111111-1111-7111-8111-111111111111", "PENDING", "DETECTED", "2", strings.Repeat("1", 64), strings.Repeat("a", 64), "2026-08-19T01:02:03.000001Z"},
		{invoice, "22222222-2222-7222-8222-222222222222", "DETECTED", "CONFIRMING", "3", strings.Repeat("1", 64), strings.Repeat("b", 64), "2026-08-19T01:02:03.000002Z"},
		{invoice, "23333333-3333-7333-8333-333333333333", "CONFIRMING", "PAID", "4", strings.Repeat("1", 64), strings.Repeat("c", 64), "2026-08-19T01:02:03.000003Z"},
	}
}

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditSQL()
	for _, exact := range []string{
		"payments.invoices AS invoice", "invoice.status = 'PAID'",
		"LEFT JOIN payments.invoice_status_history AS history",
		"history.reason_code LIKE 'V28_FINALIZED_EXACT\\_%' ESCAPE '\\'",
		"allocation_set.allocation_count = 1", "FROM pg_catalog.jsonb_object_keys(history.snapshot)",
		"history.snapshot->>'allocation_id' = allocation.id::text",
		"history.snapshot->>'block_timestamp')::timestamptz = transaction_state.block_timestamp",
		"ELSE '<MISMATCH>'", "ORDER BY paid.invoice_id,history.invoice_version NULLS FIRST,history.id NULLS FIRST",
	} {
		if strings.Count(query, exact) != 1 {
			t.Fatalf("paid-history SQL count %q = %d", exact, strings.Count(query, exact))
		}
	}
	for _, forbidden := range []string{
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		"LIMIT ", "OFFSET ", "UPDATE ", "INSERT ", "DELETE ",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("paid-history SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRowsAcceptExactChains(t *testing.T) {
	t.Parallel()
	first := schema56PostgresAdminPlaneValidPaidHistoryGeneration("11111111-1111-4111-8111-111111111111")
	second := schema56PostgresAdminPlaneValidPaidHistoryGeneration("12222222-2222-4222-8222-222222222222")
	second[0][2] = "EXPIRED"
	second[0][4], second[1][4], second[2][4] = "7", "8", "9"
	rows := append(first, second...)
	digest, err := schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(rows)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("valid paid histories = %x/%v", digest, err)
	}
	repeated, repeatErr := schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(rows)
	if repeatErr != nil || repeated != digest {
		t.Fatalf("repeated paid histories = %x/%v want %x", repeated, repeatErr, digest)
	}
	empty, emptyErr := schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(nil)
	if emptyErr != nil || empty == ([sha256.Size]byte{}) || empty == digest {
		t.Fatalf("empty paid histories = %x/%v", empty, emptyErr)
	}
}

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	tests := map[string]func([][]string) [][]string{
		"missing":      func(rows [][]string) [][]string { return rows[:2] },
		"extra":        func(rows [][]string) [][]string { return append(rows, append([]string(nil), rows[2]...)) },
		"short":        func(rows [][]string) [][]string { rows[1] = rows[1][:7]; return rows },
		"invoice":      func(rows [][]string) [][]string { rows[0][0] = "bad"; return rows },
		"history":      func(rows [][]string) [][]string { rows[0][1] = "<NULL>"; return rows },
		"first from":   func(rows [][]string) [][]string { rows[0][2] = "CANCELLED"; return rows },
		"middle from":  func(rows [][]string) [][]string { rows[1][2] = "PENDING"; return rows },
		"middle to":    func(rows [][]string) [][]string { rows[1][3] = "PAID"; return rows },
		"last from":    func(rows [][]string) [][]string { rows[2][2] = "DETECTED"; return rows },
		"last to":      func(rows [][]string) [][]string { rows[2][3] = "MANUAL_REVIEW"; return rows },
		"version low":  func(rows [][]string) [][]string { rows[0][4] = "1"; return rows },
		"version gap":  func(rows [][]string) [][]string { rows[1][4] = "4"; return rows },
		"version lead": func(rows [][]string) [][]string { rows[0][4] = "02"; return rows },
		"keyset":       func(rows [][]string) [][]string { rows[2][5] = strings.Repeat("2", 64); return rows },
		"keyset bad":   func(rows [][]string) [][]string { rows[0][5] = "bad"; return rows },
		"facts":        func(rows [][]string) [][]string { rows[0][6] = "<MISMATCH>"; return rows },
		"created":      func(rows [][]string) [][]string { rows[0][7] = "2026-08-19T01:02:03Z"; return rows },
		"time backwards": func(rows [][]string) [][]string {
			rows[2][7] = "2026-08-19T01:02:03.000000Z"
			return rows
		},
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rows := schema56PostgresAdminPlaneValidPaidHistoryGeneration("11111111-1111-4111-8111-111111111111")
			rows = mutate(rows)
			if digest, err := schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(rows); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v", digest, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRowsRefuseGroupOrdering(t *testing.T) {
	t.Parallel()
	first := schema56PostgresAdminPlaneValidPaidHistoryGeneration("11111111-1111-4111-8111-111111111111")
	second := schema56PostgresAdminPlaneValidPaidHistoryGeneration("12222222-2222-4222-8222-222222222222")
	for name, rows := range map[string][][]string{
		"group reversed": append(second, first...),
		"row reordered":  {first[1], first[0], first[2]},
		"split group":    {first[0], second[0], second[1], second[2], first[1], first[2]},
	} {
		if _, err := schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(rows); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("invoice-history-paid-generation"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) || fixture.query != schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditSQL() || fixture.capability.state != capability.state {
		t.Fatalf("audit result = %x/%v query=%t capability=%t", digest, err, fixture.query != "", fixture.capability.state == capability.state)
	}
	fixture.err = errors.New("query failed")
	if _, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit) {
		t.Fatalf("query error = %v", err)
	}
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(nil, capability, fixture)
			return err
		},
		"missing capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture)
			return err
		},
		"nil transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(context.Background(), capability, nil)
			return err
		},
	} {
		if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}
