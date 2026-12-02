package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneInvoiceFundingProjectionAuditTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneInvoiceFundingProjectionAuditTransactionFixture) loadInvoiceFundingProjectionRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidInvoiceFundingProjectionRow(
	invoiceID, status, version string,
) []string {
	return []string{
		invoiceID, "1000000", "1000000", "1000000", "1000000",
		"EXACT", status, "false", version,
	}
}

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionAuditSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneInvoiceFundingProjectionAuditSQL()
	for _, exact := range []string{
		"payments.invoices AS invoice",
		"LEFT JOIN payments.payment_allocations AS allocation",
		"allocation.invoice_id = invoice.id",
		"sum(allocation.allocated_amount_atomic)",
		"FILTER (WHERE allocation.status = 'CONFIRMED')",
		"CASE WHEN invoice.review_required THEN 'true' ELSE 'false' END",
		"GROUP BY invoice.id",
		"ORDER BY invoice.id",
	} {
		if strings.Count(query, exact) != 1 {
			t.Fatalf("funding SQL count %q = %d", exact, strings.Count(query, exact))
		}
	}
	for _, forbidden := range []string{
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		"LIMIT ", "OFFSET ", "UPDATE ", "INSERT ", "DELETE ",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("funding SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionRowsAcceptCodeOwnedStates(t *testing.T) {
	t.Parallel()
	rows := [][]string{
		{"11111111-1111-1111-8111-111111111111", "1000000", "0", "0", "0", "NONE", "PENDING", "false", "1"},
		{"12222222-2222-2222-8222-222222222222", "1000000", "0", "0", "0", "NONE", "EXPIRED", "false", "2"},
		schema56PostgresAdminPlaneValidInvoiceFundingProjectionRow(
			"13333333-3333-3333-8333-333333333333", "DETECTED", "2",
		),
		schema56PostgresAdminPlaneValidInvoiceFundingProjectionRow(
			"14444444-4444-4444-8444-444444444444", "CONFIRMING", "3",
		),
		schema56PostgresAdminPlaneValidInvoiceFundingProjectionRow(
			"15555555-5555-5555-8555-555555555555", "PAID", "4",
		),
		{"16666666-6666-6666-8666-666666666666", "1000000", "1000000", "1000000", "1000000", "EXACT", "MANUAL_REVIEW", "true", "5"},
	}
	digest, err := schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(rows)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("valid funding projection = %x/%v", digest, err)
	}
	repeated, repeatErr := schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(rows)
	if repeatErr != nil || repeated != digest {
		t.Fatalf("repeated funding projection = %x/%v, want %x", repeated, repeatErr, digest)
	}
	empty, emptyErr := schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(nil)
	if emptyErr != nil || empty == ([sha256.Size]byte{}) || empty == digest {
		t.Fatalf("empty funding projection = %x/%v", empty, emptyErr)
	}
}

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	valid := schema56PostgresAdminPlaneValidInvoiceFundingProjectionRow(
		"11111111-1111-1111-8111-111111111111", "PAID", "4",
	)
	tests := map[string]func([]string) []string{
		"short":              func(row []string) []string { return row[:8] },
		"invoice":            func(row []string) []string { row[0] = "bad"; return row },
		"expected zero":      func(row []string) []string { row[1] = "0"; return row },
		"expected leading":   func(row []string) []string { row[1] = "01000000"; return row },
		"confirmed mismatch": func(row []string) []string { row[2] = "999999"; return row },
		"received mismatch":  func(row []string) []string { row[3] = "999999"; return row },
		"sum mismatch":       func(row []string) []string { row[4] = "999999"; return row },
		"partial sum":        func(row []string) []string { row[2] = "500000"; row[3] = "500000"; row[4] = "500000"; return row },
		"outcome":            func(row []string) []string { row[5] = "PARTIAL"; return row },
		"status":             func(row []string) []string { row[6] = "OVERPAID"; return row },
		"review":             func(row []string) []string { row[7] = "true"; return row },
		"review bool":        func(row []string) []string { row[7] = "t"; return row },
		"version low":        func(row []string) []string { row[8] = "3"; return row },
		"version leading":    func(row []string) []string { row[8] = "04"; return row },
		"version huge":       func(row []string) []string { row[8] = strings.Repeat("9", 40); return row },
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := mutate(append([]string(nil), valid...))
			if digest, err := schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(
				[][]string{row},
			); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v", digest, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionRowsRefuseUnfundedAndOrderingDrift(t *testing.T) {
	t.Parallel()
	validZero := []string{
		"11111111-1111-1111-8111-111111111111", "1000000", "0", "0", "0",
		"NONE", "PENDING", "false", "1",
	}
	for name, mutate := range map[string]func([]string) []string{
		"zero automatic status": func(row []string) []string { row[6] = "DETECTED"; row[8] = "2"; return row },
		"zero exact outcome":    func(row []string) []string { row[5] = "EXACT"; return row },
		"cancelled version":     func(row []string) []string { row[6] = "CANCELLED"; return row },
		"manual without review": func(row []string) []string { row[6] = "MANUAL_REVIEW"; row[8] = "2"; return row },
	} {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(
				[][]string{mutate(append([]string(nil), validZero...))},
			); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit) {
				t.Fatalf("unfunded drift error = %v", err)
			}
		})
	}
	second := schema56PostgresAdminPlaneValidInvoiceFundingProjectionRow(
		"12222222-2222-2222-8222-222222222222", "PAID", "4",
	)
	if _, err := schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(
		[][]string{second, validZero},
	); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit) {
		t.Fatalf("unsorted error = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(
		[][]string{validZero, append([]string(nil), validZero...)},
	); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit) {
		t.Fatalf("duplicate error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneInvoiceFundingProjectionAuditUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("invoice-funding-transition"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	fixture := &schema56PostgresAdminPlaneInvoiceFundingProjectionAuditTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(
		context.Background(), capability, fixture,
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("audit result = %x/%v", digest, err)
	}
	if fixture.query != schema56PostgresAdminPlaneInvoiceFundingProjectionAuditSQL() ||
		fixture.capability.state != capability.state {
		t.Fatal("audit did not pass exact query and opaque capability")
	}
	fixture.err = errors.New("query failed")
	if _, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(
		context.Background(), capability, fixture,
	); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit) {
		t.Fatalf("query error = %v", err)
	}
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(nil, capability, fixture)
			return err
		},
		"missing capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(
				context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture,
			)
			return err
		},
		"nil transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(context.Background(), capability, nil)
			return err
		},
	} {
		name, call := name, call
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit) {
				t.Fatalf("invalid input error = %v", err)
			}
		})
	}
}
