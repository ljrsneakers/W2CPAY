package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneM29ManualReviewTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneM29ManualReviewTransactionFixture) loadM29ManualReviewRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability, fixture.query = capability, query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidM29ManualReviewRow(invoice, finding, event, reason string) []string {
	return []string{
		invoice,
		finding,
		"21111111-1111-7111-8111-111111111111",
		event,
		reason,
		strings.Repeat("a", 64),
		"31111111-1111-7111-8111-111111111111",
		"41111111-1111-7111-8111-111111111111",
		"MANUAL_REVIEW",
	}
}

func TestSchema56PostgresAdminPlaneM29ManualReviewSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneM29ManualReviewAuditSQL()
	for exact, expected := range map[string]int{
		"payments.payment_reconciliation_findings AS finding":                                       4,
		"payments.invoice_has_unrecorded_paid_reconciliation_v1(invoice.id)":                        1,
		"outbox.event_type = 'payment.manual_review'":                                               2,
		"payments.compute_paid_reconciliation_fingerprint_v1(":                                      1,
		"payments.recompute_paid_reconciliation_evidence_v1(finding.id)":                            1,
		"history.snapshot = payments.build_paid_reconciliation_history_v1(finding.id)":              1,
		"corrective_outbox.payload = payments.build_paid_reconciliation_outbox_v1(finding.id)":      1,
		"ORDER BY candidate.invoice_id,authority_event.event_id NULLS FIRST,finding.id NULLS FIRST": 1,
	} {
		if strings.Count(query, exact) != expected {
			t.Fatalf("M29 SQL count %q = %d, want %d", exact, strings.Count(query, exact), expected)
		}
	}
	for _, forbidden := range []string{"clock_timestamp()", "statement_timestamp()", "LIMIT ", "UPDATE ", "INSERT ", "DELETE ", "CREATE TABLE"} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("M29 SQL contains %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneM29ManualReviewRowsAcceptExactAndEmpty(t *testing.T) {
	t.Parallel()
	rows := [][]string{
		schema56PostgresAdminPlaneValidM29ManualReviewRow(
			"11111111-1111-4111-8111-111111111111",
			"11111111-1111-7111-8111-111111111111",
			"51111111-1111-7111-8111-111111111111",
			"V29_LATE_FINALITY_CONTRADICTION",
		),
		schema56PostgresAdminPlaneValidM29ManualReviewRow(
			"12222222-2222-4222-8222-222222222222",
			"12222222-2222-7222-8222-222222222222",
			"52222222-2222-7222-8222-222222222222",
			"V29_CANONICAL_REORG_CONFLICT",
		),
		schema56PostgresAdminPlaneValidM29ManualReviewRow(
			"13333333-3333-4333-8333-333333333333",
			"13333333-3333-7333-8333-333333333333",
			"53333333-3333-7333-8333-333333333333",
			"V29_ADDITIONAL_EXACT_TRANSFER",
		),
	}
	for name, input := range map[string][][]string{"exact": rows, "empty": nil} {
		digest, err := schema56PostgresAdminPlaneClassifyM29ManualReviewRows(input)
		if err != nil || digest == ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneM29ManualReviewRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	base := func() []string {
		return schema56PostgresAdminPlaneValidM29ManualReviewRow(
			"11111111-1111-4111-8111-111111111111",
			"11111111-1111-7111-8111-111111111111",
			"51111111-1111-7111-8111-111111111111",
			"V29_ADDITIONAL_EXACT_TRANSFER",
		)
	}
	tests := map[string]func([]string) []string{
		"short":   func(row []string) []string { return row[:8] },
		"invoice": func(row []string) []string { row[0] = "<NULL>"; return row },
		"finding": func(row []string) []string { row[1] = "<NULL>"; return row },
		"case":    func(row []string) []string { row[2] = "<MISMATCH>"; return row },
		"event":   func(row []string) []string { row[3] = "<MISMATCH>"; return row },
		"reason":  func(row []string) []string { row[4] = "V29_FORGED"; return row },
		"facts":   func(row []string) []string { row[5] = "<MISMATCH>"; return row },
		"history": func(row []string) []string { row[6] = "<MISMATCH>"; return row },
		"outbox":  func(row []string) []string { row[7] = "<MISMATCH>"; return row },
		"state":   func(row []string) []string { row[8] = "PAID"; return row },
	}
	for name, mutate := range tests {
		if digest, err := schema56PostgresAdminPlaneClassifyM29ManualReviewRows([][]string{mutate(base())}); !errors.Is(err, errSchema56PostgresAdminPlaneM29ManualReviewAudit) || digest != ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
	first := base()
	second := schema56PostgresAdminPlaneValidM29ManualReviewRow(
		"12222222-2222-4222-8222-222222222222",
		"12222222-2222-7222-8222-222222222222",
		"52222222-2222-7222-8222-222222222222",
		"V29_ADDITIONAL_EXACT_TRANSFER",
	)
	if _, err := schema56PostgresAdminPlaneClassifyM29ManualReviewRows([][]string{second, first}); !errors.Is(err, errSchema56PostgresAdminPlaneM29ManualReviewAudit) {
		t.Fatalf("ordering = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneClassifyM29ManualReviewRows([][]string{first, first}); !errors.Is(err, errSchema56PostgresAdminPlaneM29ManualReviewAudit) {
		t.Fatalf("duplicate = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneM29ManualReviewUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("m29-manual-review"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneM29ManualReviewTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditM29ManualReview(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) || fixture.query != schema56PostgresAdminPlaneM29ManualReviewAuditSQL() || fixture.capability.state != capability.state {
		t.Fatalf("audit = %x/%v", digest, err)
	}
	fixture.err = errors.New("query")
	if _, err := schema56PostgresAdminPlaneAuditM29ManualReview(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneM29ManualReviewAudit) {
		t.Fatalf("query error = %v", err)
	}
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditM29ManualReview(nil, capability, fixture)
			return err
		},
		"capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditM29ManualReview(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture)
			return err
		},
		"transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditM29ManualReview(context.Background(), capability, nil)
			return err
		},
	} {
		if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneM29ManualReviewAudit) {
			t.Fatalf("%s = %v", name, err)
		}
	}
}
