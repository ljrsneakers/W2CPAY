package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlanePaidOutboxEffectTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlanePaidOutboxEffectTransactionFixture) loadPaidOutboxEffectRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability, fixture.query = capability, query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidPaidOutboxEffectRow(invoice, state string) []string {
	dead := "false"
	if state == "DEAD" {
		dead = "true"
	}
	return []string{
		invoice, "21111111-1111-7111-8111-111111111111", "payment.paid", "4",
		"evt_11111111111111111111111111111111", strings.Repeat("a", 64), state, dead,
		"2026-08-19T01:02:03.000001Z",
	}
}

func TestSchema56PostgresAdminPlanePaidOutboxEffectSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlanePaidOutboxEffectAuditSQL()
	for _, exact := range []string{
		"invoice.status = 'PAID'", "LEFT JOIN infra.outbox_events AS outbox",
		"outbox.event_type = 'payment.paid'", "allocation_set.allocation_count = 1",
		"FROM pg_catalog.jsonb_object_keys(outbox.payload)", ") = 18",
		"outbox.payload->>'funding_outcome' = paid.funding_outcome",
		"outbox.payload->>'paid_at')::timestamptz = paid.paid_at",
		"ELSE '<MISMATCH>'", "ORDER BY paid.id,outbox.aggregate_version NULLS FIRST,outbox.id NULLS FIRST",
	} {
		if strings.Count(query, exact) != 1 {
			t.Fatalf("paid-outbox SQL count %q = %d", exact, strings.Count(query, exact))
		}
	}
	for _, forbidden := range []string{"clock_timestamp()", "statement_timestamp()", "LIMIT ", "UPDATE ", "INSERT ", "DELETE "} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("paid-outbox SQL contains %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlanePaidOutboxEffectRowsAcceptStates(t *testing.T) {
	t.Parallel()
	states := []string{"PENDING", "PROCESSING", "PUBLISHED", "FAILED", "DEAD"}
	for index, state := range states {
		invoice := []string{
			"11111111-1111-4111-8111-111111111111", "12222222-2222-4222-8222-222222222222",
			"13333333-3333-4333-8333-333333333333", "14444444-4444-4444-8444-444444444444",
			"15555555-5555-4555-8555-555555555555",
		}[index]
		row := schema56PostgresAdminPlaneValidPaidOutboxEffectRow(invoice, state)
		digest, err := schema56PostgresAdminPlaneClassifyPaidOutboxEffectRows([][]string{row})
		if err != nil || digest == ([sha256.Size]byte{}) {
			t.Fatalf("state %s = %x/%v", state, digest, err)
		}
	}
	empty, err := schema56PostgresAdminPlaneClassifyPaidOutboxEffectRows(nil)
	if err != nil || empty == ([sha256.Size]byte{}) {
		t.Fatalf("empty = %x/%v", empty, err)
	}
}

func TestSchema56PostgresAdminPlanePaidOutboxEffectRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	tests := map[string]func([]string) []string{
		"short":        func(row []string) []string { return row[:8] },
		"invoice":      func(row []string) []string { row[0] = "bad"; return row },
		"outbox":       func(row []string) []string { row[1] = "<NULL>"; return row },
		"event type":   func(row []string) []string { row[2] = "payment.detected"; return row },
		"version low":  func(row []string) []string { row[3] = "3"; return row },
		"version lead": func(row []string) []string { row[3] = "04"; return row },
		"event id":     func(row []string) []string { row[4] = "bad"; return row },
		"payload":      func(row []string) []string { row[5] = "<MISMATCH>"; return row },
		"state":        func(row []string) []string { row[6] = "UNKNOWN"; return row },
		"dead false":   func(row []string) []string { row[6] = "DEAD"; return row },
		"dead true":    func(row []string) []string { row[7] = "true"; return row },
		"dead bool":    func(row []string) []string { row[7] = "t"; return row },
		"created":      func(row []string) []string { row[8] = "2026-08-19T01:02:03Z"; return row },
	}
	for name, mutate := range tests {
		row := mutate(schema56PostgresAdminPlaneValidPaidOutboxEffectRow("11111111-1111-4111-8111-111111111111", "PENDING"))
		if digest, err := schema56PostgresAdminPlaneClassifyPaidOutboxEffectRows([][]string{row}); !errors.Is(err, errSchema56PostgresAdminPlanePaidOutboxEffectAudit) || digest != ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
	first := schema56PostgresAdminPlaneValidPaidOutboxEffectRow("11111111-1111-4111-8111-111111111111", "PENDING")
	second := schema56PostgresAdminPlaneValidPaidOutboxEffectRow("12222222-2222-4222-8222-222222222222", "PENDING")
	if _, err := schema56PostgresAdminPlaneClassifyPaidOutboxEffectRows([][]string{second, first}); !errors.Is(err, errSchema56PostgresAdminPlanePaidOutboxEffectAudit) {
		t.Fatalf("ordering = %v", err)
	}
}

func TestSchema56PostgresAdminPlanePaidOutboxEffectUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("paid-outbox-effect"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlanePaidOutboxEffectTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditPaidOutboxEffect(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) || fixture.query != schema56PostgresAdminPlanePaidOutboxEffectAuditSQL() || fixture.capability.state != capability.state {
		t.Fatalf("audit = %x/%v", digest, err)
	}
	fixture.err = errors.New("query")
	if _, err := schema56PostgresAdminPlaneAuditPaidOutboxEffect(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlanePaidOutboxEffectAudit) {
		t.Fatalf("query error = %v", err)
	}
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditPaidOutboxEffect(nil, capability, fixture)
			return err
		},
		"capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditPaidOutboxEffect(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture)
			return err
		},
		"transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditPaidOutboxEffect(context.Background(), capability, nil)
			return err
		},
	} {
		if err := call(); !errors.Is(err, errSchema56PostgresAdminPlanePaidOutboxEffectAudit) {
			t.Fatalf("%s = %v", name, err)
		}
	}
}
