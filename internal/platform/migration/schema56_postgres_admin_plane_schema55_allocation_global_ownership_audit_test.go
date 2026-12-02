package migration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneAllocationOwnershipTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneAllocationOwnershipTransactionFixture) loadAllocationGlobalOwnershipRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidAllocationOwnershipRow(seed byte) []string {
	id := func(last byte) string {
		return "018f1234-5678-7abc-8def-0123456789" + hex.EncodeToString([]byte{last})
	}
	evidence := strings.Repeat("1", 64)
	return []string{
		hex.EncodeToString([]byte(schema56PostgresAdminPlaneAllocationProjectionDomain)),
		id(seed), id(seed + 1), id(seed + 2), "TRON", strings.Repeat("2", 64), "0",
		"1000000", "EXACT_AMOUNT", "CONFIRMED", "1", id(seed + 3), id(seed + 4),
		id(seed + 5), id(seed + 6), evidence, "2026-08-18T01:02:04.000000Z",
		schema56PostgresAdminPlaneAllocationNull, schema56PostgresAdminPlaneAllocationNull,
		schema56PostgresAdminPlaneAllocationNull, schema56PostgresAdminPlaneAllocationNull,
		schema56PostgresAdminPlaneAllocationNull, schema56PostgresAdminPlaneAllocationNull,
		schema56PostgresAdminPlaneAllocationNull, schema56PostgresAdminPlaneAllocationNull,
		schema56PostgresAdminPlaneAllocationNull, "2026-08-18T01:02:03.000000Z",
		"1000000", id(seed + 1), "ALLOCATED", "2", "SUCCESS|CONFIRMED|SATISFIED",
		"1", "1", "1", evidence, "1", "1", "1", "1",
	}
}

func TestSchema56PostgresAdminPlaneAllocationOwnershipSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneAllocationOwnershipAuditSQL()
	for _, required := range []string{
		"FROM payments.payment_allocations AS allocation",
		"LEFT JOIN chain.blockchain_transactions AS transaction",
		"LEFT JOIN payments.invoice_amount_reservations AS reservation",
		"payments.compute_finalized_exact_match_evidence_v1(",
		"decision.status='SATISFIED'",
		"event_decision.observation_status='SHARED'",
		"batch.outcome_status='COMMITTED'",
		"compliance.result='CLEAR'",
		"same_transaction.blockchain_transaction_id=allocation.blockchain_transaction_id",
		"same_event_transaction.event_index=transaction.event_index",
		"same_reservation.reservation_id=allocation.reservation_id",
		"exact_reservation.invoice_id=allocation.invoice_id",
		"ORDER BY allocation.invoice_id, allocation.allocation_sequence NULLS FIRST",
	} {
		if strings.Count(query, required) != 1 {
			t.Fatalf("allocation ownership SQL count %q = %d", required, strings.Count(query, required))
		}
	}
	for _, forbidden := range []string{
		"statement_timestamp()", "clock_timestamp()", "current_timestamp", "LIMIT ", "OFFSET ",
		"INSERT ", "UPDATE ", "DELETE ", "allocation_discovery_bindings_v1",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("allocation ownership SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneAllocationOwnershipRowsPassLegacyV1(t *testing.T) {
	t.Parallel()
	row := schema56PostgresAdminPlaneValidAllocationOwnershipRow(0xa1)
	digest, err := schema56PostgresAdminPlaneClassifyAllocationGlobalOwnershipRows([][]string{row})
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("valid allocation ownership = %x/%v", digest, err)
	}
	repeated, err := schema56PostgresAdminPlaneClassifyAllocationGlobalOwnershipRows([][]string{row})
	if err != nil || repeated != digest {
		t.Fatalf("repeated allocation ownership = %x/%v, want %x", repeated, err, digest)
	}
	empty, err := schema56PostgresAdminPlaneClassifyAllocationGlobalOwnershipRows(nil)
	if err != nil || empty == ([sha256.Size]byte{}) || empty == digest {
		t.Fatalf("empty allocation ownership = %x/%v", empty, err)
	}
}

func TestSchema56PostgresAdminPlaneAllocationOwnershipRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	valid := schema56PostgresAdminPlaneValidAllocationOwnershipRow(0xa1)
	tests := map[string]func([]string) []string{
		"width":               func(row []string) []string { return row[:39] },
		"domain":              func(row []string) []string { row[0] = "00"; return row },
		"allocation":          func(row []string) []string { row[1] = "bad"; return row },
		"invoice":             func(row []string) []string { row[2] = "bad"; return row },
		"transaction":         func(row []string) []string { row[3] = "bad"; return row },
		"network":             func(row []string) []string { row[4] = "tron"; return row },
		"txid":                func(row []string) []string { row[5] = strings.Repeat("G", 64); return row },
		"event":               func(row []string) []string { row[6] = "01"; return row },
		"amount":              func(row []string) []string { row[7] = "0"; return row },
		"transaction amount":  func(row []string) []string { row[27] = "999"; return row },
		"method":              func(row []string) []string { row[8] = "MANUAL_VERIFIED"; return row },
		"status":              func(row []string) []string { row[9] = "REVOKED"; return row },
		"contract2":           func(row []string) []string { row[10] = "2"; return row },
		"reservation":         func(row []string) []string { row[11] = "bad"; return row },
		"cross invoice":       func(row []string) []string { row[28] = "018f1234-5678-7abc-8def-0123456789ff"; return row },
		"batch":               func(row []string) []string { row[12] = schema56PostgresAdminPlaneAllocationNull; return row },
		"decision":            func(row []string) []string { row[13] = "bad"; return row },
		"compliance":          func(row []string) []string { row[14] = "bad"; return row },
		"evidence":            func(row []string) []string { row[15] = strings.Repeat("0", 64); return row },
		"confirmed":           func(row []string) []string { row[16] = "bad"; return row },
		"legacy sequence":     func(row []string) []string { row[17] = "1"; return row },
		"legacy eligibility":  func(row []string) []string { row[18] = "IN_WINDOW"; return row },
		"legacy idempotency":  func(row []string) []string { row[19] = strings.Repeat("2", 64); return row },
		"legacy cumulative":   func(row []string) []string { row[20] = strings.Repeat("3", 64); return row },
		"legacy discovery":    func(row []string) []string { row[21] = "2"; return row },
		"legacy provenance":   func(row []string) []string { row[22] = row[3]; return row },
		"created":             func(row []string) []string { row[26] = "bad"; return row },
		"match state":         func(row []string) []string { row[29] = "UNMATCHED"; return row },
		"discovery authority": func(row []string) []string { row[30] = "3"; return row },
		"finality":            func(row []string) []string { row[31] = "SUCCESS|CONFIRMED|REVOKED"; return row },
		"decision proof":      func(row []string) []string { row[32] = "0"; return row },
		"batch proof":         func(row []string) []string { row[33] = "0"; return row },
		"compliance proof":    func(row []string) []string { row[34] = "0"; return row },
		"recomputed evidence": func(row []string) []string { row[35] = strings.Repeat("2", 64); return row },
		"transaction owner":   func(row []string) []string { row[36] = "2"; return row },
		"event owner":         func(row []string) []string { row[37] = "2"; return row },
		"reservation owner":   func(row []string) []string { row[38] = "2"; return row },
		"reservation proof":   func(row []string) []string { row[39] = "0"; return row },
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := append([]string(nil), valid...)
			if digest, err := schema56PostgresAdminPlaneClassifyAllocationGlobalOwnershipRows(
				[][]string{mutate(row)},
			); !errors.Is(err, errSchema56PostgresAdminPlaneAllocationOwnershipAudit) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v", digest, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAllocationOwnershipRowsRefuseGlobalDuplicatesAndOrder(t *testing.T) {
	t.Parallel()
	first := schema56PostgresAdminPlaneValidAllocationOwnershipRow(0xa1)
	for name, mutate := range map[string]func([]string){
		"allocation":  func(row []string) { row[2] = "018f1234-5678-7abc-8def-0123456789f1"; row[28] = row[2] },
		"transaction": func(row []string) { row[1] = "018f1234-5678-7abc-8def-0123456789f2" },
		"event": func(row []string) {
			row[1] = "018f1234-5678-7abc-8def-0123456789f2"
			row[3] = "018f1234-5678-7abc-8def-0123456789f3"
		},
	} {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			second := append([]string(nil), first...)
			mutate(second)
			if _, err := schema56PostgresAdminPlaneClassifyAllocationGlobalOwnershipRows(
				[][]string{first, second},
			); !errors.Is(err, errSchema56PostgresAdminPlaneAllocationOwnershipAudit) {
				t.Fatalf("duplicate %s error = %v", name, err)
			}
		})
	}
	second := schema56PostgresAdminPlaneValidAllocationOwnershipRow(0xb1)
	if _, err := schema56PostgresAdminPlaneClassifyAllocationGlobalOwnershipRows(
		[][]string{second, first},
	); !errors.Is(err, errSchema56PostgresAdminPlaneAllocationOwnershipAudit) {
		t.Fatalf("unsorted error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneAllocationOwnershipAuditUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("allocation-ownership-transition"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	fixture := &schema56PostgresAdminPlaneAllocationOwnershipTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(
		context.Background(), capability, fixture,
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("audit result = %x/%v", digest, err)
	}
	if fixture.query != schema56PostgresAdminPlaneAllocationOwnershipAuditSQL() ||
		fixture.capability.state != capability.state {
		t.Fatal("allocation ownership audit did not pass exact query/capability")
	}
	fixture.err = errors.New("query failed")
	if _, err := schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(
		context.Background(), capability, fixture,
	); !errors.Is(err, errSchema56PostgresAdminPlaneAllocationOwnershipAudit) {
		t.Fatalf("query error = %v", err)
	}
	for name, candidate := range map[string]struct {
		ctx         context.Context
		capability  schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
		transaction schema56PostgresAdminPlaneAllocationOwnershipAuditTransaction
	}{
		"nil context":        {capability: capability, transaction: fixture},
		"missing capability": {ctx: context.Background(), transaction: fixture},
		"nil transaction":    {ctx: context.Background(), capability: capability},
	} {
		name, candidate := name, candidate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(
				candidate.ctx, candidate.capability, candidate.transaction,
			); !errors.Is(err, errSchema56PostgresAdminPlaneAllocationOwnershipAudit) {
				t.Fatalf("invalid input error = %v", err)
			}
		})
	}
}
