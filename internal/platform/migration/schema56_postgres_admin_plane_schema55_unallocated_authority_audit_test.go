package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneUnallocatedAuthorityAuditTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneUnallocatedAuthorityAuditTransactionFixture) loadUnallocatedPositiveAuthorityRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidUnallocatedAuthorityRow(
	version string,
	eventIndex string,
	txidByte byte,
) []string {
	proof := "V2_SHARED"
	if version == "V3" {
		proof = "V3_EXACT"
	}
	return []string{
		"11111111-1111-1111-8111-111111111111",
		"22222222-2222-2222-8222-222222222222",
		"TRON",
		strings.Repeat(string(txidByte), 64),
		eventIndex,
		version,
		"1000000",
		"2026-08-18T01:02:03.000000Z|2026-08-18T02:02:03.000000Z|2026-08-18T01:32:03.000000Z",
		"SUCCESS|CONFIRMED|SATISFIED|" + proof,
		"1",
	}
}

func TestSchema56PostgresAdminPlaneUnallocatedAuthorityAuditSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneUnallocatedAuthorityAuditSQL()
	for _, required := range []string{
		"payments.invoice_amount_reservations",
		"transaction.discovery_contract_version IN (2, 3)",
		"decision.observation_status = 'SHARED'",
		"aggregation.status = 'COMMITTED'",
		"promotion.status = 'PROMOTED'",
		"activation_request.status = 'ATTESTED'",
		"provenance.activation_attribution = 'EXACT'",
		"revocation.id IS NULL",
		"allocation.invoice_id = candidate.invoice_id",
		"allocation.reservation_id = candidate.reservation_id",
		"allocation.allocated_amount_atomic = candidate.amount_atomic",
		"AUTHORITY_GRAPH_REFUSAL",
		"exact_allocation_count::text",
		"ORDER BY invoice_id, network, txid, event_index, discovery_contract_version",
	} {
		if strings.Count(query, required) != 1 {
			t.Fatalf("audit SQL count %q = %d", required, strings.Count(query, required))
		}
	}
	for _, forbidden := range []string{
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		"LIMIT ", "OFFSET ", "count(*)::bigint\nFROM authoritative_money",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("audit SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneUnallocatedAuthorityRowsPassOnlyExactAllocatedAuthority(t *testing.T) {
	t.Parallel()
	rows := [][]string{
		schema56PostgresAdminPlaneValidUnallocatedAuthorityRow("V2", "0", '1'),
		schema56PostgresAdminPlaneValidUnallocatedAuthorityRow("V3", "1", '2'),
	}
	digest, err := schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(rows)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("valid authority audit = %x/%v", digest, err)
	}
	if repeated, repeatErr := schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(rows); repeatErr != nil || repeated != digest {
		t.Fatalf("repeated authority audit = %x/%v, want %x", repeated, repeatErr, digest)
	}
	empty, err := schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(nil)
	if err != nil || empty == ([sha256.Size]byte{}) || empty == digest {
		t.Fatalf("empty authority audit = %x/%v", empty, err)
	}
	changedRows := [][]string{
		schema56PostgresAdminPlaneValidUnallocatedAuthorityRow("V2", "0", '1'),
	}
	changed, err := schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(changedRows)
	if err != nil || changed == digest {
		t.Fatalf("changed authority audit = %x/%v", changed, err)
	}
}

func TestSchema56PostgresAdminPlaneUnallocatedAuthorityRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	valid := schema56PostgresAdminPlaneValidUnallocatedAuthorityRow("V2", "0", '1')
	tests := map[string]func([]string) []string{
		"short row":          func(row []string) []string { return row[:9] },
		"invoice":            func(row []string) []string { row[0] = "not-a-uuid"; return row },
		"reservation":        func(row []string) []string { row[1] = ""; return row },
		"network":            func(row []string) []string { row[2] = "tron"; return row },
		"txid":               func(row []string) []string { row[3] = strings.Repeat("G", 64); return row },
		"event leading zero": func(row []string) []string { row[4] = "01"; return row },
		"event negative":     func(row []string) []string { row[4] = "-1"; return row },
		"version":            func(row []string) []string { row[5] = "V4"; return row },
		"amount zero":        func(row []string) []string { row[6] = "0"; return row },
		"amount decimal":     func(row []string) []string { row[6] = "1.0"; return row },
		"window shape":       func(row []string) []string { row[7] = "bad"; return row },
		"window order": func(row []string) []string {
			row[7] = "2026-08-18T01:02:03.000000Z|2026-08-18T02:02:03.000000Z|2026-08-18T03:02:03.000000Z"
			return row
		},
		"authority proof": func(row []string) []string {
			row[8] = "SUCCESS|CONFIRMED|SATISFIED|AUTHORITY_GRAPH_REFUSAL"
			return row
		},
		"allocation absent":    func(row []string) []string { row[9] = "0"; return row },
		"allocation duplicate": func(row []string) []string { row[9] = "2"; return row },
		"allocation malformed": func(row []string) []string { row[9] = "01"; return row },
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := append([]string(nil), valid...)
			if digest, err := schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(
				[][]string{mutate(row)},
			); !errors.Is(err, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v", digest, err)
			}
		})
	}
	duplicate := [][]string{append([]string(nil), valid...), append([]string(nil), valid...)}
	if _, err := schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(duplicate); !errors.Is(err, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit) {
		t.Fatalf("duplicate error = %v", err)
	}
	unsorted := [][]string{
		schema56PostgresAdminPlaneValidUnallocatedAuthorityRow("V3", "1", '2'),
		schema56PostgresAdminPlaneValidUnallocatedAuthorityRow("V2", "0", '1'),
	}
	if _, err := schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(unsorted); !errors.Is(err, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit) {
		t.Fatalf("unsorted error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneUnallocatedAuthorityAuditUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("transition"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: digest,
		},
	}
	fixture := &schema56PostgresAdminPlaneUnallocatedAuthorityAuditTransactionFixture{}
	result, err := schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(
		context.Background(), capability, fixture,
	)
	if err != nil || result == ([sha256.Size]byte{}) {
		t.Fatalf("audit result = %x/%v", result, err)
	}
	if fixture.query != schema56PostgresAdminPlaneUnallocatedAuthorityAuditSQL() ||
		fixture.capability.state != capability.state {
		t.Fatal("audit did not pass the exact query and opaque capability")
	}
	fixture.err = errors.New("query failed")
	if _, err := schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(
		context.Background(), capability, fixture,
	); !errors.Is(err, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit) {
		t.Fatalf("query error classification = %v", err)
	}
	for name, test := range map[string]struct {
		ctx         context.Context
		capability  schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
		transaction schema56PostgresAdminPlaneUnallocatedAuthorityAuditTransaction
	}{
		"nil context":        {ctx: nil, capability: capability, transaction: fixture},
		"missing capability": {ctx: context.Background(), transaction: fixture},
		"nil transaction":    {ctx: context.Background(), capability: capability},
	} {
		name, test := name, test
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(
				test.ctx, test.capability, test.transaction,
			); !errors.Is(err, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit) {
				t.Fatalf("invalid input error = %v", err)
			}
		})
	}
}
