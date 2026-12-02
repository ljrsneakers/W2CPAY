package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneV3AuthorityFakeTransaction struct {
	rows       [][]string
	err        error
	calls      int
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (transaction *schema56PostgresAdminPlaneV3AuthorityFakeTransaction) loadV3AuthorityRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	transaction.calls++
	transaction.capability = capability
	transaction.query = query
	return transaction.rows, transaction.err
}

func schema56PostgresAdminPlaneV3AuthorityCapability() schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability {
	transition := sha256.Sum256([]byte("v3-authority"))
	return schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
}

func schema56PostgresAdminPlaneValidV3AuthorityRow(txidByte byte, eventIndex string) []string {
	return []string{
		"TRON",
		strings.Repeat(string(txidByte), 64),
		eventIndex,
		"EXACT|" + strings.Repeat("1", 64),
		"COMMITTED|" + strings.Repeat("2", 64),
		"PROMOTED|" + strings.Repeat("3", 64),
		"ATTESTED|" + strings.Repeat("4", 64),
		"NOT_REVOKED",
		"NOT_REQUIRED",
		strings.Repeat("5", 64),
	}
}

func TestSchema56PostgresAdminPlaneV3AuthorityAuditSQLIsFailClosed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneV3AuthorityAuditSQL()
	for _, required := range []string{
		"WHERE transaction_state.discovery_contract_version = 3",
		"LEFT JOIN chain.chain_discovery_transaction_provenance_v1",
		"LEFT JOIN chain.chain_discovery_aggregations_v3",
		"LEFT JOIN chain.chain_discovery_observations_v3",
		"LEFT JOIN chain.chain_discovery_promotions_v1",
		"LEFT JOIN chain.chain_production_activation_attestations_v1",
		"LEFT JOIN chain.chain_activation_requests_v1",
		"LEFT JOIN chain.chain_activation_approvals_v1",
		"chain.chain_production_activation_revocations_v1",
		"chain.chain_discovery_recovery_requests_v2",
		"chain.chain_discovery_recovery_requests_v1",
		"chain.parse_tron_discovery_timestamp_v3(",
		"provenance_evidence = public.digest(convert_to(event_a::text",
		"aggregation_result = public.digest(payload_a || payload_b",
		"activation_attribution = 'EXACT'",
		"ELSE '<MISMATCH>' END",
		"ORDER BY network, txid, event_index, provenance_evidence",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("audit SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"WHERE transaction_state.discovery_contract_version = 3\n\t  AND",
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		"LIMIT ", "OFFSET ", "FOR UPDATE", "FOR SHARE",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("audit SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneV3AuthorityRowsAreCanonical(t *testing.T) {
	t.Parallel()
	rows := [][]string{
		schema56PostgresAdminPlaneValidV3AuthorityRow('1', "0"),
		schema56PostgresAdminPlaneValidV3AuthorityRow('2', "1"),
	}
	digest, err := schema56PostgresAdminPlaneClassifyV3AuthorityRows(rows)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("valid V3 authority = %x/%v", digest, err)
	}
	repeated, err := schema56PostgresAdminPlaneClassifyV3AuthorityRows(rows)
	if err != nil || repeated != digest {
		t.Fatalf("repeated V3 authority = %x/%v, want %x", repeated, err, digest)
	}
	empty, err := schema56PostgresAdminPlaneClassifyV3AuthorityRows(nil)
	if err != nil || empty == ([sha256.Size]byte{}) || empty == digest {
		t.Fatalf("empty V3 authority = %x/%v", empty, err)
	}
	changed, err := schema56PostgresAdminPlaneClassifyV3AuthorityRows(rows[:1])
	if err != nil || changed == digest {
		t.Fatalf("changed V3 authority = %x/%v", changed, err)
	}
}

func TestSchema56PostgresAdminPlaneV3AuthorityRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	valid := schema56PostgresAdminPlaneValidV3AuthorityRow('1', "0")
	mutations := map[string]func([]string) []string{
		"short":      func(row []string) []string { return row[:9] },
		"network":    func(row []string) []string { row[0] = "tron"; return row },
		"txid":       func(row []string) []string { row[1] = strings.Repeat("G", 64); return row },
		"event":      func(row []string) []string { row[2] = "01"; return row },
		"provenance": func(row []string) []string { row[3] = "AMBIGUOUS"; return row },
		"aggregation": func(row []string) []string {
			row[4] = "CONFLICT|" + strings.Repeat("2", 64)
			return row
		},
		"promotion":  func(row []string) []string { row[5] = "BLOCKED"; return row },
		"activation": func(row []string) []string { row[6] = "<MISMATCH>"; return row },
		"revocation": func(row []string) []string { row[7] = "REVOKED"; return row },
		"recovery":   func(row []string) []string { row[8] = "EXECUTED"; return row },
		"evidence":   func(row []string) []string { row[9] = strings.Repeat("0", 64); return row },
	}
	for name, mutate := range mutations {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := mutate(append([]string(nil), valid...))
			digest, err := schema56PostgresAdminPlaneClassifyV3AuthorityRows([][]string{row})
			if !errors.Is(err, errSchema56PostgresAdminPlaneV3AuthorityAudit) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v row=%v", digest, err, row)
			}
		})
	}
	duplicate := [][]string{append([]string(nil), valid...), append([]string(nil), valid...)}
	if _, err := schema56PostgresAdminPlaneClassifyV3AuthorityRows(duplicate); !errors.Is(err, errSchema56PostgresAdminPlaneV3AuthorityAudit) {
		t.Fatalf("duplicate error = %v", err)
	}
	unsorted := [][]string{
		schema56PostgresAdminPlaneValidV3AuthorityRow('2', "1"),
		schema56PostgresAdminPlaneValidV3AuthorityRow('1', "0"),
	}
	if _, err := schema56PostgresAdminPlaneClassifyV3AuthorityRows(unsorted); !errors.Is(err, errSchema56PostgresAdminPlaneV3AuthorityAudit) {
		t.Fatalf("unsorted error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneV3AuthorityAuditUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	transaction := &schema56PostgresAdminPlaneV3AuthorityFakeTransaction{}
	digest, err := schema56PostgresAdminPlaneAuditV3Authority(context.Background(), capability, transaction)
	if err != nil || digest == ([sha256.Size]byte{}) || transaction.calls != 1 ||
		transaction.query != schema56PostgresAdminPlaneV3AuthorityAuditSQL() ||
		transaction.capability.state != capability.state {
		t.Fatalf("audit = %x/%v calls=%d", digest, err, transaction.calls)
	}
	transaction.err = errors.New("read failed")
	if _, err := schema56PostgresAdminPlaneAuditV3Authority(context.Background(), capability, transaction); !errors.Is(err, errSchema56PostgresAdminPlaneV3AuthorityAudit) {
		t.Fatalf("query error = %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, test := range map[string]struct {
		ctx        context.Context
		capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
		store      schema56PostgresAdminPlaneV3AuthorityAuditTransaction
	}{
		"nil context":   {capability: capability, store: transaction},
		"cancelled":     {ctx: cancelled, capability: capability, store: transaction},
		"no capability": {ctx: context.Background(), store: transaction},
		"nil store":     {ctx: context.Background(), capability: capability},
	} {
		name, test := name, test
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			digest, err := schema56PostgresAdminPlaneAuditV3Authority(test.ctx, test.capability, test.store)
			if !errors.Is(err, errSchema56PostgresAdminPlaneV3AuthorityAudit) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("invalid input = %x/%v", digest, err)
			}
		})
	}
}
