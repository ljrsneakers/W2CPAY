package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneV2AuthoritativeTransferFakeTransaction struct {
	rows       [][]string
	err        error
	calls      int
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (transaction *schema56PostgresAdminPlaneV2AuthoritativeTransferFakeTransaction) loadV2AuthoritativeTransferRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	transaction.calls++
	transaction.capability = capability
	transaction.query = query
	return transaction.rows, transaction.err
}

func schema56PostgresAdminPlaneV2AuthoritativeTransferCapability() schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability {
	transition := sha256.Sum256([]byte("v2-authoritative-transfer"))
	return schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
}

func schema56PostgresAdminPlaneValidV2AuthoritativeTransferRow(txidByte byte, eventIndex string) []string {
	return []string{
		"TRON",
		strings.Repeat(string(txidByte), 64),
		eventIndex,
		schema56PostgresAdminPlaneV2AuthoritativeTransferAsset,
		"41" + strings.Repeat("2", 40),
		"1000000",
		"72057594037927936|0100000000000000" + strings.Repeat("3", 48) + "|2026-08-20T01:02:03.000000Z",
		"SUCCESS",
		"CONFIRMED",
		"SATISFIED",
		"V2_SHARED|" + strings.Repeat("4", 64),
		strings.Repeat("5", 64),
	}
}

func TestSchema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQLIsFailClosed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQL()
	for _, required := range []string{
		"WHERE transaction_state.discovery_contract_version = 2",
		"LEFT JOIN chain.chain_dual_discovery_event_decisions",
		"LEFT JOIN chain.chain_dual_discovery_event_observations",
		"batch.outcome_status = 'COMMITTED'",
		"batch.comparison_status = 'AGREED'",
		"decision.observation_status = 'SHARED'",
		"representative_count = 1",
		"chain.compute_tron_usdt_transfer_event_fingerprint_v1(",
		"chain.compute_finality_policy_snapshot_sha256_v1(",
		"attestation.observation_result = 'PRESENT'",
		"count(DISTINCT evidence.provider_group_id)",
		"canonical_evidence_digest_sha256 IS NULL",
		"ELSE '<MISMATCH>' END",
		"ORDER BY network, txid, event_index",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("audit SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"WHERE transaction_state.discovery_contract_version = 2\n\t  AND",
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		"LIMIT ", "OFFSET ", "FOR UPDATE", "FOR SHARE",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("audit SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneV2AuthoritativeTransferRowsAreCanonical(t *testing.T) {
	t.Parallel()
	rows := [][]string{
		schema56PostgresAdminPlaneValidV2AuthoritativeTransferRow('1', "0"),
		schema56PostgresAdminPlaneValidV2AuthoritativeTransferRow('2', "1"),
	}
	digest, err := schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(rows)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("valid V2 authority = %x/%v", digest, err)
	}
	repeated, err := schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(rows)
	if err != nil || repeated != digest {
		t.Fatalf("repeated V2 authority = %x/%v, want %x", repeated, err, digest)
	}
	empty, err := schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(nil)
	if err != nil || empty == ([sha256.Size]byte{}) || empty == digest {
		t.Fatalf("empty V2 authority = %x/%v", empty, err)
	}
	changed, err := schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(rows[:1])
	if err != nil || changed == digest {
		t.Fatalf("changed V2 authority = %x/%v", changed, err)
	}
}

func TestSchema56PostgresAdminPlaneV2AuthoritativeTransferRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	valid := schema56PostgresAdminPlaneValidV2AuthoritativeTransferRow('1', "0")
	mutations := map[string]func([]string) []string{
		"short":       func(row []string) []string { return row[:11] },
		"network":     func(row []string) []string { row[0] = "tron"; return row },
		"txid":        func(row []string) []string { row[1] = strings.Repeat("G", 64); return row },
		"event":       func(row []string) []string { row[2] = "01"; return row },
		"asset":       func(row []string) []string { row[3] = "USDT"; return row },
		"destination": func(row []string) []string { row[4] = strings.Repeat("2", 42); return row },
		"amount":      func(row []string) []string { row[5] = "0"; return row },
		"block shape": func(row []string) []string { row[6] = "bad"; return row },
		"block number": func(row []string) []string {
			row[6] = "01|" + strings.Repeat("3", 64) + "|2026-08-20T01:02:03.000000Z"
			return row
		},
		"block hash": func(row []string) []string { row[6] = "1|G|2026-08-20T01:02:03.000000Z"; return row },
		"block time": func(row []string) []string {
			row[6] = "1|" + strings.Repeat("3", 64) + "|2026-08-20T01:02:03Z"
			return row
		},
		"receipt":      func(row []string) []string { row[7] = "FAILED"; return row },
		"confirmation": func(row []string) []string { row[8] = "OBSERVED"; return row },
		"finality":     func(row []string) []string { row[9] = "PENDING"; return row },
		"authority":    func(row []string) []string { row[10] = "<MISMATCH>"; return row },
		"evidence":     func(row []string) []string { row[11] = strings.Repeat("0", 64); return row },
	}
	for name, mutate := range mutations {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := mutate(append([]string(nil), valid...))
			digest, err := schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows([][]string{row})
			if !errors.Is(err, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v row=%v", digest, err, row)
			}
		})
	}
	duplicate := [][]string{append([]string(nil), valid...), append([]string(nil), valid...)}
	if _, err := schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(duplicate); !errors.Is(err, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit) {
		t.Fatalf("duplicate error = %v", err)
	}
	unsorted := [][]string{
		schema56PostgresAdminPlaneValidV2AuthoritativeTransferRow('2', "1"),
		schema56PostgresAdminPlaneValidV2AuthoritativeTransferRow('1', "0"),
	}
	if _, err := schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(unsorted); !errors.Is(err, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit) {
		t.Fatalf("unsorted error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneV2AuthoritativeTransferAuditUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	capability := schema56PostgresAdminPlaneV2AuthoritativeTransferCapability()
	transaction := &schema56PostgresAdminPlaneV2AuthoritativeTransferFakeTransaction{}
	digest, err := schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(
		context.Background(), capability, transaction,
	)
	if err != nil || digest == ([sha256.Size]byte{}) || transaction.calls != 1 ||
		transaction.query != schema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQL() ||
		transaction.capability.state != capability.state {
		t.Fatalf("audit = %x/%v calls=%d", digest, err, transaction.calls)
	}
	transaction.err = errors.New("read failed")
	if _, err := schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(context.Background(), capability, transaction); !errors.Is(err, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit) {
		t.Fatalf("query error = %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, test := range map[string]struct {
		ctx        context.Context
		capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
		store      schema56PostgresAdminPlaneV2AuthoritativeTransferAuditTransaction
	}{
		"nil context":   {capability: capability, store: transaction},
		"cancelled":     {ctx: cancelled, capability: capability, store: transaction},
		"no capability": {ctx: context.Background(), store: transaction},
		"nil store":     {ctx: context.Background(), capability: capability},
	} {
		name, test := name, test
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			digest, err := schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(test.ctx, test.capability, test.store)
			if !errors.Is(err, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("invalid input = %x/%v", digest, err)
			}
		})
	}
}
