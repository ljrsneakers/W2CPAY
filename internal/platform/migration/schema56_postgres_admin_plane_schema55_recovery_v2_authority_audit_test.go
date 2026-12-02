package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneRecoveryV2AuthorityTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneRecoveryV2AuthorityTransactionFixture) loadRecoveryV2AuthorityRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidRecoveryV2AuthorityRow(state string) []string {
	row := []string{
		"11111111-1111-4111-8111-111111111111", "3", "EXECUTED", "2", "4",
		"22222222-2222-4222-8222-222222222222", state, strings.Repeat("a", 64),
	}
	if state == "TERMINAL_REJECTED" {
		row[2], row[3], row[4], row[5] = "REJECTED", "1", "2", "<EMPTY>"
	}
	if state == "TERMINAL_EXPIRED" {
		row[2], row[3], row[4], row[5] = "EXPIRED", "0", "2", "<EMPTY>"
	}
	return row
}

func TestSchema56PostgresAdminPlaneRecoveryV2AuthoritySQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneRecoveryV2AuthorityAuditSQL()
	for _, required := range []string{
		"FROM chain.chain_discovery_recovery_requests_v2 AS request",
		"decision.decision_count = 2 AND decision.approve_count = 2",
		"promotion.recovery_v2_request_id = request.id",
		"containment.status = 'CONTAINED'",
		"request.blocked_anchor_sha256 = public.digest(",
		"request.replay_anchor_sha256 = public.digest(",
		"ORDER BY request_id",
	} {
		if strings.Count(query, required) != 1 {
			t.Fatalf("recovery V2 SQL count %q = %d", required, strings.Count(query, required))
		}
	}
	for _, legacy := range []string{
		"chain_discovery_recovery_requests_v1", "chain_discovery_recovery_decisions_v1",
	} {
		if strings.Contains(query, legacy) {
			t.Fatalf("recovery V2 SQL admits legacy authority %q", legacy)
		}
	}
	for _, forbidden := range []string{
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		" LIMIT ", " OFFSET ", " UPDATE ", " INSERT ", " DELETE ",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("recovery V2 SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneRecoveryV2AuthorityRowsAcceptTerminalStates(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"TERMINAL_REJECTED", "TERMINAL_EXPIRED", "TERMINAL_EXECUTED_V2"} {
		row := schema56PostgresAdminPlaneValidRecoveryV2AuthorityRow(state)
		digest, err := schema56PostgresAdminPlaneClassifyRecoveryV2AuthorityRows([][]string{row})
		if err != nil || digest == ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", state, digest, err)
		}
	}
	if digest, err := schema56PostgresAdminPlaneClassifyRecoveryV2AuthorityRows(nil); err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("empty V2 authority = %x/%v", digest, err)
	}
}

func TestSchema56PostgresAdminPlaneRecoveryV2AuthorityRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	tests := map[string]func([]string){
		"request":    func(row []string) { row[0] = "bad" },
		"generation": func(row []string) { row[1] = "03" },
		"pending":    func(row []string) { row[2] = "APPROVED" },
		"decisions":  func(row []string) { row[3] = "1" },
		"audit":      func(row []string) { row[4] = "3" },
		"execution":  func(row []string) { row[5] = "<EMPTY>" },
		"state":      func(row []string) { row[6] = "<MISMATCH>" },
		"digest":     func(row []string) { row[7] = strings.Repeat("0", 64) },
	}
	for name, mutate := range tests {
		row := schema56PostgresAdminPlaneValidRecoveryV2AuthorityRow("TERMINAL_EXECUTED_V2")
		mutate(row)
		if digest, err := schema56PostgresAdminPlaneClassifyRecoveryV2AuthorityRows([][]string{row}); !errors.Is(err, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit) || digest != ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
	duplicate := schema56PostgresAdminPlaneValidRecoveryV2AuthorityRow("TERMINAL_EXECUTED_V2")
	if _, err := schema56PostgresAdminPlaneClassifyRecoveryV2AuthorityRows([][]string{duplicate, duplicate}); !errors.Is(err, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit) {
		t.Fatalf("duplicate error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneRecoveryV2AuthorityUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("recovery-v2-authority"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneRecoveryV2AuthorityTransactionFixture{
		rows: [][]string{schema56PostgresAdminPlaneValidRecoveryV2AuthorityRow("TERMINAL_EXECUTED_V2")},
	}
	digest, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) || fixture.query != schema56PostgresAdminPlaneRecoveryV2AuthorityAuditSQL() || fixture.capability.state != capability.state {
		t.Fatalf("audit = %x/%v query=%t capability=%t", digest, err, fixture.query != "", fixture.capability.state == capability.state)
	}
	fixture.err = errors.New("query failed")
	if _, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit) {
		t.Fatalf("query error = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(nil, capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit) {
		t.Fatalf("nil context error = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit) {
		t.Fatalf("missing capability error = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(context.Background(), capability, nil); !errors.Is(err, errSchema56PostgresAdminPlaneRecoveryV2AuthorityAudit) {
		t.Fatalf("nil transaction error = %v", err)
	}
}
