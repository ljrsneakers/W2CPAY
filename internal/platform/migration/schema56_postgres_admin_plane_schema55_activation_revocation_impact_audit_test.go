package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneActivationRevocationImpactTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneActivationRevocationImpactTransactionFixture) loadActivationRevocationImpactRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidActivationRevocationImpactRow(state string) []string {
	row := []string{
		"11111111-1111-4111-8111-111111111111", "ATTESTED",
		"22222222-2222-4222-8222-222222222222", "<EMPTY>",
		"0", "0", "0", "0", state, strings.Repeat("a", 64),
	}
	switch state {
	case "TERMINAL_EXPIRED":
		row[1], row[2] = "EXPIRED", "<EMPTY>"
	case "TERMINAL_REJECTED":
		row[1], row[2] = "REJECTED", "<EMPTY>"
	case "TERMINAL_REVOKED_CONTAINED":
		row[3], row[4], row[5], row[6], row[7] = "33333333-3333-4333-8333-333333333333", "1", "2", "1", "2"
	}
	return row
}

func TestSchema56PostgresAdminPlaneActivationRevocationImpactSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneActivationRevocationImpactAuditSQL()
	for _, exact := range []string{
		"FROM chain.chain_activation_requests_v1 AS request",
		"LEFT JOIN approval_rollup AS approval ON approval.request_id = request.id",
		"provenance.activation_attribution = 'EXACT'",
		"provenance.activation_attribution = 'AMBIGUOUS'",
		"assessment.contained_count = assessment.assessment_count",
		"assessment.invalid_assessment_count = 0",
		"'DELIVERED_UNACKNOWLEDGED_RISK','ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED'",
		"ORDER BY request_id",
	} {
		if strings.Count(query, exact) != 1 {
			t.Fatalf("activation/revocation SQL count %q = %d", exact, strings.Count(query, exact))
		}
	}
	for _, required := range []string{
		"NOT EXISTS (", "actual_transaction", "expected_transaction",
		"actual_invoice", "expected_invoice", "to_jsonb(source)",
	} {
		if !strings.Contains(query, required) {
			t.Fatalf("activation/revocation SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		" LIMIT ", " OFFSET ", " UPDATE ", " INSERT ", " DELETE ",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("activation/revocation SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneActivationRevocationImpactRowsAcceptTerminalStates(t *testing.T) {
	t.Parallel()
	for _, state := range []string{
		"TERMINAL_EXPIRED", "TERMINAL_REJECTED", "TERMINAL_ACTIVE", "TERMINAL_REVOKED_CONTAINED",
	} {
		state := state
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			rows := [][]string{schema56PostgresAdminPlaneValidActivationRevocationImpactRow(state)}
			digest, err := schema56PostgresAdminPlaneClassifyActivationRevocationImpactRows(rows)
			if err != nil || digest == ([sha256.Size]byte{}) {
				t.Fatalf("valid terminal state = %x/%v", digest, err)
			}
			repeated, repeatErr := schema56PostgresAdminPlaneClassifyActivationRevocationImpactRows(rows)
			if repeatErr != nil || repeated != digest {
				t.Fatalf("repeat = %x/%v want %x", repeated, repeatErr, digest)
			}
		})
	}
	if digest, err := schema56PostgresAdminPlaneClassifyActivationRevocationImpactRows(nil); err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("empty terminal authority set = %x/%v", digest, err)
	}
}

func TestSchema56PostgresAdminPlaneActivationRevocationImpactRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	tests := map[string]func([]string){
		"request":       func(row []string) { row[0] = "bad" },
		"pending":       func(row []string) { row[1] = "PENDING" },
		"attestation":   func(row []string) { row[2] = "bad" },
		"revocation":    func(row []string) { row[3] = "bad" },
		"assessment":    func(row []string) { row[4] = "01" },
		"exact count":   func(row []string) { row[5] = "-1" },
		"ambiguous":     func(row []string) { row[6] = "x" },
		"invoice count": func(row []string) { row[7] = "00" },
		"state":         func(row []string) { row[8] = "<MISMATCH>" },
		"digest":        func(row []string) { row[9] = strings.Repeat("0", 64) },
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_REVOKED_CONTAINED")
			mutate(row)
			if digest, err := schema56PostgresAdminPlaneClassifyActivationRevocationImpactRows([][]string{row}); !errors.Is(err, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v", digest, err)
			}
		})
	}
	for name, rows := range map[string][][]string{
		"short": {schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_ACTIVE")[:9]},
		"duplicate": {
			schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_ACTIVE"),
			schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_ACTIVE"),
		},
		"out of order": {
			append([]string{"22222222-2222-4222-8222-222222222222"}, schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_ACTIVE")[1:]...),
			schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_ACTIVE"),
		},
	} {
		if _, err := schema56PostgresAdminPlaneClassifyActivationRevocationImpactRows(rows); !errors.Is(err, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneActivationRevocationImpactUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("activation-revocation-impact"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneActivationRevocationImpactTransactionFixture{
		rows: [][]string{schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_ACTIVE")},
	}
	digest, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) ||
		fixture.query != schema56PostgresAdminPlaneActivationRevocationImpactAuditSQL() ||
		fixture.capability.state != capability.state {
		t.Fatalf("audit result = %x/%v query=%t capability=%t", digest, err, fixture.query != "", fixture.capability.state == capability.state)
	}
	fixture.err = errors.New("query failed")
	if _, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit) {
		t.Fatalf("query error = %v", err)
	}
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(nil, capability, fixture)
			return err
		},
		"missing capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture)
			return err
		},
		"nil transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(context.Background(), capability, nil)
			return err
		},
	} {
		if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneActivationRevocationImpactAudit) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}
