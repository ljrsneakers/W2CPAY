package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneCompetingSplitAuthorityAuditTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneCompetingSplitAuthorityAuditTransactionFixture) loadCompetingSplitAuthorityRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidCompetingSplitAuthorityRow(
	reservation, invoice, version, eventIndex string,
	txidByte, authorityByte byte,
) []string {
	return []string{
		reservation,
		invoice,
		"TRON",
		strings.Repeat(string(txidByte), 64),
		eventIndex,
		"33333333-3333-3333-8333-333333333333",
		"41aabbccdd",
		"2026-08-18T01:02:03.000000Z|2026-08-18T02:02:03.000000Z|2026-08-18T01:32:03.000000Z",
		version,
		strings.Repeat(string(authorityByte), 64),
	}
}

func TestSchema56PostgresAdminPlaneCompetingSplitAuthorityAuditSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneCompetingSplitAuthorityAuditSQL()
	for _, required := range []string{
		"payments.invoice_amount_reservations",
		"transaction.discovery_contract_version IN (2, 3)",
		"transaction.amount_atomic = reservation.expected_amount_atomic",
		"decision.observation_status = 'SHARED'",
		"batch.outcome_status = 'COMMITTED'",
		"decision.fact_fingerprint_sha256 = exact_transaction.discovery_event_fingerprint_sha256",
		"aggregation.status = 'COMMITTED'",
		"promotion.status = 'PROMOTED'",
		"activation_request.status = 'ATTESTED'",
		"provenance.activation_attribution = 'EXACT'",
		"exact_transaction.canonical_evidence_digest_sha256 = provenance.canonical_evidence_sha256",
		"revocation.id IS NULL",
		"ORDER BY reservation_id, network, txid, event_index, discovery_contract_version",
	} {
		if strings.Count(query, required) != 1 {
			t.Fatalf("audit SQL count %q = %d", required, strings.Count(query, required))
		}
	}
	if count := strings.Count(query, "ELSE '<NULL>'"); count != 3 {
		t.Fatalf("audit SQL NULL refusal count = %d", count)
	}
	for _, forbidden := range []string{
		"payment_allocations", "statement_timestamp()", "clock_timestamp()",
		"current_timestamp", "LIMIT ", "OFFSET ",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("audit SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneCompetingSplitAuthorityRowsAcceptOnePerReservation(t *testing.T) {
	t.Parallel()
	rows := [][]string{
		schema56PostgresAdminPlaneValidCompetingSplitAuthorityRow(
			"11111111-1111-1111-8111-111111111111",
			"21111111-1111-1111-8111-111111111111", "V2", "0", '1', 'a',
		),
		schema56PostgresAdminPlaneValidCompetingSplitAuthorityRow(
			"12222222-2222-2222-8222-222222222222",
			"22222222-2222-2222-8222-222222222222", "V3", "1", '2', 'b',
		),
	}
	digest, err := schema56PostgresAdminPlaneClassifyCompetingSplitAuthorityRows(rows)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("valid competing audit = %x/%v", digest, err)
	}
	repeated, repeatErr := schema56PostgresAdminPlaneClassifyCompetingSplitAuthorityRows(rows)
	if repeatErr != nil || repeated != digest {
		t.Fatalf("repeat competing audit = %x/%v, want %x", repeated, repeatErr, digest)
	}
	empty, emptyErr := schema56PostgresAdminPlaneClassifyCompetingSplitAuthorityRows(nil)
	if emptyErr != nil || empty == ([sha256.Size]byte{}) || empty == digest {
		t.Fatalf("empty competing audit = %x/%v", empty, emptyErr)
	}
}

func TestSchema56PostgresAdminPlaneCompetingSplitAuthorityRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	valid := schema56PostgresAdminPlaneValidCompetingSplitAuthorityRow(
		"11111111-1111-1111-8111-111111111111",
		"21111111-1111-1111-8111-111111111111", "V2", "0", '1', 'a',
	)
	tests := map[string]func([]string) []string{
		"short":          func(row []string) []string { return row[:9] },
		"reservation":    func(row []string) []string { row[0] = "bad"; return row },
		"invoice":        func(row []string) []string { row[1] = "bad"; return row },
		"network":        func(row []string) []string { row[2] = "tron"; return row },
		"txid":           func(row []string) []string { row[3] = strings.Repeat("G", 64); return row },
		"event leading":  func(row []string) []string { row[4] = "01"; return row },
		"event negative": func(row []string) []string { row[4] = "-1"; return row },
		"asset":          func(row []string) []string { row[5] = "bad"; return row },
		"destination":    func(row []string) []string { row[6] = "ABC"; return row },
		"window":         func(row []string) []string { row[7] = "bad"; return row },
		"window event": func(row []string) []string {
			row[7] = "2026-08-18T01:02:03.000000Z|2026-08-18T02:02:03.000000Z|2026-08-18T03:02:03.000000Z"
			return row
		},
		"version":         func(row []string) []string { row[8] = "V4"; return row },
		"authority null":  func(row []string) []string { row[9] = "<NULL>"; return row },
		"authority upper": func(row []string) []string { row[9] = strings.Repeat("A", 64); return row },
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := mutate(append([]string(nil), valid...))
			if digest, err := schema56PostgresAdminPlaneClassifyCompetingSplitAuthorityRows(
				[][]string{row},
			); !errors.Is(err, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v", digest, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneCompetingSplitAuthorityRowsRefuseCompetingAndSplit(t *testing.T) {
	t.Parallel()
	reservation := "11111111-1111-1111-8111-111111111111"
	invoice := "21111111-1111-1111-8111-111111111111"
	first := schema56PostgresAdminPlaneValidCompetingSplitAuthorityRow(reservation, invoice, "V2", "0", '1', 'a')
	second := schema56PostgresAdminPlaneValidCompetingSplitAuthorityRow(reservation, invoice, "V3", "1", '2', 'b')
	for name, rows := range map[string][][]string{
		"distinct positive same reservation": {first, second},
		"exact duplicate":                    {first, append([]string(nil), first...)},
		"unsorted":                           {second, first},
		"same event across reservation": {
			first,
			schema56PostgresAdminPlaneValidCompetingSplitAuthorityRow(
				"12222222-2222-2222-8222-222222222222",
				"22222222-2222-2222-8222-222222222222", "V3", "0", '1', 'b',
			),
		},
		"same authority digest": {
			first,
			schema56PostgresAdminPlaneValidCompetingSplitAuthorityRow(
				"12222222-2222-2222-8222-222222222222",
				"22222222-2222-2222-8222-222222222222", "V3", "1", '2', 'a',
			),
		},
	} {
		name, rows := name, rows
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if digest, err := schema56PostgresAdminPlaneClassifyCompetingSplitAuthorityRows(rows); !errors.Is(
				err, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit,
			) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("competing result = %x/%v", digest, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneCompetingSplitAuthorityAuditUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("competing-split-transition"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	fixture := &schema56PostgresAdminPlaneCompetingSplitAuthorityAuditTransactionFixture{}
	digest, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(
		context.Background(), capability, fixture,
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("audit result = %x/%v", digest, err)
	}
	if fixture.query != schema56PostgresAdminPlaneCompetingSplitAuthorityAuditSQL() ||
		fixture.capability.state != capability.state {
		t.Fatal("audit did not pass exact query and opaque capability")
	}
	fixture.err = errors.New("query failed")
	if _, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(
		context.Background(), capability, fixture,
	); !errors.Is(err, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit) {
		t.Fatalf("query error = %v", err)
	}
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(nil, capability, fixture)
			return err
		},
		"missing capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(
				context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture,
			)
			return err
		},
		"nil transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(context.Background(), capability, nil)
			return err
		},
	} {
		name, call := name, call
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit) {
				t.Fatalf("invalid input error = %v", err)
			}
		})
	}
}
