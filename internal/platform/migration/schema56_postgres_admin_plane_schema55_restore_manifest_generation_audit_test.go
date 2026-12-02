package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneRestoreManifestGenerationTransactionFixture struct {
	rows       [][]string
	err        error
	query      string
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneRestoreManifestGenerationTransactionFixture) loadRestoreManifestGenerationRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneValidRestoreManifestGenerationRow() []string {
	return []string{
		"55", "false", "LIVE", "9",
		"11111111-1111-4111-8111-111111111111",
		"11111111-1111-4111-8111-111111111111",
		"PRODUCTION_RESTORE", "54", "34", strings.Repeat("a", 64),
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
		"9", "EXACT",
	}
}

func TestSchema56PostgresAdminPlaneRestoreManifestGenerationSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneRestoreManifestGenerationAuditSQL()
	for _, exact := range []string{
		"FROM infra.current_schema_version_v1()",
		"JOIN infra.runtime_disposition_v1 AS disposition ON disposition.singleton",
		"run.purpose = 'PRODUCTION_RESTORE'",
		"run.schema_version = 54",
		"root.domain_count = 34",
		"infra.compute_restore_manifest_v2_root_v1(run.id) = root.root_sha256",
		"eligible_domain.schema54_domain_count = 34",
		"run.marker_user_id <> verification.verifier_user_id",
		"ORDER BY generation,run_id,verification_id,approval_id",
	} {
		if strings.Count(query, exact) != 1 {
			t.Fatalf("restore-manifest SQL count %q = %d", exact, strings.Count(query, exact))
		}
	}
	if count := strings.Count(query, "approval.resulting_generation = disposition.generation"); count != 2 {
		t.Fatalf("restore-manifest generation binding count = %d", count)
	}
	for _, forbidden := range []string{
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		"LIMIT ", "OFFSET ", "UPDATE ", "INSERT ", "DELETE ",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("restore-manifest SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneRestoreManifestGenerationRowsAcceptExactCurrentGeneration(t *testing.T) {
	t.Parallel()
	rows := [][]string{schema56PostgresAdminPlaneValidRestoreManifestGenerationRow()}
	digest, err := schema56PostgresAdminPlaneClassifyRestoreManifestGenerationRows(rows)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("valid restore generation = %x/%v", digest, err)
	}
	repeated, repeatErr := schema56PostgresAdminPlaneClassifyRestoreManifestGenerationRows(rows)
	if repeatErr != nil || repeated != digest {
		t.Fatalf("repeated restore generation = %x/%v want %x", repeated, repeatErr, digest)
	}
	evidence, evidenceErr := schema56PostgresAdminPlaneClassifyRestoreManifestGenerationEvidence(rows)
	if evidenceErr != nil || evidence.generation != 9 || evidence.auditSHA256 != digest ||
		evidence.restoreManifestRootSHA256 != ([sha256.Size]byte{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}) {
		t.Fatalf("typed restore generation evidence = %#v/%v", evidence, evidenceErr)
	}
}

func TestSchema56PostgresAdminPlaneRestoreManifestGenerationRowsRefuseDrift(t *testing.T) {
	t.Parallel()
	tests := map[string]func([]string){
		"version":           func(row []string) { row[0] = "54" },
		"dirty":             func(row []string) { row[1] = "true" },
		"disposition":       func(row []string) { row[2] = "RESTORE_CANDIDATE" },
		"generation":        func(row []string) { row[3] = "09" },
		"generation low":    func(row []string) { row[3], row[12] = "2", "2" },
		"run identity":      func(row []string) { row[5] = "12222222-2222-4222-8222-222222222222" },
		"purpose":           func(row []string) { row[6] = "ISOLATED_DR_DRILL" },
		"run schema":        func(row []string) { row[7] = "53" },
		"domains":           func(row []string) { row[8] = "33" },
		"root":              func(row []string) { row[9] = "bad" },
		"verification":      func(row []string) { row[10] = "bad" },
		"approval":          func(row []string) { row[11] = "bad" },
		"result generation": func(row []string) { row[12] = "10" },
		"facts":             func(row []string) { row[13] = "<MISMATCH>" },
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := schema56PostgresAdminPlaneValidRestoreManifestGenerationRow()
			mutate(row)
			if digest, err := schema56PostgresAdminPlaneClassifyRestoreManifestGenerationRows([][]string{row}); !errors.Is(err, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("drift result = %x/%v", digest, err)
			}
		})
	}
	for name, rows := range map[string][][]string{
		"empty": nil,
		"duplicate": {
			schema56PostgresAdminPlaneValidRestoreManifestGenerationRow(),
			schema56PostgresAdminPlaneValidRestoreManifestGenerationRow(),
		},
		"short": {schema56PostgresAdminPlaneValidRestoreManifestGenerationRow()[:13]},
	} {
		if _, err := schema56PostgresAdminPlaneClassifyRestoreManifestGenerationRows(rows); !errors.Is(err, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneRestoreManifestGenerationUsesOpaqueCapability(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("restore-manifest-generation"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneRestoreManifestGenerationTransactionFixture{
		rows: [][]string{schema56PostgresAdminPlaneValidRestoreManifestGenerationRow()},
	}
	digest, err := schema56PostgresAdminPlaneAuditRestoreManifestGeneration(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) ||
		fixture.query != schema56PostgresAdminPlaneRestoreManifestGenerationAuditSQL() ||
		fixture.capability.state != capability.state {
		t.Fatalf("audit result = %x/%v query=%t capability=%t", digest, err, fixture.query != "", fixture.capability.state == capability.state)
	}
	fixture.err = errors.New("query failed")
	if _, err := schema56PostgresAdminPlaneAuditRestoreManifestGeneration(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit) {
		t.Fatalf("query error = %v", err)
	}
	for name, call := range map[string]func() error{
		"nil context": func() error {
			_, err := schema56PostgresAdminPlaneAuditRestoreManifestGeneration(nil, capability, fixture)
			return err
		},
		"missing capability": func() error {
			_, err := schema56PostgresAdminPlaneAuditRestoreManifestGeneration(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, fixture)
			return err
		},
		"nil transaction": func() error {
			_, err := schema56PostgresAdminPlaneAuditRestoreManifestGeneration(context.Background(), capability, nil)
			return err
		},
	} {
		if err := call(); !errors.Is(err, errSchema56PostgresAdminPlaneRestoreManifestGenerationAudit) {
			t.Fatalf("%s error = %v", name, err)
		}
	}
}
