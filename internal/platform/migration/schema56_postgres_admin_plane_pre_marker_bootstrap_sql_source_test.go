package migration

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlanePreMarkerBootstrapSQLSourceIsFrozen(t *testing.T) {
	t.Parallel()
	source := schema56PostgresAdminPlanePreMarkerBootstrapSQLSource()
	if len(source) != 13 {
		t.Fatalf("source statement count = %d", len(source))
	}
	joined := strings.Join(source[:], "\n-- source boundary --\n")
	for _, exact := range []string{
		"SET LOCAL synchronous_commit = 'on'",
		"LOCK TABLE public.schema_migrations IN ACCESS SHARE MODE",
		"CREATE SCHEMA w2cpay_migration_admin AUTHORIZATION w2cpay_owner",
		"CREATE TABLE w2cpay_migration_admin.admin_plane_crash_records_v1",
		"record_raw bytea NOT NULL",
		"pg_catalog.octet_length(record_raw) = 614",
		"PRIMARY KEY",
		"UNIQUE (record_sha256)",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"AS PERMISSIVE",
		"TO w2cpay_owner",
		"REVOKE ALL ON TABLE w2cpay_migration_admin.admin_plane_crash_records_v1 FROM PUBLIC",
		"pg_catalog.aclexplode",
		"INSERT INTO w2cpay_migration_admin.admin_plane_crash_records_v1",
		"ORDER BY phase",
	} {
		if strings.Count(joined, exact) < 1 {
			t.Fatalf("missing frozen SQL source fragment %q", exact)
		}
	}
	for _, forbidden := range []string{
		"IF NOT EXISTS", "UNLOGGED", "TEMP", "DELETE FROM", "TRUNCATE",
		"DROP TABLE", "DROP SCHEMA", "CURRENT_TIMESTAMP", "clock_timestamp",
		"GRANT ", "PUBLIC;", "ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("bootstrap SQL source contains forbidden fragment %q", forbidden)
		}
	}
	digest := schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceSHA256()
	got := hex.EncodeToString(digest[:])
	if got != schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceApprovedSHA256 {
		t.Fatalf("SQL source SHA256 = %s", got)
	}
	if err := schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource(); err != nil {
		t.Fatalf("approved SQL source refused: %v", err)
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapSQLSourceReturnsCopy(t *testing.T) {
	t.Parallel()
	first := schema56PostgresAdminPlanePreMarkerBootstrapSQLSource()
	second := schema56PostgresAdminPlanePreMarkerBootstrapSQLSource()
	first[0] = "caller mutation"
	if second[0] != schema56PostgresAdminPlanePreMarkerBootstrapSetSynchronousCommitSQL {
		t.Fatal("caller mutated code-owned SQL source")
	}
}
