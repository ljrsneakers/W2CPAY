package finalityanchorwitnesscoordinatorpgv1

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57CodecSourceIsOwnerOnlyAndHasNoFacadeOrGrantV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_codec_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"pg_catalog.int4send(pg_catalog.octet_length(value)) || value",
		"pg_catalog.decode('ffffffff','hex')",
		"pg_catalog.int2send(value)",
		"pg_catalog.int4send(value)",
		"pg_catalog.int8send(value)",
		"pg_catalog.uuid_send(value)",
		"WHEN value THEN pg_catalog.decode('01','hex')",
		"ELSE pg_catalog.decode('00','hex')",
		"(EXTRACT(EPOCH FROM value) * 1000000)::bigint",
		"(pg_catalog.get_byte(pg_catalog.uuid_send(value), 6) >> 4) BETWEEN 1 AND 8",
		"(pg_catalog.get_byte(pg_catalog.uuid_send(value), 8) & 192) = 128",
		"public.digest(value,'sha256')",
		"_v28_exact_paid_tron_address_text_v1(",
		"_v28_exact_paid_valid_tron_address_v1(",
		"accumulator := accumulator * 256",
		"accumulator := pg_catalog.div(accumulator, 58)",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"SECURITY DEFINER",
		"FROM PUBLIC,",
		admissionLoginRoleV1,
		fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 codec source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1",
		"GRANT EXECUTE",
		"GRANT USAGE",
		"INSERT INTO",
		"UPDATE ",
		"DELETE FROM",
		"DROP SCHEMA",
		"runtime_a",
		"CREATE OR REPLACE FUNCTION",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 raw codec acquired forbidden surface %q", forbidden)
		}
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) == strings.Repeat("0", 64) {
		t.Fatal("impossible zero SQL source digest")
	}
}
