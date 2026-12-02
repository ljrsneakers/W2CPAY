package finalityanchorwitnessdispatchfencepgv2

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestGoSQLABIV2(t *testing.T) {
	for name, query := range map[string]string{
		"arm-load":     loadArmAuthoritySQLV2,
		"arm-insert":   insertOrLoadArmedFenceSQLV2,
		"armed-load":   loadArmedEndpointSQLV2,
		"arm-config":   configureArmTransactionSQLV2,
		"armed-config": configureArmedTransactionSQLV2,
	} {
		lowerQuery := " " + strings.ToLower(strings.TrimSpace(query)) + " "
		if strings.Contains(query, ";") || strings.Contains(lowerQuery, " commit ") ||
			strings.Contains(lowerQuery, " rollback ") {
			t.Fatalf("%s contains completion or multi-statement SQL: %q", name, query)
		}
	}
	if strings.Count(loadArmAuthoritySQLV2, "$") != 12 ||
		strings.Count(insertOrLoadArmedFenceSQLV2, "$") != 17 ||
		strings.Count(loadArmedEndpointSQLV2, "$") != 15 {
		t.Fatal("fixed SQL placeholder ABI drifted")
	}
	if strings.Contains(armAuthorityColumnsV2, "credential_locator") ||
		strings.Contains(armAuthorityColumnsV2, "certificate_chain") ||
		strings.Contains(armAuthorityColumnsV2, "https_authority") ||
		strings.Count(armAuthorityColumnsV2, ",") != 13 {
		t.Fatalf("Arm authority projection leaked endpoint material: %s", armAuthorityColumnsV2)
	}
	for _, config := range []string{configureArmTransactionSQLV2, configureArmedTransactionSQLV2} {
		for _, exact := range []string{
			"set_config('lock_timeout','3s',true)",
			"set_config('statement_timeout','4s',true)",
			"set_config('idle_in_transaction_session_timeout','70s',true)",
			"set_config('synchronous_commit','on',true)",
		} {
			if !strings.Contains(config, exact) {
				t.Fatalf("transaction config missing %q: %s", exact, config)
			}
		}
	}
}

func TestCandidateSQLFrozenSafetyShapeV2(t *testing.T) {
	raw, err := os.ReadFile(candidateSQLPathV2(t))
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"_load_endpoint_snapshot_v2(",
		"load_arm_authority_v2(",
		"insert_or_load_armed_fence_v2(",
		"begin_armed_current_endpoint_dispatch_v2(",
		"_assert_armed_fence_row_v2(",
		"CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(",
		"REVOKE EXECUTE ON FUNCTION\n  w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(",
		"There is intentionally no consumption/terminal function",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("candidate SQL missing frozen fragment %q", required)
		}
	}
	terminalFunction := regexp.MustCompile(
		`(?is)create\s+(?:or\s+replace\s+)?function\s+` +
			`w2cpay_finality_anchor_witness_dispatch_fence_pg_v2\.consume_armed_fence_v2\s*\(`,
	)
	if strings.Contains(strings.ToLower(sql), "stored_consumption_shadow") ||
		strings.Contains(strings.ToLower(sql), "stored_consumption_copy") ||
		terminalFunction.MatchString(sql) {
		t.Fatal("candidate SQL gained forbidden terminal/shadow store")
	}

	insert := sqlFunctionSliceV2(t, sql, "insert_or_load_armed_fence_v2", "begin_armed_current_endpoint_dispatch_v2")
	if strings.Count(insert, "_assert_armed_fence_row_v2(") != 3 ||
		strings.Count(insert, "FOR UPDATE") != 3 ||
		!orderedFragmentsV2(insert,
			"_load_endpoint_snapshot_v2(", "INSERT INTO", "SELECT * INTO by_intent",
			"SELECT * INTO by_effect", "SELECT * INTO by_request", "RETURN QUERY",
		) {
		t.Fatal("Arm insert/existing exact-row contract drifted")
	}
	armed := sqlFunctionSliceV2(t, sql, "begin_armed_current_endpoint_dispatch_v2", "_assert_no_armed_for_principal_v2")
	if strings.Count(armed, "_assert_armed_fence_row_v2(") != 1 ||
		!orderedFragmentsV2(armed, "_load_endpoint_snapshot_v2(", "SELECT * INTO fence", "FOR SHARE", "RETURN QUERY") {
		t.Fatal("armed endpoint is not endpoint-first/fence-last")
	}
	writer := sqlFunctionSliceV2(t, sql, "revoke_effect_authorization_v2", "REVOKE ALL ON FUNCTION")
	if !orderedFragmentsV2(writer,
		"SELECT intent_id, idempotency_key", "_lock_creation_v2(",
		"SELECT * INTO root", "FOR UPDATE", "SELECT * INTO effect",
		"_assert_no_armed_for_principal_v2(", "UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots",
	) {
		t.Fatal("protected revoker lost pre-root barrier/root/effect/ACTIVE order")
	}
	grantStart := strings.Index(sql, "GRANT EXECUTE ON FUNCTION\n  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_arm_authority_v2(")
	grantEnd := -1
	if grantStart >= 0 {
		grantEnd = strings.Index(sql[grantStart:], "RESET ROLE;")
	}
	if grantStart < 0 || grantEnd <= 0 ||
		strings.Count(sql[grantStart:grantStart+grantEnd], "w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.") != 3 ||
		!strings.Contains(sql[grantStart:grantStart+grantEnd], "begin_armed_current_endpoint_dispatch_v2(") {
		t.Fatal("runtime EXECUTE grant surface is not one exact three-function grant")
	}
}

func candidateSQLPathV2(t *testing.T) string {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("candidate SQL test source unavailable")
	}
	return filepath.Join(filepath.Dir(source), "..", "..", "tests", "candidates",
		"finality_anchor_witness_dispatch_fence_pg_v2", "candidate.sql")
}

func sqlFunctionSliceV2(t *testing.T, sql, startName, endName string) string {
	t.Helper()
	definition := regexp.MustCompile(
		`(?m)CREATE(?: OR REPLACE)? FUNCTION\s+[^\s(]+\.` + regexp.QuoteMeta(startName) + `\s*\(`,
	)
	location := definition.FindStringIndex(sql)
	start := -1
	if location != nil {
		start = location[0]
	}
	if start < 0 {
		t.Fatalf("cannot find SQL function definition %s", startName)
	}
	end := strings.Index(sql[start:], endName)
	if end <= 0 {
		t.Fatalf("cannot isolate SQL function %s before %s", startName, endName)
	}
	return sql[start : start+end]
}

func orderedFragmentsV2(value string, fragments ...string) bool {
	position := 0
	for _, fragment := range fragments {
		next := strings.Index(value[position:], fragment)
		if next < 0 {
			return false
		}
		position += next + len(fragment)
	}
	return true
}
