package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneAuthorityPolicyManifestIsClosedAndDeterministic(t *testing.T) {
	rows := schema56PostgresAdminPlaneAuthorityPolicyManifestRows()
	if len(rows) == 0 {
		t.Fatal("policy manifest is empty")
	}
	seen := make(map[[sha256.Size]byte]struct{}, len(rows))
	counts := make(map[string]int)
	for _, row := range rows {
		if len(row) < 2 {
			t.Fatalf("short policy row: %q", row)
		}
		for _, cell := range row {
			if cell == "" {
				t.Fatalf("empty policy cell: %q", row)
			}
		}
		digest := schema56CanonicalRowsSHA256([][]string{row})
		if _, duplicate := seen[digest]; duplicate {
			t.Fatalf("duplicate policy row: %q", row)
		}
		seen[digest] = struct{}{}
		counts[row[0]]++
	}
	if counts["query-abi"] != len(schema56PostgresAdminPlaneAuthorityQueries()) ||
		counts["writer-capability"] != len(schema56WriterCapabilitiesInventory()) ||
		counts["fixed-writer-login"] != len(schema56FixedWriterLoginInventory()) ||
		counts["writer-function"] != len(schema56MinimumWriterFunctionABI()) ||
		counts["protected-relation"] != len(schema56ProtectedRelationInventory()) ||
		counts["object-class"] != len(schema56PostgresAdminPlaneObjectClassNames()) {
		t.Fatalf("policy inventory counts drifted: %+v", counts)
	}
	queryManifest := schema56PostgresAdminPlaneAuthorityQueryManifestSHA256()
	if schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256() == ([sha256.Size]byte{}) ||
		schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256() == queryManifest {
		t.Fatal("policy manifest is empty or aliases the query manifest")
	}
	wantQueryHash := hex.EncodeToString(queryManifest[:])
	foundQueryHash := false
	for _, row := range rows {
		if row[0] == "query-manifest-sha256" && len(row) == 2 && row[1] == wantQueryHash {
			foundQueryHash = true
		}
	}
	if !foundQueryHash {
		t.Fatal("policy manifest does not bind the exact query manifest")
	}
}

func TestSchema56PostgresAdminPlaneAuthorityPolicyManifestFreezesQueryABI(t *testing.T) {
	expectedColumns := map[string]int{
		"resolve-writer-roster":       14,
		"function-inventory":          12,
		"relation-acl-inventory":      8,
		"function-acl-discovery":      6,
		"live-function-execution":     8,
		"relation-dml-discovery":      6,
		"live-relation-dml":           4,
		"column-sequence-default-acl": 5,
		"database-admission":          6,
		"authorization-graph":         9,
	}
	seen := make(map[string]struct{}, len(expectedColumns))
	for _, row := range schema56PostgresAdminPlaneAuthorityPolicyManifestRows() {
		if row[0] != "query-abi" {
			continue
		}
		if len(row) != 4 {
			t.Fatalf("query ABI row shape: %q", row)
		}
		columns, err := strconv.Atoi(row[3])
		if err != nil || expectedColumns[row[2]] != columns {
			t.Fatalf("query ABI drift: %q", row)
		}
		if _, duplicate := seen[row[2]]; duplicate {
			t.Fatalf("duplicate query ABI: %s", row[2])
		}
		seen[row[2]] = struct{}{}
	}
	if len(seen) != len(expectedColumns) {
		t.Fatalf("query ABI coverage=%d want=%d", len(seen), len(expectedColumns))
	}
}

func TestSchema56PostgresAdminPlaneAuthorityRLSPolicyIsZero(t *testing.T) {
	base := schema56PostgresAdminPlaneAuthorityValidObservation(
		schema56PostgresRoleACLFenceValidInput(t),
	).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateRLSPolicyRows(base); err != nil {
		t.Fatalf("zero RLS policy inventory rejected: %v", err)
	}
	for _, drift := range [][]string{
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RLS_POLICY", "payments.payment_intents", "schema56_unapproved_policy",
			"w2cpay_table_owner", "PUBLIC", "r", "false",
			`{"force_row_security":false,"permissive":true,"row_security":false,"using":"true","with_check":null}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RLS_POLICY", "auth.users", "schema56_unapproved_policy",
			"w2cpay_table_owner", "w2cpay_api_login", "w", "false",
			`{"force_row_security":true,"permissive":false,"row_security":true,"using":null,"with_check":"true"}`,
		),
	} {
		rows := append(schema56PostgresAdminPlaneCloneRows(base), drift)
		if err := schema56PostgresAdminPlaneAuthorityValidateRLSPolicyRows(rows); err == nil {
			t.Fatal("RLS policy row accepted")
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityRolePolicyDerivesExactBindings(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	observation := schema56PostgresAdminPlaneAuthorityValidObservation(input)
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(observation.LiveRows)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]schema56PostgresAdminPlaneAuthorityDecisionClass{
		input.MigrationOwner.Name: schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner,
	}
	for _, binding := range input.IsolatedObjectOwners {
		want[binding.Name] = schema56PostgresAdminPlaneAuthorityDecisionObjectOwner
	}
	for _, binding := range input.WriterCapabilities {
		want[binding.Name] = schema56PostgresAdminPlaneAuthorityDecisionWriterCapability
	}
	for _, binding := range input.WriterLogins {
		want[binding.Name] = schema56PostgresAdminPlaneAuthorityDecisionWriterLogin
	}
	for _, binding := range input.DirectACLGrantees {
		want[binding.Name] = schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee
	}
	if len(decisions) != len(want) {
		t.Fatalf("role decisions=%d want=%d", len(decisions), len(want))
	}
	for _, decision := range decisions {
		if decision.Class != want[decision.Role.Name] || decision.Role.OID == 0 {
			t.Fatalf("unexpected core role decision: %+v", decision)
		}
		delete(want, decision.Role.Name)
	}
	if len(want) != 0 {
		t.Fatalf("missing role decisions: %+v", want)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityCoveredRowsAreCodeOwned(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	observation := schema56PostgresAdminPlaneAuthorityValidObservation(input)
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(observation.LiveRows)
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		observation.LiveRows,
		input.TargetDatabaseName,
		roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[[sha256.Size]byte]schema56PostgresAdminPlaneAuthorityDecision)
	protectedFunctions := make(map[string]struct{}, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		protectedFunctions[function.Identity] = struct{}{}
	}
	protectedRelations := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		protectedRelations[relation] = struct{}{}
	}
	for digest, decision := range roleDecisions {
		want[digest] = decision
	}
	for _, row := range observation.LiveRows {
		switch row[0] {
		case "resolve-writer-roster", "function-inventory", "function-acl-discovery", "relation-acl-inventory", "relation-dml-discovery", "live-relation-dml", "database-admission":
			digest := schema56CanonicalRowsSHA256([][]string{row})
			want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
				InputRowSHA256: digest,
				Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
			}
		case "column-sequence-default-acl":
			if row[1] == "default_acl" || row[1] == "relation_column" {
				digest := schema56CanonicalRowsSHA256([][]string{row})
				want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
					InputRowSHA256: digest,
					Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
				}
			}
		case "live-function-execution":
			if _, covered := protectedFunctions[row[1]]; covered {
				digest := schema56CanonicalRowsSHA256([][]string{row})
				want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
					InputRowSHA256: digest,
					Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
				}
			}
		case "authorization-graph":
			if row[1] == "ROLE_ATTRIBUTE" {
				digest := schema56CanonicalRowsSHA256([][]string{row})
				if _, classified := roleDecisions[digest]; !classified {
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				}
			} else if row[1] == "ROLE_MEMBERSHIP" {
				digest := schema56CanonicalRowsSHA256([][]string{row})
				want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
					InputRowSHA256: digest,
					Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
				}
			} else if (row[1] == "DATABASE_OWNER" || row[1] == "DATABASE_ACL") && row[2] == input.TargetDatabaseName {
				digest := schema56CanonicalRowsSHA256([][]string{row})
				want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
					InputRowSHA256: digest,
					Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
				}
			} else if row[1] == "SCHEMA_OWNER" {
				if _, covered := schema56PostgresAdminPlaneAuthoritySchemaOwners()[row[2]]; covered {
					digest := schema56CanonicalRowsSHA256([][]string{row})
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				}
			} else if row[1] == "SCHEMA_ACL" {
				if _, covered := schema56PostgresAdminPlaneAuthoritySchemaOwners()[row[2]]; covered {
					digest := schema56CanonicalRowsSHA256([][]string{row})
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				}
			} else if row[1] == "ROLE_SETTING" && (row[3] == "*" || row[3] == input.TargetDatabaseName) {
				digest := schema56CanonicalRowsSHA256([][]string{row})
				want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
					InputRowSHA256: digest,
					Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
				}
			} else if row[1] == "FUNCTION_ACL" || row[1] == "FUNCTION_OWNER" {
				if _, covered := protectedFunctions[row[2]]; covered {
					digest := schema56CanonicalRowsSHA256([][]string{row})
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				}
			} else if row[1] == "DEFAULT_ACL" {
				digest := schema56CanonicalRowsSHA256([][]string{row})
				want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
					InputRowSHA256: digest,
					Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
				}
			} else if row[1] == "OBJECT_CLASS_COVERAGE" {
				if _, covered := schema56PostgresAdminPlaneObjectClassPolicy(row[2]); covered {
					digest := schema56CanonicalRowsSHA256([][]string{row})
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				}
			} else if row[1] == "EXTENSION_OWNER" {
				switch row[2] {
				case "plpgsql", "citext", "pgcrypto":
					digest := schema56CanonicalRowsSHA256([][]string{row})
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				}
			} else if row[1] == "TABLESPACE_OWNER" {
				if row[2] == "pg_default" || row[2] == "pg_global" {
					digest := schema56CanonicalRowsSHA256([][]string{row})
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				}
			} else if row[1] == "LANGUAGE_OWNER" {
				switch row[2] {
				case "internal", "c", "sql", "plpgsql":
					digest := schema56CanonicalRowsSHA256([][]string{row})
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				}
			} else if row[1] == "TYPE_OWNER" && row[2] == "public.citext" {
				digest := schema56CanonicalRowsSHA256([][]string{row})
				want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
					InputRowSHA256: digest,
					Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
				}
			} else if row[1] == "RELATION_OWNER" || row[1] == "RELATION_ACL" {
				if _, covered := protectedRelations[row[2]]; covered {
					digest := schema56CanonicalRowsSHA256([][]string{row})
					want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
						InputRowSHA256: digest,
						Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
					}
				} else if _, covered := schema56PostgresAdminPlaneAuthorityViewOwners()[row[2]]; covered {
					if row[1] == "RELATION_OWNER" || row[1] == "RELATION_ACL" {
						digest := schema56CanonicalRowsSHA256([][]string{row})
						want[digest] = schema56PostgresAdminPlaneAuthorityDecision{
							InputRowSHA256: digest,
							Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
						}
					}
				}
			}
		}
	}
	if len(decisions) != len(want) {
		t.Fatalf("covered decisions=%d want=%d", len(decisions), len(want))
	}
	for digest, expected := range want {
		if got, exists := decisions[digest]; !exists || got != expected {
			t.Fatalf("covered decision mismatch: exists=%t got=%+v want=%+v", exists, got, expected)
		}
	}
	reversed := append([][]string(nil), observation.LiveRows...)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	reordered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		reversed, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil || len(reordered) != len(decisions) {
		t.Fatalf("reordered covered decisions: len=%d err=%v", len(reordered), err)
	}
	for digest, expected := range decisions {
		if got := reordered[digest]; got != expected {
			t.Fatalf("covered decision changed after reorder: got=%+v want=%+v", got, expected)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityTargetDatabaseOwnerPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseOwnerRow(
			rows, input.TargetDatabaseName,
		)
	}
	if err := validate(base); err != nil {
		t.Fatalf("valid target database owner rejected: %v", err)
	}
	mutate := func(rows [][]string, change func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if row[0] == "authorization-graph" && row[1] == "DATABASE_OWNER" {
				change(row)
				return clone
			}
		}
		t.Fatal("missing target database owner fixture")
		return nil
	}
	tests := []struct {
		name   string
		change func([]string)
	}{
		{name: "database drift", change: func(row []string) { row[2] = "other_database" }},
		{name: "owner drift", change: func(row []string) { row[5] = "w2cpay_table_owner" }},
		{name: "connections remain enabled", change: func(row []string) {
			row[8] = `{"allow_connections": true}`
		}},
		{name: "metadata extension", change: func(row []string) {
			row[8] = `{"allow_connections": false, "extra": false}`
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(mutate(base, test.change)); err == nil {
				t.Fatal("target database owner drift accepted")
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		for _, row := range base {
			if row[0] != "authorization-graph" || row[1] != "DATABASE_OWNER" {
				rows = append(rows, row)
			}
		}
		if err := validate(rows); err == nil {
			t.Fatal("missing target database owner accepted")
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if row[0] == "authorization-graph" && row[1] == "DATABASE_OWNER" {
				rows = append(rows, append([]string(nil), row...))
				break
			}
		}
		if err := validate(rows); err == nil {
			t.Fatal("duplicate target database owner accepted")
		}
	})
}

func TestSchema56PostgresAdminPlaneAuthoritySchemaOwnerPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string, decisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision) error {
		return schema56PostgresAdminPlaneAuthorityValidateSchemaOwnerRows(rows, decisions)
	}
	if err := validate(base, roleDecisions); err != nil {
		t.Fatalf("valid schema owner inventory rejected: %v", err)
	}
	reordered := schema56PostgresAdminPlaneCloneRows(base)
	for left, right := 0, len(reordered)-1; left < right; left, right = left+1, right-1 {
		reordered[left], reordered[right] = reordered[right], reordered[left]
	}
	if err := validate(reordered, roleDecisions); err != nil {
		t.Fatalf("schema owner row order changed result: %v", err)
	}
	mutate := func(change func([]string)) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if row[0] == "authorization-graph" && row[1] == "SCHEMA_OWNER" && row[2] == "auth" {
				change(row)
				return rows
			}
		}
		t.Fatal("missing schema owner fixture")
		return nil
	}
	tests := []struct {
		name   string
		change func([]string)
	}{
		{name: "unknown schema", change: func(row []string) { row[2] = "shadow" }},
		{name: "wrong grantor", change: func(row []string) { row[4] = schema56PostgresExpectedMigrationRole }},
		{name: "wrong grantee", change: func(row []string) { row[5] = schema56PostgresExpectedMigrationRole }},
		{name: "sub identity", change: func(row []string) { row[3] = "nested" }},
		{name: "privilege", change: func(row []string) { row[6] = "CREATE" }},
		{name: "not grantable", change: func(row []string) { row[7] = "false" }},
		{name: "metadata", change: func(row []string) { row[8] = `{"extra": false}` }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(mutate(test.change), roleDecisions); err == nil {
				t.Fatal("schema owner drift accepted")
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		for _, row := range base {
			if row[0] == "authorization-graph" && row[1] == "SCHEMA_OWNER" && row[2] == "auth" {
				continue
			}
			rows = append(rows, row)
		}
		if err := validate(rows, roleDecisions); err == nil {
			t.Fatal("missing schema owner accepted")
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if row[0] == "authorization-graph" && row[1] == "SCHEMA_OWNER" && row[2] == "auth" {
				rows = append(rows, append([]string(nil), row...))
				break
			}
		}
		if err := validate(rows, roleDecisions); err == nil {
			t.Fatal("duplicate schema owner accepted")
		}
	})
	t.Run("object owner role class", func(t *testing.T) {
		decisions := make(map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision, len(roleDecisions))
		for digest, decision := range roleDecisions {
			if decision.Role.Name == "w2cpay_table_owner" {
				decision.Class = schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee
			}
			decisions[digest] = decision
		}
		if err := validate(base, decisions); err == nil {
			t.Fatal("non-object schema owner role accepted")
		}
	})
}

func TestSchema56PostgresAdminPlaneAuthoritySchemaACLPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(base); err != nil {
		t.Fatalf("valid schema ACL inventory rejected: %v", err)
	}
	reordered := schema56PostgresAdminPlaneCloneRows(base)
	for left, right := 0, len(reordered)-1; left < right; left, right = left+1, right-1 {
		reordered[left], reordered[right] = reordered[right], reordered[left]
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(reordered); err != nil {
		t.Fatalf("schema ACL row order changed result: %v", err)
	}
	appendACL := func(schema, grantor, grantee, privilege, grantable string) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"SCHEMA_ACL", schema, "<EMPTY>", grantor, grantee, privilege, grantable, `{}`,
		))
		return rows
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(appendACL(
		"auth", "w2cpay_table_owner", "w2cpay_api_login", "USAGE", "false",
	)); err != nil {
		t.Fatalf("anchored schema USAGE rejected: %v", err)
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(appendACL(
		"public", "pg_database_owner", "PUBLIC", "USAGE", "false",
	)); err != nil {
		t.Fatalf("public schema USAGE rejected: %v", err)
	}
	tests := []struct {
		name                            string
		schema, grantor, grantee, right string
		grantable                       string
	}{
		{name: "unknown schema", schema: "shadow", grantor: "w2cpay_table_owner", grantee: "w2cpay_table_owner", right: "USAGE", grantable: "false"},
		{name: "delegated grantor", schema: "auth", grantor: schema56PostgresExpectedMigrationRole, grantee: "w2cpay_api_login", right: "USAGE", grantable: "false"},
		{name: "unknown grantee", schema: "auth", grantor: "w2cpay_table_owner", grantee: "shadow_role", right: "USAGE", grantable: "false"},
		{name: "runtime create", schema: "auth", grantor: "w2cpay_table_owner", grantee: "w2cpay_api_login", right: "CREATE", grantable: "false"},
		{name: "public create", schema: "public", grantor: "pg_database_owner", grantee: "PUBLIC", right: "CREATE", grantable: "false"},
		{name: "grant option", schema: "auth", grantor: "w2cpay_table_owner", grantee: "w2cpay_api_login", right: "USAGE", grantable: "true"},
		{name: "unknown privilege", schema: "auth", grantor: "w2cpay_table_owner", grantee: "w2cpay_api_login", right: "ALTER", grantable: "false"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(appendACL(
				test.schema, test.grantor, test.grantee, test.right, test.grantable,
			)); err == nil {
				t.Fatal("unsafe schema ACL accepted")
			}
		})
	}
	t.Run("duplicate", func(t *testing.T) {
		var duplicate []string
		for _, row := range base {
			if row[0] == "authorization-graph" && row[1] == "SCHEMA_ACL" {
				duplicate = row
				break
			}
		}
		rows := schema56PostgresAdminPlaneCloneRows(base)
		rows = append(rows, append([]string(nil), duplicate...))
		if err := schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(rows); err == nil {
			t.Fatal("duplicate schema ACL accepted")
		}
	})
	t.Run("missing owner authority", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		for _, row := range base {
			if row[0] == "authorization-graph" && row[1] == "SCHEMA_ACL" &&
				row[2] == "auth" && row[5] == "w2cpay_table_owner" && row[6] == "CREATE" {
				continue
			}
			rows = append(rows, row)
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(rows); err == nil {
			t.Fatal("missing owner schema ACL accepted")
		}
	})
}

func TestSchema56PostgresAdminPlaneAuthorityViewOwnerPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateViewOwnerRows(rows, roleDecisions)
	}
	if err := validate(base); err != nil {
		t.Fatalf("exact view owners rejected: %v", err)
	}
	mutateFirstView := func(change func([]string)) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" &&
				row[2] == "payments.cumulative_payment_allocation_evidence_v2" {
				change(row)
				return rows
			}
		}
		t.Fatal("view owner fixture missing")
		return nil
	}
	for _, test := range []struct {
		name   string
		change func([]string)
	}{
		{name: "owner", change: func(row []string) { row[4], row[5] = "w2cpay_state_owner", "w2cpay_state_owner" }},
		{name: "relkind", change: func(row []string) { row[8] = `{"relkind":"m","row_security":false,"force_row_security":false}` }},
		{name: "row security", change: func(row []string) { row[8] = `{"relkind":"v","row_security":true,"force_row_security":false}` }},
		{name: "force row security", change: func(row []string) { row[8] = `{"relkind":"v","row_security":true,"force_row_security":true}` }},
		{name: "sub identity", change: func(row []string) { row[3] = "column" }},
		{name: "privilege", change: func(row []string) { row[6] = "SELECT" }},
		{name: "grantable", change: func(row []string) { row[7] = "false" }},
		{name: "metadata key", change: func(row []string) { row[8] = `{"relkind":"v","row_security":false}` }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(mutateFirstView(test.change)); err == nil {
				t.Fatal("unsafe view owner accepted")
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		for _, row := range base {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" &&
				row[2] == "payments.cumulative_payment_allocation_evidence_v2" {
				continue
			}
			rows = append(rows, row)
		}
		if err := validate(rows); err == nil {
			t.Fatal("missing view owner accepted")
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" &&
				row[2] == "payments.cumulative_payment_allocation_evidence_v2" {
				rows = append(rows, append([]string(nil), row...))
				break
			}
		}
		if err := validate(rows); err == nil {
			t.Fatal("duplicate view owner accepted")
		}
	})
	for _, row := range [][]string{
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_OWNER", "payments.unapproved_view", "<EMPTY>", "w2cpay_table_owner",
			"w2cpay_table_owner", "OWNER", "true",
			`{"relkind":"v","row_security":false,"force_row_security":false}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_OWNER", "payments.unapproved_sequence", "<EMPTY>", "w2cpay_table_owner",
			"w2cpay_table_owner", "OWNER", "true",
			`{"relkind":"S","row_security":false,"force_row_security":false}`,
		),
	} {
		rows := append(schema56PostgresAdminPlaneCloneRows(base), row)
		if err := validate(rows); err == nil {
			t.Fatal("unreviewed relation owner kind accepted")
		}
	}
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		base, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	for view := range schema56PostgresAdminPlaneAuthorityViewOwners() {
		found := false
		for _, row := range base {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == view {
				found = true
				digest := schema56CanonicalRowsSHA256([][]string{row})
				if decision, covered := decisions[digest]; !covered ||
					decision.Class != schema56PostgresAdminPlaneAuthorityDecisionRetain {
					t.Fatal("view owner did not acquire code-owned Retain")
				}
			}
		}
		if !found {
			t.Fatalf("missing view fixture %s", view)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityViewACLPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateViewACLRows(rows, roleDecisions)
	}
	if err := validate(base); err != nil {
		t.Fatalf("exact view ACLs rejected: %v", err)
	}
	mutate := func(change func([]string)) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" &&
				row[2] == "payments.cumulative_payment_allocation_evidence_v2" &&
				row[5] == "w2cpay_backup" {
				change(row)
				return rows
			}
		}
		t.Fatal("view ACL fixture missing")
		return nil
	}
	for _, test := range []struct {
		name   string
		change func([]string)
	}{
		{name: "grantor", change: func(row []string) { row[4] = schema56PostgresExpectedMigrationRole }},
		{name: "grantee", change: func(row []string) { row[5] = "w2cpay_readonly" }},
		{name: "privilege", change: func(row []string) { row[6] = "UPDATE" }},
		{name: "grant option", change: func(row []string) { row[7] = "true" }},
		{name: "metadata", change: func(row []string) { row[8] = `{"unexpected":true}` }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(mutate(test.change)); err == nil {
				t.Fatal("unsafe view ACL accepted")
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		removed := false
		for _, row := range base {
			if !removed && len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" &&
				row[2] == "payments.v3_cumulative_allocation_evidence_v1" && row[5] == "w2cpay_backup" {
				removed = true
				continue
			}
			rows = append(rows, row)
		}
		if err := validate(rows); err == nil {
			t.Fatal("missing view ACL accepted")
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" &&
				row[2] == "payments.v3_cumulative_allocation_evidence_v1" && row[5] == "w2cpay_backup" {
				rows = append(rows, append([]string(nil), row...))
				break
			}
		}
		if err := validate(rows); err == nil {
			t.Fatal("duplicate view ACL accepted")
		}
	})
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(base, input.TargetDatabaseName, roleDecisions)
	if err != nil {
		t.Fatal(err)
	}
	covered := 0
	for _, row := range base {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_ACL" {
			continue
		}
		if _, view := schema56PostgresAdminPlaneAuthorityViewOwners()[row[2]]; !view {
			continue
		}
		if decision, retained := decisions[schema56CanonicalRowsSHA256([][]string{row})]; !retained ||
			decision.Class != schema56PostgresAdminPlaneAuthorityDecisionRetain {
			t.Fatal("view ACL lacks core Retain decision")
		}
		covered++
	}
	if covered != len(schema56PostgresAdminPlaneAuthorityViewACLs()) {
		t.Fatalf("view ACL coverage=%d", covered)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityDefaultACLPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateDefaultACLRows(base); err != nil {
		t.Fatalf("exact default ACLs rejected: %v", err)
	}
	mutate := func(family, identity string, change func([]string)) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if (family == "inventory" && len(row) == 5 && row[0] == "column-sequence-default-acl" &&
				row[1] == "default_acl" && row[2] == identity) ||
				(family == "graph" && len(row) == 9 && row[0] == "authorization-graph" &&
					row[1] == "DEFAULT_ACL" && row[2] == identity) {
				change(row)
				return rows
			}
		}
		t.Fatalf("default ACL fixture missing: %s %s", family, identity)
		return nil
	}
	for _, test := range []struct {
		name, family, identity string
		change                 func([]string)
	}{
		{name: "inventory grantee", family: "inventory", identity: "w2cpay_table_owner:auth:r", change: func(row []string) {
			row[4] = `[["w2cpay_table_owner","w2cpay_readonly","SELECT",false]]`
		}},
		{name: "inventory grant option", family: "inventory", identity: "w2cpay_table_owner:auth:S", change: func(row []string) {
			row[4] = `[["w2cpay_table_owner","w2cpay_backup","SELECT",true]]`
		}},
		{name: "graph grantor", family: "graph", identity: "w2cpay_table_owner:chain:r", change: func(row []string) {
			row[4] = schema56PostgresExpectedMigrationRole
		}},
		{name: "graph privilege", family: "graph", identity: "w2cpay_state_owner:*:f", change: func(row []string) {
			row[6] = "USAGE"
		}},
		{name: "graph metadata", family: "graph", identity: "w2cpay_table_owner:*:f", change: func(row []string) {
			row[8] = `{"unexpected":true}`
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := schema56PostgresAdminPlaneAuthorityValidateDefaultACLRows(
				mutate(test.family, test.identity, test.change),
			); err == nil {
				t.Fatal("unsafe default ACL accepted")
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		for _, row := range base {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "DEFAULT_ACL" &&
				row[2] == "w2cpay_table_owner:wallet:S" {
				continue
			}
			rows = append(rows, row)
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateDefaultACLRows(rows); err == nil {
			t.Fatal("missing default ACL accepted")
		}
	})
	t.Run("extra", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		rows = append(rows,
			[]string{"column-sequence-default-acl", "default_acl", "w2cpay_table_owner:webhook:r", "<NULL>", `[["w2cpay_table_owner","w2cpay_backup","SELECT",false]]`},
			schema56PostgresAdminPlaneProjectorGraphRow(
				"DEFAULT_ACL", "w2cpay_table_owner:webhook:r", "<EMPTY>", "w2cpay_table_owner",
				"w2cpay_backup", "SELECT", "false", `{}`,
			),
		)
		if err := schema56PostgresAdminPlaneAuthorityValidateDefaultACLRows(rows); err == nil {
			t.Fatal("unreviewed default ACL accepted")
		}
	})
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(base, input.TargetDatabaseName, roleDecisions)
	if err != nil {
		t.Fatal(err)
	}
	covered := 0
	for _, row := range base {
		if !((len(row) == 5 && row[0] == "column-sequence-default-acl" && row[1] == "default_acl") ||
			(len(row) == 9 && row[0] == "authorization-graph" && row[1] == "DEFAULT_ACL")) {
			continue
		}
		if decision, retained := decisions[schema56CanonicalRowsSHA256([][]string{row})]; !retained ||
			decision.Class != schema56PostgresAdminPlaneAuthorityDecisionRetain {
			t.Fatal("default ACL lacks core Retain decision")
		}
		covered++
	}
	if covered != 2*len(schema56PostgresAdminPlaneAuthorityDefaultACLs()) {
		t.Fatalf("default ACL coverage=%d", covered)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityRoleSettingPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateRoleSettingRows(
			rows, input.TargetDatabaseName, roleDecisions,
		)
	}
	appendSetting := func(role, database, grantor, grantee, privilege, grantable, metadata string) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_SETTING", role, database, grantor, grantee, privilege, grantable, metadata,
		))
		return rows
	}
	validTarget := appendSetting("w2cpay_api_login", input.TargetDatabaseName, "<EMPTY>", "w2cpay_api_login", "SET", "false", `{lock_timeout=1s}`)
	if err := validate(validTarget); err != nil {
		t.Fatalf("contained target role setting rejected: %v", err)
	}
	validGlobal := appendSetting("w2cpay_state_owner", "*", "<EMPTY>", "w2cpay_state_owner", "SET", "false", `{statement_timeout=1s}`)
	if err := validate(validGlobal); err != nil {
		t.Fatalf("contained global role setting rejected: %v", err)
	}
	reordered := schema56PostgresAdminPlaneCloneRows(append(validTarget, validGlobal[len(validGlobal)-1]))
	for left, right := 0, len(reordered)-1; left < right; left, right = left+1, right-1 {
		reordered[left], reordered[right] = reordered[right], reordered[left]
	}
	if err := validate(reordered); err != nil {
		t.Fatalf("role setting row order changed result: %v", err)
	}
	directGrantee := input.DirectACLGrantees[0].Name
	for _, test := range []struct {
		name                                           string
		role, database, grantor, grantee, right, grant string
		metadata                                       string
	}{
		{name: "other database", role: "w2cpay_api_login", database: "other", grantor: "<EMPTY>", grantee: "w2cpay_api_login", right: "SET", grant: "false", metadata: `{work_mem=1MB}`},
		{name: "database all", role: "ALL", database: "*", grantor: "<EMPTY>", grantee: "ALL", right: "SET", grant: "false", metadata: `{work_mem=1MB}`},
		{name: "grantor", role: "w2cpay_api_login", database: "*", grantor: "w2cpay_owner", grantee: "w2cpay_api_login", right: "SET", grant: "false", metadata: `{work_mem=1MB}`},
		{name: "grantee", role: "w2cpay_api_login", database: "*", grantor: "<EMPTY>", grantee: "w2cpay_worker_login", right: "SET", grant: "false", metadata: `{work_mem=1MB}`},
		{name: "privilege", role: "w2cpay_api_login", database: "*", grantor: "<EMPTY>", grantee: "w2cpay_api_login", right: "ALTER", grant: "false", metadata: `{work_mem=1MB}`},
		{name: "grantable", role: "w2cpay_api_login", database: "*", grantor: "<EMPTY>", grantee: "w2cpay_api_login", right: "SET", grant: "true", metadata: `{work_mem=1MB}`},
		{name: "empty metadata", role: "w2cpay_api_login", database: "*", grantor: "<EMPTY>", grantee: "w2cpay_api_login", right: "SET", grant: "false", metadata: "<EMPTY>"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(appendSetting(
				test.role, test.database, test.grantor, test.grantee, test.right, test.grant, test.metadata,
			)); err == nil {
				t.Fatal("unsafe role setting accepted")
			}
		})
	}
	for _, unreviewed := range [][]string{
		{directGrantee, "*", "<EMPTY>", directGrantee, "SET", "false", `{work_mem=1MB}`},
		{"shadow_role", "*", "<EMPTY>", "shadow_role", "SET", "false", `{work_mem=1MB}`},
	} {
		if err := validate(appendSetting(
			unreviewed[0], unreviewed[1], unreviewed[2], unreviewed[3], unreviewed[4], unreviewed[5], unreviewed[6],
		)); err != nil {
			t.Fatalf("unreviewed role setting was misclassified: %v", err)
		}
		rows := appendSetting(
			unreviewed[0], unreviewed[1], unreviewed[2], unreviewed[3], unreviewed[4], unreviewed[5], unreviewed[6],
		)
		decisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
			rows, input.TargetDatabaseName, roleDecisions,
		)
		if err != nil {
			t.Fatal(err)
		}
		digest := schema56CanonicalRowsSHA256([][]string{rows[len(rows)-1]})
		if _, covered := decisions[digest]; covered {
			t.Fatal("unreviewed role setting acquired a core decision")
		}
	}
	classifiedDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		validTarget, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	classifiedDigest := schema56CanonicalRowsSHA256([][]string{validTarget[len(validTarget)-1]})
	if decision, covered := classifiedDecisions[classifiedDigest]; !covered ||
		decision.Class != schema56PostgresAdminPlaneAuthorityDecisionRetain {
		t.Fatal("classified role setting did not acquire the core Retain decision")
	}
	t.Run("duplicate", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(validTarget)
		rows = append(rows, append([]string(nil), rows[len(rows)-1]...))
		if err := validate(rows); err == nil {
			t.Fatal("duplicate role setting accepted")
		}
	})
}

func TestSchema56PostgresAdminPlaneAuthorityNonWriterRoleSettingPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateNonWriterRoleSettingRows(rows, roleDecisions)
	}
	if err := validate(base); err != nil {
		t.Fatalf("exact non-writer role settings rejected: %v", err)
	}
	mutate := func(role string, change func([]string)) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_SETTING" && row[2] == role {
				change(row)
				return rows
			}
		}
		t.Fatalf("role setting fixture missing: %s", role)
		return nil
	}
	for _, test := range []struct {
		name, role string
		change     func([]string)
	}{
		{name: "scope", role: "w2cpay_auth", change: func(row []string) { row[3] = input.TargetDatabaseName }},
		{name: "grantor", role: "w2cpay_backup", change: func(row []string) { row[4] = schema56PostgresExpectedMigrationRole }},
		{name: "grantee", role: "w2cpay_bootstrap", change: func(row []string) { row[5] = "w2cpay_auth" }},
		{name: "privilege", role: "w2cpay_rate_ingestor", change: func(row []string) { row[6] = "ALTER" }},
		{name: "grantable", role: "w2cpay_readonly", change: func(row []string) { row[7] = "true" }},
		{name: "extra setting", role: "w2cpay_readonly", change: func(row []string) { row[8] = `{search_path=pg_catalog,statement_timeout=1s}` }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(mutate(test.role, test.change)); err == nil {
				t.Fatal("unsafe non-writer role setting accepted")
			}
		})
	}
	t.Run("role authority", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" && row[2] == "w2cpay_readonly" {
				row[8] = strings.Replace(row[8], `"login":false`, `"login":true`, 1)
				break
			}
		}
		if err := validate(rows); err == nil {
			t.Fatal("LOGIN non-writer setting role accepted")
		}
	})
	t.Run("missing", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		for _, row := range base {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_SETTING" && row[2] == "w2cpay_backup" {
				continue
			}
			rows = append(rows, row)
		}
		if err := validate(rows); err == nil {
			t.Fatal("missing non-writer role setting accepted")
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_SETTING" && row[2] == "w2cpay_backup" {
				rows = append(rows, append([]string(nil), row...))
				break
			}
		}
		if err := validate(rows); err == nil {
			t.Fatal("duplicate non-writer role setting accepted")
		}
	})
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		base, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	for role := range schema56PostgresAdminPlaneAuthorityNonWriterRoleSettings() {
		found := false
		for _, row := range base {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_SETTING" && row[2] == role {
				found = true
				digest := schema56CanonicalRowsSHA256([][]string{row})
				if decision, covered := decisions[digest]; !covered ||
					decision.Class != schema56PostgresAdminPlaneAuthorityDecisionRetain {
					t.Fatal("non-writer role setting did not acquire code-owned Retain")
				}
			}
		}
		if !found {
			t.Fatalf("missing setting fixture %s", role)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityRetainedRoleAttributePolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateRetainedRoleAttributeRows(rows, roleDecisions)
	}
	if err := validate(base); err != nil {
		t.Fatalf("exact retained role attributes rejected: %v", err)
	}
	mutateRole := func(name string, change func([]string)) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" && row[2] == name {
				change(row)
				return rows
			}
		}
		t.Fatalf("retained role fixture missing: %s", name)
		return nil
	}
	for _, test := range []struct {
		name string
		role string
		from string
		to   string
	}{
		{name: "login", role: "w2cpay_restore_marker", from: `"login":false`, to: `"login":true`},
		{name: "inherit", role: "w2cpay_restore_marker", from: `"inherit":false`, to: `"inherit":true`},
		{name: "admin", role: "w2cpay_restore_verifier", from: `"create_role":false`, to: `"create_role":true`},
		{name: "expiry", role: "w2cpay_restore_exporter", from: `"valid_until":null`, to: `"valid_until":"infinity"`},
		{name: "external downgrade", role: "postgres", from: `"superuser":true`, to: `"superuser":false`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(mutateRole(test.role, func(row []string) {
				row[8] = strings.Replace(row[8], test.from, test.to, 1)
			})); err == nil {
				t.Fatal("retained role authority drift accepted")
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		for _, row := range base {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" && row[2] == "w2cpay_restore_approver" {
				continue
			}
			rows = append(rows, row)
		}
		if err := validate(rows); err == nil {
			t.Fatal("missing retained role accepted")
		}
	})
	t.Run("unexpected w2cpay role", func(t *testing.T) {
		rows := mutateRole("w2cpay_restore_marker", func(row []string) {
			row[2], row[5] = "w2cpay_unreviewed", "w2cpay_unreviewed"
		})
		if err := validate(rows); err == nil {
			t.Fatal("unreviewed W2CPAY role accepted")
		}
	})
	t.Run("second external superuser", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" && row[2] == "postgres" {
				duplicate := append([]string(nil), row...)
				duplicate[2], duplicate[5] = "external_admin", "external_admin"
				duplicate[8] = strings.Replace(duplicate[8], `"oid":"10"`, `"oid":"999999"`, 1)
				rows = append(rows, duplicate)
				break
			}
		}
		if err := validate(rows); err == nil {
			t.Fatal("second external superuser accepted")
		}
	})
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(base, input.TargetDatabaseName, roleDecisions)
	if err != nil {
		t.Fatal(err)
	}
	covered := 0
	for _, row := range base {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		if _, classified := roleDecisions[schema56CanonicalRowsSHA256([][]string{row})]; classified {
			continue
		}
		decision, retained := decisions[schema56CanonicalRowsSHA256([][]string{row})]
		if !retained || decision.Class != schema56PostgresAdminPlaneAuthorityDecisionRetain {
			t.Fatalf("retained role attribute lacks core decision: %s", row[2])
		}
		covered++
	}
	if covered != len(schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes())+1 {
		t.Fatalf("retained role coverage=%d", covered)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityRoleMembershipPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateRoleMembershipRows(rows, roleDecisions)
	}
	if err := validate(base); err != nil {
		t.Fatalf("exact identity bridge rejected: %v", err)
	}
	mutate := func(change func([]string)) [][]string {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_MEMBERSHIP" {
				change(row)
				return rows
			}
		}
		t.Fatal("membership fixture missing")
		return nil
	}
	for _, test := range []struct {
		name   string
		change func([]string)
	}{
		{name: "granted role", change: func(row []string) { row[2] = "w2cpay_matcher" }},
		{name: "sub identity", change: func(row []string) { row[3] = "not-empty" }},
		{name: "unknown grantor", change: func(row []string) { row[4] = "w2cpay_table_owner" }},
		{name: "member", change: func(row []string) { row[5] = "w2cpay_api_login" }},
		{name: "privilege", change: func(row []string) { row[6] = "MEMBER" }},
		{name: "admin option", change: func(row []string) { row[7] = "true" }},
		{name: "inherit option", change: func(row []string) { row[8] = `{"admin_option":false,"inherit_option":true,"set_option":false}` }},
		{name: "set option", change: func(row []string) { row[8] = `{"admin_option":false,"inherit_option":false,"set_option":true}` }},
		{name: "metadata key", change: func(row []string) { row[8] = `{"admin_option":false,"inherit_option":false}` }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(mutate(test.change)); err == nil {
				t.Fatal("unsafe role membership accepted")
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		rows := make([][]string, 0, len(base)-1)
		for _, row := range base {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_MEMBERSHIP" {
				continue
			}
			rows = append(rows, row)
		}
		if err := validate(rows); err == nil {
			t.Fatal("missing role membership accepted")
		}
	})
	t.Run("extra", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_MEMBERSHIP", "w2cpay_matcher", "<EMPTY>", schema56PostgresExpectedMigrationRole,
			"w2cpay_api_login", "SET_ROLE", "false",
			`{"admin_option":false,"inherit_option":false,"set_option":false}`,
		))
		if err := validate(rows); err == nil {
			t.Fatal("extra role membership accepted")
		}
	})
	t.Run("postgres grantor", func(t *testing.T) {
		rows := mutate(func(row []string) { row[4] = "postgres" })
		if err := validate(rows); err != nil {
			t.Fatalf("bootstrap superuser grantor rejected: %v", err)
		}
	})
	t.Run("settings membership options", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" &&
				row[1] == "ROLE_MEMBERSHIP" && row[2] == "pg_read_all_settings" {
				row[8] = `{"admin_option":false,"inherit_option":false,"set_option":true}`
				if err := validate(rows); err == nil {
					t.Fatal("unsafe settings membership options accepted")
				}
				return
			}
		}
		t.Fatal("settings membership fixture missing")
	})
	t.Run("managed role admin option", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" &&
				row[1] == "ROLE_MEMBERSHIP" && row[5] == schema56PostgresExpectedMigrationRole &&
				row[2] != "pg_read_all_settings" {
				row[7] = "false"
				row[8] = `{"admin_option":false,"inherit_option":false,"set_option":false}`
				if err := validate(rows); err == nil {
					t.Fatal("managed role without ADMIN option accepted")
				}
				return
			}
		}
		t.Fatal("managed role admin membership fixture missing")
	})
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		base, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	coveredMemberships := 0
	for _, row := range base {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_MEMBERSHIP" {
			digest := schema56CanonicalRowsSHA256([][]string{row})
			if decision, covered := decisions[digest]; !covered ||
				decision.Class != schema56PostgresAdminPlaneAuthorityDecisionRetain {
				t.Fatal("exact role membership did not acquire code-owned Retain")
			}
			coveredMemberships++
		}
	}
	wantMemberships := 2 + len(input.IsolatedObjectOwners) + len(input.WriterCapabilities) +
		len(input.WriterLogins) + len(input.DirectACLGrantees)
	if coveredMemberships != wantMemberships {
		t.Fatalf("membership coverage=%d, want %d", coveredMemberships, wantMemberships)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityTargetDatabaseACLPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseACLRows(
			rows, input.TargetDatabaseName, roleDecisions,
		)
	}
	if err := validate(base); err != nil {
		t.Fatalf("valid database ACL rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(base)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := validate(reversed); err != nil {
		t.Fatalf("database ACL row order changed result: %v", err)
	}

	rewriteACL := func(rows [][]string, mutate func(*[][]any)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if row[0] != "database-admission" {
				continue
			}
			var tuples [][]any
			if err := json.Unmarshal([]byte(row[5]), &tuples); err != nil {
				t.Fatal(err)
			}
			mutate(&tuples)
			encoded, err := json.Marshal(tuples)
			if err != nil {
				t.Fatal(err)
			}
			row[5] = string(encoded)
		}
		return clone
	}
	addACL := func(rows [][]string, grantor, grantee, privilege string, grantable bool) [][]string {
		clone := rewriteACL(rows, func(tuples *[][]any) {
			*tuples = append(*tuples, []any{grantor, grantee, privilege, grantable})
		})
		return append(clone, schema56PostgresAdminPlaneProjectorGraphRow(
			"DATABASE_ACL", input.TargetDatabaseName, "<EMPTY>", grantor, grantee,
			privilege, strconv.FormatBool(grantable), `{}`,
		))
	}

	t.Run("classified writer connect is projector-contained", func(t *testing.T) {
		rows := addACL(
			base, schema56PostgresExpectedMigrationRole, input.WriterLogins[0].Name, "CONNECT", true,
		)
		if err := validate(rows); err != nil {
			t.Fatalf("classified writer CONNECT rejected: %v", err)
		}
	})
	t.Run("external superuser connect", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_ATTRIBUTE", "external_admin", "<EMPTY>", "<EMPTY>", "external_admin",
			"ATTRIBUTES", "false", schema56PostgresAdminPlaneProjectorMetadata(49991),
		))
		rows = addACL(rows, schema56PostgresExpectedMigrationRole, "external_admin", "CONNECT", false)
		if err := validate(rows); err != nil {
			t.Fatalf("external superuser CONNECT rejected: %v", err)
		}
	})

	tests := []struct {
		name string
		rows func() [][]string
	}{
		{name: "delegated grantor", rows: func() [][]string {
			return addACL(base, "w2cpay_table_owner", "PUBLIC", "CONNECT", false)
		}},
		{name: "grantable public", rows: func() [][]string {
			return addACL(base, schema56PostgresExpectedMigrationRole, "PUBLIC", "CONNECT", true)
		}},
		{name: "public create", rows: func() [][]string {
			return addACL(base, schema56PostgresExpectedMigrationRole, "PUBLIC", "CREATE", false)
		}},
		{name: "writer create", rows: func() [][]string {
			return addACL(base, schema56PostgresExpectedMigrationRole, input.WriterLogins[0].Name, "CREATE", false)
		}},
		{name: "writer temporary", rows: func() [][]string {
			return addACL(base, schema56PostgresExpectedMigrationRole, input.WriterLogins[0].Name, "TEMPORARY", false)
		}},
		{name: "direct grantee connect", rows: func() [][]string {
			return addACL(base, schema56PostgresExpectedMigrationRole, input.DirectACLGrantees[0].Name, "CONNECT", false)
		}},
		{name: "unknown privilege", rows: func() [][]string {
			return addACL(base, schema56PostgresExpectedMigrationRole, "PUBLIC", "ALTER", false)
		}},
		{name: "duplicate inventory tuple", rows: func() [][]string {
			return rewriteACL(base, func(tuples *[][]any) {
				*tuples = append(*tuples, append([]any(nil), (*tuples)[0]...))
			})
		}},
		{name: "missing graph tuple", rows: func() [][]string {
			clone := schema56PostgresAdminPlaneCloneRows(base)
			for index, row := range clone {
				if row[0] == "authorization-graph" && row[1] == "DATABASE_ACL" {
					return append(clone[:index], clone[index+1:]...)
				}
			}
			return clone
		}},
		{name: "duplicate graph tuple", rows: func() [][]string {
			clone := schema56PostgresAdminPlaneCloneRows(base)
			for _, row := range clone {
				if row[0] == "authorization-graph" && row[1] == "DATABASE_ACL" {
					return append(clone, append([]string(nil), row...))
				}
			}
			return clone
		}},
		{name: "malformed JSON", rows: func() [][]string {
			clone := schema56PostgresAdminPlaneCloneRows(base)
			for _, row := range clone {
				if row[0] == "database-admission" {
					row[5] = "not-json"
				}
			}
			return clone
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(test.rows()); err == nil {
				t.Fatal("unsafe database ACL accepted")
			}
		})
	}

	projection, err := schema56PostgresAdminPlaneAuthorityProjectStoppedGraph(input, base)
	if err != nil {
		t.Fatal(err)
	}
	retained := make(map[string]bool)
	for _, canonical := range projection.canonicalRows {
		var row []any
		if json.Unmarshal([]byte(canonical[0]), &row) != nil || len(row) != 8 {
			t.Fatal("invalid projected database ACL row")
		}
		if row[0] == "DATABASE_ACL" {
			retained[fmt.Sprintf("%v|%v", row[4], row[5])] = true
		}
	}
	if retained["PUBLIC|CONNECT"] || retained[schema56PostgresExpectedMigrationRole+"|CONNECT"] ||
		!retained["PUBLIC|TEMPORARY"] || !retained[schema56PostgresExpectedMigrationRole+"|CREATE"] ||
		!retained[schema56PostgresExpectedMigrationRole+"|TEMPORARY"] {
		t.Fatalf("database ACL projector containment mismatch: %+v", retained)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityProtectedRelationGraphPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateProtectedRelationGraphRows(rows, roleDecisions)
	}
	if err := validate(base); err != nil {
		t.Fatalf("valid protected relation graph rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(base)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := validate(reversed); err != nil {
		t.Fatalf("row order changed relation graph result: %v", err)
	}

	firstRelation := schema56ProtectedRelationInventory()[0]
	mutateFirst := func(rows [][]string, kind string, mutate func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if row[0] == kind || (row[0] == "authorization-graph" && row[1] == kind) {
				mutate(row)
				return clone
			}
		}
		t.Fatalf("missing %s fixture row", kind)
		return nil
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "malformed inventory ACL", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "relation-acl-inventory", func(row []string) { row[7] = "not-json" })
		}},
		{name: "owner metadata drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "RELATION_OWNER", func(row []string) {
				row[8] = `{"relkind": "p", "row_security": false, "force_row_security": false}`
			})
		}},
		{name: "unknown graph grantor", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "RELATION_ACL", func(row []string) { row[4] = "unknown_grantor" })
		}},
		{name: "delegated graph grantor", mutate: func(rows [][]string) [][]string {
			clone := schema56PostgresAdminPlaneCloneRows(rows)
			for _, row := range clone {
				if row[0] == "relation-acl-inventory" && row[1] == firstRelation {
					row[7] = `[["w2cpay_owner","w2cpay_table_owner","SELECT",false]]`
				}
				if row[0] == "authorization-graph" && row[1] == "RELATION_ACL" && row[2] == firstRelation {
					row[4] = "w2cpay_owner"
				}
			}
			return clone
		}},
		{name: "unexpected graph ACL", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "RELATION_ACL", func(row []string) { row[7] = "true" })
		}},
		{name: "duplicate owner", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "duplicate graph ACL", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "authorization-graph" && row[1] == "RELATION_ACL" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(test.mutate(schema56PostgresAdminPlaneCloneRows(base))); err == nil {
				t.Fatal("protected relation graph drift accepted")
			}
		})
	}

	t.Run("read grant option retained", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if row[0] == "relation-acl-inventory" && row[1] == firstRelation {
				row[7] = `[["w2cpay_table_owner","w2cpay_table_owner","SELECT",true]]`
			}
			if row[0] == "authorization-graph" && row[1] == "RELATION_ACL" && row[2] == firstRelation {
				row[7] = "true"
			}
		}
		if err := validate(rows); err != nil {
			t.Fatalf("SELECT grant option rejected: %v", err)
		}
	})

	t.Run("public DML is contained by projector", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if row[0] == "relation-acl-inventory" && row[1] == firstRelation {
				row[7] = `[["w2cpay_table_owner","PUBLIC","UPDATE",false],["w2cpay_table_owner","w2cpay_table_owner","SELECT",false]]`
			}
		}
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", firstRelation, "<EMPTY>", "w2cpay_table_owner", "PUBLIC", "UPDATE", "false", `{}`,
		))
		if err := validate(rows); err != nil {
			t.Fatalf("contained PUBLIC DML rejected: %v", err)
		}
	})

	t.Run("public trigger refused", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		for _, row := range rows {
			if row[0] == "relation-acl-inventory" && row[1] == firstRelation {
				row[7] = `[["w2cpay_table_owner","PUBLIC","TRIGGER",false],["w2cpay_table_owner","w2cpay_table_owner","SELECT",false]]`
			}
		}
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", firstRelation, "<EMPTY>", "w2cpay_table_owner", "PUBLIC", "TRIGGER", "false", `{}`,
		))
		if err := validate(rows); err == nil {
			t.Fatal("PUBLIC TRIGGER authority accepted")
		}
	})

	outside := append(schema56PostgresAdminPlaneCloneRows(base),
		schema56PostgresAdminPlaneAuthorityRelationOwnerRow("auth.outside_relation", "w2cpay_table_owner"),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", "auth.outside_relation", "<EMPTY>", "w2cpay_table_owner", "w2cpay_table_owner", "SELECT", "false", `{}`,
		),
	)
	if err := validate(outside); err != nil {
		t.Fatalf("outside-lower-bound relation changed protected policy: %v", err)
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(outside, roleDecisions); err != nil {
		t.Fatalf("valid outside-lower-bound relation ACL rejected: %v", err)
	}
	covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		outside, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range outside[len(outside)-2:] {
		if _, exists := covered[schema56CanonicalRowsSHA256([][]string{row})]; !exists {
			t.Fatal("validated outside-lower-bound relation remained executor-owned")
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityProtectedFunctionExecutionPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(base); err != nil {
		t.Fatalf("valid protected function authority rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(base)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(reversed); err != nil {
		t.Fatalf("row order changed protected function result: %v", err)
	}

	t.Run("expected to canonical alias", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		expected := schema56MinimumWriterFunctionABI()[0].Identity
		canonical := "payments.cancel_unfunded_invoice(uuid,bigint,uuid,character varying)"
		for _, row := range rows {
			if row[0] == "function-inventory" && row[1] == expected {
				row[3] = canonical
			}
			if row[0] == "live-function-execution" && row[1] == expected {
				row[1] = canonical
			}
			if row[0] == "authorization-graph" &&
				(row[1] == "FUNCTION_ACL" || row[1] == "FUNCTION_OWNER") && row[2] == expected {
				row[2] = canonical
			}
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(rows); err != nil {
			t.Fatalf("canonical type alias rejected: %v", err)
		}
		roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(rows)
		if err != nil {
			t.Fatal(err)
		}
		covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
			rows, input.TargetDatabaseName, roleDecisions,
		)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row[0] == "live-function-execution" && row[1] == canonical {
				if _, exists := covered[schema56CanonicalRowsSHA256([][]string{row})]; !exists {
					t.Fatal("canonical protected function did not receive a core decision")
				}
			}
		}
	})

	t.Run("canonical collision", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		canonical := ""
		changed := false
		for _, row := range rows {
			if row[0] != "function-inventory" {
				continue
			}
			if canonical == "" {
				canonical = row[3]
				continue
			}
			row[3] = canonical
			changed = true
			break
		}
		if !changed {
			t.Fatal("function inventory fixture is too small")
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(rows); err == nil {
			t.Fatal("canonical function collision accepted")
		}
	})

	mutateFirst := func(rows [][]string, kind string, mutate func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if row[0] == kind {
				mutate(row)
				return clone
			}
		}
		t.Fatalf("missing %s fixture row", kind)
		return nil
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing live row", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if row[0] == "live-function-execution" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "owner drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "live-function-execution", func(row []string) { row[2] = "w2cpay_table_owner" })
		}},
		{name: "security definer drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "live-function-execution", func(row []string) { row[3] = "true" })
		}},
		{name: "unknown grantee", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "live-function-execution", func(row []string) { row[4] = "unknown_role" })
		}},
		{name: "static privilege drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "function-acl-discovery", func(row []string) { row[3] = "SELECT" })
		}},
		{name: "live grantability drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, "live-function-execution", func(row []string) { row[6] = "true" })
		}},
		{name: "duplicate static", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "function-acl-discovery" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "duplicate live", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "live-function-execution" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "missing graph direct ACL", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if row[0] == "authorization-graph" && row[1] == "FUNCTION_ACL" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "delegated graph grantor", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "authorization-graph" && row[1] == "FUNCTION_ACL" {
					row[4] = "w2cpay_table_owner"
					return rows
				}
			}
			return rows
		}},
		{name: "graph security metadata drift", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "authorization-graph" && row[1] == "FUNCTION_ACL" {
					row[8] = `{"security_definer": true}`
					return rows
				}
			}
			return rows
		}},
		{name: "duplicate graph direct ACL", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "authorization-graph" && row[1] == "FUNCTION_ACL" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(
				test.mutate(schema56PostgresAdminPlaneCloneRows(base)),
			); err == nil {
				t.Fatal("protected function authority drift accepted")
			}
		})
	}

	outside := append(
		schema56PostgresAdminPlaneCloneRows(base),
		[]string{
			"live-function-execution", "auth.unreviewed_function()", input.MigrationOwner.Name,
			"false", input.MigrationOwner.Name, "EXECUTE", "false", "true",
		},
		schema56PostgresAdminPlaneProjectorGraphRow(
			"FUNCTION_ACL", "auth.unreviewed_function()", "<EMPTY>", input.MigrationOwner.Name,
			input.MigrationOwner.Name, "EXECUTE", "false", `{"security_definer": false}`,
		),
	)
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(outside); err != nil {
		t.Fatalf("outside-lower-bound function was prematurely classified: %v", err)
	}
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(outside)
	if err != nil {
		t.Fatal(err)
	}
	covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		outside, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range outside[len(outside)-2:] {
		outsideDigest := schema56CanonicalRowsSHA256([][]string{row})
		if _, exists := covered[outsideDigest]; exists {
			t.Fatal("outside-lower-bound function acquired a code-owned Retain decision")
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityProtectedFunctionOwnerPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionOwnerRows(rows, roleDecisions)
	}
	if err := validate(base); err != nil {
		t.Fatalf("valid protected function owners rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(base)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := validate(reversed); err != nil {
		t.Fatalf("row order changed protected function owner result: %v", err)
	}

	t.Run("canonical config", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		identity := schema56MinimumWriterFunctionABI()[0].Identity
		for _, row := range rows {
			if row[0] == "function-inventory" && row[1] == identity {
				row[9] = `["a,b","c\\d"]`
			}
			if row[0] == "authorization-graph" && row[1] == "FUNCTION_OWNER" && row[2] == identity {
				row[8] = `{"config":["a,b","c\\d"],"leakproof":false,"security_definer":false}`
			}
		}
		if err := validate(rows); err != nil {
			t.Fatalf("semantic function config rejected: %v", err)
		}
	})

	mutateFirst := func(rows [][]string, predicate func([]string) bool, mutate func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if predicate(row) {
				mutate(row)
				return clone
			}
		}
		t.Fatal("missing function owner fixture row")
		return nil
	}
	isInventory := func(row []string) bool { return row[0] == "function-inventory" }
	isOwner := func(row []string) bool {
		return row[0] == "authorization-graph" && row[1] == "FUNCTION_OWNER"
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing owner graph", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if isOwner(row) {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate owner graph", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if isOwner(row) {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "migration owner", mutate: func(rows [][]string) [][]string {
			rows = mutateFirst(rows, isInventory, func(row []string) { row[4] = "w2cpay_owner" })
			return mutateFirst(rows, isOwner, func(row []string) { row[4], row[5] = "w2cpay_owner", "w2cpay_owner" })
		}},
		{name: "owner mismatch", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isOwner, func(row []string) { row[5] = "w2cpay_table_owner" })
		}},
		{name: "security definer drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isOwner, func(row []string) {
				row[8] = `{"security_definer":true,"leakproof":false,"config":null}`
			})
		}},
		{name: "leakproof drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isOwner, func(row []string) {
				row[8] = `{"security_definer":false,"leakproof":true,"config":null}`
			})
		}},
		{name: "config drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isOwner, func(row []string) {
				row[8] = `{"security_definer":false,"leakproof":false,"config":["search_path=public"]}`
			})
		}},
		{name: "metadata extension", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isOwner, func(row []string) {
				row[8] = `{"security_definer":false,"leakproof":false,"config":null,"extra":true}`
			})
		}},
		{name: "noncanonical boolean", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isInventory, func(row []string) { row[5] = "TRUE" })
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(test.mutate(schema56PostgresAdminPlaneCloneRows(base))); err == nil {
				t.Fatal("protected function owner drift accepted")
			}
		})
	}

	covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		base, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range base {
		_, hasDecision := covered[schema56CanonicalRowsSHA256([][]string{row})]
		if isOwner(row) && !hasDecision {
			t.Fatal("protected FUNCTION_OWNER did not receive code-owned Retain")
		}
		if row[0] == "function-inventory" && !hasDecision {
			t.Fatal("protected function inventory did not receive code-owned Retain")
		}
	}
	outstanding := schema56PostgresAdminPlaneProjectorGraphRow(
		"FUNCTION_OWNER", "auth.unreviewed_function()", "<EMPTY>", "w2cpay_state_owner", "w2cpay_state_owner",
		"OWNER", "true", `{"security_definer":false,"leakproof":false,"config":null}`,
	)
	outside := append(schema56PostgresAdminPlaneCloneRows(base), outstanding)
	if err := validate(outside); err != nil {
		t.Fatalf("outside-lower-bound function owner was prematurely rejected: %v", err)
	}
	covered, err = schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		outside, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := covered[schema56CanonicalRowsSHA256([][]string{outstanding})]; exists {
		t.Fatal("outside-lower-bound FUNCTION_OWNER acquired a code-owned decision")
	}
}

func TestSchema56PostgresAdminPlaneAuthorityProtectedFunctionInventoryPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(rows [][]string) error {
		return schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionInventoryRows(rows, roleDecisions)
	}
	if err := validate(base); err != nil {
		t.Fatalf("valid protected function inventory rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(base)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := validate(reversed); err != nil {
		t.Fatalf("row order changed protected function inventory result: %v", err)
	}
	sealOnly := ""
	for _, function := range schema56MinimumWriterFunctionABI() {
		if function.SealOnly {
			sealOnly = function.Identity
			break
		}
	}
	externalSuperuser := append(schema56PostgresAdminPlaneCloneRows(base), []string{
		"function-acl-discovery", sealOnly, "postgres", "EXECUTE", "false", "true",
	})
	if err := validate(externalSuperuser); err != nil {
		t.Fatalf("held external superuser intrinsic authority rejected: %v", err)
	}

	mutateInventory := func(rows [][]string, mutate func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if len(row) == 12 && row[0] == "function-inventory" {
				mutate(row)
				return clone
			}
		}
		t.Fatal("missing protected function inventory fixture")
		return nil
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 12 && row[0] == "function-inventory" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 12 && row[0] == "function-inventory" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "zero oid", mutate: func(rows [][]string) [][]string { return mutateInventory(rows, func(row []string) { row[2] = "0" }) }},
		{name: "duplicate oid", mutate: func(rows [][]string) [][]string {
			clone := schema56PostgresAdminPlaneCloneRows(rows)
			first := ""
			for _, row := range clone {
				if len(row) != 12 || row[0] != "function-inventory" {
					continue
				}
				if first == "" {
					first = row[2]
					continue
				}
				row[2] = first
				return clone
			}
			return clone
		}},
		{name: "unisolated owner", mutate: func(rows [][]string) [][]string {
			return mutateInventory(rows, func(row []string) { row[4] = "w2cpay_owner" })
		}},
		{name: "noncanonical security definer", mutate: func(rows [][]string) [][]string { return mutateInventory(rows, func(row []string) { row[5] = "TRUE" }) }},
		{name: "leakproof", mutate: func(rows [][]string) [][]string { return mutateInventory(rows, func(row []string) { row[6] = "true" }) }},
		{name: "stable", mutate: func(rows [][]string) [][]string { return mutateInventory(rows, func(row []string) { row[7] = "s" }) }},
		{name: "parallel safe", mutate: func(rows [][]string) [][]string { return mutateInventory(rows, func(row []string) { row[8] = "s" }) }},
		{name: "unsafe config", mutate: func(rows [][]string) [][]string {
			return mutateInventory(rows, func(row []string) { row[9] = `["search_path=public"]` })
		}},
		{name: "empty ACL snapshot", mutate: func(rows [][]string) [][]string {
			return mutateInventory(rows, func(row []string) { row[10] = "<EMPTY>" })
		}},
		{name: "wrong definition identity", mutate: func(rows [][]string) [][]string {
			return mutateInventory(rows, func(row []string) {
				row[11] = "CREATE OR REPLACE FUNCTION public.wrong() RETURNS void LANGUAGE sql AS 'SELECT';\n"
			})
		}},
		{name: "definition NUL", mutate: func(rows [][]string) [][]string {
			return mutateInventory(rows, func(row []string) { row[11] += "\x00" })
		}},
		{name: "seal-only grant", mutate: func(rows [][]string) [][]string {
			clone := schema56PostgresAdminPlaneCloneRows(rows)
			clone = append(clone, []string{"function-acl-discovery", sealOnly, "w2cpay_api", "EXECUTE", "false", "false"})
			return clone
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validate(test.mutate(base)); err == nil {
				t.Fatal("protected function inventory drift accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityApplicationFunctionPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	identity := "auth.schema56_application_function(uuid[])"
	owner := "w2cpay_table_owner"
	valid := append(schema56PostgresAdminPlaneCloneRows(base),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"FUNCTION_OWNER", identity, "<EMPTY>", owner, owner, "OWNER", "true",
			`{"config":["search_path=pg_catalog, auth, pg_temp","row_security=on"],"leakproof":false,"security_definer":true}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"FUNCTION_ACL", identity, "<EMPTY>", owner, owner, "EXECUTE", "false", `{"security_definer":true}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"FUNCTION_ACL", identity, "<EMPTY>", owner, "w2cpay_api", "EXECUTE", "false", `{"security_definer":true}`,
		),
		[]string{"live-function-execution", identity, owner, "true", owner, "EXECUTE", "false", "false"},
		[]string{"live-function-execution", identity, owner, "true", owner, "EXECUTE", "false", "true"},
		[]string{"live-function-execution", identity, owner, "true", "w2cpay_api", "EXECUTE", "false", "false"},
		[]string{"live-function-execution", identity, owner, "true", "w2cpay_api", "EXECUTE", "false", "true"},
	)
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows(valid, roleDecisions); err != nil {
		t.Fatalf("valid application function authority rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(valid)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows(reversed, roleDecisions); err != nil {
		t.Fatalf("row order changed application function result: %v", err)
	}
	covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		valid, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range valid {
		if (len(row) == 9 && row[0] == "authorization-graph" &&
			(row[1] == "FUNCTION_OWNER" || row[1] == "FUNCTION_ACL") && row[2] == identity) ||
			(len(row) == 8 && row[0] == "live-function-execution" && row[1] == identity) {
			if _, exists := covered[schema56CanonicalRowsSHA256([][]string{row})]; !exists {
				t.Fatalf("validated application function row remained executor-owned: %v", row)
			}
		}
	}

	mutateFirst := func(rows [][]string, predicate func([]string) bool, mutate func([]string)) [][]string {
		for _, row := range rows {
			if predicate(row) {
				mutate(row)
				return rows
			}
		}
		return rows
	}
	isOwner := func(row []string) bool {
		return len(row) == 9 && row[0] == "authorization-graph" && row[1] == "FUNCTION_OWNER" && row[2] == identity
	}
	isAPIACL := func(row []string) bool {
		return len(row) == 9 && row[0] == "authorization-graph" && row[1] == "FUNCTION_ACL" &&
			row[2] == identity && row[5] == "w2cpay_api"
	}
	isAPIDirect := func(row []string) bool {
		return len(row) == 8 && row[0] == "live-function-execution" && row[1] == identity &&
			row[4] == "w2cpay_api" && row[7] == "false"
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "unsafe search path", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isOwner, func(row []string) {
				row[8] = `{"config":["search_path=public, pg_catalog"],"leakproof":false,"security_definer":true}`
			})
		}},
		{name: "unknown setting", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isOwner, func(row []string) {
				row[8] = `{"config":["search_path=pg_catalog","role=postgres"],"leakproof":false,"security_definer":true}`
			})
		}},
		{name: "leakproof", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isOwner, func(row []string) {
				row[8] = `{"config":["search_path=pg_catalog"],"leakproof":true,"security_definer":true}`
			})
		}},
		{name: "public privileged execute", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isAPIACL, func(row []string) { row[5] = "PUBLIC" })
		}},
		{name: "delegated grantor", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isAPIACL, func(row []string) { row[4] = input.MigrationOwner.Name })
		}},
		{name: "grant option", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isAPIACL, func(row []string) { row[7] = "true" })
		}},
		{name: "unknown grantee", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isAPIACL, func(row []string) { row[5] = "schema56_unknown" })
		}},
		{name: "ACL security drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isAPIACL, func(row []string) { row[8] = `{"security_definer":false}` })
		}},
		{name: "live owner drift", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isAPIDirect, func(row []string) { row[2] = "w2cpay_state_owner" })
		}},
		{name: "live grant option", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, isAPIDirect, func(row []string) { row[6] = "true" })
		}},
		{name: "missing live direct", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if isAPIDirect(row) {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate owner", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if isOwner(row) {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "duplicate ACL", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if isAPIACL(row) {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "duplicate live", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if isAPIDirect(row) {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rows := test.mutate(schema56PostgresAdminPlaneCloneRows(valid))
			if err := schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows(rows, roleDecisions); err == nil {
				t.Fatal("application function authority drift accepted")
			}
		})
	}

	external := "public.schema56_external_function()"
	externalRows := append(schema56PostgresAdminPlaneCloneRows(base),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"FUNCTION_OWNER", external, "<EMPTY>", "postgres", "postgres", "OWNER", "true",
			`{"config":null,"leakproof":false,"security_definer":false}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"FUNCTION_ACL", external, "<EMPTY>", "postgres", "postgres", "EXECUTE", "false", `{"security_definer":false}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"FUNCTION_ACL", external, "<EMPTY>", "postgres", "PUBLIC", "EXECUTE", "false", `{"security_definer":false}`,
		),
		[]string{"live-function-execution", external, "postgres", "false", "postgres", "EXECUTE", "false", "false"},
		[]string{"live-function-execution", external, "postgres", "false", "postgres", "EXECUTE", "false", "true"},
		[]string{"live-function-execution", external, "postgres", "false", "PUBLIC", "EXECUTE", "false", "false"},
		[]string{"live-function-execution", external, "postgres", "false", "w2cpay_api", "EXECUTE", "false", "true"},
	)
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows(externalRows, roleDecisions); err != nil {
		t.Fatalf("external invoker PUBLIC function rejected: %v", err)
	}
}

func TestSchema56PostgresAdminPlaneAuthorityCoveredRowsRefuseInvalidAuthority(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	observation := schema56PostgresAdminPlaneAuthorityValidObservation(input)
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(observation.LiveRows)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("duplicate live row", func(t *testing.T) {
		rows := append([][]string(nil), observation.LiveRows...)
		rows = append(rows, append([]string(nil), rows[0]...))
		if _, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
			rows, input.TargetDatabaseName, roleDecisions,
		); err == nil {
			t.Fatal("duplicate live row accepted")
		}
	})
	t.Run("orphan role decision", func(t *testing.T) {
		decisions := make(map[[sha256.Size]byte]schema56PostgresAdminPlaneAuthorityDecision, len(roleDecisions)+1)
		for digest, decision := range roleDecisions {
			decisions[digest] = decision
		}
		orphan := [sha256.Size]byte{1}
		decisions[orphan] = schema56PostgresAdminPlaneAuthorityDecision{
			InputRowSHA256: orphan,
			Class:          schema56PostgresAdminPlaneAuthorityDecisionWriterLogin,
			Role:           schema56PostgresRoleACLFenceRoleBinding{Name: "w2cpay_orphan_login", OID: 999999},
		}
		if _, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
			observation.LiveRows, input.TargetDatabaseName, decisions,
		); err == nil {
			t.Fatal("orphan role decision accepted")
		}
	})
	t.Run("retain role decision", func(t *testing.T) {
		decisions := make(map[[sha256.Size]byte]schema56PostgresAdminPlaneAuthorityDecision, len(roleDecisions))
		changed := false
		for digest, decision := range roleDecisions {
			if !changed {
				decision.Class = schema56PostgresAdminPlaneAuthorityDecisionRetain
				decision.Role = schema56PostgresRoleACLFenceRoleBinding{}
				changed = true
			}
			decisions[digest] = decision
		}
		if _, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
			observation.LiveRows, input.TargetDatabaseName, decisions,
		); err == nil {
			t.Fatal("Retain role decision accepted")
		}
	})
}

func TestSchema56PostgresAdminPlaneAuthorityRolePolicyRefusesIdentityDrift(t *testing.T) {
	base := schema56PostgresAdminPlaneAuthorityValidObservation(schema56PostgresRoleACLFenceValidInput(t)).LiveRows
	tests := []struct {
		name   string
		mutate func([][]string)
	}{
		{name: "missing capability", mutate: func(rows [][]string) {
			for index, row := range rows {
				if len(row) == 14 && row[0] == "resolve-writer-roster" && row[1] == "CAPABILITY" {
					rows[index][0] = "removed-capability"
					return
				}
			}
		}},
		{name: "duplicate login", mutate: func(rows [][]string) {
			for _, row := range rows {
				if len(row) == 14 && row[0] == "resolve-writer-roster" && row[1] == "LOGIN" {
					rows[0] = append([]string(nil), row...)
					return
				}
			}
		}},
		{name: "fixed source missing", mutate: func(rows [][]string) {
			for _, row := range rows {
				if len(row) == 14 && row[0] == "resolve-writer-roster" && row[2] == "w2cpay_api_login" {
					row[3] = "dynamic_finality_domain"
					return
				}
			}
		}},
		{name: "catalog only source", mutate: func(rows [][]string) {
			for _, row := range rows {
				if len(row) == 14 && row[0] == "resolve-writer-roster" && row[1] == "LOGIN" {
					row[3] = "catalog_login_domain_requires_manifest_classification"
					return
				}
			}
		}},
		{name: "unknown source", mutate: func(rows [][]string) {
			for _, row := range rows {
				if len(row) == 14 && row[0] == "resolve-writer-roster" && row[1] == "LOGIN" {
					row[3] = "caller_selected"
					return
				}
			}
		}},
		{name: "unsorted source", mutate: func(rows [][]string) {
			for _, row := range rows {
				if len(row) == 14 && row[0] == "resolve-writer-roster" && row[1] == "LOGIN" {
					row[3] = "fixed,capability_membership"
					return
				}
			}
		}},
		{name: "metadata scalar type", mutate: func(rows [][]string) {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" {
					row[8] = strings.Replace(row[8], `"superuser": true`, `"superuser": "true"`, 1)
					return
				}
			}
		}},
		{name: "roster metadata mismatch", mutate: func(rows [][]string) {
			for _, row := range rows {
				if len(row) == 14 && row[0] == "resolve-writer-roster" {
					row[6] = "false"
					return
				}
			}
		}},
		{name: "unknown protected function", mutate: func(rows [][]string) {
			for _, row := range rows {
				if len(row) == 6 && row[0] == "function-acl-discovery" {
					row[1] = "public.caller_selected()"
					return
				}
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rows := schema56PostgresAdminPlaneCloneRows(base)
			test.mutate(rows)
			if _, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(rows); err == nil {
				t.Fatal("role policy accepted drift")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityRolePolicyKeepsLoginAboveDirectGrantee(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	roleName := input.DirectACLGrantees[0].Name
	rows := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	for _, row := range rows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" && row[2] == roleName {
			row[8] = strings.Replace(row[8], `"login": false`, `"login": true`, 1)
		}
	}
	assertWriterLogin := func(t *testing.T, rows [][]string) {
		t.Helper()
		decisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(rows)
		if err != nil {
			t.Fatal(err)
		}
		for _, decision := range decisions {
			if decision.Role.Name == roleName {
				if decision.Class != schema56PostgresAdminPlaneAuthorityDecisionWriterLogin {
					t.Fatalf("login ACL grantee class=%d", decision.Class)
				}
				return
			}
		}
		t.Fatal("login ACL grantee was not classified")
	}
	assertWriterLogin(t, rows)
	for _, row := range rows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" && row[2] == roleName {
			row[8] = strings.Replace(row[8], `"superuser": true`, `"superuser": false`, 1)
		}
		if len(row) == 6 && row[0] == "function-acl-discovery" && row[2] == roleName {
			row[5] = "true"
		}
	}
	if _, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(rows); err == nil {
		t.Fatal("unclassified effective LOGIN authority was accepted")
	}
}

func TestSchema56PostgresAdminPlaneAuthorityRolePolicyHelperBoundaries(t *testing.T) {
	sources, err := schema56PostgresAdminPlaneAuthorityValidateLoginSources(
		"catalog_login_domain_requires_manifest_classification,fixed",
	)
	if err != nil || len(sources) != 2 {
		t.Fatalf("approved composite sources: sources=%v err=%v", sources, err)
	}
	for _, value := range []string{"", "fixed,fixed", "fixed,unknown", "fixed,capability_membership"} {
		if _, err := schema56PostgresAdminPlaneAuthorityValidateLoginSources(value); err == nil {
			t.Fatalf("invalid login sources accepted: %q", value)
		}
	}
	for _, privilege := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
		if !schema56PostgresAdminPlaneAuthorityWriterPrivilege(privilege) {
			t.Fatalf("writer privilege rejected: %s", privilege)
		}
	}
	if schema56PostgresAdminPlaneAuthorityWriterPrivilege("SELECT") {
		t.Fatal("read-only privilege became writer authority")
	}

	observation := schema56PostgresAdminPlaneAuthorityValidObservation(schema56PostgresRoleACLFenceValidInput(t))
	var roleRow, rosterRow []string
	for _, row := range observation.LiveRows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" && row[2] == "w2cpay_api_login" {
			roleRow = append([]string(nil), row...)
		}
		if len(row) == 14 && row[0] == "resolve-writer-roster" && row[2] == "w2cpay_api_login" {
			rosterRow = append([]string(nil), row...)
		}
	}
	metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(roleRow)
	if err != nil || !schema56PostgresAdminPlaneAuthorityRosterMatchesMetadata(rosterRow, metadata) {
		t.Fatalf("valid role/roster binding rejected: metadata=%+v err=%v", metadata, err)
	}
	badRoster := append([]string(nil), rosterRow...)
	badRoster[12] = "05"
	if schema56PostgresAdminPlaneAuthorityRosterMatchesMetadata(badRoster, metadata) {
		t.Fatal("noncanonical connection limit accepted")
	}
	timedRole := append([]string(nil), roleRow...)
	timedRole[8] = strings.Replace(timedRole[8], `"valid_until": null`, `"valid_until": "infinity"`, 1)
	timedMetadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(timedRole)
	if err != nil {
		t.Fatalf("valid_until string rejected: %v", err)
	}
	timedRoster := append([]string(nil), rosterRow...)
	timedRoster[13] = "infinity"
	if !schema56PostgresAdminPlaneAuthorityRosterMatchesMetadata(timedRoster, timedMetadata) {
		t.Fatal("matching valid_until string rejected")
	}
	invalidRole := append([]string(nil), roleRow...)
	invalidRole[8] = strings.Replace(invalidRole[8], `"valid_until": null`, `"valid_until": ""`, 1)
	if _, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(invalidRole); err == nil {
		t.Fatal("empty valid_until accepted")
	}
}

func TestSchema56PostgresAdminPlaneAuthorityQueryRowsAreCodeOwned(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateQueryRows(base, input.TargetDatabaseName); err != nil {
		t.Fatalf("valid query rows rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "wrong width", mutate: func(rows [][]string) [][]string {
			return append(rows, []string{"database-admission"})
		}},
		{name: "missing function", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if row[0] == "function-inventory" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate relation", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "relation-acl-inventory" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "relation owner drift", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "relation-acl-inventory" {
					row[3] = "caller_selected_owner"
					return rows
				}
			}
			return rows
		}},
		{name: "relation kind drift", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "relation-acl-inventory" {
					row[4] = "v"
					return rows
				}
			}
			return rows
		}},
		{name: "forced RLS without RLS", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "relation-acl-inventory" {
					row[5], row[6] = "false", "true"
					return rows
				}
			}
			return rows
		}},
		{name: "other database role setting", mutate: func(rows [][]string) [][]string {
			return append(rows, []string{
				"authorization-graph", "ROLE_SETTING", "w2cpay_api_login", "postgres", "<EMPTY>",
				"w2cpay_api_login", "SET", "false", "{statement_timeout=1700ms}",
			})
		}},
		{name: "database wide role setting", mutate: func(rows [][]string) [][]string {
			return append(rows, []string{
				"authorization-graph", "ROLE_SETTING", "ALL", input.TargetDatabaseName, "<EMPTY>",
				"ALL", "SET", "false", "{statement_timeout=1700ms}",
			})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rows := test.mutate(schema56PostgresAdminPlaneCloneRows(base))
			if err := schema56PostgresAdminPlaneAuthorityValidateQueryRows(rows, input.TargetDatabaseName); err == nil {
				t.Fatal("query-row drift accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityDatabaseAdmissionPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	databaseACL := ""
	for _, row := range base {
		if row[0] == "database-admission" {
			databaseACL = row[5]
			break
		}
	}
	if databaseACL == "" {
		t.Fatal("missing database ACL fixture")
	}
	classify := func(t *testing.T, rows [][]string) error {
		t.Helper()
		decisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(rows)
		if err != nil {
			return err
		}
		return schema56PostgresAdminPlaneAuthorityValidateDatabaseAdmissionRows(
			rows, input.TargetDatabaseName, decisions,
		)
	}
	if err := classify(t, base); err != nil {
		t.Fatalf("valid database admission rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing role", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if row[0] == "database-admission" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate role", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "database-admission" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "login drift", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "database-admission" && row[1] == "w2cpay_api_login" {
					row[2] = "false"
					return rows
				}
			}
			return rows
		}},
		{name: "malformed effective connect", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "database-admission" {
					row[3] = "TRUE"
					return rows
				}
			}
			return rows
		}},
		{name: "target database drift", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "database-admission" {
					row[4] = "caller_selected_database"
					return rows
				}
			}
			return rows
		}},
		{name: "database ACL snapshot drift", mutate: func(rows [][]string) [][]string {
			seen := false
			for _, row := range rows {
				if row[0] == "database-admission" {
					if seen {
						row[5] = "{caller=CONNECT/caller}"
						return rows
					}
					seen = true
				}
			}
			return rows
		}},
		{name: "unclassified ordinary login", mutate: func(rows [][]string) [][]string {
			metadata := strings.Replace(
				schema56PostgresAdminPlaneProjectorMetadata(39991), `"superuser": true`, `"superuser": false`, 1,
			)
			rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"ROLE_ATTRIBUTE", "caller_login", "<EMPTY>", "<EMPTY>", "caller_login",
				"ATTRIBUTES", "false", metadata,
			))
			return append(rows, []string{
				"database-admission", "caller_login", "true", "true", input.TargetDatabaseName, databaseACL,
			})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rows := test.mutate(schema56PostgresAdminPlaneCloneRows(base))
			if err := classify(t, rows); err == nil {
				t.Fatal("database-admission drift accepted")
			}
		})
	}

	t.Run("unclassified external superuser", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_ATTRIBUTE", "external_admin", "<EMPTY>", "<EMPTY>", "external_admin",
			"ATTRIBUTES", "false", schema56PostgresAdminPlaneProjectorMetadata(39992),
		))
		rows = append(rows, []string{
			"database-admission", "external_admin", "true", "true", input.TargetDatabaseName, databaseACL,
		})
		if err := classify(t, rows); err != nil {
			t.Fatalf("external superuser rejected: %v", err)
		}
	})

	t.Run("unclassified w2cpay no-login role", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(base)
		metadata := strings.Replace(
			schema56PostgresAdminPlaneProjectorMetadata(39993), `"login": true`, `"login": false`, 1,
		)
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_ATTRIBUTE", "w2cpay_read_only", "<EMPTY>", "<EMPTY>", "w2cpay_read_only",
			"ATTRIBUTES", "false", metadata,
		))
		rows = append(rows, []string{
			"database-admission", "w2cpay_read_only", "false", "true", input.TargetDatabaseName, databaseACL,
		})
		if err := classify(t, rows); err != nil {
			t.Fatalf("explicit no-login role rejected: %v", err)
		}
	})
}

func TestSchema56PostgresAdminPlaneAuthorityLiveRelationDMLPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	owner := input.IsolatedObjectOwners[1].Name
	outside := "auth.schema56_owner_only_relation"
	protected := schema56ProtectedRelationInventory()[0]
	login := input.WriterLogins[0].Name
	valid := append(schema56PostgresAdminPlaneCloneRows(base),
		schema56PostgresAdminPlaneAuthorityRelationOwnerRow(outside, owner),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", outside, "<EMPTY>", owner, owner, "SELECT", "false", `{}`,
		),
		[]string{"live-relation-dml", outside, owner, "UPDATE"},
		[]string{"relation-dml-discovery", protected, login, "DELETE", "false", "true"},
		[]string{"live-relation-dml", protected, login, "DELETE"},
	)
	if err := schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(valid, decisions); err != nil {
		t.Fatalf("valid owner-domain relation DML rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(valid)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(reversed, decisions); err != nil {
		t.Fatalf("row order changed relation DML result: %v", err)
	}
	covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		valid, input.TargetDatabaseName, decisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	ownerDecisionSeen, ownerACLDecisionSeen := false, false
	for _, row := range valid {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == outside {
			_, ownerDecisionSeen = covered[schema56CanonicalRowsSHA256([][]string{row})]
		}
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" && row[2] == outside {
			_, ownerACLDecisionSeen = covered[schema56CanonicalRowsSHA256([][]string{row})]
		}
	}
	if !ownerDecisionSeen || !ownerACLDecisionSeen {
		t.Fatal("validated outside-lower-bound relation owner authority remained executor-owned")
	}
	t.Run("cross isolated owner authority", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(valid)
		for _, row := range rows {
			if row[0] == "live-relation-dml" && row[1] == outside {
				row[2] = input.MigrationOwner.Name
			}
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(rows, decisions); err != nil {
			t.Fatalf("role-isolated owner authority rejected: %v", err)
		}
	})

	t.Run("external superuser and schema migrations", func(t *testing.T) {
		rows := schema56PostgresAdminPlaneCloneRows(valid)
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_ATTRIBUTE", "external_admin", "<EMPTY>", "<EMPTY>", "external_admin",
			"ATTRIBUTES", "false", schema56PostgresAdminPlaneProjectorMetadata(39994),
		))
		rows = append(rows,
			schema56PostgresAdminPlaneAuthorityRelationOwnerRow("infra.external_admin_owned", owner),
			[]string{"live-relation-dml", "infra.external_admin_owned", "external_admin", "INSERT"},
			schema56PostgresAdminPlaneAuthorityRelationOwnerRow("public.schema_migrations", "external_admin"),
			[]string{"live-relation-dml", "public.schema_migrations", "external_admin", "UPDATE"},
		)
		if err := schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(rows, decisions); err != nil {
			t.Fatalf("held-lease superuser authority rejected: %v", err)
		}
	})

	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "runtime login outside lower bound", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "live-relation-dml" && row[1] == outside {
					row[2] = login
					return rows
				}
			}
			return rows
		}},
		{name: "public fanout", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "live-relation-dml" && row[1] == outside {
					row[2] = "PUBLIC"
					return rows
				}
			}
			return rows
		}},
		{name: "unknown schema", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if row[0] == "live-relation-dml" && row[1] == outside {
					row[1] = "caller.schema56_owner_only_relation"
				}
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == outside {
					row[2] = "caller.schema56_owner_only_relation"
				}
			}
			return rows
		}},
		{name: "unapproved owner class", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == outside {
					row[4], row[5] = login, login
					return rows
				}
			}
			return rows
		}},
		{name: "missing owner", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == outside {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate owner", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == outside {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "malformed owner metadata", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == outside {
					row[8] = `{"relkind":"r","row_security":false,"force_row_security":true}`
					return rows
				}
			}
			return rows
		}},
		{name: "owner ACL delegated grantor", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" && row[2] == outside {
					row[4] = input.MigrationOwner.Name
					return rows
				}
			}
			return rows
		}},
		{name: "owner ACL grant option", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" && row[2] == outside {
					row[7] = "true"
					return rows
				}
			}
			return rows
		}},
		{name: "owner ACL unknown privilege", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" && row[2] == outside {
					row[6] = "UNKNOWN"
					return rows
				}
			}
			return rows
		}},
		{name: "protected live missing", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if row[0] == "live-relation-dml" && row[1] == protected {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "protected static missing", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if row[0] == "relation-dml-discovery" && row[1] == protected {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rows := test.mutate(schema56PostgresAdminPlaneCloneRows(valid))
			if err := schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(rows, decisions); err == nil {
				t.Fatal("unreviewed live relation authority accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityApplicationRelationACLPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(base)
	if err != nil {
		t.Fatal(err)
	}
	identity := "auth.schema56_application_acl_relation"
	owner := input.IsolatedObjectOwners[1].Name
	valid := append(schema56PostgresAdminPlaneCloneRows(base),
		schema56PostgresAdminPlaneAuthorityRelationOwnerRow(identity, owner),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", identity, "<EMPTY>", owner, owner, "TRIGGER", "false", `{}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", identity, "<EMPTY>", owner, "w2cpay_backup", "SELECT", "false", `{}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", identity, "<EMPTY>", owner, "w2cpay_state_owner", "INSERT", "false", `{}`,
		),
	)
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(valid, roleDecisions); err != nil {
		t.Fatalf("valid application relation ACL rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(valid)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(reversed, roleDecisions); err != nil {
		t.Fatalf("row order changed application relation ACL result: %v", err)
	}
	schemaMigrations := append(schema56PostgresAdminPlaneCloneRows(base),
		schema56PostgresAdminPlaneAuthorityRelationOwnerRow("public.schema_migrations", "postgres"),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", "public.schema_migrations", "<EMPTY>", "postgres",
			input.MigrationOwner.Name, "SELECT", "false", `{}`,
		),
	)
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(
		schemaMigrations,
		roleDecisions,
	); err != nil {
		t.Fatalf("exact migration-marker read grant rejected: %v", err)
	}
	classifierSourceSQL := schema56ResolveWriterRosterSQL()
	classifierSources := schema56PostgresAdminPlaneAuthorityClassifierSourceRelations()
	if len(classifierSources) != 8 {
		t.Fatalf("classifier source relation count=%d", len(classifierSources))
	}
	for _, source := range classifierSources {
		if strings.Count(classifierSourceSQL, "FROM "+source) != 1 {
			t.Fatalf("classifier source relation is not exact in roster SQL: %s", source)
		}
		rows := append(schema56PostgresAdminPlaneCloneRows(base),
			schema56PostgresAdminPlaneAuthorityRelationOwnerRow(source, owner),
			schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_ACL", source, "<EMPTY>", owner,
				input.MigrationOwner.Name, "SELECT", "false", `{}`,
			),
		)
		if err := schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(
			rows,
			roleDecisions,
		); err != nil {
			t.Fatalf("exact classifier source read grant rejected for %s: %v", source, err)
		}
	}
	for _, test := range []struct {
		name      string
		identity  string
		privilege string
	}{
		{name: "other relation", identity: "chain.schema56_other_relation", privilege: "SELECT"},
		{name: "marker write", identity: "public.schema_migrations", privilege: "UPDATE"},
	} {
		t.Run("migration owner "+test.name, func(t *testing.T) {
			relationOwner := "postgres"
			if test.identity != "public.schema_migrations" {
				relationOwner = owner
			}
			rows := append(schema56PostgresAdminPlaneCloneRows(base),
				schema56PostgresAdminPlaneAuthorityRelationOwnerRow(test.identity, relationOwner),
				schema56PostgresAdminPlaneProjectorGraphRow(
					"RELATION_ACL", test.identity, "<EMPTY>", relationOwner,
					input.MigrationOwner.Name, test.privilege, "false", `{}`,
				),
			)
			if err := schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(
				rows,
				roleDecisions,
			); err == nil {
				t.Fatal("migration owner authority escaped the exact marker-read exception")
			}
		})
	}
	covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		valid, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range valid {
		if len(row) != 9 || row[0] != "authorization-graph" || row[2] != identity ||
			(row[1] != "RELATION_OWNER" && row[1] != "RELATION_ACL") {
			continue
		}
		if _, exists := covered[schema56CanonicalRowsSHA256([][]string{row})]; !exists {
			t.Fatalf("validated application relation row remained executor-owned: %v", row)
		}
	}

	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing owner", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == identity {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate owner", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" && row[2] == identity {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "unapproved owner", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[2] == identity {
					if row[1] == "RELATION_OWNER" {
						row[4], row[5] = "w2cpay_backup", "w2cpay_backup"
					}
					if row[1] == "RELATION_ACL" {
						row[4] = "w2cpay_backup"
					}
				}
			}
			return rows
		}},
		{name: "wrong grantor", mutate: func(rows [][]string) [][]string {
			return mutateApplicationRelationACL(rows, identity, "w2cpay_backup", "SELECT", func(row []string) {
				row[4] = input.MigrationOwner.Name
			})
		}},
		{name: "grant option", mutate: func(rows [][]string) [][]string {
			return mutateApplicationRelationACL(rows, identity, "w2cpay_backup", "SELECT", func(row []string) {
				row[7] = "true"
			})
		}},
		{name: "public read", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_ACL", identity, "<EMPTY>", owner, "PUBLIC", "SELECT", "false", `{}`,
			))
		}},
		{name: "backup write", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_ACL", identity, "<EMPTY>", owner, "w2cpay_backup", "UPDATE", "false", `{}`,
			))
		}},
		{name: "state owner truncate", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_ACL", identity, "<EMPTY>", owner, "w2cpay_state_owner", "TRUNCATE", "false", `{}`,
			))
		}},
		{name: "non-owner trigger", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_ACL", identity, "<EMPTY>", owner, "w2cpay_backup", "TRIGGER", "false", `{}`,
			))
		}},
		{name: "unknown grantee", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_ACL", identity, "<EMPTY>", owner, "schema56_unknown", "SELECT", "false", `{}`,
			))
		}},
		{name: "unknown schema", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[2] == identity {
					row[2] = "caller.schema56_application_acl_relation"
				}
			}
			return rows
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rows := test.mutate(schema56PostgresAdminPlaneCloneRows(valid))
			if err := schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(rows, roleDecisions); err == nil {
				t.Fatal("unreviewed application relation ACL accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityProtectedColumnACLPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	relation := schema56ProtectedRelationInventory()[0]
	valid := schema56PostgresAdminPlaneCloneRows(base)
	for _, row := range valid {
		if len(row) == 5 && row[0] == "column-sequence-default-acl" &&
			row[1] == "relation_column" && row[2] == relation && row[3] == "id" {
			row[4] = `[["w2cpay_table_owner","w2cpay_api","SELECT",false],["w2cpay_table_owner","w2cpay_state_owner","UPDATE",false]]`
		}
	}
	valid = append(valid,
		schema56PostgresAdminPlaneProjectorGraphRow(
			"COLUMN_ACL", relation, "id", "w2cpay_table_owner", "w2cpay_api", "SELECT", "false", `{}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"COLUMN_ACL", relation, "id", "w2cpay_table_owner", "w2cpay_state_owner", "UPDATE", "false", `{}`,
		),
	)
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows(valid); err != nil {
		t.Fatalf("valid protected column ACL rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(valid)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows(reversed); err != nil {
		t.Fatalf("row order changed protected column ACL result: %v", err)
	}
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(valid)
	if err != nil {
		t.Fatal(err)
	}
	covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		valid, input.TargetDatabaseName, roleDecisions,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range valid {
		if (len(row) == 5 && row[0] == "column-sequence-default-acl" && row[1] == "relation_column") ||
			(len(row) == 9 && row[0] == "authorization-graph" && row[1] == "COLUMN_ACL" && row[2] == relation) {
			if _, exists := covered[schema56CanonicalRowsSHA256([][]string{row})]; !exists {
				t.Fatalf("validated protected column row remained executor-owned: %v", row)
			}
		}
	}

	removeFirst := func(rows [][]string, predicate func([]string) bool) [][]string {
		for index, row := range rows {
			if predicate(row) {
				return append(rows[:index], rows[index+1:]...)
			}
		}
		return rows
	}
	mutateGraph := func(rows [][]string, mutate func([]string)) [][]string {
		for _, row := range rows {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "COLUMN_ACL" &&
				row[2] == relation && row[5] == "w2cpay_api" {
				mutate(row)
				return rows
			}
		}
		return rows
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing relation columns", mutate: func(rows [][]string) [][]string {
			return removeFirst(rows, func(row []string) bool {
				return len(row) == 5 && row[0] == "column-sequence-default-acl" && row[1] == "relation_column" && row[2] == relation
			})
		}},
		{name: "duplicate relation column", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 5 && row[0] == "column-sequence-default-acl" && row[1] == "relation_column" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "malformed inventory JSON", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 5 && row[0] == "column-sequence-default-acl" && row[2] == relation {
					row[4] = `{}`
					return rows
				}
			}
			return rows
		}},
		{name: "missing graph tuple", mutate: func(rows [][]string) [][]string {
			return removeFirst(rows, func(row []string) bool {
				return len(row) == 9 && row[0] == "authorization-graph" && row[1] == "COLUMN_ACL" && row[2] == relation
			})
		}},
		{name: "wrong grantor", mutate: func(rows [][]string) [][]string {
			return mutateGraph(rows, func(row []string) { row[4] = input.MigrationOwner.Name })
		}},
		{name: "grant option", mutate: func(rows [][]string) [][]string {
			return mutateGraph(rows, func(row []string) { row[7] = "true" })
		}},
		{name: "api write", mutate: func(rows [][]string) [][]string {
			return mutateGraph(rows, func(row []string) { row[6] = "UPDATE" })
		}},
		{name: "public read", mutate: func(rows [][]string) [][]string {
			return mutateGraph(rows, func(row []string) { row[5] = "PUBLIC" })
		}},
		{name: "unknown column", mutate: func(rows [][]string) [][]string {
			return mutateGraph(rows, func(row []string) { row[3] = "unknown_column" })
		}},
		{name: "graph metadata", mutate: func(rows [][]string) [][]string {
			return mutateGraph(rows, func(row []string) { row[8] = `{"extra":true}` })
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rows := test.mutate(schema56PostgresAdminPlaneCloneRows(valid))
			if err := schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows(rows); err == nil {
				t.Fatal("protected column ACL drift accepted")
			}
		})
	}

	outside := schema56PostgresAdminPlaneProjectorGraphRow(
		"COLUMN_ACL", "auth.outside_relation", "id", "w2cpay_table_owner", "w2cpay_api", "SELECT", "false", `{}`,
	)
	outsideRows := append(schema56PostgresAdminPlaneCloneRows(base), outside)
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows(outsideRows); err != nil {
		t.Fatalf("outside-lower-bound column ACL was prematurely rejected: %v", err)
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationColumnACLRows(outsideRows); err == nil {
		t.Fatal("outside-lower-bound column ACL without independent inventory accepted")
	}
}

func TestSchema56PostgresAdminPlaneAuthorityApplicationColumnACLPolicy(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	base := schema56PostgresAdminPlaneAuthorityValidObservation(input).LiveRows
	identity := "auth.outside_relation"
	column := []string{
		"column-sequence-default-acl", "relation_column", identity, "id",
		`[["w2cpay_table_owner","w2cpay_api","SELECT",false]]`,
	}
	graph := schema56PostgresAdminPlaneProjectorGraphRow(
		"COLUMN_ACL", identity, "id", "w2cpay_table_owner", "w2cpay_api", "SELECT", "false", `{}`,
	)
	valid := append(schema56PostgresAdminPlaneCloneRows(base),
		schema56PostgresAdminPlaneAuthorityRelationOwnerRow(identity, "w2cpay_table_owner"),
		column,
		graph,
	)
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationColumnACLRows(valid); err != nil {
		t.Fatalf("valid application column ACL rejected: %v", err)
	}
	reversed := schema56PostgresAdminPlaneCloneRows(valid)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationColumnACLRows(reversed); err != nil {
		t.Fatalf("row order changed application column ACL result: %v", err)
	}
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(valid)
	if err != nil {
		t.Fatal(err)
	}
	covered, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(valid, input.TargetDatabaseName, roleDecisions)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range [][]string{column, graph} {
		if _, exists := covered[schema56CanonicalRowsSHA256([][]string{row})]; !exists {
			t.Fatal("validated application column row lacked code-owned decision")
		}
	}

	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing inventory", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 5 && row[0] == "column-sequence-default-acl" && row[2] == identity {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "missing graph", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "COLUMN_ACL" && row[2] == identity {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "delegated grantor", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[1] == "COLUMN_ACL" && row[2] == identity {
					row[4] = "w2cpay_owner"
				}
			}
			return rows
		}},
		{name: "grant option", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[1] == "COLUMN_ACL" && row[2] == identity {
					row[7] = "true"
				}
			}
			return rows
		}},
		{name: "unknown schema", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 5 && row[0] == "column-sequence-default-acl" && row[2] == identity {
					row[2] = "unknown.outside_relation"
				}
			}
			return rows
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := schema56PostgresAdminPlaneAuthorityValidateApplicationColumnACLRows(
				test.mutate(schema56PostgresAdminPlaneCloneRows(valid)),
			); err == nil {
				t.Fatal("application column ACL drift accepted")
			}
		})
	}
}

func mutateApplicationRelationACL(
	rows [][]string,
	identity string,
	grantee string,
	privilege string,
	mutate func([]string),
) [][]string {
	for _, row := range rows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" &&
			row[2] == identity && row[5] == grantee && row[6] == privilege {
			mutate(row)
			return rows
		}
	}
	return rows
}

func schema56PostgresAdminPlaneAuthorityRelationOwnerRow(identity, owner string) []string {
	return schema56PostgresAdminPlaneProjectorGraphRow(
		"RELATION_OWNER", identity, "<EMPTY>", owner, owner, "OWNER", "true",
		`{"relkind":"r","row_security":false,"force_row_security":false}`,
	)
}
