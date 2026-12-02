package migration

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestSchema56PostgresAdminPlaneAuthorityProjectStoppedGraph(t *testing.T) {
	input := schema56PostgresRoleACLFenceValidInput(t)
	rows := schema56PostgresAdminPlaneProjectorRoleRows(input)
	knownFunction := schema56MinimumWriterFunctionABI()[0].Identity
	knownRelation := schema56ProtectedRelationInventory()[0]
	capability := input.WriterCapabilities[0].Name
	direct := input.DirectACLGrantees[0].Name
	rows = append(rows,
		schema56PostgresAdminPlaneProjectorGraphRow("SCHEMA_OWNER", "public", "<EMPTY>", "postgres", "postgres", "OWNER", "true", "{}"),
		schema56PostgresAdminPlaneProjectorGraphRow("ROLE_SETTING", input.MigrationOwner.Name, "*", "<EMPTY>", input.MigrationOwner.Name, "SET", "false", "{work_mem=4MB}"),
		schema56PostgresAdminPlaneProjectorGraphRow("ROLE_SETTING", direct, input.TargetDatabaseName, "<EMPTY>", direct, "SET", "false", "{work_mem=4MB}"),
		schema56PostgresAdminPlaneProjectorGraphRow("DATABASE_ACL", input.TargetDatabaseName, "<EMPTY>", "postgres", "PUBLIC", "CONNECT", "false", "{}"),
		schema56PostgresAdminPlaneProjectorGraphRow("DATABASE_ACL", input.TargetDatabaseName, "<EMPTY>", "postgres", input.IsolatedObjectOwners[0].Name, "CONNECT", "false", "{}"),
		schema56PostgresAdminPlaneProjectorGraphRow("FUNCTION_ACL", knownFunction, "<EMPTY>", "postgres", "PUBLIC", "EXECUTE", "false", "{}"),
		schema56PostgresAdminPlaneProjectorGraphRow("FUNCTION_ACL", knownFunction, "<EMPTY>", "postgres", direct, "EXECUTE", "true", "{}"),
		schema56PostgresAdminPlaneProjectorGraphRow("FUNCTION_ACL", knownFunction, "<EMPTY>", "postgres", input.IsolatedObjectOwners[0].Name, "EXECUTE", "false", "{}"),
		schema56PostgresAdminPlaneProjectorGraphRow("RELATION_ACL", knownRelation, "<EMPTY>", "postgres", capability, "UPDATE", "false", "{}"),
		schema56PostgresAdminPlaneProjectorGraphRow("RELATION_ACL", knownRelation, "<EMPTY>", "postgres", capability, "SELECT", "false", "{}"),
		schema56PostgresAdminPlaneProjectorGraphRow("RELATION_ACL", "public.unknown_relation", "<EMPTY>", "postgres", capability, "UPDATE", "false", "{}"),
	)

	projection, err := schema56PostgresAdminPlaneAuthorityProjectStoppedGraph(input, rows)
	if err != nil {
		t.Fatal(err)
	}
	graphInputRows := 0
	for _, row := range rows {
		if len(row) > 0 && row[0] == "authorization-graph" {
			graphInputRows++
		}
	}
	if projection.rowCount != uint64(graphInputRows-5) ||
		projection.rowCount != uint64(len(projection.canonicalRows)) ||
		projection.sha256 != schema56CanonicalRowsSHA256(projection.canonicalRows) {
		t.Fatalf("projection shape rows=%d canonical=%d", projection.rowCount, len(projection.canonicalRows))
	}

	metadataByRole := make(map[string]map[string]any)
	retained := make(map[string]bool)
	for _, canonical := range projection.canonicalRows {
		if len(canonical) != 1 {
			t.Fatalf("canonical row columns=%d", len(canonical))
		}
		var row []any
		if err := json.Unmarshal([]byte(canonical[0]), &row); err != nil || len(row) != 8 {
			t.Fatalf("decode canonical row %q: %v", canonical[0], err)
		}
		edge, _ := row[0].(string)
		identity, _ := row[1].(string)
		grantee, _ := row[4].(string)
		privilege, _ := row[5].(string)
		retained[edge+"|"+identity+"|"+grantee+"|"+privilege] = true
		if edge == "ROLE_ATTRIBUTE" {
			metadataText, ok := row[7].(string)
			if !ok {
				t.Fatal("role metadata is not text")
			}
			var metadata map[string]any
			if err := json.Unmarshal([]byte(metadataText), &metadata); err != nil {
				t.Fatal(err)
			}
			metadataByRole[identity] = metadata
		}
	}
	migrationMetadata := metadataByRole[input.MigrationOwner.Name]
	for _, key := range []string{"login", "superuser", "inherit", "create_role", "create_db", "replication", "bypass_rls"} {
		if migrationMetadata[key] != false {
			t.Fatalf("migration owner %s=%v", key, migrationMetadata[key])
		}
	}
	if migrationMetadata["connection_limit"] != float64(-1) || migrationMetadata["valid_until"] != "infinity" {
		t.Fatalf("migration owner scalar projection=%v", migrationMetadata)
	}
	capabilityMetadata := metadataByRole[capability]
	for _, key := range []string{"login", "superuser", "inherit", "create_role", "create_db", "replication", "bypass_rls"} {
		if capabilityMetadata[key] != false {
			t.Fatalf("capability %s=%v", key, capabilityMetadata[key])
		}
	}
	if capabilityMetadata["connection_limit"] != float64(-1) || capabilityMetadata["valid_until"] != "infinity" {
		t.Fatalf("capability scalar projection=%v", capabilityMetadata)
	}
	directMetadata := metadataByRole[direct]
	if directMetadata["login"] != true || directMetadata["valid_until"] != nil ||
		directMetadata["connection_limit"] != float64(5) {
		t.Fatalf("direct grantee was unexpectedly normalized=%v", directMetadata)
	}

	for _, removed := range []string{
		"ROLE_SETTING|" + input.MigrationOwner.Name + "|" + input.MigrationOwner.Name + "|SET",
		"DATABASE_ACL|" + input.TargetDatabaseName + "|PUBLIC|CONNECT",
		"FUNCTION_ACL|" + knownFunction + "|PUBLIC|EXECUTE",
		"FUNCTION_ACL|" + knownFunction + "|" + direct + "|EXECUTE",
		"RELATION_ACL|" + knownRelation + "|" + capability + "|UPDATE",
	} {
		if retained[removed] {
			t.Fatalf("mutation-removed row remained: %s", removed)
		}
	}
	for _, kept := range []string{
		"ROLE_SETTING|" + direct + "|" + direct + "|SET",
		"DATABASE_ACL|" + input.TargetDatabaseName + "|" + input.IsolatedObjectOwners[0].Name + "|CONNECT",
		"FUNCTION_ACL|" + knownFunction + "|" + input.IsolatedObjectOwners[0].Name + "|EXECUTE",
		"RELATION_ACL|" + knownRelation + "|" + capability + "|SELECT",
		"RELATION_ACL|public.unknown_relation|" + capability + "|UPDATE",
	} {
		if !retained[kept] {
			t.Fatalf("unchanged row was removed: %s", kept)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityProjectStoppedGraphRejectsDrift(t *testing.T) {
	baseInput := schema56PostgresRoleACLFenceValidInput(t)
	baseRows := schema56PostgresAdminPlaneProjectorRoleRows(baseInput)
	firstRoleRow := 7 * len(schema56MinimumWriterFunctionABI())
	tests := []struct {
		name  string
		input func() schema56PostgresRoleACLFenceInput
		rows  func() [][]string
	}{
		{name: "empty", input: func() schema56PostgresRoleACLFenceInput { return baseInput }, rows: func() [][]string { return nil }},
		{name: "malformed", input: func() schema56PostgresRoleACLFenceInput { return baseInput }, rows: func() [][]string {
			rows := schema56PostgresAdminPlaneCloneRows(baseRows)
			rows[firstRoleRow] = []string{"authorization-graph", "ROLE_ATTRIBUTE"}
			return rows
		}},
		{name: "bad bool", input: func() schema56PostgresRoleACLFenceInput { return baseInput }, rows: func() [][]string {
			rows := schema56PostgresAdminPlaneCloneRows(baseRows)
			rows[firstRoleRow][7] = "FALSE"
			return rows
		}},
		{name: "duplicate", input: func() schema56PostgresRoleACLFenceInput { return baseInput }, rows: func() [][]string {
			rows := schema56PostgresAdminPlaneCloneRows(baseRows)
			return append(rows, append([]string(nil), rows[firstRoleRow]...))
		}},
		{name: "missing role", input: func() schema56PostgresRoleACLFenceInput { return baseInput }, rows: func() [][]string {
			rows := schema56PostgresAdminPlaneCloneRows(baseRows)
			return append(rows[:firstRoleRow], rows[firstRoleRow+1:]...)
		}},
		{name: "oid mismatch", input: func() schema56PostgresRoleACLFenceInput { return baseInput }, rows: func() [][]string {
			rows := schema56PostgresAdminPlaneCloneRows(baseRows)
			rows[firstRoleRow][8] = schema56PostgresAdminPlaneProjectorMetadata(baseInput.MigrationOwner.OID + 1)
			return rows
		}},
		{name: "metadata key missing", input: func() schema56PostgresRoleACLFenceInput { return baseInput }, rows: func() [][]string {
			rows := schema56PostgresAdminPlaneCloneRows(baseRows)
			rows[firstRoleRow][8] = fmt.Sprintf(`{"oid": "%d", "login": true}`, baseInput.MigrationOwner.OID)
			return rows
		}},
		{name: "metadata noncanonical spacing", input: func() schema56PostgresRoleACLFenceInput { return baseInput }, rows: func() [][]string {
			rows := schema56PostgresAdminPlaneCloneRows(baseRows)
			rows[firstRoleRow][8] = fmt.Sprintf(`{"oid":"%d","login":true,"superuser":true,"inherit":true,"create_role":true,"create_db":true,"replication":true,"bypass_rls":true,"connection_limit":5,"valid_until":null}`, baseInput.MigrationOwner.OID)
			return rows
		}},
		{name: "invalid target", input: func() schema56PostgresRoleACLFenceInput {
			input := baseInput
			input.TargetDatabaseName = `unsafe"name`
			return input
		}, rows: func() [][]string { return baseRows }},
		{name: "duplicate authority role", input: func() schema56PostgresRoleACLFenceInput {
			input := schema56PostgresRoleACLFenceCloneInput(baseInput)
			input.DirectACLGrantees[0] = input.WriterCapabilities[0]
			return input
		}, rows: func() [][]string { return baseRows }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := schema56PostgresAdminPlaneAuthorityProjectStoppedGraph(test.input(), test.rows()); err == nil {
				t.Fatal("expected projection refusal")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneGraphCanonicalJSON(t *testing.T) {
	row := []string{"EDGE", "<EMPTY>", "<NULL>", "grantor", "grantee", "READ", "false", "<tag>"}
	canonical, err := schema56PostgresAdminPlaneGraphCanonicalJSON(row)
	if err != nil {
		t.Fatal(err)
	}
	if canonical != `["EDGE", "", null, "grantor", "grantee", "READ", false, "<tag>"]` {
		t.Fatalf("canonical=%s", canonical)
	}
}

func schema56PostgresAdminPlaneProjectorRoleRows(
	input schema56PostgresRoleACLFenceInput,
) [][]string {
	bindings := []schema56PostgresRoleACLFenceRoleBinding{input.MigrationOwner}
	bindings = append(bindings, input.IsolatedObjectOwners...)
	bindings = append(bindings, input.WriterCapabilities...)
	bindings = append(bindings, input.WriterLogins...)
	bindings = append(bindings, input.DirectACLGrantees...)
	rows := make([][]string, 0, len(bindings))
	for index, function := range schema56MinimumWriterFunctionABI() {
		rows = append(rows, []string{
			"function-inventory", function.Identity, fmt.Sprintf("%d", 40000+index), function.Identity,
			"w2cpay_state_owner", "false", "false", "v", "u",
			`["search_path=pg_catalog, pg_temp"]`, "<NULL>",
			"CREATE OR REPLACE FUNCTION " + function.Identity + " RETURNS void LANGUAGE plpgsql AS $$ BEGIN END $$;\n",
		})
		rows = append(rows,
			[]string{
				"function-acl-discovery", function.Identity, "w2cpay_state_owner", "EXECUTE", "false", "false",
			},
			[]string{
				"function-acl-discovery", function.Identity, "w2cpay_state_owner", "EXECUTE", "false", "true",
			},
			[]string{
				"live-function-execution", function.Identity, "w2cpay_state_owner", "false",
				"w2cpay_state_owner", "EXECUTE", "false", "false",
			},
			[]string{
				"live-function-execution", function.Identity, "w2cpay_state_owner", "false",
				"w2cpay_state_owner", "EXECUTE", "false", "true",
			},
			schema56PostgresAdminPlaneProjectorGraphRow(
				"FUNCTION_OWNER", function.Identity, "<EMPTY>", "w2cpay_state_owner", "w2cpay_state_owner",
				"OWNER", "true",
				`{"security_definer": false, "leakproof": false, "config": ["search_path=pg_catalog, pg_temp"]}`,
			),
			schema56PostgresAdminPlaneProjectorGraphRow(
				"FUNCTION_ACL", function.Identity, "<EMPTY>", "w2cpay_state_owner", "w2cpay_state_owner",
				"EXECUTE", "false", `{"security_definer": false}`,
			),
		)
	}
	for _, binding := range bindings {
		rows = append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_ATTRIBUTE", binding.Name, "<EMPTY>", "<EMPTY>", binding.Name,
			"ATTRIBUTES", "false", schema56PostgresAdminPlaneProjectorMetadata(binding.OID),
		))
	}
	return rows
}

func schema56PostgresAdminPlaneProjectorGraphRow(cells ...string) []string {
	return append([]string{"authorization-graph"}, cells...)
}

func schema56PostgresAdminPlaneProjectorMetadata(oid uint32) string {
	return fmt.Sprintf(
		`{"oid": "%d", "login": true, "inherit": true, "create_db": true, "superuser": true, "bypass_rls": true, "create_role": true, "replication": true, "valid_until": null, "connection_limit": 5}`,
		oid,
	)
}

func schema56PostgresAdminPlaneCloneRows(rows [][]string) [][]string {
	clone := make([][]string, len(rows))
	for index := range rows {
		clone[index] = append([]string(nil), rows[index]...)
	}
	return clone
}
