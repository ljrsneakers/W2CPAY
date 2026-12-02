package migration

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	schema56PostgresAdminPlaneAuthorityPolicyManifestVersion = "schema56-admin-plane-authority-policy-manifest-v41"
	schema56PostgresAdminPlaneAuthorityProjectorContract     = "role-acl-stopped-graph-projector-v1"
)

// schema56PostgresAdminPlaneAuthorityPolicyManifestRows is code-owned policy
// identity, not a caller- or executor-provided allowlist. It freezes the raw
// query ABI and every reviewed inventory that the semantic classifier must
// interpret before it may issue role bindings or stopped-state evidence.
func schema56PostgresAdminPlaneAuthorityPolicyManifestRows() [][]string {
	queryColumns := map[string]int{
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
	queryManifest := schema56PostgresAdminPlaneAuthorityQueryManifestSHA256()
	rows := [][]string{
		{"manifest", schema56PostgresAdminPlaneAuthorityPolicyManifestVersion},
		{"query-version", schema56PostgresAdminPlaneAuthorityClassifierQueryVersion},
		{"classifier-policy-version", schema56PostgresAdminPlaneAuthorityClassifierPolicyVersion},
		{"query-manifest-sha256", hex.EncodeToString(queryManifest[:])},
		{"encoding", "null", "<NULL>", "empty", "<EMPTY>", "length-prefixed-v1"},
		{"projector", schema56PostgresAdminPlaneAuthorityProjectorContract},
		{"role-anchor", "authorization-graph", "ROLE_ATTRIBUTE", "name-and-oid-exact"},
		{"role-decision-authority", "core-only"},
		{"row-decision-authority", "core", "resolve-writer-roster", "validated-retain"},
		{"row-decision-authority", "core", "relation-dml-discovery", "validated-retain"},
		{"row-decision-authority", "core", "live-relation-dml", "validated-retain"},
		{"row-decision-authority", "core", "relation-acl-inventory", "protected-exact-set-retain"},
		{"row-decision-authority", "core", "authorization-graph/relation-owner-acl", "protected-exact-set-retain"},
		{"row-decision-authority", "core", "database-admission", "validated-retain"},
		{"row-decision-authority", "core", "authorization-graph/database-owner", "target-exact-retain"},
		{"row-decision-authority", "core", "authorization-graph/database-acl", "target-exact-set-retain"},
		{"row-decision-authority", "core", "authorization-graph/schema-owner", "exact-inventory-retain"},
		{"row-decision-authority", "core", "authorization-graph/schema-acl", "closed-world-retain"},
		{"row-decision-authority", "core", "authorization-graph/role-setting", "projector-contained-retain"},
		{"row-decision-authority", "core", "authorization-graph/nonwriter-role-setting", "exact-search-path-retain"},
		{"row-decision-authority", "core", "authorization-graph/role-attribute", "closed-world-retain"},
		{"row-decision-authority", "core", "authorization-graph/role-membership", "exact-identity-bridge-retain"},
		{"row-decision-authority", "core", "function-acl-discovery", "protected-exact-set-retain"},
		{"row-decision-authority", "core", "live-function-execution", "protected-exact-set-retain"},
		{"row-decision-authority", "core", "authorization-graph/function-acl", "protected-exact-set-retain"},
		{"row-decision-authority", "core", "authorization-graph/function-owner", "protected-exact-set-retain"},
		{"row-decision-authority", "core", "function-inventory", "stopped-inert-catalog-retain"},
		{"row-decision-authority", "core", "application-function-owner-acl-live", "stopped-authority-origin-retain"},
		{"row-decision-authority", "core", "application-column-acl", "inventory-graph-exact-set-retain"},
		{"row-decision-authority", "core", "authorization-graph/object-class-coverage", "exact-policy-retain"},
		{"row-decision-authority", "core", "authorization-graph/extension-owner", "exact-inventory-retain"},
		{"row-decision-authority", "core", "authorization-graph/tablespace-owner", "exact-inventory-retain"},
		{"row-decision-authority", "core", "authorization-graph/language-owner", "exact-inventory-retain"},
		{"row-decision-authority", "core", "authorization-graph/type-owner", "exact-inventory-retain"},
		{"row-decision-authority", "core", "authorization-graph/live-relation-owner", "validated-owner-domain-retain"},
		{"row-decision-authority", "core", "authorization-graph/application-relation-acl", "authority-origin-retain"},
		{"row-decision-authority", "core", "authorization-graph/view-owner", "exact-inventory-retain"},
		{"row-decision-authority", "core", "authorization-graph/view-acl", "exact-inventory-retain"},
		{"row-decision-authority", "core", "default-acl", "exact-inventory-retain"},
		{"row-decision-authority", "core", "protected-column-acl", "inventory-graph-exact-set-retain"},
		{"query-row-authority", "core-only", "exact-width", "static-inventory-coverage", "role-setting-domain"},
		{"relation-inventory", "owner", "w2cpay_table_owner", "relkind", "r-or-p", "rls-flags", "canonical-and-consistent"},
		{"relation-inventory-acl", "canonical-json-tuples", "grantor", "grantee", "privilege", "grantable", "graph-exact-set"},
		{"database-admission", "target-exact", "role-attribute-cross-check", "datacl-single-snapshot", "unclassified-login-refuse"},
		{"target-database-owner", schema56PostgresExpectedMigrationRole, "allow-connections-false", "exact-single-row"},
		{"target-database-acl", "canonical-json-tuples", "owner-grantor-only", "graph-exact-set", "stopped-containment"},
		{"target-database-connect", "public-or-projector-revoked-or-external-superuser"},
		{"target-database-create", "owner-only"},
		{"target-database-temporary", "owner-or-public"},
		{"schema-owner", "auth", "w2cpay_table_owner"},
		{"schema-owner", "audit", "w2cpay_table_owner"},
		{"schema-owner", "chain", "w2cpay_table_owner"},
		{"schema-owner", "fulfillment", "w2cpay_table_owner"},
		{"schema-owner", "infra", "w2cpay_table_owner"},
		{"schema-owner", "merchant", "w2cpay_table_owner"},
		{"schema-owner", "payments", "w2cpay_table_owner"},
		{"schema-owner", "pricing", "w2cpay_table_owner"},
		{"schema-owner", "wallet", "w2cpay_table_owner"},
		{"schema-owner", "webhook", "w2cpay_table_owner"},
		{"schema-owner", "public", "pg_database_owner"},
		{"schema-acl", "owner-grantor-only", "usage-anchored-or-public", "create-owner-only", "no-grant-option"},
		{"role-setting", "classified-reset-role-only", "global-or-target-only", "projector-removed"},
		{"nonwriter-role-setting", "w2cpay_auth", `{"search_path=pg_catalog, auth"}`},
		{"nonwriter-role-setting", "w2cpay_backup", `{search_path=pg_catalog}`},
		{"nonwriter-role-setting", "w2cpay_bootstrap", `{"search_path=pg_catalog, auth, audit"}`},
		{"nonwriter-role-setting", "w2cpay_rate_ingestor", `{"search_path=pg_catalog, pricing"}`},
		{"nonwriter-role-setting", "w2cpay_readonly", `{"search_path=pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit"}`},
		{"role-membership", "w2cpay_watcher", "w2cpay_matcher", "admin-false", "inherit-false", "set-false", "exact-single-row"},
		{"role-membership", "pg_read_all_settings", schema56PostgresExpectedMigrationRole, "admin-false", "inherit-true", "set-true", "exact-single-row"},
		{"role-membership", "classified-fence-role", schema56PostgresExpectedMigrationRole, "admin-true", "inherit-false", "set-false", "exact-per-classified-role"},
		{"live-relation-dml", "protected-static-exact-set", "outside-lower-bound-owner-domain", "runtime-writer-refuse", "no-baseline"},
		{"live-relation-owner-domain", "auth", "audit", "chain", "fulfillment", "infra", "merchant", "payments", "pricing", "wallet", "webhook"},
		{"live-relation-public-special", "public.schema_migrations"},
		{"application-relation-acl", "owner-grantor-only", "no-grant-option", "approved-relation-domain"},
		{"application-relation-acl-read-grantee", "w2cpay_api"},
		{"application-relation-acl-read-grantee", "w2cpay_backup"},
		{"application-relation-acl-read-grantee", "w2cpay_readonly"},
		{"application-relation-acl-read-grantee", "w2cpay_state_owner"},
		{"application-relation-acl-read-grantee", "w2cpay_table_owner"},
		{"application-relation-acl-read-grantee", "w2cpay_worker"},
		{"application-relation-schema-migrations-read-grantee", schema56PostgresExpectedMigrationRole, "SELECT", "exact-special-case"},
		{"application-relation-acl-write-grantee", "w2cpay_state_owner", "INSERT", "UPDATE", "DELETE"},
		{"protected-column-acl", "canonical-json-tuples", "owner-grantor-only", "no-grant-option", "graph-exact-set"},
		{"protected-column-acl-read-grantee", "w2cpay_api", "SELECT"},
		{"protected-column-acl-read-grantee", "w2cpay_readonly", "SELECT"},
		{"protected-column-acl-state-owner", "SELECT", "INSERT", "UPDATE"},
		{"application-column-acl", "all-application-relations", "owner-grantor-only", "no-grant-option", "graph-exact-set"},
		{"view-owner", "payments.cumulative_payment_allocation_evidence_v2", "w2cpay_table_owner"},
		{"view-owner", "payments.v3_cumulative_allocation_evidence_v1", "w2cpay_table_owner"},
		{"view-acl", "owner", "all-table-privileges", "backup", "select-only", "owner-grantor", "no-grant-option"},
		{"default-acl", "eight-schemas", "table-and-sequence-backup-select", "two-global-function-owner-execute", "graph-exact-set"},
		{"protected-function-execution", "static-live-exact-set", "owner-and-security-definer-cross-check", "outside-lower-bound-authority-origin"},
		{"protected-function-graph-acl", "direct-static-graph-exact-set", "owner-grantor-only", "security-definer-cross-check"},
		{"protected-function-graph-owner", "inventory-graph-exact-set", "object-owner-only", "security-definer-leakproof-config-cross-check"},
		{"protected-function-inventory", "exact-53", "isolated-owner", "leakproof-false", "volatile-unsafe-parallel", "safe-settings", "definition-sealed-not-authorizing"},
		{"application-function-owner", "object-owner-safe-settings-or-external-superuser-invoker"},
		{"application-function-acl", "owner-grantor", "execute-only", "no-grant-option", "fenced-role-or-external-public-invoker"},
		{"application-function-live", "direct-graph-exact", "effective-fenced-role-contained"},
		{"protected-relation-graph-acl", "inventory-owner-acl-graph-exact", "outside-lower-bound-authority-origin", "rls-policy-zero"},
		{"language-inventory", "internal", "c", "sql", "plpgsql", "default-acl-only", "owner-domain", "handler-shape-exact"},
		{"type-inventory", "public.citext", "extension", "citext", "kind", "base", "category", "string", "default-acl-only"},
		{"rls-policy", "application-schemas", "zero-v1", "refuse-before-role-acl-mutation"},
		{"role-precedence", "migration-owner", "object-owner", "writer-capability", "writer-login", "direct-grantee"},
		{"owner", "migration", schema56PostgresExpectedMigrationRole},
		{"owner", "object", "w2cpay_state_owner"},
		{"owner", "object", "w2cpay_table_owner"},
		{"login-source", "fixed"},
		{"login-source", "capability_membership"},
		{"login-source", "finality_attestor"},
		{"login-source", "discovery_collector"},
		{"login-source", "discovery_aggregator"},
		{"login-source", "discovery_promoter"},
		{"login-source", "discovery_recovery_v2"},
		{"login-source", "activation"},
		{"login-source", "activation_revoker"},
		{"login-source", "activation_impact"},
		{"login-source", "dynamic_finality_domain"},
		{"login-source", "catalog_login_domain_requires_manifest_classification", "refuse-unless-separately-approved"},
		{"direct-grantee", "function", "EXECUTE", "direct-only"},
		{"direct-grantee", "relation", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "direct-only"},
		{"effective-authority", "unclassified-superuser", "external-admin-plane-lease", "retain"},
		{"retained-role-attribute", "external-superuser", "exact-one", "login-superuser-all-admin", "no-expiry"},
		{"effective-authority", "unclassified-nonsuperuser", "refuse"},
		{"unresolved", "unknown-row", "refuse"},
		{"unresolved", "unknown-edge", "refuse"},
		{"unresolved", "other-database-role-setting", "refuse"},
		{"unresolved", "column-sequence-default-write-acl", "refuse"},
		{"retain", "explicit-rule-only", "no-default"},
	}
	for index, query := range schema56PostgresAdminPlaneAuthorityQueries() {
		rows = append(rows, []string{
			"query-abi", strconv.Itoa(index), query[0], strconv.Itoa(queryColumns[query[0]]),
		})
	}
	for _, capability := range schema56WriterCapabilitiesInventory() {
		rows = append(rows, []string{"writer-capability", capability.Role})
	}
	for _, login := range schema56FixedWriterLoginInventory() {
		rows = append(rows, []string{"fixed-writer-login", login})
	}
	for _, relation := range schema56PostgresAdminPlaneAuthorityClassifierSourceRelations() {
		rows = append(rows, []string{
			"classifier-source-relation", relation,
			"read-grantee", schema56PostgresExpectedMigrationRole, "SELECT",
		})
	}
	retainedRoles := schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes()
	retainedRoleNames := make([]string, 0, len(retainedRoles))
	for role := range retainedRoles {
		retainedRoleNames = append(retainedRoleNames, role)
	}
	sort.Strings(retainedRoleNames)
	for _, role := range retainedRoleNames {
		policy := retainedRoles[role]
		rows = append(rows, []string{
			"retained-role-attribute", role, "nologin", "no-admin", "inherit", strconv.FormatBool(policy.inherit),
			"valid-until", policy.validUntil,
		})
	}
	for _, function := range schema56MinimumWriterFunctionABI() {
		rows = append(rows, []string{
			"writer-function", function.Identity, strconv.FormatBool(function.SealOnly),
		})
	}
	for _, relation := range schema56ProtectedRelationInventory() {
		rows = append(rows, []string{"protected-relation", relation})
	}
	for _, class := range schema56PostgresAdminPlaneObjectClassNames() {
		policy, exists := schema56PostgresAdminPlaneObjectClassPolicy(class)
		if !exists {
			panic("schema56 object-class policy inventory drift")
		}
		rows = append(rows, []string{"object-class", class, policy})
	}
	return rows
}

func schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256() [32]byte {
	rowsSHA256 := schema56CanonicalRowsSHA256(schema56PostgresAdminPlaneAuthorityPolicyManifestRows())
	return schema56PostgresAdminPlaneAuthorityHash(
		"policy-manifest/v31",
		func(_ func(string), _ func(uint64), digest interface{ Write([]byte) (int, error) }) {
			_, _ = digest.Write(rowsSHA256[:])
		},
	)
}

func schema56PostgresAdminPlaneAuthorityValidateQueryRows(liveRows [][]string, targetDatabase string) error {
	widths := map[string]int{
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
	expectedFunctions := make(map[string]struct{}, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		expectedFunctions[function.Identity] = struct{}{}
	}
	expectedRelations := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		expectedRelations[relation] = struct{}{}
	}
	seenFunctions := make(map[string]struct{}, len(expectedFunctions))
	seenRelations := make(map[string]struct{}, len(expectedRelations))
	resolvedFunctions := make(map[string]struct{}, len(expectedFunctions))
	resolvedRelations := make(map[string]struct{}, len(expectedRelations))
	for _, row := range liveRows {
		width, known := widths[row[0]]
		if !known || len(row) != width {
			return fmt.Errorf("%w: query row ABI", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		switch row[0] {
		case "function-inventory":
			if _, expected := expectedFunctions[row[1]]; !expected || row[2] == "<NULL>" || row[2] == "<EMPTY>" ||
				row[3] == "<NULL>" || row[3] == "<EMPTY>" {
				return fmt.Errorf("%w: function inventory binding", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := seenFunctions[row[1]]; duplicate {
				return fmt.Errorf("%w: duplicate function inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := resolvedFunctions[row[3]]; duplicate {
				return fmt.Errorf("%w: duplicate resolved function", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			seenFunctions[row[1]] = struct{}{}
			resolvedFunctions[row[3]] = struct{}{}
		case "relation-acl-inventory":
			if _, expected := expectedRelations[row[1]]; !expected || row[2] == "<NULL>" || row[2] == "<EMPTY>" {
				return fmt.Errorf("%w: relation inventory binding", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if row[3] != "w2cpay_table_owner" || (row[4] != "r" && row[4] != "p") ||
				(row[5] != "true" && row[5] != "false") ||
				(row[6] != "true" && row[6] != "false") ||
				(row[6] == "true" && row[5] != "true") {
				return fmt.Errorf("%w: relation inventory policy", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := seenRelations[row[1]]; duplicate {
				return fmt.Errorf("%w: duplicate relation inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := resolvedRelations[row[2]]; duplicate {
				return fmt.Errorf("%w: duplicate resolved relation", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			seenRelations[row[1]] = struct{}{}
			resolvedRelations[row[2]] = struct{}{}
		case "authorization-graph":
			if row[1] != "ROLE_SETTING" {
				continue
			}
			if row[2] == "ALL" || row[5] == "ALL" ||
				(row[3] != "*" && row[3] != targetDatabase) {
				return fmt.Errorf("%w: role setting outside mutation domain", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		}
	}
	if len(seenFunctions) != len(expectedFunctions) || len(seenRelations) != len(expectedRelations) {
		return fmt.Errorf("%w: incomplete static inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityValidateDatabaseAdmissionRows(
	liveRows [][]string,
	targetDatabase string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	classified := make(map[string]struct{}, len(roleDecisions))
	for _, decision := range roleDecisions {
		classified[decision.Role.Name] = struct{}{}
	}
	for _, row := range liveRows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" {
			metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
			if err != nil {
				return err
			}
			if _, duplicate := roles[metadata.binding.Name]; duplicate {
				return fmt.Errorf("%w: duplicate admission role anchor", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			roles[metadata.binding.Name] = metadata
		}
	}
	seen := make(map[string]struct{})
	databaseACL := ""
	for _, row := range liveRows {
		if row[0] != "database-admission" {
			continue
		}
		if len(row) != 6 || !schema56RoleNamePattern.MatchString(row[1]) ||
			(row[2] != "true" && row[2] != "false") ||
			(row[3] != "true" && row[3] != "false") || row[4] != targetDatabase {
			return fmt.Errorf("%w: database admission row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		metadata, exists := roles[row[1]]
		if !exists || (row[2] == "true") != metadata.login {
			return fmt.Errorf("%w: database admission role binding", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := seen[row[1]]; duplicate {
			return fmt.Errorf("%w: duplicate database admission role", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[row[1]] = struct{}{}
		if databaseACL == "" {
			databaseACL = row[5]
		} else if row[5] != databaseACL {
			return fmt.Errorf("%w: database ACL snapshot drift", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, known := classified[row[1]]; known {
			continue
		}
		if metadata.login && !metadata.superuser {
			return fmt.Errorf("%w: unclassified database login", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	if databaseACL == "" {
		return fmt.Errorf("%w: missing database admission inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	for name, metadata := range roles {
		if !metadata.login && !strings.HasPrefix(name, "w2cpay_") {
			continue
		}
		if _, exists := seen[name]; !exists {
			return fmt.Errorf("%w: incomplete database admission inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseOwnerRow(
	liveRows [][]string,
	targetDatabase string,
) error {
	if !schema56DatabaseConnectionFenceIdentifierPattern.MatchString(targetDatabase) {
		return fmt.Errorf("%w: target database owner identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	seen := false
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "DATABASE_OWNER" {
			continue
		}
		var metadata map[string]json.RawMessage
		var allowConnections bool
		if seen || row[2] != targetDatabase || row[3] != "<EMPTY>" ||
			row[4] != schema56PostgresExpectedMigrationRole ||
			row[5] != schema56PostgresExpectedMigrationRole || row[6] != "OWNER" ||
			row[7] != "true" || json.Unmarshal([]byte(row[8]), &metadata) != nil ||
			len(metadata) != 1 || json.Unmarshal(metadata["allow_connections"], &allowConnections) != nil ||
			allowConnections {
			return fmt.Errorf("%w: target database owner row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen = true
	}
	if !seen {
		return fmt.Errorf("%w: missing target database owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

func schema56PostgresAdminPlaneAuthoritySchemaOwners() map[string]string {
	owners := make(map[string]string, 11)
	for _, schema := range []string{
		"auth", "audit", "chain", "fulfillment", "infra", "merchant",
		"payments", "pricing", "wallet", "webhook",
	} {
		owners[schema] = "w2cpay_table_owner"
	}
	owners["public"] = "pg_database_owner"
	return owners
}

func schema56PostgresAdminPlaneAuthorityViewOwners() map[string]string {
	return map[string]string{
		"payments.cumulative_payment_allocation_evidence_v2": "w2cpay_table_owner",
		"payments.v3_cumulative_allocation_evidence_v1":      "w2cpay_table_owner",
	}
}

func schema56PostgresAdminPlaneAuthorityValidateViewOwnerRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	expected := schema56PostgresAdminPlaneAuthorityViewOwners()
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	if classes["w2cpay_table_owner"] != schema56PostgresAdminPlaneAuthorityDecisionObjectOwner {
		return fmt.Errorf("%w: view owner role class", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	seen := make(map[string]struct{}, len(expected))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_OWNER" {
			continue
		}
		var metadata map[string]json.RawMessage
		var relkind string
		var rowSecurity, forceRowSecurity bool
		if json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 3 ||
			json.Unmarshal(metadata["relkind"], &relkind) != nil ||
			json.Unmarshal(metadata["row_security"], &rowSecurity) != nil ||
			json.Unmarshal(metadata["force_row_security"], &forceRowSecurity) != nil {
			return fmt.Errorf("%w: relation owner metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if relkind == "r" || relkind == "p" {
			continue
		}
		owner, approved := expected[row[2]]
		if !approved || relkind != "v" || rowSecurity || forceRowSecurity ||
			row[3] != "<EMPTY>" || row[4] != owner || row[5] != owner ||
			row[6] != "OWNER" || row[7] != "true" {
			return fmt.Errorf("%w: view owner row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := seen[row[2]]; duplicate {
			return fmt.Errorf("%w: duplicate view owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[row[2]] = struct{}{}
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("%w: incomplete view owner inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

type schema56PostgresAdminPlaneAuthorityViewACLTuple struct {
	view      string
	grantee   string
	privilege string
}

func schema56PostgresAdminPlaneAuthorityViewACLs() map[schema56PostgresAdminPlaneAuthorityViewACLTuple]struct{} {
	expected := make(map[schema56PostgresAdminPlaneAuthorityViewACLTuple]struct{}, 16)
	for view, owner := range schema56PostgresAdminPlaneAuthorityViewOwners() {
		for _, privilege := range []string{"DELETE", "INSERT", "REFERENCES", "SELECT", "TRIGGER", "TRUNCATE", "UPDATE"} {
			expected[schema56PostgresAdminPlaneAuthorityViewACLTuple{view: view, grantee: owner, privilege: privilege}] = struct{}{}
		}
		expected[schema56PostgresAdminPlaneAuthorityViewACLTuple{
			view: view, grantee: "w2cpay_backup", privilege: "SELECT",
		}] = struct{}{}
	}
	return expected
}

func schema56PostgresAdminPlaneAuthorityValidateViewACLRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	owners := schema56PostgresAdminPlaneAuthorityViewOwners()
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	if classes["w2cpay_table_owner"] != schema56PostgresAdminPlaneAuthorityDecisionObjectOwner {
		return fmt.Errorf("%w: view ACL owner class", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	expected := schema56PostgresAdminPlaneAuthorityViewACLs()
	seen := make(map[schema56PostgresAdminPlaneAuthorityViewACLTuple]struct{}, len(expected))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_ACL" {
			continue
		}
		owner, covered := owners[row[2]]
		if !covered {
			continue
		}
		tuple := schema56PostgresAdminPlaneAuthorityViewACLTuple{
			view: row[2], grantee: row[5], privilege: row[6],
		}
		if row[3] != "<EMPTY>" || row[4] != owner || row[7] != "false" || row[8] != "{}" {
			return fmt.Errorf("%w: view ACL row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, approved := expected[tuple]; !approved {
			return fmt.Errorf("%w: view ACL authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := seen[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate view ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[tuple] = struct{}{}
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("%w: incomplete view ACL inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

type schema56PostgresAdminPlaneAuthorityDefaultACLTuple struct {
	identity  string
	grantor   string
	grantee   string
	privilege string
	grantable bool
}

func schema56PostgresAdminPlaneAuthorityDefaultACLs() map[string]schema56PostgresAdminPlaneAuthorityDefaultACLTuple {
	expected := make(map[string]schema56PostgresAdminPlaneAuthorityDefaultACLTuple, 18)
	for _, schema := range []string{"audit", "auth", "chain", "infra", "merchant", "payments", "pricing", "wallet"} {
		for _, kind := range []string{"S", "r"} {
			identity := "w2cpay_table_owner:" + schema + ":" + kind
			expected[identity] = schema56PostgresAdminPlaneAuthorityDefaultACLTuple{
				identity: identity, grantor: "w2cpay_table_owner", grantee: "w2cpay_backup",
				privilege: "SELECT",
			}
		}
	}
	for _, owner := range []string{"w2cpay_state_owner", "w2cpay_table_owner"} {
		identity := owner + ":*:f"
		expected[identity] = schema56PostgresAdminPlaneAuthorityDefaultACLTuple{
			identity: identity, grantor: owner, grantee: owner, privilege: "EXECUTE",
		}
	}
	return expected
}

func schema56PostgresAdminPlaneAuthorityValidateDefaultACLRows(liveRows [][]string) error {
	expected := schema56PostgresAdminPlaneAuthorityDefaultACLs()
	inventory := make(map[string]schema56PostgresAdminPlaneAuthorityDefaultACLTuple, len(expected))
	graph := make(map[string]schema56PostgresAdminPlaneAuthorityDefaultACLTuple, len(expected))
	for _, row := range liveRows {
		if len(row) == 5 && row[0] == "column-sequence-default-acl" && row[1] == "default_acl" {
			want, approved := expected[row[2]]
			if !approved || row[3] != "<NULL>" {
				return fmt.Errorf("%w: default ACL inventory identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			decoded, err := schema56PostgresAdminPlaneAuthorityParseDatabaseACLJSON(row[4])
			if err != nil || len(decoded) != 1 {
				return fmt.Errorf("%w: default ACL inventory tuple", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			got := schema56PostgresAdminPlaneAuthorityDefaultACLTuple{
				identity: row[2], grantor: decoded[0].grantor, grantee: decoded[0].grantee,
				privilege: decoded[0].privilege, grantable: decoded[0].grantable,
			}
			if got != want {
				return fmt.Errorf("%w: default ACL inventory authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := inventory[row[2]]; duplicate {
				return fmt.Errorf("%w: duplicate default ACL inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			inventory[row[2]] = got
			continue
		}
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "DEFAULT_ACL" {
			continue
		}
		want, approved := expected[row[2]]
		got := schema56PostgresAdminPlaneAuthorityDefaultACLTuple{
			identity: row[2], grantor: row[4], grantee: row[5], privilege: row[6], grantable: row[7] == "true",
		}
		if !approved || row[3] != "<EMPTY>" || (row[7] != "true" && row[7] != "false") ||
			row[8] != "{}" || got != want {
			return fmt.Errorf("%w: default ACL graph authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := graph[row[2]]; duplicate {
			return fmt.Errorf("%w: duplicate default ACL graph", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		graph[row[2]] = got
	}
	if len(inventory) != len(expected) || len(graph) != len(expected) {
		return fmt.Errorf("%w: incomplete default ACL inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	for identity, want := range expected {
		if inventory[identity] != want || graph[identity] != want {
			return fmt.Errorf("%w: default ACL evidence mismatch", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityValidateSchemaOwnerRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	expected := schema56PostgresAdminPlaneAuthoritySchemaOwners()
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	if classes["w2cpay_table_owner"] != schema56PostgresAdminPlaneAuthorityDecisionObjectOwner {
		return fmt.Errorf("%w: schema owner role class", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	seen := make(map[string]struct{}, len(expected))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "SCHEMA_OWNER" {
			continue
		}
		owner, exists := expected[row[2]]
		if !exists || row[3] != "<EMPTY>" || row[4] != owner || row[5] != owner ||
			row[6] != "OWNER" || row[7] != "true" || row[8] != "{}" {
			return fmt.Errorf("%w: schema owner row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := seen[row[2]]; duplicate {
			return fmt.Errorf("%w: duplicate schema owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[row[2]] = struct{}{}
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("%w: incomplete schema owner inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

type schema56PostgresAdminPlaneAuthoritySchemaACLTuple struct {
	schema    string
	grantor   string
	grantee   string
	privilege string
}

func schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(liveRows [][]string) error {
	expected := schema56PostgresAdminPlaneAuthoritySchemaOwners()
	roles := make(map[string]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		roles[metadata.binding.Name] = struct{}{}
	}
	seen := make(map[schema56PostgresAdminPlaneAuthoritySchemaACLTuple]struct{})
	ownerUsage := make(map[string]bool, len(expected))
	ownerCreate := make(map[string]bool, len(expected))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "SCHEMA_ACL" {
			continue
		}
		owner, exists := expected[row[2]]
		if !exists || row[3] != "<EMPTY>" || row[4] != owner || row[7] != "false" || row[8] != "{}" {
			return fmt.Errorf("%w: schema ACL row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if row[5] != "PUBLIC" && row[5] != owner {
			if _, anchored := roles[row[5]]; !anchored {
				return fmt.Errorf("%w: schema ACL grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		}
		switch row[6] {
		case "USAGE":
			if row[5] == owner {
				ownerUsage[row[2]] = true
			}
		case "CREATE":
			if row[5] != owner {
				return fmt.Errorf("%w: schema CREATE authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			ownerCreate[row[2]] = true
		default:
			return fmt.Errorf("%w: schema ACL privilege", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		tuple := schema56PostgresAdminPlaneAuthoritySchemaACLTuple{
			schema: row[2], grantor: row[4], grantee: row[5], privilege: row[6],
		}
		if _, duplicate := seen[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate schema ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[tuple] = struct{}{}
	}
	for schema := range expected {
		if !ownerUsage[schema] || !ownerCreate[schema] {
			return fmt.Errorf("%w: incomplete schema owner ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

type schema56PostgresAdminPlaneAuthorityRoleSettingIdentity struct {
	role     string
	database string
}

func schema56PostgresAdminPlaneAuthorityValidateRoleSettingRows(
	liveRows [][]string,
	targetDatabase string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	if !schema56DatabaseConnectionFenceIdentifierPattern.MatchString(targetDatabase) {
		return fmt.Errorf("%w: role setting target", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	seen := make(map[schema56PostgresAdminPlaneAuthorityRoleSettingIdentity]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_SETTING" {
			continue
		}
		if row[2] == "ALL" || row[5] == "ALL" {
			return fmt.Errorf("%w: database-wide role setting", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		class, classified := classes[row[2]]
		if !classified || class == schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee {
			continue
		}
		if !schema56RoleNamePattern.MatchString(row[2]) ||
			(row[3] != "*" && row[3] != targetDatabase) || row[4] != "<EMPTY>" ||
			row[5] != row[2] || row[6] != "SET" || row[7] != "false" ||
			row[8] == "<NULL>" || row[8] == "<EMPTY>" {
			return fmt.Errorf("%w: role setting row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		identity := schema56PostgresAdminPlaneAuthorityRoleSettingIdentity{role: row[2], database: row[3]}
		if _, duplicate := seen[identity]; duplicate {
			return fmt.Errorf("%w: duplicate role setting", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[identity] = struct{}{}
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityNonWriterRoleSettings() map[string]string {
	return map[string]string{
		"w2cpay_auth":          `{"search_path=pg_catalog, auth"}`,
		"w2cpay_backup":        `{search_path=pg_catalog}`,
		"w2cpay_bootstrap":     `{"search_path=pg_catalog, auth, audit"}`,
		"w2cpay_rate_ingestor": `{"search_path=pg_catalog, pricing"}`,
		"w2cpay_readonly":      `{"search_path=pg_catalog, auth, merchant, pricing, wallet, payments, chain, infra, audit"}`,
	}
}

type schema56PostgresAdminPlaneAuthorityRetainedRoleAttribute struct {
	inherit    bool
	validUntil string
}

func schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes() map[string]schema56PostgresAdminPlaneAuthorityRetainedRoleAttribute {
	return map[string]schema56PostgresAdminPlaneAuthorityRetainedRoleAttribute{
		"w2cpay_activation_verifier":         {inherit: true, validUntil: "<NULL>"},
		"w2cpay_auth":                        {validUntil: "infinity"},
		"w2cpay_backup":                      {validUntil: "<NULL>"},
		"w2cpay_bootstrap":                   {validUntil: "<NULL>"},
		"w2cpay_discovery_recovery_approver": {inherit: true, validUntil: "<NULL>"},
		"w2cpay_rate_ingestor":               {validUntil: "infinity"},
		"w2cpay_readonly":                    {validUntil: "<NULL>"},
		"w2cpay_restore_approver":            {validUntil: "<NULL>"},
		"w2cpay_restore_drill_exporter":      {validUntil: "<NULL>"},
		"w2cpay_restore_exporter":            {validUntil: "<NULL>"},
		"w2cpay_restore_marker":              {validUntil: "<NULL>"},
		"w2cpay_restore_verifier":            {validUntil: "<NULL>"},
	}
}

func schema56PostgresAdminPlaneAuthorityValidateRetainedRoleAttributeRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	expected := schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes()
	classified := make(map[string]struct{}, len(roleDecisions))
	for _, decision := range roleDecisions {
		classified[decision.Role.Name] = struct{}{}
	}
	seen := make(map[string]struct{}, len(expected))
	externalSuperusers := 0
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		if _, owned := classified[metadata.binding.Name]; owned {
			continue
		}
		if policy, retained := expected[metadata.binding.Name]; retained {
			if metadata.login || metadata.superuser || metadata.inherit != policy.inherit ||
				metadata.createRole || metadata.createDB || metadata.replication || metadata.bypassRLS ||
				metadata.connectionLimit != -1 || metadata.validUntil != policy.validUntil {
				return fmt.Errorf("%w: retained role attribute", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := seen[metadata.binding.Name]; duplicate {
				return fmt.Errorf("%w: duplicate retained role attribute", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			seen[metadata.binding.Name] = struct{}{}
			continue
		}
		if strings.HasPrefix(metadata.binding.Name, "w2cpay_") || !metadata.login || !metadata.superuser ||
			!metadata.inherit || !metadata.createRole || !metadata.createDB || !metadata.replication ||
			!metadata.bypassRLS || metadata.connectionLimit != -1 || metadata.validUntil != "<NULL>" {
			return fmt.Errorf("%w: unreviewed role attribute", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		externalSuperusers++
	}
	if len(seen) != len(expected) || externalSuperusers != 1 {
		return fmt.Errorf("%w: incomplete retained role attributes", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityValidateNonWriterRoleSettingRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	expected := schema56PostgresAdminPlaneAuthorityNonWriterRoleSettings()
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		roles[metadata.binding.Name] = metadata
	}
	for role := range expected {
		metadata, exists := roles[role]
		validUntil := "<NULL>"
		if role == "w2cpay_auth" || role == "w2cpay_rate_ingestor" {
			validUntil = "infinity"
		}
		if !exists || classes[role] != 0 || metadata.login || metadata.superuser || metadata.inherit ||
			metadata.createRole || metadata.createDB || metadata.replication || metadata.bypassRLS ||
			metadata.connectionLimit != -1 || metadata.validUntil != validUntil {
			return fmt.Errorf("%w: non-writer role anchor", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	seen := make(map[string]struct{}, len(expected))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_SETTING" {
			continue
		}
		setting, covered := expected[row[2]]
		if !covered {
			continue
		}
		if row[3] != "*" || row[4] != "<EMPTY>" || row[5] != row[2] ||
			row[6] != "SET" || row[7] != "false" || row[8] != setting {
			return fmt.Errorf("%w: non-writer role setting", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := seen[row[2]]; duplicate {
			return fmt.Errorf("%w: duplicate non-writer role setting", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[row[2]] = struct{}{}
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("%w: incomplete non-writer role settings", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityValidateRoleMembershipRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	if classes["w2cpay_watcher"] != schema56PostgresAdminPlaneAuthorityDecisionWriterCapability ||
		classes["w2cpay_matcher"] != schema56PostgresAdminPlaneAuthorityDecisionWriterCapability ||
		classes[schema56PostgresExpectedMigrationRole] != schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner {
		return fmt.Errorf("%w: membership role classes", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		if _, duplicate := roles[metadata.binding.Name]; duplicate {
			return fmt.Errorf("%w: duplicate membership role anchor", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		roles[metadata.binding.Name] = metadata
	}

	type membershipPolicy struct {
		adminOption   bool
		inheritOption bool
		setOption     bool
		externalGrant bool
	}
	expected := map[[2]string]membershipPolicy{
		{"w2cpay_watcher", "w2cpay_matcher"}: {},
		{"pg_read_all_settings", schema56PostgresExpectedMigrationRole}: {
			inheritOption: true,
			setOption:     true,
			externalGrant: true,
		},
	}
	for _, decision := range roleDecisions {
		if decision.Class == schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner {
			continue
		}
		expected[[2]string{decision.Role.Name, schema56PostgresExpectedMigrationRole}] = membershipPolicy{
			adminOption:   true,
			externalGrant: true,
		}
	}
	seen := make(map[[2]string]struct{}, len(expected))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_MEMBERSHIP" {
			continue
		}
		var metadata map[string]json.RawMessage
		var adminOption, inheritOption, setOption bool
		key := [2]string{row[2], row[5]}
		policy, approved := expected[key]
		grantor, grantorExists := roles[row[4]]
		externalGrantor := row[4] == "postgres" && grantorExists && grantor.login && grantor.superuser
		grantorApproved := externalGrantor ||
			(!policy.externalGrant && row[4] == schema56PostgresExpectedMigrationRole)
		if !approved || row[3] != "<EMPTY>" ||
			!grantorApproved || row[6] != "SET_ROLE" ||
			row[7] != strconv.FormatBool(policy.adminOption) || json.Unmarshal([]byte(row[8]), &metadata) != nil ||
			len(metadata) != 3 || json.Unmarshal(metadata["admin_option"], &adminOption) != nil ||
			json.Unmarshal(metadata["inherit_option"], &inheritOption) != nil ||
			json.Unmarshal(metadata["set_option"], &setOption) != nil ||
			adminOption != policy.adminOption || inheritOption != policy.inheritOption || setOption != policy.setOption {
			return fmt.Errorf("%w: role membership row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("%w: duplicate role membership", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[key] = struct{}{}
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("%w: missing role membership", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

type schema56PostgresAdminPlaneAuthorityDatabaseACLTuple struct {
	grantor   string
	grantee   string
	privilege string
	grantable bool
}

func schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseACLRows(
	liveRows [][]string,
	targetDatabase string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	if !schema56DatabaseConnectionFenceIdentifierPattern.MatchString(targetDatabase) {
		return fmt.Errorf("%w: target database ACL identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		if _, duplicate := roles[metadata.binding.Name]; duplicate {
			return fmt.Errorf("%w: duplicate database ACL role", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		roles[metadata.binding.Name] = metadata
	}
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}

	canonicalACL := ""
	for _, row := range liveRows {
		if len(row) != 6 || row[0] != "database-admission" {
			continue
		}
		if row[4] != targetDatabase || row[5] == "<NULL>" || row[5] == "<EMPTY>" {
			return fmt.Errorf("%w: database ACL admission row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if canonicalACL == "" {
			canonicalACL = row[5]
		} else if row[5] != canonicalACL {
			return fmt.Errorf("%w: database ACL admission snapshot", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	if canonicalACL == "" {
		return fmt.Errorf("%w: missing database ACL admission", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	inventory, err := schema56PostgresAdminPlaneAuthorityParseDatabaseACLJSON(canonicalACL)
	if err != nil {
		return err
	}
	inventorySet := make(map[schema56PostgresAdminPlaneAuthorityDatabaseACLTuple]struct{}, len(inventory))
	for _, tuple := range inventory {
		if err := schema56PostgresAdminPlaneAuthorityValidateDatabaseACLAuthority(tuple, roles, classes); err != nil {
			return err
		}
		if _, duplicate := inventorySet[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate database admission ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		inventorySet[tuple] = struct{}{}
	}

	graphSet := make(map[schema56PostgresAdminPlaneAuthorityDatabaseACLTuple]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "DATABASE_ACL" {
			continue
		}
		if row[2] != targetDatabase || row[3] != "<EMPTY>" || row[8] != "{}" ||
			(row[7] != "true" && row[7] != "false") {
			return fmt.Errorf("%w: database graph ACL row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		tuple := schema56PostgresAdminPlaneAuthorityDatabaseACLTuple{
			grantor: row[4], grantee: row[5], privilege: row[6], grantable: row[7] == "true",
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateDatabaseACLAuthority(tuple, roles, classes); err != nil {
			return err
		}
		if _, duplicate := graphSet[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate database graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		graphSet[tuple] = struct{}{}
	}
	for tuple := range inventorySet {
		if _, exists := graphSet[tuple]; !exists {
			return fmt.Errorf("%w: missing database graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for tuple := range graphSet {
		if _, exists := inventorySet[tuple]; !exists {
			return fmt.Errorf("%w: unexpected database graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityParseDatabaseACLJSON(
	raw string,
) ([]schema56PostgresAdminPlaneAuthorityDatabaseACLTuple, error) {
	var encoded [][]json.RawMessage
	if json.Unmarshal([]byte(raw), &encoded) != nil || len(encoded) == 0 {
		return nil, fmt.Errorf("%w: database ACL JSON", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	tuples := make([]schema56PostgresAdminPlaneAuthorityDatabaseACLTuple, 0, len(encoded))
	for _, cells := range encoded {
		if len(cells) != 4 {
			return nil, fmt.Errorf("%w: database ACL tuple", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		var tuple schema56PostgresAdminPlaneAuthorityDatabaseACLTuple
		if json.Unmarshal(cells[0], &tuple.grantor) != nil ||
			json.Unmarshal(cells[1], &tuple.grantee) != nil ||
			json.Unmarshal(cells[2], &tuple.privilege) != nil ||
			json.Unmarshal(cells[3], &tuple.grantable) != nil {
			return nil, fmt.Errorf("%w: database ACL scalar", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		tuples = append(tuples, tuple)
	}
	return tuples, nil
}

func schema56PostgresAdminPlaneAuthorityValidateDatabaseACLAuthority(
	tuple schema56PostgresAdminPlaneAuthorityDatabaseACLTuple,
	roles map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata,
	classes map[string]schema56PostgresAdminPlaneAuthorityDecisionClass,
) error {
	if tuple.grantor != schema56PostgresExpectedMigrationRole {
		return fmt.Errorf("%w: delegated database ACL grantor", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	metadata, roleExists := roles[tuple.grantee]
	if tuple.grantee != "PUBLIC" && !roleExists {
		return fmt.Errorf("%w: database ACL grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	if tuple.grantee == "PUBLIC" && tuple.grantable {
		return fmt.Errorf("%w: grantable PUBLIC database ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	class, classified := classes[tuple.grantee]
	switch tuple.privilege {
	case "CONNECT":
		if tuple.grantee == "PUBLIC" ||
			(classified && (class == schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner ||
				class == schema56PostgresAdminPlaneAuthorityDecisionWriterCapability ||
				class == schema56PostgresAdminPlaneAuthorityDecisionWriterLogin)) ||
			(roleExists && metadata.superuser && !classified) {
			return nil
		}
	case "CREATE":
		if tuple.grantee == schema56PostgresExpectedMigrationRole {
			return nil
		}
	case "TEMPORARY":
		if tuple.grantee == "PUBLIC" || tuple.grantee == schema56PostgresExpectedMigrationRole {
			return nil
		}
	default:
		return fmt.Errorf("%w: database ACL privilege", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return fmt.Errorf("%w: uncontained database ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
}

type schema56PostgresAdminPlaneAuthorityRelationDMLTuple struct {
	identity  string
	grantee   string
	privilege string
}

type schema56PostgresAdminPlaneAuthorityRelationOwner struct {
	identity string
	owner    string
}

// schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows classifies
// live DML by authority origin instead of learning relation identities from a
// fixture. The 70 protected relations remain the exact object-level revoke and
// lock lower bound. Outside that lower bound, only intrinsic ownership by a
// role already isolated at the role level, or an unclassified superuser under
// the already-validated external lease, may remain.
func schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	protected := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		protected[relation] = struct{}{}
	}
	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	for _, row := range liveRows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" {
			metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
			if err != nil {
				return err
			}
			if _, duplicate := roles[metadata.binding.Name]; duplicate {
				return fmt.Errorf("%w: duplicate live DML role anchor", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			roles[metadata.binding.Name] = metadata
		}
	}
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	liveIdentities := make(map[string]struct{})
	for _, row := range liveRows {
		if len(row) == 4 && row[0] == "live-relation-dml" {
			liveIdentities[row[1]] = struct{}{}
		}
	}
	owners := make(map[string]schema56PostgresAdminPlaneAuthorityRelationOwner)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_OWNER" {
			continue
		}
		if _, liveIdentity := liveIdentities[row[2]]; !liveIdentity {
			continue
		}
		owner, err := schema56PostgresAdminPlaneAuthorityParseRelationOwner(row)
		if err != nil {
			return err
		}
		if _, duplicate := owners[owner.identity]; duplicate {
			return fmt.Errorf("%w: duplicate relation owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		owners[owner.identity] = owner
	}
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_ACL" {
			continue
		}
		if _, lowerBound := protected[row[2]]; lowerBound {
			continue
		}
		owner, liveIdentity := owners[row[2]]
		if !liveIdentity || !schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[2]) ||
			row[5] != owner.owner {
			continue
		}
		if row[3] != "<EMPTY>" || row[4] != owner.owner ||
			!schema56PostgresAdminPlaneAuthorityRelationPrivilege(row[6]) ||
			row[7] != "false" || row[8] != "{}" {
			return fmt.Errorf("%w: outside relation owner ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}

	static := make(map[schema56PostgresAdminPlaneAuthorityRelationDMLTuple]struct{})
	live := make(map[schema56PostgresAdminPlaneAuthorityRelationDMLTuple]struct{})
	for _, row := range liveRows {
		switch row[0] {
		case "relation-dml-discovery":
			if len(row) != 6 || !schema56PostgresAdminPlaneAuthorityWriterPrivilege(row[3]) ||
				(row[4] != "true" && row[4] != "false") ||
				(row[5] != "true" && row[5] != "false") {
				return fmt.Errorf("%w: static relation DML row", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, exists := protected[row[1]]; !exists {
				return fmt.Errorf("%w: static relation outside lower bound", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if row[2] != "PUBLIC" {
				if _, exists := roles[row[2]]; !exists {
					return fmt.Errorf("%w: static relation DML role", errSchema56PostgresAdminPlaneAuthorityClassifier)
				}
			}
			if row[5] == "true" {
				key := schema56PostgresAdminPlaneAuthorityRelationDMLTuple{row[1], row[2], row[3]}
				if _, duplicate := static[key]; duplicate {
					return fmt.Errorf("%w: duplicate static effective DML", errSchema56PostgresAdminPlaneAuthorityClassifier)
				}
				static[key] = struct{}{}
			}
		case "live-relation-dml":
			if len(row) != 4 || !schema56QualifiedIdentifierPattern.MatchString(row[1]) ||
				!schema56PostgresAdminPlaneAuthorityWriterPrivilege(row[3]) {
				return fmt.Errorf("%w: live relation DML row", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			grantee, roleExists := roles[row[2]]
			if !roleExists {
				return fmt.Errorf("%w: live relation DML role", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			key := schema56PostgresAdminPlaneAuthorityRelationDMLTuple{row[1], row[2], row[3]}
			if _, duplicate := live[key]; duplicate {
				return fmt.Errorf("%w: duplicate live DML", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			live[key] = struct{}{}
			if _, lowerBound := protected[row[1]]; lowerBound {
				continue
			}
			owner, ownerExists := owners[row[1]]
			if !ownerExists || !schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[1]) {
				return fmt.Errorf("%w: unreviewed live relation", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			ownerClass, ownerClassified := classes[owner.owner]
			ownerRole, ownerRoleExists := roles[owner.owner]
			approvedOwner := ownerClassified && ownerRoleExists &&
				(ownerClass == schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner ||
					ownerClass == schema56PostgresAdminPlaneAuthorityDecisionObjectOwner)
			if row[1] == "public.schema_migrations" && ownerRoleExists && ownerRole.superuser && !ownerClassified {
				approvedOwner = true
			}
			if !approvedOwner {
				return fmt.Errorf("%w: unapproved live relation owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if row[2] == owner.owner {
				continue
			}
			granteeClass, granteeClassified := classes[row[2]]
			if granteeClassified &&
				(granteeClass == schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner ||
					granteeClass == schema56PostgresAdminPlaneAuthorityDecisionObjectOwner) {
				continue
			}
			if grantee.superuser && !granteeClassified {
				continue
			}
			return fmt.Errorf("%w: live relation runtime writer", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for key := range static {
		if _, exists := live[key]; !exists {
			return fmt.Errorf("%w: missing live protected DML", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for key := range live {
		if _, lowerBound := protected[key.identity]; !lowerBound {
			continue
		}
		if _, exists := static[key]; !exists {
			return fmt.Errorf("%w: unexpected live protected DML", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityParseRelationOwner(
	row []string,
) (schema56PostgresAdminPlaneAuthorityRelationOwner, error) {
	if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_OWNER" ||
		!schema56QualifiedIdentifierPattern.MatchString(row[2]) || row[3] != "<EMPTY>" ||
		row[4] != row[5] || !schema56RoleNamePattern.MatchString(row[4]) ||
		row[6] != "OWNER" || row[7] != "true" {
		return schema56PostgresAdminPlaneAuthorityRelationOwner{},
			fmt.Errorf("%w: relation owner shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	var metadata map[string]json.RawMessage
	if json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 3 {
		return schema56PostgresAdminPlaneAuthorityRelationOwner{},
			fmt.Errorf("%w: relation owner metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	var relkind string
	var rowSecurity, forceRowSecurity bool
	if json.Unmarshal(metadata["relkind"], &relkind) != nil ||
		json.Unmarshal(metadata["row_security"], &rowSecurity) != nil ||
		json.Unmarshal(metadata["force_row_security"], &forceRowSecurity) != nil ||
		(relkind != "r" && relkind != "p") || (forceRowSecurity && !rowSecurity) {
		return schema56PostgresAdminPlaneAuthorityRelationOwner{},
			fmt.Errorf("%w: relation owner metadata scalar", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return schema56PostgresAdminPlaneAuthorityRelationOwner{identity: row[2], owner: row[4]}, nil
}

func schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(identity string) bool {
	if identity == "public.schema_migrations" {
		return true
	}
	schema, _, exists := strings.Cut(identity, ".")
	if !exists {
		return false
	}
	switch schema {
	case "auth", "audit", "chain", "fulfillment", "infra", "merchant", "payments", "pricing", "wallet", "webhook":
		return true
	default:
		return false
	}
}

type schema56PostgresAdminPlaneAuthorityRelationACLTuple struct {
	identity  string
	grantor   string
	grantee   string
	privilege string
	grantable bool
}

type schema56PostgresAdminPlaneAuthorityRelationInventory struct {
	canonical        string
	owner            string
	relkind          string
	rowSecurity      bool
	forceRowSecurity bool
}

func schema56PostgresAdminPlaneAuthorityValidateProtectedRelationGraphRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	expected := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		expected[relation] = struct{}{}
	}
	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		if _, duplicate := roles[metadata.binding.Name]; duplicate {
			return fmt.Errorf("%w: duplicate relation graph role", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		roles[metadata.binding.Name] = metadata
	}
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	inventories := make(map[string]schema56PostgresAdminPlaneAuthorityRelationInventory, len(expected))
	canonicalToExpected := make(map[string]string, len(expected))
	inventoryACL := make(map[schema56PostgresAdminPlaneAuthorityRelationACLTuple]struct{})
	for _, row := range liveRows {
		if len(row) != 8 || row[0] != "relation-acl-inventory" {
			continue
		}
		if _, exists := expected[row[1]]; !exists || !schema56QualifiedIdentifierPattern.MatchString(row[2]) ||
			row[3] != "w2cpay_table_owner" || (row[4] != "r" && row[4] != "p") ||
			(row[5] != "true" && row[5] != "false") || (row[6] != "true" && row[6] != "false") ||
			(row[6] == "true" && row[5] != "true") {
			return fmt.Errorf("%w: protected relation inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := inventories[row[1]]; duplicate {
			return fmt.Errorf("%w: duplicate protected relation inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if other, duplicate := canonicalToExpected[row[2]]; duplicate && other != row[1] {
			return fmt.Errorf("%w: protected relation canonical collision", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		rowSecurity := row[5] == "true"
		forceRowSecurity := row[6] == "true"
		inventories[row[1]] = schema56PostgresAdminPlaneAuthorityRelationInventory{
			canonical: row[2], owner: row[3], relkind: row[4],
			rowSecurity: rowSecurity, forceRowSecurity: forceRowSecurity,
		}
		canonicalToExpected[row[2]] = row[1]
		tuples, err := schema56PostgresAdminPlaneAuthorityParseRelationACLJSON(row[2], row[7])
		if err != nil {
			return err
		}
		for _, tuple := range tuples {
			if _, duplicate := inventoryACL[tuple]; duplicate {
				return fmt.Errorf("%w: duplicate protected relation inventory ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if err := schema56PostgresAdminPlaneAuthorityValidateRelationACLAuthority(
				tuple, row[3], roles, classes,
			); err != nil {
				return err
			}
			inventoryACL[tuple] = struct{}{}
		}
	}
	if len(inventories) != len(expected) || len(canonicalToExpected) != len(expected) {
		return fmt.Errorf("%w: incomplete protected relation inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	owners := make(map[string]schema56PostgresAdminPlaneAuthorityRelationOwner, len(expected))
	graphACL := make(map[schema56PostgresAdminPlaneAuthorityRelationACLTuple]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" {
			continue
		}
		switch row[1] {
		case "RELATION_OWNER":
			expectedIdentity, protected := canonicalToExpected[row[2]]
			if !protected {
				continue
			}
			owner, err := schema56PostgresAdminPlaneAuthorityParseRelationOwner(row)
			if err != nil {
				return err
			}
			inventory := inventories[expectedIdentity]
			if owner.owner != inventory.owner {
				return fmt.Errorf("%w: protected relation owner drift", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			var metadata map[string]json.RawMessage
			var relkind string
			var rowSecurity, forceRowSecurity bool
			if json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 3 ||
				json.Unmarshal(metadata["relkind"], &relkind) != nil ||
				json.Unmarshal(metadata["row_security"], &rowSecurity) != nil ||
				json.Unmarshal(metadata["force_row_security"], &forceRowSecurity) != nil ||
				relkind != inventory.relkind || rowSecurity != inventory.rowSecurity ||
				forceRowSecurity != inventory.forceRowSecurity {
				return fmt.Errorf("%w: protected relation owner metadata drift", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := owners[row[2]]; duplicate {
				return fmt.Errorf("%w: duplicate protected relation owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			owners[row[2]] = owner
		case "RELATION_ACL":
			expectedIdentity, protected := canonicalToExpected[row[2]]
			if !protected {
				continue
			}
			if row[3] != "<EMPTY>" || !schema56RoleNamePattern.MatchString(row[4]) ||
				(row[5] != "PUBLIC" && !schema56RoleNamePattern.MatchString(row[5])) ||
				(row[7] != "true" && row[7] != "false") || row[8] != "{}" {
				return fmt.Errorf("%w: protected relation graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			tuple := schema56PostgresAdminPlaneAuthorityRelationACLTuple{
				identity: row[2], grantor: row[4], grantee: row[5], privilege: row[6], grantable: row[7] == "true",
			}
			if err := schema56PostgresAdminPlaneAuthorityValidateRelationACLAuthority(
				tuple, inventories[expectedIdentity].owner, roles, classes,
			); err != nil {
				return err
			}
			if _, duplicate := graphACL[tuple]; duplicate {
				return fmt.Errorf("%w: duplicate protected relation graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			graphACL[tuple] = struct{}{}
		}
	}
	if len(owners) != len(expected) {
		return fmt.Errorf("%w: incomplete protected relation owners", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	for tuple := range inventoryACL {
		if _, exists := graphACL[tuple]; !exists {
			return fmt.Errorf("%w: missing protected relation graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for tuple := range graphACL {
		if _, exists := inventoryACL[tuple]; !exists {
			return fmt.Errorf("%w: unexpected protected relation graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityApplicationRelationReadGrantees() map[string]struct{} {
	return map[string]struct{}{
		"w2cpay_api":         {},
		"w2cpay_backup":      {},
		"w2cpay_readonly":    {},
		"w2cpay_state_owner": {},
		"w2cpay_table_owner": {},
		"w2cpay_worker":      {},
	}
}

func schema56PostgresAdminPlaneAuthorityClassifierSourceRelations() []string {
	return []string{
		"chain.chain_activation_impact_principals_v1",
		"chain.chain_activation_principals_v1",
		"chain.chain_activation_revoker_bindings_v1",
		"chain.chain_discovery_aggregator_bindings_v3",
		"chain.chain_discovery_collector_bindings_v3",
		"chain.chain_discovery_promoter_bindings_v1",
		"chain.chain_discovery_recovery_principals_v2",
		"chain.chain_finality_attestor_principals",
	}
}

// schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows
// closes relation ACL authority outside the fixed 70-relation defensive lower
// bound without learning relation identities from a database fixture. Every
// row must belong to the reviewed application relation domain, originate from
// the exact catalog owner, and match the small code-owned read/write grantee
// policy. Intrinsic owner ACLs remain safe because that owner is independently
// isolated by the role fence.
func schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	protectedExpected := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		protectedExpected[relation] = struct{}{}
	}
	protectedCanonical := make(map[string]struct{}, len(protectedExpected))
	for _, row := range liveRows {
		if len(row) == 8 && row[0] == "relation-acl-inventory" {
			if _, expected := protectedExpected[row[1]]; expected {
				protectedCanonical[row[2]] = struct{}{}
			}
		}
	}
	if len(protectedCanonical) != len(protectedExpected) {
		return fmt.Errorf("%w: incomplete application relation lower bound", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		if _, duplicate := roles[metadata.binding.Name]; duplicate {
			return fmt.Errorf("%w: duplicate application relation ACL role", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		roles[metadata.binding.Name] = metadata
	}
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}

	views := schema56PostgresAdminPlaneAuthorityViewOwners()
	relations := make(map[string]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_ACL" {
			continue
		}
		if _, protected := protectedCanonical[row[2]]; protected {
			continue
		}
		if _, view := views[row[2]]; view {
			continue
		}
		if !schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[2]) {
			return fmt.Errorf("%w: relation ACL outside approved domain", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		relations[row[2]] = struct{}{}
	}

	owners := make(map[string]schema56PostgresAdminPlaneAuthorityRelationOwner, len(relations))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_OWNER" {
			continue
		}
		if _, relevant := relations[row[2]]; !relevant {
			continue
		}
		owner, err := schema56PostgresAdminPlaneAuthorityParseRelationOwner(row)
		if err != nil {
			return err
		}
		metadata, roleExists := roles[owner.owner]
		class, classified := classes[owner.owner]
		approvedOwner := roleExists && classified &&
			(class == schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner ||
				class == schema56PostgresAdminPlaneAuthorityDecisionObjectOwner)
		if owner.identity == "public.schema_migrations" {
			approvedOwner = roleExists && metadata.superuser && !classified
		}
		if !approvedOwner {
			return fmt.Errorf("%w: unapproved application relation owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := owners[owner.identity]; duplicate {
			return fmt.Errorf("%w: duplicate application relation owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		owners[owner.identity] = owner
	}
	if len(owners) != len(relations) {
		return fmt.Errorf("%w: incomplete application relation owners", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	readGrantees := schema56PostgresAdminPlaneAuthorityApplicationRelationReadGrantees()
	classifierSources := make(map[string]struct{}, len(schema56PostgresAdminPlaneAuthorityClassifierSourceRelations()))
	for _, relation := range schema56PostgresAdminPlaneAuthorityClassifierSourceRelations() {
		classifierSources[relation] = struct{}{}
	}
	seen := make(map[schema56PostgresAdminPlaneAuthorityRelationACLTuple]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "RELATION_ACL" {
			continue
		}
		owner, relevant := owners[row[2]]
		if !relevant {
			continue
		}
		if row[3] != "<EMPTY>" || row[4] != owner.owner ||
			(row[5] != "PUBLIC" && !schema56RoleNamePattern.MatchString(row[5])) ||
			!schema56PostgresAdminPlaneAuthorityRelationPrivilege(row[6]) ||
			row[7] != "false" || row[8] != "{}" {
			return fmt.Errorf("%w: application relation ACL shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if row[5] != "PUBLIC" {
			if _, exists := roles[row[5]]; !exists {
				return fmt.Errorf("%w: application relation ACL grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		}
		if row[5] != owner.owner {
			switch row[6] {
			case "SELECT":
				_, allowed := readGrantees[row[5]]
				_, classifierSource := classifierSources[row[2]]
				if (row[2] == "public.schema_migrations" || classifierSource) &&
					row[5] == schema56PostgresExpectedMigrationRole {
					allowed = true
				}
				if !allowed {
					return fmt.Errorf("%w: application relation read grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
				}
			case "INSERT", "UPDATE", "DELETE":
				if row[5] != "w2cpay_state_owner" {
					return fmt.Errorf("%w: application relation write grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
				}
			default:
				return fmt.Errorf("%w: uncontained application relation ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		}
		tuple := schema56PostgresAdminPlaneAuthorityRelationACLTuple{
			identity: row[2], grantor: row[4], grantee: row[5], privilege: row[6], grantable: false,
		}
		if _, duplicate := seen[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate application relation ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[tuple] = struct{}{}
	}
	return nil
}

type schema56PostgresAdminPlaneAuthorityColumnACLTuple struct {
	relation  string
	column    string
	grantor   string
	grantee   string
	privilege string
	grantable bool
}

func schema56PostgresAdminPlaneAuthorityParseColumnACLJSON(
	relation string,
	column string,
	raw string,
) ([]schema56PostgresAdminPlaneAuthorityColumnACLTuple, error) {
	var encoded [][]json.RawMessage
	if !schema56QualifiedIdentifierPattern.MatchString(relation) || column == "" ||
		column == "<NULL>" || column == "<EMPTY>" || strings.IndexByte(column, 0) >= 0 ||
		json.Unmarshal([]byte(raw), &encoded) != nil {
		return nil, fmt.Errorf("%w: protected column ACL JSON", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	tuples := make([]schema56PostgresAdminPlaneAuthorityColumnACLTuple, 0, len(encoded))
	for _, cells := range encoded {
		if len(cells) != 4 {
			return nil, fmt.Errorf("%w: protected column ACL tuple", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		var tuple schema56PostgresAdminPlaneAuthorityColumnACLTuple
		tuple.relation, tuple.column = relation, column
		if json.Unmarshal(cells[0], &tuple.grantor) != nil ||
			json.Unmarshal(cells[1], &tuple.grantee) != nil ||
			json.Unmarshal(cells[2], &tuple.privilege) != nil ||
			json.Unmarshal(cells[3], &tuple.grantable) != nil {
			return nil, fmt.Errorf("%w: protected column ACL scalar", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		tuples = append(tuples, tuple)
	}
	return tuples, nil
}

func schema56PostgresAdminPlaneAuthorityValidateColumnACLAuthority(
	tuple schema56PostgresAdminPlaneAuthorityColumnACLTuple,
	roles map[string]struct{},
) error {
	if tuple.grantor != "w2cpay_table_owner" || tuple.grantable {
		return fmt.Errorf("%w: protected column ACL provenance", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	if _, exists := roles[tuple.grantor]; !exists {
		return fmt.Errorf("%w: protected column ACL grantor", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	if _, exists := roles[tuple.grantee]; !exists {
		return fmt.Errorf("%w: protected column ACL grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	switch tuple.grantee {
	case "w2cpay_api", "w2cpay_readonly":
		if tuple.privilege == "SELECT" {
			return nil
		}
	case "w2cpay_state_owner":
		if tuple.privilege == "SELECT" || tuple.privilege == "INSERT" || tuple.privilege == "UPDATE" {
			return nil
		}
	}
	return fmt.Errorf("%w: uncontained protected column ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
}

// schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows proves
// every explicit column ACL on the fixed 70-relation defensive lower bound
// against two independent catalog projections. Column names are live catalog
// identity, not a learned allowlist; authority is constrained by exact owner,
// grantee, privilege, and grant-option policy.
func schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows(liveRows [][]string) error {
	expected := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		expected[relation] = struct{}{}
	}
	expectedToCanonical := make(map[string]string, len(expected))
	canonicalToExpected := make(map[string]string, len(expected))
	roles := make(map[string]struct{})
	for _, row := range liveRows {
		if len(row) == 8 && row[0] == "relation-acl-inventory" {
			if _, protected := expected[row[1]]; !protected || !schema56QualifiedIdentifierPattern.MatchString(row[2]) {
				return fmt.Errorf("%w: protected column relation inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := expectedToCanonical[row[1]]; duplicate {
				return fmt.Errorf("%w: duplicate protected column relation", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if other, duplicate := canonicalToExpected[row[2]]; duplicate && other != row[1] {
				return fmt.Errorf("%w: protected column relation collision", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			expectedToCanonical[row[1]] = row[2]
			canonicalToExpected[row[2]] = row[1]
		}
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" {
			metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
			if err != nil {
				return err
			}
			if _, duplicate := roles[metadata.binding.Name]; duplicate {
				return fmt.Errorf("%w: duplicate protected column role", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			roles[metadata.binding.Name] = struct{}{}
		}
	}
	if len(expectedToCanonical) != len(expected) || len(canonicalToExpected) != len(expected) {
		return fmt.Errorf("%w: incomplete protected column relation inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	inventory := make(map[schema56PostgresAdminPlaneAuthorityColumnACLTuple]struct{})
	columns := make(map[string]map[string]struct{}, len(expected))
	for _, row := range liveRows {
		if len(row) != 5 || row[0] != "column-sequence-default-acl" || row[1] != "relation_column" {
			continue
		}
		canonical, protected := expectedToCanonical[row[2]]
		if !protected {
			continue
		}
		if _, exists := columns[row[2]]; !exists {
			columns[row[2]] = make(map[string]struct{})
		}
		if _, duplicate := columns[row[2]][row[3]]; duplicate {
			return fmt.Errorf("%w: duplicate protected relation column", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		columns[row[2]][row[3]] = struct{}{}
		tuples, err := schema56PostgresAdminPlaneAuthorityParseColumnACLJSON(canonical, row[3], row[4])
		if err != nil {
			return err
		}
		for _, tuple := range tuples {
			if err := schema56PostgresAdminPlaneAuthorityValidateColumnACLAuthority(tuple, roles); err != nil {
				return err
			}
			if _, duplicate := inventory[tuple]; duplicate {
				return fmt.Errorf("%w: duplicate protected column inventory ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			inventory[tuple] = struct{}{}
		}
	}
	if len(columns) != len(expected) {
		return fmt.Errorf("%w: incomplete protected relation columns", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	graph := make(map[schema56PostgresAdminPlaneAuthorityColumnACLTuple]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "COLUMN_ACL" {
			continue
		}
		if _, protected := canonicalToExpected[row[2]]; !protected {
			continue
		}
		if row[3] == "" || row[3] == "<NULL>" || row[3] == "<EMPTY>" ||
			strings.IndexByte(row[3], 0) >= 0 || row[8] != "{}" ||
			(row[7] != "true" && row[7] != "false") {
			return fmt.Errorf("%w: protected column graph ACL shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, exists := columns[canonicalToExpected[row[2]]][row[3]]; !exists {
			return fmt.Errorf("%w: protected column graph identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		tuple := schema56PostgresAdminPlaneAuthorityColumnACLTuple{
			relation: row[2], column: row[3], grantor: row[4], grantee: row[5],
			privilege: row[6], grantable: row[7] == "true",
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateColumnACLAuthority(tuple, roles); err != nil {
			return err
		}
		if _, duplicate := graph[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate protected column graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		graph[tuple] = struct{}{}
	}
	for tuple := range inventory {
		if _, exists := graph[tuple]; !exists {
			return fmt.Errorf("%w: missing protected column graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for tuple := range graph {
		if _, exists := inventory[tuple]; !exists {
			return fmt.Errorf("%w: unexpected protected column graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

// schema56PostgresAdminPlaneAuthorityValidateApplicationColumnACLRows extends
// the independent column-inventory/authorization-graph equality proof beyond
// the fixed 70-relation lower bound. It does not learn column names: every live
// application column is discovered in the same pinned snapshot, while ACL
// provenance and privileges remain constrained by the code-owned policy.
func schema56PostgresAdminPlaneAuthorityValidateApplicationColumnACLRows(liveRows [][]string) error {
	protected := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		protected[relation] = struct{}{}
	}
	roles := make(map[string]struct{})
	owners := make(map[string]string)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" {
			continue
		}
		switch row[1] {
		case "ROLE_ATTRIBUTE":
			metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
			if err != nil {
				return err
			}
			roles[metadata.binding.Name] = struct{}{}
		case "RELATION_OWNER":
			if _, fixed := protected[row[2]]; fixed || !schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[2]) {
				continue
			}
			if row[3] != "<EMPTY>" || row[4] != row[5] || row[6] != "OWNER" || row[7] != "true" {
				return fmt.Errorf("%w: application column relation owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := owners[row[2]]; duplicate {
				return fmt.Errorf("%w: duplicate application column relation owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			owners[row[2]] = row[4]
		}
	}
	inventory := make(map[schema56PostgresAdminPlaneAuthorityColumnACLTuple]struct{})
	columns := make(map[string]map[string]struct{})
	for _, row := range liveRows {
		if len(row) != 5 || row[0] != "column-sequence-default-acl" || row[1] != "relation_column" {
			continue
		}
		if _, fixed := protected[row[2]]; fixed {
			continue
		}
		if !schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[2]) {
			return fmt.Errorf("%w: application column outside approved domain", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		owner, owned := owners[row[2]]
		if !owned {
			return fmt.Errorf("%w: application column missing relation owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, exists := columns[row[2]]; !exists {
			columns[row[2]] = make(map[string]struct{})
		}
		if row[3] == "" || row[3] == "<NULL>" || row[3] == "<EMPTY>" || strings.ContainsRune(row[3], '\x00') {
			return fmt.Errorf("%w: application column identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := columns[row[2]][row[3]]; duplicate {
			return fmt.Errorf("%w: duplicate application relation column", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		columns[row[2]][row[3]] = struct{}{}
		tuples, err := schema56PostgresAdminPlaneAuthorityParseColumnACLJSON(row[2], row[3], row[4])
		if err != nil {
			return err
		}
		for _, tuple := range tuples {
			if tuple.grantor != owner {
				return fmt.Errorf("%w: application column delegated grantor", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if err := schema56PostgresAdminPlaneAuthorityValidateColumnACLAuthority(tuple, roles); err != nil {
				return err
			}
			if _, duplicate := inventory[tuple]; duplicate {
				return fmt.Errorf("%w: duplicate application column inventory ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			inventory[tuple] = struct{}{}
		}
	}
	graph := make(map[schema56PostgresAdminPlaneAuthorityColumnACLTuple]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "COLUMN_ACL" {
			continue
		}
		if _, fixed := protected[row[2]]; fixed {
			continue
		}
		owner, owned := owners[row[2]]
		if !owned || row[8] != "{}" || (row[7] != "true" && row[7] != "false") {
			return fmt.Errorf("%w: application column graph shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, exists := columns[row[2]][row[3]]; !exists {
			return fmt.Errorf("%w: application column graph identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		tuple := schema56PostgresAdminPlaneAuthorityColumnACLTuple{
			relation: row[2], column: row[3], grantor: row[4], grantee: row[5],
			privilege: row[6], grantable: row[7] == "true",
		}
		if tuple.grantor != owner {
			return fmt.Errorf("%w: application column graph delegated grantor", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateColumnACLAuthority(tuple, roles); err != nil {
			return err
		}
		if _, duplicate := graph[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate application column graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		graph[tuple] = struct{}{}
	}
	for tuple := range inventory {
		if _, exists := graph[tuple]; !exists {
			return fmt.Errorf("%w: missing application column graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for tuple := range graph {
		if _, exists := inventory[tuple]; !exists {
			return fmt.Errorf("%w: unexpected application column graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityParseRelationACLJSON(
	identity string,
	raw string,
) ([]schema56PostgresAdminPlaneAuthorityRelationACLTuple, error) {
	var encoded [][]json.RawMessage
	if !schema56QualifiedIdentifierPattern.MatchString(identity) || raw == "<NULL>" || raw == "<EMPTY>" ||
		json.Unmarshal([]byte(raw), &encoded) != nil || len(encoded) == 0 {
		return nil, fmt.Errorf("%w: protected relation ACL JSON", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	tuples := make([]schema56PostgresAdminPlaneAuthorityRelationACLTuple, 0, len(encoded))
	for _, cells := range encoded {
		if len(cells) != 4 {
			return nil, fmt.Errorf("%w: protected relation ACL tuple", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		var grantor, grantee, privilege string
		var grantable bool
		if json.Unmarshal(cells[0], &grantor) != nil || json.Unmarshal(cells[1], &grantee) != nil ||
			json.Unmarshal(cells[2], &privilege) != nil || json.Unmarshal(cells[3], &grantable) != nil {
			return nil, fmt.Errorf("%w: protected relation ACL scalar", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		tuples = append(tuples, schema56PostgresAdminPlaneAuthorityRelationACLTuple{
			identity: identity, grantor: grantor, grantee: grantee, privilege: privilege, grantable: grantable,
		})
	}
	return tuples, nil
}

func schema56PostgresAdminPlaneAuthorityValidateRelationACLAuthority(
	tuple schema56PostgresAdminPlaneAuthorityRelationACLTuple,
	expectedOwner string,
	roles map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata,
	classes map[string]schema56PostgresAdminPlaneAuthorityDecisionClass,
) error {
	if tuple.grantor != expectedOwner {
		return fmt.Errorf("%w: delegated protected relation ACL grantor", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	if _, exists := roles[tuple.grantor]; !exists {
		return fmt.Errorf("%w: protected relation ACL grantor", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	metadata, granteeExists := roles[tuple.grantee]
	if tuple.grantee != "PUBLIC" && !granteeExists {
		return fmt.Errorf("%w: protected relation ACL grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	switch tuple.privilege {
	case "SELECT", "REFERENCES":
		return nil
	case "INSERT", "UPDATE", "DELETE", "TRUNCATE":
		if tuple.grantee == "PUBLIC" {
			return nil
		}
		_, classified := classes[tuple.grantee]
		if classified || (metadata.superuser && !classified) {
			return nil
		}
	case "TRIGGER":
		class, classified := classes[tuple.grantee]
		if classified && class != schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee {
			return nil
		}
		if granteeExists && metadata.superuser && !classified {
			return nil
		}
	default:
		return fmt.Errorf("%w: protected relation ACL privilege", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return fmt.Errorf("%w: uncontained protected relation authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
}

type schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple struct {
	identity  string
	grantee   string
	privilege string
	grantable string
	effective string
}

type schema56PostgresAdminPlaneAuthorityFunctionSecurity struct {
	owner           string
	securityDefiner string
}

// schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows
// proves that the 53-function defensive lower bound has the same complete ACL
// expansion in the static and all-application-function catalog queries. It
// does not classify functions outside that lower bound.
func schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(liveRows [][]string) error {
	protected := make(map[string]struct{}, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		protected[function.Identity] = struct{}{}
	}
	roles := make(map[string]struct{})
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		if _, duplicate := roles[metadata.binding.Name]; duplicate {
			return fmt.Errorf("%w: duplicate function role anchor", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		roles[metadata.binding.Name] = struct{}{}
	}
	expectedToCanonical := make(map[string]string, len(protected))
	canonicalToExpected := make(map[string]string, len(protected))
	security := make(map[string]schema56PostgresAdminPlaneAuthorityFunctionSecurity, len(protected))
	for _, row := range liveRows {
		if len(row) != 12 || row[0] != "function-inventory" {
			continue
		}
		if _, expected := protected[row[1]]; !expected {
			return fmt.Errorf("%w: function security outside lower bound", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if !schema56RegprocedurePattern.MatchString(row[3]) ||
			!schema56RoleNamePattern.MatchString(row[4]) ||
			(row[5] != "true" && row[5] != "false") {
			return fmt.Errorf("%w: function security shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, exists := roles[row[4]]; !exists {
			return fmt.Errorf("%w: function owner role", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := expectedToCanonical[row[1]]; duplicate {
			return fmt.Errorf("%w: duplicate function security", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if other, duplicate := canonicalToExpected[row[3]]; duplicate && other != row[1] {
			return fmt.Errorf("%w: duplicate canonical function", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		expectedToCanonical[row[1]] = row[3]
		canonicalToExpected[row[3]] = row[1]
		security[row[3]] = schema56PostgresAdminPlaneAuthorityFunctionSecurity{
			owner:           row[4],
			securityDefiner: row[5],
		}
	}
	if len(expectedToCanonical) != len(protected) || len(canonicalToExpected) != len(protected) {
		return fmt.Errorf("%w: incomplete function security", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	static := make(map[schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple]struct{})
	staticDirect := make(map[schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple]struct{})
	live := make(map[schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple]struct{})
	graphDirect := make(map[schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple]struct{})
	for _, row := range liveRows {
		switch row[0] {
		case "function-acl-discovery":
			if len(row) != 6 || row[3] != "EXECUTE" ||
				(row[4] != "true" && row[4] != "false") ||
				(row[5] != "true" && row[5] != "false") {
				return fmt.Errorf("%w: protected function ACL row", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, expected := protected[row[1]]; !expected {
				return fmt.Errorf("%w: function ACL outside lower bound", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if row[2] != "PUBLIC" {
				if _, exists := roles[row[2]]; !exists {
					return fmt.Errorf("%w: function ACL role", errSchema56PostgresAdminPlaneAuthorityClassifier)
				}
			}
			canonicalIdentity, exists := expectedToCanonical[row[1]]
			if !exists {
				return fmt.Errorf("%w: missing canonical function", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			key := schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple{
				identity: canonicalIdentity, grantee: row[2], privilege: row[3], grantable: row[4], effective: row[5],
			}
			if _, duplicate := static[key]; duplicate {
				return fmt.Errorf("%w: duplicate protected function ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			static[key] = struct{}{}
			if row[5] == "false" {
				staticDirect[key] = struct{}{}
			}
		case "live-function-execution":
			if len(row) != 8 {
				return fmt.Errorf("%w: live function row", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, expected := canonicalToExpected[row[1]]; !expected {
				continue
			}
			functionSecurity := security[row[1]]
			if row[2] != functionSecurity.owner || row[3] != functionSecurity.securityDefiner ||
				row[5] != "EXECUTE" || (row[6] != "true" && row[6] != "false") ||
				(row[7] != "true" && row[7] != "false") {
				return fmt.Errorf("%w: live protected function binding", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if row[4] != "PUBLIC" {
				if _, exists := roles[row[4]]; !exists {
					return fmt.Errorf("%w: live function role", errSchema56PostgresAdminPlaneAuthorityClassifier)
				}
			}
			key := schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple{
				identity: row[1], grantee: row[4], privilege: row[5], grantable: row[6], effective: row[7],
			}
			if _, duplicate := live[key]; duplicate {
				return fmt.Errorf("%w: duplicate live protected function", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			live[key] = struct{}{}
		case "authorization-graph":
			if len(row) != 9 || row[1] != "FUNCTION_ACL" {
				continue
			}
			if _, protected := canonicalToExpected[row[2]]; !protected {
				continue
			}
			functionSecurity := security[row[2]]
			var metadata map[string]json.RawMessage
			var securityDefiner bool
			if row[3] != "<EMPTY>" || row[4] != functionSecurity.owner ||
				(row[5] != "PUBLIC" && !schema56RoleNamePattern.MatchString(row[5])) ||
				row[6] != "EXECUTE" || (row[7] != "true" && row[7] != "false") ||
				json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 1 ||
				json.Unmarshal(metadata["security_definer"], &securityDefiner) != nil ||
				strconv.FormatBool(securityDefiner) != functionSecurity.securityDefiner {
				return fmt.Errorf("%w: protected function graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, exists := roles[row[4]]; !exists {
				return fmt.Errorf("%w: protected function graph grantor", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if row[5] != "PUBLIC" {
				if _, exists := roles[row[5]]; !exists {
					return fmt.Errorf("%w: protected function graph grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
				}
			}
			key := schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple{
				identity: row[2], grantee: row[5], privilege: row[6], grantable: row[7], effective: "false",
			}
			if _, duplicate := graphDirect[key]; duplicate {
				return fmt.Errorf("%w: duplicate protected function graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			graphDirect[key] = struct{}{}
		}
	}
	for key := range static {
		if _, exists := live[key]; !exists {
			return fmt.Errorf("%w: missing live protected function authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for key := range live {
		if _, exists := static[key]; !exists {
			return fmt.Errorf("%w: unexpected live protected function authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for key := range staticDirect {
		if _, exists := graphDirect[key]; !exists {
			return fmt.Errorf("%w: missing protected function graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for key := range graphDirect {
		if _, exists := staticDirect[key]; !exists {
			return fmt.Errorf("%w: unexpected protected function graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

type schema56PostgresAdminPlaneAuthorityFunctionOwnerEvidence struct {
	owner           string
	securityDefiner bool
	leakproof       bool
	config          string
}

func schema56PostgresAdminPlaneAuthorityCanonicalFunctionConfig(raw string) (string, error) {
	if raw == "<NULL>" {
		raw = "null"
	}
	var config []string
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		return "", fmt.Errorf("%w: function config", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	canonical, err := json.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("%w: function config", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return string(canonical), nil
}

// schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionOwnerRows
// cross-checks the fixed 53-function lower bound against the independently
// discovered FUNCTION_OWNER graph. It intentionally does not classify the
// remaining function-inventory metadata or functions outside that bound.
func schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionOwnerRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	protected := make(map[string]struct{}, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		protected[function.Identity] = struct{}{}
	}
	objectOwners := make(map[string]struct{})
	for _, decision := range roleDecisions {
		if decision.Class == schema56PostgresAdminPlaneAuthorityDecisionObjectOwner {
			objectOwners[decision.Role.Name] = struct{}{}
		}
	}
	inventory := make(map[string]schema56PostgresAdminPlaneAuthorityFunctionOwnerEvidence, len(protected))
	for _, row := range liveRows {
		if len(row) == 0 || row[0] != "function-inventory" {
			continue
		}
		if len(row) != 12 {
			return fmt.Errorf("%w: function owner inventory shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, expected := protected[row[1]]; !expected {
			return fmt.Errorf("%w: function owner outside lower bound", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if !schema56RegprocedurePattern.MatchString(row[3]) || !schema56RoleNamePattern.MatchString(row[4]) {
			return fmt.Errorf("%w: function owner identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, allowed := objectOwners[row[4]]; !allowed {
			return fmt.Errorf("%w: function owner is not isolated object owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if (row[5] != "true" && row[5] != "false") || (row[6] != "true" && row[6] != "false") {
			return fmt.Errorf("%w: function owner metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		securityDefiner, securityErr := strconv.ParseBool(row[5])
		leakproof, leakproofErr := strconv.ParseBool(row[6])
		config, configErr := schema56PostgresAdminPlaneAuthorityCanonicalFunctionConfig(row[9])
		if securityErr != nil || leakproofErr != nil || configErr != nil {
			return fmt.Errorf("%w: function owner metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := inventory[row[3]]; duplicate {
			return fmt.Errorf("%w: duplicate function owner inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		inventory[row[3]] = schema56PostgresAdminPlaneAuthorityFunctionOwnerEvidence{
			owner: row[4], securityDefiner: securityDefiner, leakproof: leakproof, config: config,
		}
	}
	if len(inventory) != len(protected) {
		return fmt.Errorf("%w: incomplete function owner inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	seen := make(map[string]struct{}, len(inventory))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "FUNCTION_OWNER" {
			continue
		}
		evidence, covered := inventory[row[2]]
		if !covered {
			continue
		}
		var metadata map[string]json.RawMessage
		var securityDefiner, leakproof bool
		if row[3] != "<EMPTY>" || row[4] != evidence.owner || row[5] != evidence.owner ||
			row[6] != "OWNER" || row[7] != "true" ||
			json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 3 ||
			json.Unmarshal(metadata["security_definer"], &securityDefiner) != nil ||
			json.Unmarshal(metadata["leakproof"], &leakproof) != nil {
			return fmt.Errorf("%w: protected function owner graph", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		config, err := schema56PostgresAdminPlaneAuthorityCanonicalFunctionConfig(string(metadata["config"]))
		if err != nil || securityDefiner != evidence.securityDefiner || leakproof != evidence.leakproof || config != evidence.config {
			return fmt.Errorf("%w: protected function owner graph metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := seen[row[2]]; duplicate {
			return fmt.Errorf("%w: duplicate protected function owner graph", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[row[2]] = struct{}{}
	}
	if len(seen) != len(inventory) {
		return fmt.Errorf("%w: incomplete protected function owner graph", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

// schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionInventoryRows
// closes the final fixed-function catalog family without treating PL/pgSQL
// text as business authority. The stopped graph proves that only isolated
// owners retain intrinsic execution and that every other EXECUTE edge is
// contained by the role/ACL fence. The definition is therefore retained as a
// hash-bound inert catalog object, while all authorization-relevant pg_proc
// fields are checked here by code-owned rules.
func schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionInventoryRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	protected := make(map[string]schema56WriterFunction, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		protected[function.Identity] = function
	}
	objectOwners := make(map[string]struct{})
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass)
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
		if decision.Class == schema56PostgresAdminPlaneAuthorityDecisionObjectOwner {
			objectOwners[decision.Role.Name] = struct{}{}
		}
	}
	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		roles[metadata.binding.Name] = metadata
	}
	type inventoryEvidence struct {
		owner    string
		sealOnly bool
	}
	inventory := make(map[string]inventoryEvidence, len(protected))
	canonical := make(map[string]string, len(protected))
	seenOID := make(map[uint64]struct{}, len(protected))
	for _, row := range liveRows {
		if len(row) == 0 || row[0] != "function-inventory" {
			continue
		}
		if len(row) != 12 {
			return fmt.Errorf("%w: protected function inventory shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		function, expected := protected[row[1]]
		if !expected || !schema56PostgresAdminPlaneAuthorityApplicationFunctionIdentity(row[3]) {
			return fmt.Errorf("%w: protected function inventory identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		oid, err := strconv.ParseUint(row[2], 10, 32)
		if err != nil || oid == 0 {
			return fmt.Errorf("%w: protected function inventory OID %q", errSchema56PostgresAdminPlaneAuthorityClassifier, row[2])
		}
		if _, duplicate := seenOID[oid]; duplicate {
			return fmt.Errorf("%w: duplicate protected function OID", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seenOID[oid] = struct{}{}
		if _, duplicate := inventory[row[1]]; duplicate {
			return fmt.Errorf("%w: duplicate protected function inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if other, duplicate := canonical[row[3]]; duplicate && other != row[1] {
			return fmt.Errorf("%w: protected function canonical collision", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		canonical[row[3]] = row[1]
		if _, allowed := objectOwners[row[4]]; !allowed ||
			(row[5] != "true" && row[5] != "false") || row[6] != "false" ||
			row[7] != "v" || row[8] != "u" {
			return fmt.Errorf("%w: protected function execution metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if err := schema56PostgresAdminPlaneAuthorityValidateFunctionSettings(row[9], true); err != nil {
			return err
		}
		if row[10] == "" || row[10] == "<EMPTY>" {
			return fmt.Errorf("%w: protected function ACL snapshot", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		open := strings.IndexByte(row[3], '(')
		if open <= 0 || row[11] == "" || row[11] == "<NULL>" || row[11] == "<EMPTY>" ||
			len(row[11]) > 4<<20 || strings.ContainsRune(row[11], '\x00') ||
			!strings.HasPrefix(row[11], "CREATE OR REPLACE FUNCTION "+row[3][:open]+"(") {
			return fmt.Errorf("%w: protected function definition envelope", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		inventory[row[1]] = inventoryEvidence{owner: row[4], sealOnly: function.SealOnly}
	}
	if len(inventory) != len(protected) || len(canonical) != len(protected) {
		return fmt.Errorf("%w: incomplete protected function inventory", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	for _, row := range liveRows {
		if len(row) != 6 || row[0] != "function-acl-discovery" {
			continue
		}
		evidence, covered := inventory[row[1]]
		if !covered || !evidence.sealOnly || row[2] == evidence.owner {
			continue
		}
		metadata, anchored := roles[row[2]]
		class, classified := classes[row[2]]
		allowedIntrinsicSuperuser := !classified ||
			class == schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner
		if !anchored || !allowedIntrinsicSuperuser || !metadata.login || !metadata.superuser ||
			row[4] != "false" || row[5] != "true" {
			return fmt.Errorf(
				"%w: seal-only function remains executable function=%q grantee=%q grantable=%q effective=%q",
				errSchema56PostgresAdminPlaneAuthorityClassifier, row[1], row[2], row[4], row[5],
			)
		}
	}
	return nil
}

type schema56PostgresAdminPlaneAuthorityApplicationFunctionOwner struct {
	owner           string
	securityDefiner bool
	externalOwner   bool
}

type schema56PostgresAdminPlaneAuthorityApplicationFunctionACL struct {
	identity string
	grantee  string
}

type schema56PostgresAdminPlaneAuthorityApplicationFunctionLive struct {
	acl       schema56PostgresAdminPlaneAuthorityApplicationFunctionACL
	effective bool
}

func schema56PostgresAdminPlaneAuthorityApplicationFunctionIdentity(identity string) bool {
	if identity == "" || identity == "<NULL>" || identity == "<EMPTY>" ||
		strings.ContainsAny(identity, "\x00\r\n") || !strings.HasSuffix(identity, ")") {
		return false
	}
	open := strings.IndexByte(identity, '(')
	if open <= 0 || strings.IndexByte(identity[open+1:], '(') >= 0 {
		return false
	}
	prefix := identity[:open]
	schema, function, qualified := strings.Cut(prefix, ".")
	if !qualified || function == "" {
		return false
	}
	if schema == "public" {
		return true
	}
	return schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(schema + ".function")
}

func schema56PostgresAdminPlaneAuthorityValidateFunctionSettings(raw string, required bool) error {
	canonical, err := schema56PostgresAdminPlaneAuthorityCanonicalFunctionConfig(raw)
	if err != nil {
		return err
	}
	var settings []string
	if json.Unmarshal([]byte(canonical), &settings) != nil {
		return fmt.Errorf("%w: application function settings", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	if required && len(settings) == 0 {
		return fmt.Errorf("%w: missing application function settings", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	seen := make(map[string]struct{}, len(settings))
	searchPath := false
	for _, setting := range settings {
		key, value, exists := strings.Cut(setting, "=")
		if !exists || key == "" || value == "" {
			return fmt.Errorf("%w: application function setting", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("%w: duplicate application function setting", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		seen[key] = struct{}{}
		switch key {
		case "search_path":
			first, _, _ := strings.Cut(value, ",")
			if strings.TrimSpace(first) != "pg_catalog" {
				return fmt.Errorf("%w: unsafe application function search path", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			searchPath = true
		case "row_security":
			if value != "on" {
				return fmt.Errorf("%w: application function row security", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		case "TimeZone":
			if value != "UTC" {
				return fmt.Errorf("%w: application function timezone", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		case "DateStyle":
			if value != "ISO, YMD" {
				return fmt.Errorf("%w: application function datestyle", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		default:
			return fmt.Errorf("%w: unknown application function setting", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	if required && !searchPath {
		return fmt.Errorf("%w: application function search path missing", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityFunctionRoleContained(
	name string,
	roles map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata,
	classes map[string]schema56PostgresAdminPlaneAuthorityDecisionClass,
) bool {
	metadata, exists := roles[name]
	if !exists {
		return false
	}
	if class, classified := classes[name]; classified {
		return class != schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee
	}
	if _, retained := schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes()[name]; retained {
		return !metadata.login && !metadata.superuser
	}
	return metadata.superuser
}

// schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows
// validates every application function's owner, direct ACL, and effective
// execution rows by stopped-state authority origin. Function bodies do not
// authorize execution; the fixed inventory validator separately seals their
// identity-bound inert catalog envelope after this containment proof.
func schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows(
	liveRows [][]string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) error {
	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return err
		}
		if _, duplicate := roles[metadata.binding.Name]; duplicate {
			return fmt.Errorf("%w: duplicate application function role", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		roles[metadata.binding.Name] = metadata
	}
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass, len(roleDecisions))
	for _, decision := range roleDecisions {
		classes[decision.Role.Name] = decision.Class
	}
	protected := make(map[string]struct{}, len(schema56MinimumWriterFunctionABI()))
	protectedExpected := make(map[string]struct{}, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		protectedExpected[function.Identity] = struct{}{}
	}
	for _, row := range liveRows {
		if len(row) == 12 && row[0] == "function-inventory" {
			if _, expected := protectedExpected[row[1]]; expected {
				protected[row[3]] = struct{}{}
			}
		}
	}

	owners := make(map[string]schema56PostgresAdminPlaneAuthorityApplicationFunctionOwner)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "FUNCTION_OWNER" {
			continue
		}
		if !schema56PostgresAdminPlaneAuthorityApplicationFunctionIdentity(row[2]) || row[3] != "<EMPTY>" ||
			row[4] != row[5] || row[6] != "OWNER" || row[7] != "true" {
			return fmt.Errorf("%w: application function owner shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		metadata, roleExists := roles[row[4]]
		class, classified := classes[row[4]]
		externalOwner := roleExists && metadata.superuser && !classified
		objectOwner := roleExists && classified && class == schema56PostgresAdminPlaneAuthorityDecisionObjectOwner
		if !externalOwner && !objectOwner {
			return fmt.Errorf("%w: application function owner authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		var encoded map[string]json.RawMessage
		var securityDefiner, leakproof bool
		if json.Unmarshal([]byte(row[8]), &encoded) != nil || len(encoded) != 3 ||
			json.Unmarshal(encoded["security_definer"], &securityDefiner) != nil ||
			json.Unmarshal(encoded["leakproof"], &leakproof) != nil || leakproof {
			return fmt.Errorf("%w: application function owner metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		config := string(encoded["config"])
		if externalOwner {
			if securityDefiner || config != "null" {
				return fmt.Errorf("%w: external application function authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		} else if err := schema56PostgresAdminPlaneAuthorityValidateFunctionSettings(config, true); err != nil {
			return err
		}
		if _, duplicate := owners[row[2]]; duplicate {
			return fmt.Errorf("%w: duplicate application function owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		owners[row[2]] = schema56PostgresAdminPlaneAuthorityApplicationFunctionOwner{
			owner: row[4], securityDefiner: securityDefiner, externalOwner: externalOwner,
		}
	}
	if len(owners) == 0 {
		return fmt.Errorf("%w: missing application function owners", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	direct := make(map[schema56PostgresAdminPlaneAuthorityApplicationFunctionACL]struct{})
	functionHasContainedGrant := make(map[string]bool, len(owners))
	functionHasPublicGrant := make(map[string]bool, len(owners))
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "FUNCTION_ACL" {
			continue
		}
		owner, exists := owners[row[2]]
		if !exists || row[3] != "<EMPTY>" || row[4] != owner.owner || row[6] != "EXECUTE" ||
			row[7] != "false" {
			return fmt.Errorf("%w: application function ACL shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		var metadata map[string]json.RawMessage
		var securityDefiner bool
		if json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 1 ||
			json.Unmarshal(metadata["security_definer"], &securityDefiner) != nil ||
			securityDefiner != owner.securityDefiner {
			return fmt.Errorf("%w: application function ACL metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if row[5] == "PUBLIC" {
			if !owner.externalOwner || owner.securityDefiner {
				return fmt.Errorf("%w: privileged PUBLIC application function", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			functionHasPublicGrant[row[2]] = true
		} else if row[5] != owner.owner && !schema56PostgresAdminPlaneAuthorityFunctionRoleContained(row[5], roles, classes) {
			class, classified := classes[row[5]]
			_, protectedFunction := protected[row[2]]
			if !classified || class != schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee || !protectedFunction {
				return fmt.Errorf("%w: uncontained application function grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		} else {
			functionHasContainedGrant[row[2]] = true
		}
		key := schema56PostgresAdminPlaneAuthorityApplicationFunctionACL{identity: row[2], grantee: row[5]}
		if _, duplicate := direct[key]; duplicate {
			return fmt.Errorf("%w: duplicate application function ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		direct[key] = struct{}{}
	}

	live := make(map[schema56PostgresAdminPlaneAuthorityApplicationFunctionLive]struct{})
	for _, row := range liveRows {
		if len(row) != 8 || row[0] != "live-function-execution" {
			continue
		}
		owner, exists := owners[row[1]]
		if !exists || row[2] != owner.owner || row[3] != strconv.FormatBool(owner.securityDefiner) ||
			row[5] != "EXECUTE" || row[6] != "false" || (row[7] != "true" && row[7] != "false") {
			return fmt.Errorf("%w: live application function shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if row[4] != "PUBLIC" {
			if _, exists := roles[row[4]]; !exists {
				return fmt.Errorf("%w: live application function grantee", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		}
		acl := schema56PostgresAdminPlaneAuthorityApplicationFunctionACL{identity: row[1], grantee: row[4]}
		effective := row[7] == "true"
		if !effective {
			if _, exists := direct[acl]; !exists {
				return fmt.Errorf("%w: live direct function without graph ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		} else {
			_, directGrant := direct[acl]
			metadata := roles[row[4]]
			contained := schema56PostgresAdminPlaneAuthorityFunctionRoleContained(row[4], roles, classes)
			if !directGrant && !functionHasPublicGrant[row[1]] &&
				!(contained && functionHasContainedGrant[row[1]]) && !metadata.superuser {
				return fmt.Errorf("%w: unexplained live application function authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		}
		key := schema56PostgresAdminPlaneAuthorityApplicationFunctionLive{acl: acl, effective: effective}
		if _, duplicate := live[key]; duplicate {
			return fmt.Errorf("%w: duplicate live application function authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		live[key] = struct{}{}
	}
	for key := range direct {
		if _, exists := live[schema56PostgresAdminPlaneAuthorityApplicationFunctionLive{acl: key}]; !exists {
			return fmt.Errorf("%w: missing live direct application function ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	for identity := range owners {
		if !functionHasContainedGrant[identity] && !functionHasPublicGrant[identity] {
			return fmt.Errorf("%w: application function without direct owner authority", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

// schema56PostgresAdminPlaneAuthorityValidateRLSPolicyRows freezes the current
// application-schema RLS policy inventory at zero. The authorization-graph
// query enumerates pg_policy for every application relation, so any row here
// is new executable policy authority and must stop before Role/ACL mutation.
func schema56PostgresAdminPlaneAuthorityValidateRLSPolicyRows(liveRows [][]string) error {
	for _, row := range liveRows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RLS_POLICY" {
			return fmt.Errorf("%w: PostgreSQL RLS policy is outside the frozen policy", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	return nil
}

// schema56PostgresAdminPlaneAuthorityClassifyCoveredRows constructs every row
// decision after the code-owned closed-world validators above have succeeded.
// A live row omitted here is an unresolved classifier error; the executor has
// no fallback Retain authority.
func schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
	liveRows [][]string,
	targetDatabase string,
	roleDecisions map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision,
) (map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision, error) {
	protectedExpectedRelations := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		protectedExpectedRelations[relation] = struct{}{}
	}
	protectedCanonicalRelations := make(map[string]struct{}, len(protectedExpectedRelations))
	applicationRelationIdentities := make(map[string]struct{})
	applicationRelationOwners := make(map[string]string)
	applicationFunctionOwnerCandidates := make(map[string]struct{})
	applicationFunctionACLIdentities := make(map[string]struct{})
	applicationFunctionLiveIdentities := make(map[string]struct{})
	for _, row := range liveRows {
		if len(row) == 8 && row[0] == "relation-acl-inventory" {
			if _, expected := protectedExpectedRelations[row[1]]; expected {
				protectedCanonicalRelations[row[2]] = struct{}{}
			}
		}
		if len(row) == 4 && row[0] == "live-relation-dml" {
			applicationRelationIdentities[row[1]] = struct{}{}
		}
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_ACL" {
			if _, protected := protectedCanonicalRelations[row[2]]; !protected {
				if _, view := schema56PostgresAdminPlaneAuthorityViewOwners()[row[2]]; !view &&
					schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[2]) {
					applicationRelationIdentities[row[2]] = struct{}{}
				}
			}
		}
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "FUNCTION_OWNER" {
			applicationFunctionOwnerCandidates[row[2]] = struct{}{}
		}
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "FUNCTION_ACL" {
			applicationFunctionACLIdentities[row[2]] = struct{}{}
		}
		if len(row) == 8 && row[0] == "live-function-execution" {
			applicationFunctionLiveIdentities[row[1]] = struct{}{}
		}
	}
	applicationFunctionOwners := make(map[string]struct{}, len(applicationFunctionOwnerCandidates))
	for identity := range applicationFunctionOwnerCandidates {
		_, hasACL := applicationFunctionACLIdentities[identity]
		_, hasLive := applicationFunctionLiveIdentities[identity]
		if hasACL && hasLive {
			applicationFunctionOwners[identity] = struct{}{}
		}
	}
	for _, row := range liveRows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "RELATION_OWNER" {
			if _, live := applicationRelationIdentities[row[2]]; live &&
				schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[2]) {
				applicationRelationOwners[row[2]] = row[4]
			}
		}
	}
	decisions := make(map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision, len(roleDecisions))
	resetSettingRoles := make(map[string]struct{}, len(roleDecisions))
	live := make(map[[32]byte]struct{}, len(liveRows))
	for _, row := range liveRows {
		digest := schema56CanonicalRowsSHA256([][]string{row})
		if _, duplicate := live[digest]; duplicate {
			return nil, fmt.Errorf("%w: duplicate covered live row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		live[digest] = struct{}{}
	}
	for digest, decision := range roleDecisions {
		if _, exists := live[digest]; !exists || decision.InputRowSHA256 != digest ||
			decision.Class == schema56PostgresAdminPlaneAuthorityDecisionRetain ||
			decision.Role == (schema56PostgresRoleACLFenceRoleBinding{}) {
			return nil, fmt.Errorf("%w: role decision outside live rows", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		decisions[digest] = decision
		if decision.Class != schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee {
			resetSettingRoles[decision.Role.Name] = struct{}{}
		}
	}
	for _, row := range liveRows {
		switch row[0] {
		case "resolve-writer-roster", "function-inventory", "function-acl-discovery", "relation-acl-inventory", "relation-dml-discovery", "live-relation-dml", "database-admission":
		case "column-sequence-default-acl":
			if len(row) != 5 || (row[1] != "default_acl" && row[1] != "relation_column") {
				continue
			}
		case "live-function-execution":
			// All live function authority is validated against the code-owned
			// owner/direct-ACL containment policy before this decision pass.
			if _, covered := applicationFunctionOwners[row[1]]; !covered {
				continue
			}
		case "authorization-graph":
			if len(row) != 9 {
				continue
			}
			switch row[1] {
			case "ROLE_ATTRIBUTE":
				if _, retained := schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes()[row[2]]; retained {
					break
				}
				metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
				if err != nil || strings.HasPrefix(row[2], "w2cpay_") || !metadata.login || !metadata.superuser {
					continue
				}
			case "ROLE_MEMBERSHIP":
			case "DATABASE_OWNER":
				if row[2] != targetDatabase {
					continue
				}
			case "DATABASE_ACL":
				if row[2] != targetDatabase {
					continue
				}
			case "SCHEMA_OWNER":
				if _, covered := schema56PostgresAdminPlaneAuthoritySchemaOwners()[row[2]]; !covered {
					continue
				}
			case "SCHEMA_ACL":
				if _, covered := schema56PostgresAdminPlaneAuthoritySchemaOwners()[row[2]]; !covered {
					continue
				}
			case "ROLE_SETTING":
				if _, covered := schema56PostgresAdminPlaneAuthorityNonWriterRoleSettings()[row[2]]; covered {
					break
				}
				if row[3] != "*" && row[3] != targetDatabase {
					continue
				}
				if _, covered := resetSettingRoles[row[2]]; !covered {
					continue
				}
			case "RELATION_OWNER":
				if _, covered := protectedCanonicalRelations[row[2]]; covered {
					break
				}
				if _, covered := schema56PostgresAdminPlaneAuthorityViewOwners()[row[2]]; covered {
					break
				}
				if _, live := applicationRelationIdentities[row[2]]; !live ||
					!schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[2]) {
					continue
				}
			case "RELATION_ACL":
				if _, covered := protectedCanonicalRelations[row[2]]; covered {
					break
				}
				if _, covered := schema56PostgresAdminPlaneAuthorityViewOwners()[row[2]]; covered {
					break
				}
				owner, live := applicationRelationOwners[row[2]]
				if !live || row[3] != "<EMPTY>" || row[4] != owner ||
					!schema56PostgresAdminPlaneAuthorityRelationPrivilege(row[6]) ||
					row[7] != "false" || row[8] != "{}" {
					continue
				}
			case "COLUMN_ACL":
				if _, covered := protectedCanonicalRelations[row[2]]; covered {
					break
				}
				if !schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(row[2]) {
					continue
				}
			case "FUNCTION_ACL", "FUNCTION_OWNER":
				// All application function graph authority and the fixed
				// inventory envelope are validated above. Definition text is
				// sealed as inert stopped-state catalog material, not authority.
				if _, covered := applicationFunctionOwners[row[2]]; !covered {
					continue
				}
			case "OBJECT_CLASS_COVERAGE":
				if _, covered := schema56PostgresAdminPlaneObjectClassPolicy(row[2]); !covered {
					continue
				}
			case "EXTENSION_OWNER":
				switch row[2] {
				case "plpgsql", "citext", "pgcrypto":
				default:
					continue
				}
			case "TABLESPACE_OWNER":
				if row[2] != "pg_default" && row[2] != "pg_global" {
					continue
				}
			case "LANGUAGE_OWNER":
				switch row[2] {
				case "internal", "c", "sql", "plpgsql":
				default:
					continue
				}
			case "TYPE_OWNER":
				if row[2] != "public.citext" {
					continue
				}
			case "DEFAULT_ACL":
			default:
				continue
			}
		default:
			continue
		}
		digest := schema56CanonicalRowsSHA256([][]string{row})
		if _, exists := decisions[digest]; exists {
			return nil, fmt.Errorf("%w: covered row aliases role decision", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		decisions[digest] = schema56PostgresAdminPlaneAuthorityDecision{
			InputRowSHA256: digest,
			Class:          schema56PostgresAdminPlaneAuthorityDecisionRetain,
		}
	}
	return decisions, nil
}

type schema56PostgresAdminPlaneAuthorityRoleMetadata struct {
	binding         schema56PostgresRoleACLFenceRoleBinding
	login           bool
	superuser       bool
	inherit         bool
	createRole      bool
	createDB        bool
	replication     bool
	bypassRLS       bool
	connectionLimit int32
	validUntil      string
	digest          [32]byte
}

// schema56PostgresAdminPlaneAuthorityClassifyRoleBindings keeps all role/OID
// classification authority in code-owned policy; the executor supplies only
// raw catalog rows.
func schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(
	liveRows [][]string,
) (map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision, error) {
	roles := make(map[string]schema56PostgresAdminPlaneAuthorityRoleMetadata)
	oids := make(map[uint32]string)
	for _, row := range liveRows {
		if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" {
			continue
		}
		metadata, err := schema56PostgresAdminPlaneAuthorityParseRoleMetadata(row)
		if err != nil {
			return nil, err
		}
		if _, duplicate := roles[metadata.binding.Name]; duplicate {
			return nil, fmt.Errorf("%w: duplicate role anchor", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if previous, duplicate := oids[metadata.binding.OID]; duplicate && previous != metadata.binding.Name {
			return nil, fmt.Errorf("%w: role OID ABA", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		roles[metadata.binding.Name] = metadata
		oids[metadata.binding.OID] = metadata.binding.Name
	}
	classes := make(map[string]schema56PostgresAdminPlaneAuthorityDecisionClass)
	assign := func(name string, class schema56PostgresAdminPlaneAuthorityDecisionClass) error {
		if _, exists := roles[name]; !exists {
			return fmt.Errorf("%w: missing role anchor %s", errSchema56PostgresAdminPlaneAuthorityClassifier, name)
		}
		if current, exists := classes[name]; exists && current != class {
			return fmt.Errorf("%w: conflicting role class %s", errSchema56PostgresAdminPlaneAuthorityClassifier, name)
		}
		classes[name] = class
		return nil
	}
	if err := assign(schema56PostgresExpectedMigrationRole, schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner); err != nil {
		return nil, err
	}
	for _, name := range []string{"w2cpay_state_owner", "w2cpay_table_owner"} {
		if err := assign(name, schema56PostgresAdminPlaneAuthorityDecisionObjectOwner); err != nil {
			return nil, err
		}
	}

	expectedCapabilities := make(map[string]struct{}, len(schema56WriterCapabilitiesInventory()))
	for _, capability := range schema56WriterCapabilitiesInventory() {
		expectedCapabilities[capability.Role] = struct{}{}
	}
	seenCapabilities := make(map[string]struct{}, len(expectedCapabilities))
	seenLogins := make(map[string]struct{})
	seenFixedLogins := make(map[string]struct{}, len(schema56FixedWriterLoginInventory()))
	fixedLogins := make(map[string]struct{}, len(schema56FixedWriterLoginInventory()))
	for _, name := range schema56FixedWriterLoginInventory() {
		fixedLogins[name] = struct{}{}
	}
	for _, row := range liveRows {
		if len(row) == 0 || row[0] != "resolve-writer-roster" {
			continue
		}
		if len(row) != 14 {
			return nil, fmt.Errorf("%w: roster row shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		name := row[2]
		metadata, exists := roles[name]
		if !exists || !schema56RoleNamePattern.MatchString(name) {
			return nil, fmt.Errorf("%w: roster role anchor", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		oid, err := strconv.ParseUint(row[4], 10, 32)
		if err != nil || uint32(oid) != metadata.binding.OID || strconv.FormatUint(oid, 10) != row[4] ||
			!schema56PostgresAdminPlaneAuthorityRosterMatchesMetadata(row, metadata) {
			return nil, fmt.Errorf("%w: roster role identity", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		switch row[1] {
		case "CAPABILITY":
			if row[3] != "capability_manifest" {
				return nil, fmt.Errorf("%w: capability source", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, expected := expectedCapabilities[name]; !expected {
				return nil, fmt.Errorf("%w: unknown capability", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, duplicate := seenCapabilities[name]; duplicate {
				return nil, fmt.Errorf("%w: duplicate capability", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			seenCapabilities[name] = struct{}{}
			if err := assign(name, schema56PostgresAdminPlaneAuthorityDecisionWriterCapability); err != nil {
				return nil, err
			}
		case "LOGIN":
			if _, duplicate := seenLogins[name]; duplicate {
				return nil, fmt.Errorf("%w: duplicate writer login", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			seenLogins[name] = struct{}{}
			sources, sourceErr := schema56PostgresAdminPlaneAuthorityValidateLoginSources(row[3])
			if !metadata.login || sourceErr != nil {
				return nil, fmt.Errorf("%w: writer login source", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			if _, fixed := fixedLogins[name]; fixed {
				if _, hasFixedSource := sources["fixed"]; !hasFixedSource {
					return nil, fmt.Errorf("%w: fixed login source", errSchema56PostgresAdminPlaneAuthorityClassifier)
				}
				seenFixedLogins[name] = struct{}{}
			}
			if err := assign(name, schema56PostgresAdminPlaneAuthorityDecisionWriterLogin); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%w: roster identity kind", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	if len(seenCapabilities) != len(expectedCapabilities) || len(seenFixedLogins) != len(fixedLogins) {
		return nil, fmt.Errorf("%w: incomplete roster", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}

	functionSet := make(map[string]struct{}, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		functionSet[function.Identity] = struct{}{}
	}
	relationSet := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		relationSet[relation] = struct{}{}
	}
	for _, row := range liveRows {
		if len(row) == 0 {
			continue
		}
		var direct bool
		switch row[0] {
		case "function-acl-discovery":
			if len(row) != 6 || row[3] != "EXECUTE" || (row[4] != "true" && row[4] != "false") ||
				(row[5] != "true" && row[5] != "false") {
				return nil, fmt.Errorf("%w: function ACL row", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			_, protected := functionSet[row[1]]
			if !protected {
				return nil, fmt.Errorf("%w: unknown function ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			direct = row[5] == "false"
		case "relation-dml-discovery":
			if len(row) != 6 || !schema56PostgresAdminPlaneAuthorityWriterPrivilege(row[3]) ||
				(row[4] != "true" && row[4] != "false") || (row[5] != "true" && row[5] != "false") {
				return nil, fmt.Errorf("%w: relation ACL row", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			_, protected := relationSet[row[1]]
			if !protected {
				return nil, fmt.Errorf("%w: unknown relation ACL", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			direct = row[5] == "false"
		default:
			continue
		}
		if row[2] == "PUBLIC" {
			continue
		}
		metadata, exists := roles[row[2]]
		if !exists {
			return nil, fmt.Errorf("%w: ACL grantee role anchor", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if _, alreadyClassified := classes[row[2]]; alreadyClassified {
			continue
		}
		if !direct {
			if metadata.superuser {
				continue
			}
			return nil, fmt.Errorf("%w: effective writer outside roster", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		if metadata.login {
			if err := assign(row[2], schema56PostgresAdminPlaneAuthorityDecisionWriterLogin); err != nil {
				return nil, err
			}
			continue
		}
		if err := assign(row[2], schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee); err != nil {
			return nil, err
		}
	}

	decisions := make(map[[32]byte]schema56PostgresAdminPlaneAuthorityDecision, len(classes))
	for name, class := range classes {
		metadata := roles[name]
		decisions[metadata.digest] = schema56PostgresAdminPlaneAuthorityDecision{
			InputRowSHA256: metadata.digest,
			Class:          class,
			Role:           metadata.binding,
		}
	}
	return decisions, nil
}

func schema56PostgresAdminPlaneAuthorityParseRoleMetadata(
	row []string,
) (schema56PostgresAdminPlaneAuthorityRoleMetadata, error) {
	if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" ||
		row[3] != "<EMPTY>" || row[4] != "<EMPTY>" || row[5] != row[2] ||
		row[6] != "ATTRIBUTES" || row[7] != "false" || !schema56RoleNamePattern.MatchString(row[2]) {
		return schema56PostgresAdminPlaneAuthorityRoleMetadata{},
			fmt.Errorf("%w: role anchor shape", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	var decoded map[string]json.RawMessage
	if json.Unmarshal([]byte(row[8]), &decoded) != nil || len(decoded) != 10 {
		return schema56PostgresAdminPlaneAuthorityRoleMetadata{},
			fmt.Errorf("%w: role metadata", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	for _, key := range []string{"oid", "login", "superuser", "inherit", "create_role", "create_db", "replication", "bypass_rls", "connection_limit", "valid_until"} {
		if _, exists := decoded[key]; !exists {
			return schema56PostgresAdminPlaneAuthorityRoleMetadata{},
				fmt.Errorf("%w: role metadata key", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	var oidText string
	var login, superuser, inherit, createRole, createDB, replication, bypassRLS bool
	var connectionLimit int32
	if json.Unmarshal(decoded["oid"], &oidText) != nil ||
		json.Unmarshal(decoded["login"], &login) != nil ||
		json.Unmarshal(decoded["superuser"], &superuser) != nil ||
		json.Unmarshal(decoded["inherit"], &inherit) != nil ||
		json.Unmarshal(decoded["create_role"], &createRole) != nil ||
		json.Unmarshal(decoded["create_db"], &createDB) != nil ||
		json.Unmarshal(decoded["replication"], &replication) != nil ||
		json.Unmarshal(decoded["bypass_rls"], &bypassRLS) != nil ||
		json.Unmarshal(decoded["connection_limit"], &connectionLimit) != nil {
		return schema56PostgresAdminPlaneAuthorityRoleMetadata{},
			fmt.Errorf("%w: role metadata scalar", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	validUntil := "<NULL>"
	if string(decoded["valid_until"]) != "null" {
		if json.Unmarshal(decoded["valid_until"], &validUntil) != nil || validUntil == "" {
			return schema56PostgresAdminPlaneAuthorityRoleMetadata{},
				fmt.Errorf("%w: role metadata valid until", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	oid, err := strconv.ParseUint(oidText, 10, 32)
	if err != nil || oid == 0 || strconv.FormatUint(oid, 10) != oidText {
		return schema56PostgresAdminPlaneAuthorityRoleMetadata{},
			fmt.Errorf("%w: role metadata OID", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return schema56PostgresAdminPlaneAuthorityRoleMetadata{
		binding:         schema56PostgresRoleACLFenceRoleBinding{Name: row[2], OID: uint32(oid)},
		login:           login,
		superuser:       superuser,
		inherit:         inherit,
		createRole:      createRole,
		createDB:        createDB,
		replication:     replication,
		bypassRLS:       bypassRLS,
		connectionLimit: connectionLimit,
		validUntil:      validUntil,
		digest:          schema56CanonicalRowsSHA256([][]string{row}),
	}, nil
}

func schema56PostgresAdminPlaneAuthorityRosterMatchesMetadata(
	row []string,
	metadata schema56PostgresAdminPlaneAuthorityRoleMetadata,
) bool {
	if len(row) != 14 {
		return false
	}
	booleans := []struct {
		cell string
		want bool
	}{
		{row[5], metadata.login},
		{row[6], metadata.superuser},
		{row[7], metadata.createRole},
		{row[8], metadata.createDB},
		{row[9], metadata.replication},
		{row[10], metadata.bypassRLS},
		{row[11], metadata.inherit},
	}
	for _, item := range booleans {
		if (item.cell != "true" && item.cell != "false") || (item.cell == "true") != item.want {
			return false
		}
	}
	connectionLimit, err := strconv.ParseInt(row[12], 10, 32)
	if err != nil || strconv.FormatInt(connectionLimit, 10) != row[12] || int32(connectionLimit) != metadata.connectionLimit {
		return false
	}
	return row[13] == metadata.validUntil
}

func schema56PostgresAdminPlaneAuthorityValidateLoginSources(value string) (map[string]struct{}, error) {
	allowed := map[string]struct{}{
		"fixed": {}, "capability_membership": {}, "finality_attestor": {},
		"discovery_collector": {}, "discovery_aggregator": {}, "discovery_promoter": {},
		"discovery_recovery_v2": {}, "activation": {}, "activation_revoker": {},
		"activation_impact": {}, "dynamic_finality_domain": {},
		"catalog_login_domain_requires_manifest_classification": {},
	}
	sources := strings.Split(value, ",")
	if len(sources) == 0 || !sort.StringsAreSorted(sources) {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	approved := false
	result := make(map[string]struct{}, len(sources))
	for index, source := range sources {
		if source == "" || (index > 0 && source == sources[index-1]) {
			return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		if _, exists := allowed[source]; !exists {
			return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		result[source] = struct{}{}
		if source != "catalog_login_domain_requires_manifest_classification" {
			approved = true
		}
	}
	if !approved {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return result, nil
}

func schema56PostgresAdminPlaneAuthorityWriterPrivilege(value string) bool {
	switch value {
	case "INSERT", "UPDATE", "DELETE", "TRUNCATE":
		return true
	default:
		return false
	}
}

func schema56PostgresAdminPlaneAuthorityRelationPrivilege(value string) bool {
	if schema56PostgresAdminPlaneAuthorityWriterPrivilege(value) {
		return true
	}
	switch value {
	case "SELECT", "REFERENCES", "TRIGGER":
		return true
	default:
		return false
	}
}
