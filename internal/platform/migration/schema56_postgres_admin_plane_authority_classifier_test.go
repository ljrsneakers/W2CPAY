package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneAuthorityClassifierExecutorFake struct {
	observation schema56PostgresAdminPlaneAuthorityObservation
	err         error
	panicValue  any
	trace       func(string)
	calls       int
}

func (fake *schema56PostgresAdminPlaneAuthorityClassifierExecutorFake) DiscoverFreshAuthority(
	_ context.Context,
	plan schema56PostgresAdminPlaneAuthorityClassifierPlan,
) (schema56PostgresAdminPlaneAuthorityObservation, error) {
	fake.calls++
	if fake.trace != nil {
		fake.trace("classifier")
	}
	if fake.panicValue != nil {
		panic(fake.panicValue)
	}
	if plan.queryVersion != schema56PostgresAdminPlaneAuthorityClassifierQueryVersion ||
		plan.policyVersion != schema56PostgresAdminPlaneAuthorityClassifierPolicyVersion ||
		plan.queryManifestSHA256 != schema56PostgresAdminPlaneAuthorityQueryManifestSHA256() ||
		plan.policyManifestSHA256 != schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256() {
		return schema56PostgresAdminPlaneAuthorityObservation{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return fake.observation, fake.err
}

func TestSchema56PostgresAdminPlaneAuthorityClassifierCanonicalAndBound(t *testing.T) {
	roleInput := schema56PostgresRoleACLFenceValidInput(t)
	observation := schema56PostgresAdminPlaneAuthorityValidObservation(roleInput)
	connection, cluster, drain := schema56PostgresAdminPlaneAuthorityValidChainReceipts(t, roleInput)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.exactRosterSHA256 = schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster)
	selector.aclWriterSetSHA256 = schema56PostgresAdminPlaneAuthorityWriterSetSHA256(roleInput)
	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)

	executor := &schema56PostgresAdminPlaneAuthorityClassifierExecutorFake{observation: observation}
	classifier, err := newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(executor)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := classifier.classify(context.Background(), lease, connection, cluster, drain)
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if err := schema56PostgresAdminPlaneAuthorityClassifierValidateReceipt(receipt); err != nil {
		t.Fatalf("validate receipt: %v", err)
	}
	if receipt.outputFenceSHA256 != selector.aclWriterSetSHA256 || executor.calls != 1 ||
		receipt.clusterDrainSHA256 != drain.factsSHA256 ||
		receipt.expectedStoppedAuthorizationGraphRows == 0 {
		t.Fatal("classifier did not bind live output to lease and drain")
	}

	reversed := observation
	reversed.LiveRows = append([][]string(nil), observation.LiveRows...)
	for left, right := 0, len(reversed.LiveRows)-1; left < right; left, right = left+1, right-1 {
		reversed.LiveRows[left], reversed.LiveRows[right] = reversed.LiveRows[right], reversed.LiveRows[left]
	}
	executor.observation = reversed
	second, err := classifier.classify(context.Background(), lease, connection, cluster, drain)
	if err != nil || second.factsSHA256 != receipt.factsSHA256 {
		t.Fatal("catalog row order changed canonical classifier receipt")
	}
}

func TestSchema56PostgresAdminPlaneAuthorityClassifierRefusesIncompleteOrUnknown(t *testing.T) {
	roleInput := schema56PostgresRoleACLFenceValidInput(t)
	valid := schema56PostgresAdminPlaneAuthorityValidObservation(roleInput)
	connection, cluster, drain := schema56PostgresAdminPlaneAuthorityValidChainReceipts(t, roleInput)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.exactRosterSHA256 = schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster)
	selector.aclWriterSetSHA256 = schema56PostgresAdminPlaneAuthorityWriterSetSHA256(roleInput)
	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	tests := []struct {
		name   string
		mutate func(*schema56PostgresAdminPlaneAuthorityObservation)
	}{
		{name: "duplicate row", mutate: func(value *schema56PostgresAdminPlaneAuthorityObservation) {
			value.LiveRows = append(value.LiveRows, append([]string(nil), value.LiveRows[0]...))
		}},
		{name: "OID ABA", mutate: func(value *schema56PostgresAdminPlaneAuthorityObservation) {
			var firstOID string
			for _, row := range value.LiveRows {
				if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" {
					start := strings.Index(row[8], `"oid": "`) + len(`"oid": "`)
					end := start + strings.Index(row[8][start:], `"`)
					firstOID = row[8][start:end]
					break
				}
			}
			for _, row := range value.LiveRows {
				if len(row) != 9 || row[0] != "authorization-graph" || row[1] != "ROLE_ATTRIBUTE" || strings.Contains(row[8], `"oid": "`+firstOID+`"`) {
					continue
				}
				start := strings.Index(row[8], `"oid": "`) + len(`"oid": "`)
				end := start + strings.Index(row[8][start:], `"`)
				row[8] = row[8][:start] + firstOID + row[8][end:]
				return
			}
		}},
		{name: "query drift", mutate: func(value *schema56PostgresAdminPlaneAuthorityObservation) { value.QueryVersion += "-drift" }},
		{name: "malformed empty cell", mutate: func(value *schema56PostgresAdminPlaneAuthorityObservation) { value.LiveRows[0][0] = "" }},
		{name: "missing object class coverage", mutate: func(value *schema56PostgresAdminPlaneAuthorityObservation) {
			for index, row := range value.LiveRows {
				if len(row) == 9 && row[1] == "OBJECT_CLASS_COVERAGE" && row[2] == "subscriptions" {
					value.LiveRows = append(value.LiveRows[:index], value.LiveRows[index+1:]...)
					return
				}
			}
		}},
		{name: "object class policy drift", mutate: func(value *schema56PostgresAdminPlaneAuthorityObservation) {
			for _, row := range value.LiveRows {
				if len(row) == 9 && row[1] == "OBJECT_CLASS_COVERAGE" && row[2] == "extensions" {
					row[6] = "caller-selected-policy"
					return
				}
			}
		}},
		{name: "executor retained object class refusal", mutate: func(value *schema56PostgresAdminPlaneAuthorityObservation) {
			row := []string{
				"authorization-graph", "OBJECT_CLASS_REFUSAL", "large-objects", "16384", "postgres", "", "NONZERO", "false", "{}",
			}
			value.LiveRows = append(value.LiveRows, row)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := schema56PostgresAdminPlaneAuthorityCloneObservation(valid)
			test.mutate(&observation)
			executor := &schema56PostgresAdminPlaneAuthorityClassifierExecutorFake{observation: observation}
			classifier, err := newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(executor)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := classifier.classify(context.Background(), lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
				t.Fatalf("expected classifier refusal, got %v", err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityExtensionInventoryPolicy(t *testing.T) {
	base := schema56PostgresAdminPlaneAuthorityValidObservation(
		schema56PostgresRoleACLFenceValidInput(t),
	).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(base); err != nil {
		t.Fatalf("valid extension inventory rejected: %v", err)
	}
	postgresOwner := schema56PostgresAdminPlaneCloneRows(base)
	for _, row := range postgresOwner {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "EXTENSION_OWNER" {
			row[4] = "postgres"
		}
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(postgresOwner); err != nil {
		t.Fatalf("bootstrap superuser extension owner rejected: %v", err)
	}

	mutateFirst := func(rows [][]string, mutate func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "EXTENSION_OWNER" {
				mutate(row)
				return clone
			}
		}
		t.Fatal("missing extension fixture")
		return nil
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 9 && row[1] == "EXTENSION_OWNER" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[1] == "EXTENSION_OWNER" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "version", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[3] += "-drift" })
		}},
		{name: "owner", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[4] = "w2cpay_api_login" })
		}},
		{name: "namespace", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[5] = "auth" })
		}},
		{name: "relocatable", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) {
				if row[7] == "true" {
					row[7] = "false"
				} else {
					row[7] = "true"
				}
			})
		}},
		{name: "config", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) {
				row[8] = `{"config_present":true,"condition_present":false}`
			})
		}},
		{name: "unknown extension", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"EXTENSION_OWNER", "unknown", "1.0", "postgres", "public", "OWNER", "true",
				`{"config_present":false,"condition_present":false}`,
			))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(
				test.mutate(schema56PostgresAdminPlaneCloneRows(base)),
			); err == nil {
				t.Fatal("extension inventory drift accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityTablespaceInventoryPolicy(t *testing.T) {
	base := schema56PostgresAdminPlaneAuthorityValidObservation(
		schema56PostgresRoleACLFenceValidInput(t),
	).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(base); err != nil {
		t.Fatalf("valid tablespace inventory rejected: %v", err)
	}
	postgresOwner := schema56PostgresAdminPlaneCloneRows(base)
	for _, row := range postgresOwner {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "TABLESPACE_OWNER" {
			row[4], row[5] = "postgres", "postgres"
		}
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(postgresOwner); err != nil {
		t.Fatalf("bootstrap superuser tablespace owner rejected: %v", err)
	}
	mutateFirst := func(rows [][]string, mutate func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "TABLESPACE_OWNER" {
				mutate(row)
				return clone
			}
		}
		t.Fatal("missing tablespace fixture")
		return nil
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 9 && row[1] == "TABLESPACE_OWNER" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[1] == "TABLESPACE_OWNER" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "unknown", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[2] = "unapproved" })
		}},
		{name: "owner", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[4], row[5] = "w2cpay_api_login", "w2cpay_api_login" })
		}},
		{name: "owner mismatch", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[5] = "postgres" })
		}},
		{name: "options", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[8] = `{"options_present":true}` })
		}},
		{name: "explicit ACL", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"TABLESPACE_ACL", "pg_default", "<EMPTY>", "postgres", "w2cpay_api_login",
				"CREATE", "false", `{}`,
			))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(
				test.mutate(schema56PostgresAdminPlaneCloneRows(base)),
			); err == nil {
				t.Fatal("tablespace inventory drift accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityLanguageInventoryPolicy(t *testing.T) {
	base := schema56PostgresAdminPlaneAuthorityValidObservation(
		schema56PostgresRoleACLFenceValidInput(t),
	).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(base); err != nil {
		t.Fatalf("valid language inventory rejected: %v", err)
	}
	ownerDomain := schema56PostgresAdminPlaneCloneRows(base)
	for _, row := range ownerDomain {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "LANGUAGE_OWNER" {
			row[4], row[5] = schema56PostgresExpectedMigrationRole, schema56PostgresExpectedMigrationRole
		}
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(ownerDomain); err != nil {
		t.Fatalf("migration-owner language inventory rejected: %v", err)
	}

	mutateFirst := func(rows [][]string, mutate func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "LANGUAGE_OWNER" {
				mutate(row)
				return clone
			}
		}
		t.Fatal("missing language fixture")
		return nil
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 9 && row[1] == "LANGUAGE_OWNER" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[1] == "LANGUAGE_OWNER" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "unknown", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[2] = "unapproved" })
		}},
		{name: "owner", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[4], row[5] = "w2cpay_api_login", "w2cpay_api_login" })
		}},
		{name: "trusted", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) {
				row[8] = strings.Replace(row[8], `"trusted":false`, `"trusted":true`, 1)
			})
		}},
		{name: "handler", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) {
				row[8] = strings.Replace(row[8], `"handler":"0"`, `"handler":"1"`, 1)
			})
		}},
		{name: "validator", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) {
				row[8] = strings.Replace(row[8], `"validator":"2246"`, `"validator":"0"`, 1)
			})
		}},
		{name: "explicit ACL", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"LANGUAGE_ACL", "plpgsql", "<EMPTY>", schema56PostgresExpectedMigrationRole,
				"w2cpay_api_login", "USAGE", "false", `{}`,
			))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(
				test.mutate(schema56PostgresAdminPlaneCloneRows(base)),
			); err == nil {
				t.Fatal("language inventory drift accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityTypeInventoryPolicy(t *testing.T) {
	base := schema56PostgresAdminPlaneAuthorityValidObservation(
		schema56PostgresRoleACLFenceValidInput(t),
	).LiveRows
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(base); err != nil {
		t.Fatalf("valid type inventory rejected: %v", err)
	}
	ownerDomain := schema56PostgresAdminPlaneCloneRows(base)
	for _, row := range ownerDomain {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "TYPE_OWNER" {
			row[4], row[5] = "postgres", "postgres"
		}
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(ownerDomain); err != nil {
		t.Fatalf("bootstrap-owner type inventory rejected: %v", err)
	}

	mutateFirst := func(rows [][]string, mutate func([]string)) [][]string {
		clone := schema56PostgresAdminPlaneCloneRows(rows)
		for _, row := range clone {
			if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "TYPE_OWNER" {
				mutate(row)
				return clone
			}
		}
		t.Fatal("missing type fixture")
		return nil
	}
	tests := []struct {
		name   string
		mutate func([][]string) [][]string
	}{
		{name: "missing", mutate: func(rows [][]string) [][]string {
			for index, row := range rows {
				if len(row) == 9 && row[1] == "TYPE_OWNER" {
					return append(rows[:index], rows[index+1:]...)
				}
			}
			return rows
		}},
		{name: "duplicate", mutate: func(rows [][]string) [][]string {
			for _, row := range rows {
				if len(row) == 9 && row[1] == "TYPE_OWNER" {
					return append(rows, append([]string(nil), row...))
				}
			}
			return rows
		}},
		{name: "identity", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[2] = "public.unapproved" })
		}},
		{name: "extension", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[3] = "pgcrypto" })
		}},
		{name: "owner", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[4], row[5] = "w2cpay_api_login", "w2cpay_api_login" })
		}},
		{name: "kind", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[8] = strings.Replace(row[8], `"kind":"b"`, `"kind":"d"`, 1) })
		}},
		{name: "category", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[8] = strings.Replace(row[8], `"category":"S"`, `"category":"U"`, 1) })
		}},
		{name: "namespace", mutate: func(rows [][]string) [][]string {
			return mutateFirst(rows, func(row []string) { row[8] = strings.Replace(row[8], `"namespace":"public"`, `"namespace":"auth"`, 1) })
		}},
		{name: "explicit ACL", mutate: func(rows [][]string) [][]string {
			return append(rows, schema56PostgresAdminPlaneProjectorGraphRow(
				"TYPE_ACL", "public.citext", "citext", schema56PostgresExpectedMigrationRole,
				"w2cpay_api_login", "USAGE", "false", `{"namespace":"public"}`,
			))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(
				test.mutate(schema56PostgresAdminPlaneCloneRows(base)),
			); err == nil {
				t.Fatal("type inventory drift accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneAuthorityClassifierReceiptRejectsTamper(t *testing.T) {
	roleInput := schema56PostgresRoleACLFenceValidInput(t)
	connection, cluster, drain := schema56PostgresAdminPlaneAuthorityValidChainReceipts(t, roleInput)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.exactRosterSHA256 = schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster)
	selector.aclWriterSetSHA256 = schema56PostgresAdminPlaneAuthorityWriterSetSHA256(roleInput)
	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	executor := &schema56PostgresAdminPlaneAuthorityClassifierExecutorFake{observation: schema56PostgresAdminPlaneAuthorityValidObservation(roleInput)}
	classifier, _ := newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(executor)
	receipt, err := classifier.classify(context.Background(), lease, connection, cluster, drain)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*schema56PostgresAdminPlaneAuthorityClassifierReceipt){
		func(value *schema56PostgresAdminPlaneAuthorityClassifierReceipt) { value.liveRowsSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneAuthorityClassifierReceipt) { value.decisionsSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneAuthorityClassifierReceipt) {
			value.policyManifestSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneAuthorityClassifierReceipt) { value.unknownRowsSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneAuthorityClassifierReceipt) { value.queryVersion += "x" },
		func(value *schema56PostgresAdminPlaneAuthorityClassifierReceipt) { value.clusterDrainSHA256[0] ^= 0xff },
		func(value *schema56PostgresAdminPlaneAuthorityClassifierReceipt) { value.writerLogins[0].OID++ },
		func(value *schema56PostgresAdminPlaneAuthorityClassifierReceipt) { value.factsSHA256[0] ^= 0xff },
	}
	for index, mutate := range mutations {
		tampered := receipt
		tampered.writerLogins = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.writerLogins...)
		mutate(&tampered)
		if err := schema56PostgresAdminPlaneAuthorityClassifierValidateReceipt(tampered); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
			t.Fatalf("tamper %d accepted: %v", index, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityClassifierDiscoveryErrorHasNoReceipt(t *testing.T) {
	roleInput := schema56PostgresRoleACLFenceValidInput(t)
	connection, cluster, drain := schema56PostgresAdminPlaneAuthorityValidChainReceipts(t, roleInput)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.exactRosterSHA256 = schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster)
	selector.aclWriterSetSHA256 = schema56PostgresAdminPlaneAuthorityWriterSetSHA256(roleInput)
	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	discoveryErr := errors.New("unresolved live catalog row")
	executor := &schema56PostgresAdminPlaneAuthorityClassifierExecutorFake{err: discoveryErr}
	classifier, err := newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(executor)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := classifier.classify(context.Background(), lease, connection, cluster, drain)
	if !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) ||
		receipt.targetDatabaseOID != 0 || receipt.factsSHA256 != ([sha256.Size]byte{}) || executor.calls != 1 {
		t.Fatalf("discovery error escaped fail-closed: receipt=%+v calls=%d err=%v", receipt, executor.calls, err)
	}
}

func schema56PostgresAdminPlaneAuthorityValidObservation(
	input schema56PostgresRoleACLFenceInput,
) schema56PostgresAdminPlaneAuthorityObservation {
	observation := schema56PostgresAdminPlaneAuthorityObservation{
		QueryVersion: schema56PostgresAdminPlaneAuthorityClassifierQueryVersion,
		LiveRows:     schema56PostgresAdminPlaneProjectorRoleRows(input),
	}
	for _, relation := range schema56ProtectedRelationInventory() {
		observation.LiveRows = append(observation.LiveRows, []string{
			"relation-acl-inventory", relation, relation, "w2cpay_table_owner", "r", "false", "false",
			`[["w2cpay_table_owner", "w2cpay_table_owner", "SELECT", false]]`,
		})
		observation.LiveRows = append(observation.LiveRows,
			[]string{"column-sequence-default-acl", "relation_column", relation, "id", `[]`},
			schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_OWNER", relation, "<EMPTY>", "w2cpay_table_owner", "w2cpay_table_owner",
				"OWNER", "true", `{"relkind": "r", "row_security": false, "force_row_security": false}`,
			),
			schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_ACL", relation, "<EMPTY>", "w2cpay_table_owner", "w2cpay_table_owner",
				"SELECT", "false", `{}`,
			),
		)
	}
	observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
		"DATABASE_OWNER", input.TargetDatabaseName, "<EMPTY>", schema56PostgresExpectedMigrationRole,
		schema56PostgresExpectedMigrationRole, "OWNER", "true", `{"allow_connections": false}`,
	))
	observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
		"ROLE_MEMBERSHIP", "w2cpay_watcher", "<EMPTY>", schema56PostgresExpectedMigrationRole,
		"w2cpay_matcher", "SET_ROLE", "false",
		`{"admin_option": false, "inherit_option": false, "set_option": false}`,
	))
	observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
		"ROLE_MEMBERSHIP", "pg_read_all_settings", "<EMPTY>", "postgres",
		schema56PostgresExpectedMigrationRole, "SET_ROLE", "false",
		`{"admin_option": false, "inherit_option": true, "set_option": true}`,
	))
	managedRoles := append(
		append(
			append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.IsolatedObjectOwners...),
			input.WriterCapabilities...,
		),
		input.WriterLogins...,
	)
	managedRoles = append(managedRoles, input.DirectACLGrantees...)
	for _, binding := range managedRoles {
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_MEMBERSHIP", binding.Name, "<EMPTY>", "postgres",
			schema56PostgresExpectedMigrationRole, "SET_ROLE", "true",
			`{"admin_option": true, "inherit_option": false, "set_option": false}`,
		))
	}
	nonWriterRoles := []string{
		"w2cpay_auth", "w2cpay_backup", "w2cpay_bootstrap", "w2cpay_rate_ingestor", "w2cpay_readonly",
	}
	for index, role := range nonWriterRoles {
		validUntilJSON := "null"
		if role == "w2cpay_auth" || role == "w2cpay_rate_ingestor" {
			validUntilJSON = `"infinity"`
		}
		observation.LiveRows = append(observation.LiveRows,
			schema56PostgresAdminPlaneProjectorGraphRow(
				"ROLE_ATTRIBUTE", role, "<EMPTY>", "<EMPTY>", role, "ATTRIBUTES", "false",
				fmt.Sprintf(
					`{"bypass_rls":false,"connection_limit":-1,"create_db":false,"create_role":false,"inherit":false,"login":false,"oid":"%d","replication":false,"superuser":false,"valid_until":%s}`,
					900001+index, validUntilJSON,
				),
			),
			schema56PostgresAdminPlaneProjectorGraphRow(
				"ROLE_SETTING", role, "*", "<EMPTY>", role, "SET", "false",
				schema56PostgresAdminPlaneAuthorityNonWriterRoleSettings()[role],
			),
		)
	}
	retainedRoleNames := make([]string, 0, len(schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes()))
	for role := range schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes() {
		retainedRoleNames = append(retainedRoleNames, role)
	}
	sort.Strings(retainedRoleNames)
	for index, role := range retainedRoleNames {
		if _, alreadyAdded := schema56PostgresAdminPlaneAuthorityNonWriterRoleSettings()[role]; alreadyAdded {
			continue
		}
		policy := schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes()[role]
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
			"ROLE_ATTRIBUTE", role, "<EMPTY>", "<EMPTY>", role, "ATTRIBUTES", "false",
			fmt.Sprintf(
				`{"bypass_rls":false,"connection_limit":-1,"create_db":false,"create_role":false,"inherit":%t,"login":false,"oid":"%d","replication":false,"superuser":false,"valid_until":null}`,
				policy.inherit, 910001+index,
			),
		))
	}
	observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
		"ROLE_ATTRIBUTE", "postgres", "<EMPTY>", "<EMPTY>", "postgres", "ATTRIBUTES", "false",
		`{"bypass_rls":true,"connection_limit":-1,"create_db":true,"create_role":true,"inherit":true,"login":true,"oid":"10","replication":true,"superuser":true,"valid_until":null}`,
	))
	for schema, owner := range schema56PostgresAdminPlaneAuthoritySchemaOwners() {
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
			"SCHEMA_OWNER", schema, "<EMPTY>", owner, owner, "OWNER", "true", `{}`,
		))
		for _, privilege := range []string{"CREATE", "USAGE"} {
			observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
				"SCHEMA_ACL", schema, "<EMPTY>", owner, owner, privilege, "false", `{}`,
			))
		}
	}
	for view, owner := range schema56PostgresAdminPlaneAuthorityViewOwners() {
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_OWNER", view, "<EMPTY>", owner, owner, "OWNER", "true",
			`{"relkind":"v","row_security":false,"force_row_security":false}`,
		))
		for _, privilege := range []string{"DELETE", "INSERT", "REFERENCES", "SELECT", "TRIGGER", "TRUNCATE", "UPDATE"} {
			observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
				"RELATION_ACL", view, "<EMPTY>", owner, owner, privilege, "false", `{}`,
			))
		}
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
			"RELATION_ACL", view, "<EMPTY>", owner, "w2cpay_backup", "SELECT", "false", `{}`,
		))
	}
	databaseACL := `[["w2cpay_owner","PUBLIC","CONNECT",false],["w2cpay_owner","PUBLIC","TEMPORARY",false],["w2cpay_owner","w2cpay_owner","CONNECT",false],["w2cpay_owner","w2cpay_owner","CREATE",false],["w2cpay_owner","w2cpay_owner","TEMPORARY",false]]`
	for _, tuple := range []struct {
		grantee, privilege string
	}{
		{grantee: "PUBLIC", privilege: "CONNECT"},
		{grantee: "PUBLIC", privilege: "TEMPORARY"},
		{grantee: schema56PostgresExpectedMigrationRole, privilege: "CONNECT"},
		{grantee: schema56PostgresExpectedMigrationRole, privilege: "CREATE"},
		{grantee: schema56PostgresExpectedMigrationRole, privilege: "TEMPORARY"},
	} {
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
			"DATABASE_ACL", input.TargetDatabaseName, "<EMPTY>", schema56PostgresExpectedMigrationRole,
			tuple.grantee, tuple.privilege, "false", `{}`,
		))
	}
	directGrantees := make(map[string]struct{}, len(input.DirectACLGrantees))
	for _, binding := range input.DirectACLGrantees {
		directGrantees[binding.Name] = struct{}{}
	}
	for _, row := range observation.LiveRows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_ATTRIBUTE" {
			if _, direct := directGrantees[row[2]]; direct {
				row[8] = strings.Replace(row[8], `"login": true`, `"login": false`, 1)
			}
		}
	}
	bindings := []schema56PostgresRoleACLFenceRoleBinding{input.MigrationOwner}
	bindings = append(bindings, input.IsolatedObjectOwners...)
	bindings = append(bindings, input.WriterCapabilities...)
	bindings = append(bindings, input.WriterLogins...)
	bindings = append(bindings, input.DirectACLGrantees...)
	for _, binding := range bindings {
		_, direct := directGrantees[binding.Name]
		observation.LiveRows = append(observation.LiveRows, []string{
			"database-admission", binding.Name, fmt.Sprintf("%t", !direct), "true",
			input.TargetDatabaseName, databaseACL,
		})
	}
	for _, role := range retainedRoleNames {
		observation.LiveRows = append(observation.LiveRows, []string{
			"database-admission", role, "false", "true", input.TargetDatabaseName, databaseACL,
		})
	}
	observation.LiveRows = append(observation.LiveRows, []string{
		"database-admission", "postgres", "true", "true", input.TargetDatabaseName, databaseACL,
	})
	for _, binding := range input.WriterCapabilities {
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneAuthorityRosterRow(
			"CAPABILITY", binding, "capability_manifest", true,
		))
	}
	fixedLogins := make(map[string]struct{}, len(schema56FixedWriterLoginInventory()))
	for _, name := range schema56FixedWriterLoginInventory() {
		fixedLogins[name] = struct{}{}
	}
	for _, binding := range input.WriterLogins {
		source := "dynamic_finality_domain"
		if _, fixed := fixedLogins[binding.Name]; fixed {
			source = "fixed"
		}
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneAuthorityRosterRow(
			"LOGIN", binding, source, true,
		))
	}
	for _, binding := range input.DirectACLGrantees {
		identity := schema56MinimumWriterFunctionABI()[0].Identity
		observation.LiveRows = append(observation.LiveRows, []string{
			"function-acl-discovery", identity,
			binding.Name, "EXECUTE", "false", "false",
		})
		observation.LiveRows = append(observation.LiveRows, []string{
			"live-function-execution", identity, "w2cpay_state_owner", "false",
			binding.Name, "EXECUTE", "false", "false",
		})
		observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneProjectorGraphRow(
			"FUNCTION_ACL", identity, "<EMPTY>", "w2cpay_state_owner", binding.Name,
			"EXECUTE", "false", `{"security_definer": false}`,
		))
	}
	defaultACLs := schema56PostgresAdminPlaneAuthorityDefaultACLs()
	defaultACLIdentities := make([]string, 0, len(defaultACLs))
	for identity := range defaultACLs {
		defaultACLIdentities = append(defaultACLIdentities, identity)
	}
	sort.Strings(defaultACLIdentities)
	for _, identity := range defaultACLIdentities {
		tuple := defaultACLs[identity]
		observation.LiveRows = append(observation.LiveRows,
			[]string{
				"column-sequence-default-acl", "default_acl", identity, "<NULL>",
				fmt.Sprintf(`[[%q,%q,%q,false]]`, tuple.grantor, tuple.grantee, tuple.privilege),
			},
			schema56PostgresAdminPlaneProjectorGraphRow(
				"DEFAULT_ACL", identity, "<EMPTY>", tuple.grantor, tuple.grantee,
				tuple.privilege, "false", `{}`,
			),
		)
	}
	observation.LiveRows = append(observation.LiveRows, schema56PostgresAdminPlaneObjectClassCoverageRows()...)
	observation.LiveRows = append(observation.LiveRows,
		schema56PostgresAdminPlaneProjectorGraphRow(
			"EXTENSION_OWNER", "plpgsql", "1.0", "w2cpay_owner", "pg_catalog", "OWNER", "false",
			`{"config_present":false,"condition_present":false}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"EXTENSION_OWNER", "citext", "1.6", "w2cpay_owner", "public", "OWNER", "true",
			`{"config_present":false,"condition_present":false}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"EXTENSION_OWNER", "pgcrypto", "1.3", "w2cpay_owner", "public", "OWNER", "true",
			`{"config_present":false,"condition_present":false}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"TABLESPACE_OWNER", "pg_default", "<EMPTY>", "w2cpay_owner", "w2cpay_owner", "OWNER", "true",
			`{"options_present":false}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"TABLESPACE_OWNER", "pg_global", "<EMPTY>", "w2cpay_owner", "w2cpay_owner", "OWNER", "true",
			`{"options_present":false}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"LANGUAGE_OWNER", "internal", "<EMPTY>", "postgres", "postgres", "OWNER", "true",
			`{"handler":"0","inline":"0","procedural":false,"trusted":false,"validator":"2246"}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"LANGUAGE_OWNER", "c", "<EMPTY>", "postgres", "postgres", "OWNER", "true",
			`{"handler":"0","inline":"0","procedural":false,"trusted":false,"validator":"2247"}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"LANGUAGE_OWNER", "sql", "<EMPTY>", "postgres", "postgres", "OWNER", "true",
			`{"handler":"0","inline":"0","procedural":false,"trusted":true,"validator":"2248"}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"LANGUAGE_OWNER", "plpgsql", "<EMPTY>", "w2cpay_owner", "w2cpay_owner", "OWNER", "true",
			`{"handler":"13563","inline":"13564","procedural":true,"trusted":true,"validator":"13565"}`,
		),
		schema56PostgresAdminPlaneProjectorGraphRow(
			"TYPE_OWNER", "public.citext", "citext", "w2cpay_owner", "w2cpay_owner", "OWNER", "true",
			`{"category":"S","kind":"b","namespace":"public"}`,
		),
	)
	return observation
}

func schema56PostgresAdminPlaneAuthorityRosterRow(
	kind string,
	binding schema56PostgresRoleACLFenceRoleBinding,
	sources string,
	login bool,
) []string {
	return []string{
		"resolve-writer-roster", kind, binding.Name, sources, fmt.Sprintf("%d", binding.OID),
		fmt.Sprintf("%t", login), "true", "true", "true", "true", "true", "true", "5", "<NULL>",
	}
}

func schema56PostgresAdminPlaneAuthorityWriterSetSHA256(
	input schema56PostgresRoleACLFenceInput,
) [sha256.Size]byte {
	receipt := schema56PostgresAdminPlaneAuthorityCanonicalizeReceipt(
		schema56PostgresAdminPlaneAuthorityClassifierReceipt{
			migrationOwner:       input.MigrationOwner,
			isolatedObjectOwners: input.IsolatedObjectOwners,
			writerCapabilities:   input.WriterCapabilities,
			writerLogins:         input.WriterLogins,
			directACLGrantees:    input.DirectACLGrantees,
		},
	)
	return schema56PostgresAdminPlaneAuthorityOutputFenceSHA256(receipt)
}

func schema56PostgresAdminPlaneAuthorityValidChainReceipts(
	t *testing.T,
	roleInput schema56PostgresRoleACLFenceInput,
) (
	schema56DatabaseConnectionFenceReceipt,
	schema56PostgresClusterAdmissionFenceReceipt,
	schema56PostgresClusterBackendDrainReceipt,
) {
	t.Helper()
	cluster := schema56PostgresClusterAdmissionFenceUnitValidReceipt(t)
	connection := cluster.targetConnectionFenceReceipt
	hostAdmin, hostAdminSHA256 := schema56PostgresClusterBackendDrainHostAdminForTest(cluster, 5691)
	drainInput := schema56PostgresClusterBackendDrainInput{
		ClusterAdmissionFenceReceipt: cluster,
		OuterOperationLock:           roleInput.OuterOperationLock,
		MigrationDriver:              roleInput.MigrationDriver,
		HostAdminSession:             hostAdmin,
		HostAdminSessionSHA256:       hostAdminSHA256,
	}
	drain, err := schema56PostgresClusterBackendDrainApply(
		context.Background(),
		drainInput,
		schema56PostgresClusterBackendDrainTwoZeroExecutor(drainInput, schema56PostgresClusterBackendDrainTestTime()),
	)
	if err != nil {
		t.Fatal(err)
	}
	return connection, cluster, drain
}

func schema56PostgresAdminPlaneAuthorityCloneObservation(
	input schema56PostgresAdminPlaneAuthorityObservation,
) schema56PostgresAdminPlaneAuthorityObservation {
	clone := input
	clone.LiveRows = make([][]string, len(input.LiveRows))
	for i := range input.LiveRows {
		clone.LiveRows[i] = append([]string(nil), input.LiveRows[i]...)
	}
	return clone
}
