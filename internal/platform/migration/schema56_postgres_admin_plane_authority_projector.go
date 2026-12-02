package migration

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// schema56PostgresAdminPlaneStoppedGraphProjection is a deterministic model
// of the exact catalog rows left by schema56PostgresRoleACLFenceBuildMutation.
// It is comparison material only. It neither classifies live authority nor
// authorizes the Role/ACL mutation.
type schema56PostgresAdminPlaneStoppedGraphProjection struct {
	canonicalRows [][]string
	rowCount      uint64
	sha256        [sha256.Size]byte
}

// schema56PostgresAdminPlaneAuthorityProjectStoppedGraph applies the frozen
// Role/ACL mutation semantics to the raw eight-column authorization-graph
// inventory. Inventory cells use <NULL> and <EMPTY>, matching the classifier
// executor ABI. The result is the exact one-column jsonb_build_array text stream
// consumed by the Role/ACL truth plan.
func schema56PostgresAdminPlaneAuthorityProjectStoppedGraph(
	input schema56PostgresRoleACLFenceInput,
	liveRows [][]string,
) (schema56PostgresAdminPlaneStoppedGraphProjection, error) {
	inventoryRows, functionSet, inventoryErr := schema56PostgresAdminPlaneProjectionInventory(liveRows)
	if inventoryErr != nil {
		return schema56PostgresAdminPlaneStoppedGraphProjection{}, inventoryErr
	}
	if len(inventoryRows) == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(input.TargetDatabaseName) ||
		schema56PostgresAdminPlaneAuthorityValidateBindings(input) != nil {
		return schema56PostgresAdminPlaneStoppedGraphProjection{},
			schema56PostgresAdminPlaneProjectionRefusal("input")
	}

	type rolePolicy struct {
		oid             uint32
		fullIsolation   bool
		resetSettings   bool
		revokeConnect   bool
		revokeObjectACL bool
	}
	rolePolicies := make(map[string]rolePolicy)
	addRole := func(binding schema56PostgresRoleACLFenceRoleBinding, policy rolePolicy) error {
		if binding.OID == 0 || !schema56RoleNamePattern.MatchString(binding.Name) {
			return errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		if _, exists := rolePolicies[binding.Name]; exists {
			return errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		for _, existing := range rolePolicies {
			if existing.oid == binding.OID {
				return errSchema56PostgresAdminPlaneAuthorityClassifier
			}
		}
		policy.oid = binding.OID
		rolePolicies[binding.Name] = policy
		return nil
	}
	if addRole(input.MigrationOwner, rolePolicy{fullIsolation: true, resetSettings: true, revokeConnect: true}) != nil {
		return schema56PostgresAdminPlaneStoppedGraphProjection{},
			schema56PostgresAdminPlaneProjectionRefusal("migration role")
	}
	for _, binding := range input.IsolatedObjectOwners {
		if addRole(binding, rolePolicy{fullIsolation: true, resetSettings: true}) != nil {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal("object owner")
		}
	}
	for _, binding := range input.WriterCapabilities {
		if addRole(binding, rolePolicy{
			fullIsolation: true, resetSettings: true,
			revokeConnect: true, revokeObjectACL: true,
		}) != nil {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal("capability")
		}
	}
	for _, binding := range input.WriterLogins {
		if addRole(binding, rolePolicy{
			fullIsolation: true, resetSettings: true,
			revokeConnect: true, revokeObjectACL: true,
		}) != nil {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal("writer login")
		}
	}
	for _, binding := range input.DirectACLGrantees {
		if addRole(binding, rolePolicy{revokeObjectACL: true}) != nil {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal("direct grantee")
		}
	}

	relationSet := make(map[string]struct{}, len(schema56ProtectedRelationInventory()))
	for _, relation := range schema56ProtectedRelationInventory() {
		relationSet[relation] = struct{}{}
	}

	seenInputRows := make(map[[sha256.Size]byte]struct{}, len(inventoryRows))
	seenRoleAttributes := make(map[string]uint32, len(rolePolicies))
	projectedRows := make([][]string, 0, len(inventoryRows))
	for rowIndex, original := range inventoryRows {
		if len(original) != 8 {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal(fmt.Sprintf("row %d columns", rowIndex))
		}
		row := append([]string(nil), original...)
		for _, cell := range row {
			if cell == "" || !utf8.ValidString(cell) || len(cell) > 1<<20 {
				return schema56PostgresAdminPlaneStoppedGraphProjection{},
					schema56PostgresAdminPlaneProjectionRefusal(fmt.Sprintf("row %d cell", rowIndex))
			}
		}
		if row[6] != "true" && row[6] != "false" {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal(fmt.Sprintf("row %d boolean", rowIndex))
		}
		inputDigest := schema56CanonicalRowsSHA256([][]string{row})
		if _, exists := seenInputRows[inputDigest]; exists {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal(fmt.Sprintf("row %d duplicate", rowIndex))
		}
		seenInputRows[inputDigest] = struct{}{}

		policy, classifiedRole := rolePolicies[schema56PostgresAdminPlaneGraphString(row[1])]
		remove := false
		switch row[0] {
		case "ROLE_ATTRIBUTE":
			if classifiedRole {
				name := schema56PostgresAdminPlaneGraphString(row[1])
				if schema56PostgresAdminPlaneGraphString(row[4]) != name ||
					schema56PostgresAdminPlaneGraphString(row[2]) != "" ||
					schema56PostgresAdminPlaneGraphString(row[3]) != "" ||
					row[5] != "ATTRIBUTES" || row[6] != "false" ||
					seenRoleAttributes[name] != 0 {
					return schema56PostgresAdminPlaneStoppedGraphProjection{},
						schema56PostgresAdminPlaneProjectionRefusal("role row " + name)
				}
				metadata, err := schema56PostgresAdminPlaneProjectRoleMetadata(
					row[7], policy.oid, policy.resetSettings, policy.fullIsolation,
				)
				if err != nil {
					return schema56PostgresAdminPlaneStoppedGraphProjection{},
						fmt.Errorf("%w: projector role metadata %s", err, name)
				}
				row[7] = metadata
				seenRoleAttributes[name] = policy.oid
			}
		case "ROLE_SETTING":
			name := schema56PostgresAdminPlaneGraphString(row[1])
			settingPolicy, exists := rolePolicies[name]
			settingDatabase := schema56PostgresAdminPlaneGraphString(row[2])
			remove = exists && settingPolicy.resetSettings &&
				schema56PostgresAdminPlaneGraphString(row[4]) == name &&
				(settingDatabase == "*" || settingDatabase == input.TargetDatabaseName)
		case "DATABASE_ACL":
			grantee := schema56PostgresAdminPlaneGraphString(row[4])
			granteePolicy, exists := rolePolicies[grantee]
			remove = schema56PostgresAdminPlaneGraphString(row[1]) == input.TargetDatabaseName &&
				row[5] == "CONNECT" &&
				(grantee == "PUBLIC" || (exists && granteePolicy.revokeConnect))
		case "FUNCTION_ACL":
			grantee := schema56PostgresAdminPlaneGraphString(row[4])
			granteePolicy, exists := rolePolicies[grantee]
			_, protected := functionSet[schema56PostgresAdminPlaneGraphString(row[1])]
			remove = protected && row[5] == "EXECUTE" &&
				(grantee == "PUBLIC" || (exists && granteePolicy.revokeObjectACL))
		case "RELATION_ACL":
			grantee := schema56PostgresAdminPlaneGraphString(row[4])
			granteePolicy, exists := rolePolicies[grantee]
			_, protected := relationSet[schema56PostgresAdminPlaneGraphString(row[1])]
			switch row[5] {
			case "INSERT", "UPDATE", "DELETE", "TRUNCATE":
				remove = protected &&
					(grantee == "PUBLIC" || (exists && granteePolicy.revokeObjectACL))
			}
		}
		if !remove {
			projectedRows = append(projectedRows, row)
		}
	}
	if len(seenRoleAttributes) != len(rolePolicies) {
		return schema56PostgresAdminPlaneStoppedGraphProjection{},
			schema56PostgresAdminPlaneProjectionRefusal(
				fmt.Sprintf("role coverage %d/%d", len(seenRoleAttributes), len(rolePolicies)),
			)
	}
	for name, policy := range rolePolicies {
		if seenRoleAttributes[name] != policy.oid {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal("role coverage " + name)
		}
	}

	sort.Slice(projectedRows, func(i, j int) bool {
		return schema56PostgresAdminPlaneGraphRowLess(projectedRows[i], projectedRows[j])
	})
	canonicalRows := make([][]string, 0, len(projectedRows))
	seenProjected := make(map[[sha256.Size]byte]struct{}, len(projectedRows))
	for _, row := range projectedRows {
		canonicalRow, err := schema56PostgresAdminPlaneGraphCanonicalJSON(row)
		if err != nil {
			return schema56PostgresAdminPlaneStoppedGraphProjection{}, err
		}
		digest := schema56CanonicalRowsSHA256([][]string{{canonicalRow}})
		if _, exists := seenProjected[digest]; exists {
			return schema56PostgresAdminPlaneStoppedGraphProjection{},
				schema56PostgresAdminPlaneProjectionRefusal("projected duplicate")
		}
		seenProjected[digest] = struct{}{}
		canonicalRows = append(canonicalRows, []string{canonicalRow})
	}
	if len(canonicalRows) == 0 {
		return schema56PostgresAdminPlaneStoppedGraphProjection{},
			schema56PostgresAdminPlaneProjectionRefusal("empty output")
	}
	return schema56PostgresAdminPlaneStoppedGraphProjection{
		canonicalRows: canonicalRows,
		rowCount:      uint64(len(canonicalRows)),
		sha256:        schema56CanonicalRowsSHA256(canonicalRows),
	}, nil
}

func schema56PostgresAdminPlaneProjectionInventory(
	liveRows [][]string,
) ([][]string, map[string]struct{}, error) {
	expectedFunctions := make(map[string]struct{}, len(schema56MinimumWriterFunctionABI()))
	for _, function := range schema56MinimumWriterFunctionABI() {
		expectedFunctions[function.Identity] = struct{}{}
	}
	seenFunctions := make(map[string]struct{}, len(expectedFunctions))
	canonicalFunctions := make(map[string]struct{}, len(expectedFunctions))
	graphRows := make([][]string, 0, len(liveRows))
	for rowIndex, row := range liveRows {
		if len(row) == 0 {
			return nil, nil, schema56PostgresAdminPlaneProjectionRefusal(
				fmt.Sprintf("live row %d shape", rowIndex),
			)
		}
		switch row[0] {
		case "function-inventory":
			if len(row) != 12 {
				return nil, nil, schema56PostgresAdminPlaneProjectionRefusal(
					fmt.Sprintf("function row %d columns", rowIndex),
				)
			}
			expectedIdentity := row[1]
			if _, expected := expectedFunctions[expectedIdentity]; !expected ||
				row[2] == "<NULL>" || row[2] == "<EMPTY>" ||
				row[3] == "<NULL>" || row[3] == "<EMPTY>" {
				return nil, nil, schema56PostgresAdminPlaneProjectionRefusal("function binding")
			}
			if _, duplicate := seenFunctions[expectedIdentity]; duplicate {
				return nil, nil, schema56PostgresAdminPlaneProjectionRefusal("function duplicate expected")
			}
			if _, duplicate := canonicalFunctions[row[3]]; duplicate {
				return nil, nil, schema56PostgresAdminPlaneProjectionRefusal("function duplicate canonical")
			}
			seenFunctions[expectedIdentity] = struct{}{}
			canonicalFunctions[row[3]] = struct{}{}
		case "authorization-graph":
			if len(row) != 9 {
				return nil, nil, schema56PostgresAdminPlaneProjectionRefusal(
					fmt.Sprintf("graph row %d columns", rowIndex),
				)
			}
			graphRows = append(graphRows, append([]string(nil), row[1:]...))
		}
	}
	if len(seenFunctions) != len(expectedFunctions) || len(graphRows) == 0 {
		return nil, nil, schema56PostgresAdminPlaneProjectionRefusal(
			fmt.Sprintf("inventory coverage functions=%d/%d graph=%d", len(seenFunctions), len(expectedFunctions), len(graphRows)),
		)
	}
	return graphRows, canonicalFunctions, nil
}

func schema56PostgresAdminPlaneProjectionRefusal(stage string) error {
	return fmt.Errorf("%w: projector %s", errSchema56PostgresAdminPlaneAuthorityClassifier, stage)
}

func schema56PostgresAdminPlaneProjectRoleMetadata(
	metadata string,
	expectedOID uint32,
	normalizeRole bool,
	fullIsolation bool,
) (string, error) {
	var decoded map[string]json.RawMessage
	if metadata == "<NULL>" || metadata == "<EMPTY>" ||
		json.Unmarshal([]byte(metadata), &decoded) != nil {
		return "", schema56PostgresAdminPlaneProjectionRefusal("metadata json")
	}
	required := []string{
		"oid", "login", "superuser", "inherit", "create_role", "create_db",
		"replication", "bypass_rls", "connection_limit", "valid_until",
	}
	if len(decoded) != len(required) {
		return "", schema56PostgresAdminPlaneProjectionRefusal("metadata key count")
	}
	for _, key := range required {
		if _, exists := decoded[key]; !exists {
			return "", schema56PostgresAdminPlaneProjectionRefusal("metadata missing " + key)
		}
	}
	var oidText string
	if json.Unmarshal(decoded["oid"], &oidText) != nil {
		return "", schema56PostgresAdminPlaneProjectionRefusal("metadata oid encoding")
	}
	oid, oidErr := strconv.ParseUint(oidText, 10, 32)
	if oidErr != nil || uint32(oid) != expectedOID || strconv.FormatUint(oid, 10) != oidText {
		return "", schema56PostgresAdminPlaneProjectionRefusal("metadata oid")
	}
	for _, key := range []string{
		"login", "superuser", "inherit", "create_role", "create_db", "replication", "bypass_rls",
	} {
		var value bool
		if json.Unmarshal(decoded[key], &value) != nil {
			return "", schema56PostgresAdminPlaneProjectionRefusal("metadata boolean " + key)
		}
	}
	var connectionLimit int32
	if json.Unmarshal(decoded["connection_limit"], &connectionLimit) != nil {
		return "", schema56PostgresAdminPlaneProjectionRefusal("metadata connection limit")
	}
	if string(decoded["valid_until"]) != "null" {
		var validUntil string
		if json.Unmarshal(decoded["valid_until"], &validUntil) != nil || validUntil == "" {
			return "", schema56PostgresAdminPlaneProjectionRefusal("metadata valid until")
		}
	}
	replacements := make(map[string]string)
	if normalizeRole {
		replacements["login"] = "false"
		replacements["valid_until"] = `"infinity"`
	}
	if fullIsolation {
		for _, key := range []string{
			"superuser", "inherit", "create_role", "create_db", "replication", "bypass_rls",
		} {
			replacements[key] = "false"
		}
		replacements["connection_limit"] = "-1"
	}
	projected := metadata
	for key, value := range replacements {
		pattern, err := regexp.Compile(
			`"` + regexp.QuoteMeta(key) + `": (?:null|true|false|-?[0-9]+|"(?:\\.|[^"\\])*")`,
		)
		if err != nil || len(pattern.FindAllStringIndex(projected, -1)) != 1 {
			return "", schema56PostgresAdminPlaneProjectionRefusal("metadata scalar " + key)
		}
		projected = pattern.ReplaceAllString(projected, `"`+key+`": `+value)
	}
	var verify map[string]json.RawMessage
	if json.Unmarshal([]byte(projected), &verify) != nil || len(verify) != len(required) {
		return "", schema56PostgresAdminPlaneProjectionRefusal("metadata projected json")
	}
	return projected, nil
}

func schema56PostgresAdminPlaneGraphString(cell string) string {
	switch cell {
	case "<EMPTY>":
		return ""
	case "<NULL>":
		return "\x00"
	default:
		return cell
	}
}

func schema56PostgresAdminPlaneGraphRowLess(left, right []string) bool {
	for index := 0; index < len(left) && index < len(right); index++ {
		leftNull := left[index] == "<NULL>"
		rightNull := right[index] == "<NULL>"
		if leftNull != rightNull {
			return leftNull
		}
		leftValue := schema56PostgresAdminPlaneGraphString(left[index])
		rightValue := schema56PostgresAdminPlaneGraphString(right[index])
		if leftValue != rightValue {
			return leftValue < rightValue
		}
	}
	return len(left) < len(right)
}

func schema56PostgresAdminPlaneGraphCanonicalJSON(row []string) (string, error) {
	if len(row) != 8 {
		return "", errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	values := make([]string, len(row))
	for index, cell := range row {
		if cell == "<NULL>" {
			if index == 6 {
				return "", errSchema56PostgresAdminPlaneAuthorityClassifier
			}
			values[index] = "null"
			continue
		}
		if index == 6 {
			if cell != "true" && cell != "false" {
				return "", errSchema56PostgresAdminPlaneAuthorityClassifier
			}
			values[index] = cell
			continue
		}
		value := schema56PostgresAdminPlaneGraphString(cell)
		var buffer bytes.Buffer
		encoder := json.NewEncoder(&buffer)
		encoder.SetEscapeHTML(false)
		if encoder.Encode(value) != nil {
			return "", errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		values[index] = strings.TrimSuffix(buffer.String(), "\n")
	}
	return "[" + strings.Join(values, ", ") + "]", nil
}
