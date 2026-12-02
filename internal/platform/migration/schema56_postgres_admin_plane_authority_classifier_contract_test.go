package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneAuthorityClassifierProductionShape(t *testing.T) {
	t.Parallel()

	path := "schema56_postgres_admin_plane_authority_classifier.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	observationSurface := false
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported classifier function %q", value.Name.Name)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported classifier type %q", item.Name.Name)
					}
					if item.Name.Name == "schema56PostgresAdminPlaneAuthorityObservation" {
						structure, ok := item.Type.(*ast.StructType)
						if !ok || len(structure.Fields.List) != 2 ||
							len(structure.Fields.List[0].Names) != 1 || structure.Fields.List[0].Names[0].Name != "QueryVersion" ||
							len(structure.Fields.List[1].Names) != 1 || structure.Fields.List[1].Names[0].Name != "LiveRows" {
							t.Fatal("authority observation is not the exact raw-only two-field surface")
						}
						observationSurface = true
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported classifier value %q", name.Name)
						}
					}
				}
			}
		}
	}
	if !observationSurface {
		t.Fatal("missing raw-only authority observation surface")
	}

	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"schema56ResolveWriterRosterSQL()",
		"schema56FunctionInventorySQL()",
		"schema56RelationACLInventorySQL()",
		"schema56FunctionACLGranteeDiscoverySQL()",
		"schema56LiveFunctionExecutionDiscoverySQL()",
		"schema56RelationDMLGranteeDiscoverySQL()",
		"schema56LiveRelationDMLDiscoverySQL()",
		"schema56ColumnSequenceDefaultACLInventorySQL()",
		"schema56DatabaseAdmissionInventorySQL()",
		"schema56AuthorizationGraphInventorySQL()",
		"schema56PostgresAdminPlaneAuthorityValidateObjectClasses(liveRows)",
		"schema56PostgresAdminPlaneAuthorityValidateQueryRows(liveRows, connection.targetDatabaseName)",
		"schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseOwnerRow(",
		"schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(liveRows)",
		"schema56PostgresAdminPlaneAuthorityValidateSchemaOwnerRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(liveRows)",
		"schema56PostgresAdminPlaneAuthorityValidateViewACLRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityValidateDefaultACLRows(liveRows)",
		"schema56PostgresAdminPlaneAuthorityValidateRoleSettingRows(",
		"schema56PostgresAdminPlaneAuthorityValidateRetainedRoleAttributeRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityValidateDatabaseAdmissionRows(",
		"schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseACLRows(",
		"schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityValidateProtectedRelationGraphRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows(liveRows)",
		"schema56PostgresAdminPlaneAuthorityValidateApplicationColumnACLRows(liveRows)",
		"schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(liveRows)",
		"schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionOwnerRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionInventoryRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows(liveRows, roleDecisions)",
		"schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(",
		"decision, exists := policyDecisions[digest]",
		"schema56PostgresAdminPlaneAuthorityProjectStoppedGraph(",
		"receipt.outputFenceSHA256 != lease.aclWriterSetSHA256",
	} {
		if strings.Count(text, required) != 1 {
			t.Fatalf("classifier required fragment %q count = %d", required, strings.Count(text, required))
		}
	}
	if count := strings.Count(text, "schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256()"); count != 2 {
		t.Fatalf("policy manifest constructor/validator calls=%d, want 2", count)
	}
	for _, forbidden := range []string{
		"database/sql",
		"AllowConnections true",
		"ReleaseSchemaMax",
		"startupgatev3",
		"StoppedRows",
		"UnknownRows",
		"RefusalRows",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("classifier contains forbidden production seam %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityPinnedExecutorIsRawOnly(t *testing.T) {
	t.Parallel()

	source, err := os.ReadFile("schema56_postgres_admin_plane_authority_executor.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, forbidden := range []string{"approvedRows", ".Decisions", "schema56PostgresAdminPlaneAuthorityDecision{"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("PG16 executor regained decision authority %q", forbidden)
		}
	}
	for _, required := range []string{
		"schema56PostgresAdminPlaneAuthorityObservation{QueryVersion: plan.queryVersion}",
		"observation.LiveRows = append(observation.LiveRows, rows...)",
		"Isolation: sql.LevelRepeatableRead",
		"ReadOnly:  true",
		"readPostgresControlSessionIdentity(",
		"schema56PostgresAdminPlaneAuthorityQueries()",
	} {
		if strings.Count(text, required) != 1 {
			t.Fatalf("PG16 raw executor fragment %q count=%d", required, strings.Count(text, required))
		}
	}
	if !strings.Contains(text, "postgresControlSessionPreflightControlA") {
		t.Fatal("pinned executor is not bound to C1")
	}
	for _, forbidden := range []string{
		"sql.Open(", "stdlib.OpenDB", "os.Getenv", "TargetDatabaseDSN", "Decisions",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("pinned executor contains forbidden authority seam %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityPolicyManifestProductionShape(t *testing.T) {
	t.Parallel()

	path := "schema56_postgres_admin_plane_authority_policy.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported policy function %q", value.Name.Name)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported policy type %q", item.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported policy value %q", name.Name)
						}
					}
				}
			}
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	requiredCounts := map[string]int{
		"schema56PostgresAdminPlaneAuthorityQueries()":                                                 1,
		"schema56WriterCapabilitiesInventory()":                                                        3,
		"schema56FixedWriterLoginInventory()":                                                          4,
		"schema56MinimumWriterFunctionABI()":                                                           14,
		"schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionInventoryRows(":                   1,
		"schema56ProtectedRelationInventory()":                                                         17,
		"schema56PostgresAdminPlaneObjectClassNames()":                                                 1,
		"schema56PostgresAdminPlaneAuthorityQueryManifestSHA256()":                                     1,
		"schema56CanonicalRowsSHA256(":                                                                 4,
		"schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(":                                     1,
		"schema56PostgresAdminPlaneAuthorityValidateQueryRows(":                                        1,
		"schema56PostgresAdminPlaneAuthorityValidateDatabaseAdmissionRows(":                            1,
		"schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseACLRows(":                            1,
		"schema56PostgresAdminPlaneAuthorityParseDatabaseACLJSON(":                                     3,
		"schema56PostgresAdminPlaneAuthorityValidateDatabaseACLAuthority(":                             3,
		"schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseOwnerRow(":                           1,
		"schema56PostgresAdminPlaneAuthoritySchemaOwners(":                                             5,
		"schema56PostgresAdminPlaneAuthorityValidateSchemaOwnerRows(":                                  1,
		"schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(":                                    1,
		"schema56PostgresAdminPlaneAuthorityValidateViewOwnerRows(":                                    1,
		"schema56PostgresAdminPlaneAuthorityViewOwners()":                                              8,
		"schema56PostgresAdminPlaneAuthorityValidateViewACLRows(":                                      1,
		"schema56PostgresAdminPlaneAuthorityViewACLs()":                                                2,
		"schema56PostgresAdminPlaneAuthorityValidateDefaultACLRows(":                                   1,
		"schema56PostgresAdminPlaneAuthorityDefaultACLs()":                                             2,
		"schema56PostgresAdminPlaneAuthorityValidateRoleSettingRows(":                                  1,
		"schema56PostgresAdminPlaneAuthorityValidateNonWriterRoleSettingRows(":                         1,
		"schema56PostgresAdminPlaneAuthorityNonWriterRoleSettings()":                                   3,
		"schema56PostgresAdminPlaneAuthorityValidateRetainedRoleAttributeRows(":                        1,
		"schema56PostgresAdminPlaneAuthorityRetainedRoleAttributes()":                                  5,
		"schema56PostgresAdminPlaneAuthorityValidateRoleMembershipRows(":                               1,
		"schema56PostgresAdminPlaneAuthorityParseRoleMetadata(":                                        17,
		"schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(":                              1,
		"schema56PostgresAdminPlaneAuthorityValidateProtectedRelationGraphRows(":                       1,
		"schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(":                       1,
		"schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows(":                           1,
		"schema56PostgresAdminPlaneAuthorityParseColumnACLJSON(":                                       3,
		"schema56PostgresAdminPlaneAuthorityValidateColumnACLAuthority(":                               5,
		"schema56PostgresAdminPlaneAuthorityParseRelationACLJSON(":                                     2,
		"schema56PostgresAdminPlaneAuthorityValidateRelationACLAuthority(":                             3,
		"schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(":                   1,
		"schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionOwnerRows(":                       1,
		"schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows(":                 1,
		"schema56PostgresAdminPlaneAuthorityApplicationFunctionIdentity(":                              3,
		"schema56PostgresAdminPlaneAuthorityClassifierSourceRelations(":                                4,
		"schema56PostgresAdminPlaneAuthorityValidateFunctionSettings(":                                 3,
		"schema56PostgresAdminPlaneAuthorityFunctionRoleContained(":                                    3,
		"schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(":                                      1,
		"schema56PostgresAdminPlaneAuthorityParseRelationOwner(":                                       4,
		"schema56PostgresAdminPlaneAuthorityApprovedRelationDomain(":                                   11,
		"schema56PostgresAdminPlaneAuthorityRosterMatchesMetadata(":                                    2,
		"schema56PostgresAdminPlaneAuthorityValidateLoginSources(":                                     2,
		"schema56PostgresAdminPlaneAuthorityDecisionWriterCapability":                                  4,
		"schema56PostgresAdminPlaneAuthorityDecisionWriterLogin":                                       3,
		"schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee":                                     6,
		"graphDirect := make(map[schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple]struct{})":  1,
		"staticDirect := make(map[schema56PostgresAdminPlaneAuthorityFunctionExecutionTuple]struct{})": 1,
	}
	for required, expected := range requiredCounts {
		if count := strings.Count(text, required); count != expected {
			t.Fatalf("policy required fragment %q count=%d want=%d", required, count, expected)
		}
	}
	for _, forbidden := range []string{"database/sql", "os.Getenv", "ReadFile", "AllowConnections", "ReleaseSchemaMax"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("policy contains caller/external authority seam %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityProjectorProductionShape(t *testing.T) {
	t.Parallel()

	path := "schema56_postgres_admin_plane_authority_projector.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported projector function %q", value.Name.Name)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported projector type %q", item.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported projector value %q", name.Name)
						}
					}
				}
			}
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"schema56MinimumWriterFunctionABI()",
		"schema56ProtectedRelationInventory()",
		"schema56PostgresAdminPlaneProjectRoleMetadata(",
		"schema56PostgresAdminPlaneGraphCanonicalJSON(",
		"schema56CanonicalRowsSHA256(canonicalRows)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("projector required fragment %q is absent", required)
		}
	}
	for _, forbidden := range []string{"database/sql", "AllowConnections", "ReleaseSchemaMax"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("projector contains forbidden authority seam %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneAuthorityClassifierOnlyStopChainConsumesProduction(t *testing.T) {
	t.Parallel()

	migration, err := parser.ParseFile(token.NewFileSet(), "migration.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	releaseMax := ""
	for _, declaration := range migration.Decls {
		general, isGeneral := declaration.(*ast.GenDecl)
		if !isGeneral || general.Tok != token.CONST {
			continue
		}
		for _, specification := range general.Specs {
			values, isValues := specification.(*ast.ValueSpec)
			if !isValues {
				continue
			}
			for index, name := range values.Names {
				if name.Name != "ReleaseSchemaMax" || index >= len(values.Values) {
					continue
				}
				literal, isLiteral := values.Values[index].(*ast.BasicLit)
				if !isLiteral || literal.Kind != token.INT {
					t.Fatal("ReleaseSchemaMax is no longer a fixed integer constant")
				}
				releaseMax = literal.Value
			}
		}
	}
	if releaseMax != "54" {
		t.Fatalf("admin-plane classifier cannot activate at release max %q", releaseMax)
	}

	root := filepath.Clean(filepath.Join("..", "..", ".."))
	receiptConsumerPath := filepath.Clean(filepath.Join(root, "internal", "platform", "migration", "schema56_postgres_role_acl_fence_postgres_candidate.go"))
	allowedCandidateFiles := map[string]bool{
		filepath.Clean(filepath.Join(root, "internal", "platform", "migration", "schema56_postgres_admin_plane_authority_classifier.go")): true,
		filepath.Clean(filepath.Join(root, "internal", "platform", "migration", "schema56_postgres_admin_plane_authority_executor.go")):   true,
		filepath.Clean(filepath.Join(root, "internal", "platform", "migration", "schema56_postgres_admin_plane_authority_policy.go")):     true,
		filepath.Clean(filepath.Join(root, "internal", "platform", "migration", "schema56_postgres_admin_plane_authority_projector.go")):  true,
		filepath.Clean(filepath.Join(root, "internal", "platform", "migration", "schema56_postgres_admin_plane_stop_chain.go")):           true,
		receiptConsumerPath: true,
	}
	forbiddenMarkers := []string{
		"schema56PostgresAdminPlaneAuthorityClassifier",
		"schema56PostgresAdminPlaneAuthorityQueries",
		"schema56PostgresAdminPlaneAuthorityQueryManifestSHA256",
		"pg16-live-authority-inventory-v14",
		"schema56-stop-classifier-v42",
		"schema56-admin-plane-authority-policy-manifest-v41",
		"w2cpay/schema56/admin-plane-authority-classifier/",
		"admin-plane-authority-classifier",
	}
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "vendor", "tests":
				return filepath.SkipDir
			}
			return nil
		}
		cleanPath := filepath.Clean(path)
		if allowedCandidateFiles[cleanPath] || strings.HasSuffix(path, "_test.go") ||
			(filepath.Ext(path) != ".go" && filepath.Ext(path) != ".sql") {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, marker := range forbiddenMarkers {
			if strings.Contains(string(data), marker) {
				t.Fatalf("classifier activated outside candidate: %s contains %q", path, marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	receiptConsumer, err := os.ReadFile(receiptConsumerPath)
	if err != nil {
		t.Fatal(err)
	}
	for marker, count := range map[string]int{
		"classifier schema56PostgresAdminPlaneAuthorityClassifierReceipt":                     1,
		"schema56PostgresAdminPlaneAuthorityClassifierValidateReceipt(classifier)":            1,
		"schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(drain.allowlistedSessions)": 1,
	} {
		if strings.Count(string(receiptConsumer), marker) != count {
			t.Fatalf("role/ACL classifier receipt use %q count=%d, want %d", marker, strings.Count(string(receiptConsumer), marker), count)
		}
	}
	for _, forbidden := range []string{
		"newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(",
		".classify(",
		"schema56PostgresAdminPlaneAuthorityQueries(",
		"schema56PostgresAdminPlaneAuthorityQueryManifestSHA256(",
	} {
		if strings.Contains(string(receiptConsumer), forbidden) {
			t.Fatalf("role/ACL adapter gained classifier authority %q", forbidden)
		}
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	consumers := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" || strings.HasSuffix(entry.Name(), "_test.go") ||
			entry.Name() == "schema56_postgres_admin_plane_authority_classifier.go" {
			continue
		}
		data, readErr := os.ReadFile(entry.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		if strings.Contains(string(data), "*schema56PostgresAdminPlaneAuthorityClassifierCandidate") {
			consumers++
			if entry.Name() != "schema56_postgres_admin_plane_stop_chain.go" {
				t.Fatalf("unexpected classifier consumer: %s", entry.Name())
			}
		}
	}
	if consumers != 1 {
		t.Fatalf("production classifier consumers = %d, want 1", consumers)
	}
}
