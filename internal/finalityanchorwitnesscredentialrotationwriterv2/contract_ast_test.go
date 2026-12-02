package finalityanchorwitnesscredentialrotationwriterv2

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriterCoreProductionShapeV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("package path unavailable")
	}
	directory := filepath.Dir(current)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesscredentialrotationwriterv2"]
	if pkg == nil {
		t.Fatal("writer package unavailable")
	}
	executeCalls := 0
	exportedFunctions := map[string]bool{}
	exportedMethods := map[string]bool{}
	exportedTypes := map[string]bool{}
	exportedAliases := map[string]bool{}
	exportedConstants := map[string]bool{}
	exportedVariables := map[string]bool{}
	exportedFields := map[string]bool{}
	exportedInterfaceMethods := map[string]bool{}
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path := strings.Trim(imported.Path.Value, `"`)
			if strings.Contains(path, "pgx") || path == "database/sql" || path == "net/http" ||
				strings.Contains(path, "credentialrotationpgv2") {
				t.Fatalf("writer core imported concrete transport/store authority: %s", path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.GoStmt:
				t.Fatalf("writer core launched goroutine at %s", set.Position(value.Pos()))
			case *ast.CallExpr:
				selector, selectorOK := value.Fun.(*ast.SelectorExpr)
				if selectorOK && selector.Sel.Name == "ExecuteAuthorizedV2" {
					executeCalls++
				}
			}
			return true
		})
		for _, declaration := range file.Decls {
			function, functionOK := declaration.(*ast.FuncDecl)
			if !functionOK {
				writerCoreCollectExportedDeclarationV2(
					declaration, exportedTypes, exportedAliases, exportedConstants, exportedVariables,
					exportedFields, exportedInterfaceMethods,
				)
				continue
			}
			if ast.IsExported(function.Name.Name) {
				if function.Recv == nil {
					exportedFunctions[function.Name.Name] = true
				} else if receiver := writerCoreReceiverV2(function); receiver != "" && ast.IsExported(receiver) {
					exportedMethods[receiver+"."+function.Name.Name] = true
				}
			}
			if function.Body == nil ||
				(function.Name.Name != "authorizeAndExecuteV2" && function.Name.Name != "executeAuthorizedV2") {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				switch value := node.(type) {
				case *ast.ForStmt:
					t.Fatalf("writer execution introduced loop at %s", set.Position(value.Pos()))
				case *ast.RangeStmt:
					t.Fatalf("writer execution introduced range retry at %s", set.Position(value.Pos()))
				}
				return true
			})
		}
	}
	if executeCalls != 1 {
		t.Fatalf("ExecuteAuthorizedV2 call count drifted: %d", executeCalls)
	}
	writerCoreAssertExactNamesV2(t, "functions", exportedFunctions, []string{"New"})
	writerCoreAssertExactNamesV2(t, "methods", exportedMethods, []string{
		"AuthorizedCommandV2.Format", "AuthorizedCommandV2.MarshalJSON",
		"WriterV2.AuthorizeAndExecuteV2", "WriterV2.ViewAuthorizedV2",
	})
	writerCoreAssertExactNamesV2(t, "types", exportedTypes, []string{
		"CommandFieldsV2", "AuthorizedFieldsV2", "AuthorizedCommandV2", "StoreV2", "StoreFactoryV2", "OutcomeV2", "WriterV2",
	})
	writerCoreAssertExactNamesV2(t, "aliases", exportedAliases, nil)
	writerCoreAssertExactNamesV2(t, "constants", exportedConstants, []string{
		"PermissionV2", "ActionV2", "ResourceTypeV2", "ResourceIDV2", "MethodV2", "RouteV2",
	})
	writerCoreAssertExactNamesV2(t, "variables", exportedVariables, []string{
		"ErrWriterInvariantV2", "ErrWriterForbiddenV2", "ErrWriterUnavailableV2",
	})
	writerCoreAssertExactNamesV2(t, "fields", exportedFields, []string{
		"CommandFieldsV2.CommandID", "CommandFieldsV2.CommandSHA256", "CommandFieldsV2.RawBodySHA256",
		"CommandFieldsV2.StepUpProofSHA256", "CommandFieldsV2.StepUpBindingSHA256", "CommandFieldsV2.IdempotencySHA256",
		"CommandFieldsV2.ClientIP", "CommandFieldsV2.Reason", "CommandFieldsV2.RequestID", "CommandFieldsV2.UserAgent",
		"AuthorizedFieldsV2.CommandID", "AuthorizedFieldsV2.CommandSHA256", "AuthorizedFieldsV2.ActorUserID",
		"AuthorizedFieldsV2.SessionID", "AuthorizedFieldsV2.RawBodySHA256", "AuthorizedFieldsV2.StepUpProofSHA256",
		"AuthorizedFieldsV2.StepUpBindingSHA256", "AuthorizedFieldsV2.IdempotencySHA256", "AuthorizedFieldsV2.ClientIP",
		"AuthorizedFieldsV2.Reason", "AuthorizedFieldsV2.RequestID", "AuthorizedFieldsV2.UserAgent",
		"OutcomeV2.CommandSHA256", "OutcomeV2.PrincipalID", "OutcomeV2.PolicyRevision",
		"OutcomeV2.EndpointManifestSHA256", "OutcomeV2.ClientMappingGeneration", "OutcomeV2.ClientCertificateSPKISHA256",
	})
	writerCoreAssertExactNamesV2(t, "interface methods", exportedInterfaceMethods, []string{
		"StoreV2.ExecuteAuthorizedV2", "StoreV2.BoundWriterV2", "StoreFactoryV2.NewStoreForWriterV2",
	})
}

func writerCoreCollectExportedDeclarationV2(
	declaration ast.Decl,
	types, aliases, constants, variables, fields, interfaceMethods map[string]bool,
) {
	general, ok := declaration.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, specification := range general.Specs {
		switch value := specification.(type) {
		case *ast.TypeSpec:
			if !ast.IsExported(value.Name.Name) {
				continue
			}
			types[value.Name.Name] = true
			if value.Assign.IsValid() {
				aliases[value.Name.Name] = true
			}
			writerCoreCollectExportedTypeSurfaceV2(value.Name.Name, value.Type, fields, interfaceMethods)
		case *ast.ValueSpec:
			for _, name := range value.Names {
				if !ast.IsExported(name.Name) {
					continue
				}
				if general.Tok == token.CONST {
					constants[name.Name] = true
				} else if general.Tok == token.VAR {
					variables[name.Name] = true
				}
			}
		}
	}
}

func writerCoreCollectExportedTypeSurfaceV2(
	typeName string,
	expression ast.Expr,
	fields, interfaceMethods map[string]bool,
) {
	switch value := expression.(type) {
	case *ast.StructType:
		for _, field := range value.Fields.List {
			if len(field.Names) == 0 {
				fields[typeName+".<embedded>"] = true
			}
			for _, name := range field.Names {
				if ast.IsExported(name.Name) {
					fields[typeName+"."+name.Name] = true
				}
			}
		}
	case *ast.InterfaceType:
		for _, method := range value.Methods.List {
			if len(method.Names) == 0 {
				interfaceMethods[typeName+".<embedded>"] = true
			}
			for _, name := range method.Names {
				if ast.IsExported(name.Name) {
					interfaceMethods[typeName+"."+name.Name] = true
				}
			}
		}
	}
}

func writerCoreReceiverV2(function *ast.FuncDecl) string {
	if function.Recv == nil || len(function.Recv.List) != 1 {
		return ""
	}
	expression := function.Recv.List[0].Type
	if pointer, ok := expression.(*ast.StarExpr); ok {
		expression = pointer.X
	}
	identifier, _ := expression.(*ast.Ident)
	if identifier == nil {
		return ""
	}
	return identifier.Name
}

func writerCoreAssertExactNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("writer core exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("writer core exported %s missing %s: %v", label, name, got)
		}
	}
}

func TestWriterCoreHasNoUnexpectedProductionConsumerV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("package path unavailable")
	}
	directory := filepath.Dir(current)
	repository := filepath.Dir(filepath.Dir(directory))
	const importPath = "internal/finalityanchorwitnesscredentialrotationwriterv2"
	allowed := map[string]struct{}{
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationwriterpgv2")): {},
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationhttpv2")):     {},
	}
	err := filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Dir(path) == directory {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if _, ok := allowed[filepath.Dir(path)]; strings.Contains(string(raw), importPath) && !ok {
			t.Fatalf("unexpected production writer consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCredentialRotationWriterIsNotProductionActivatedV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("package path unavailable")
	}
	directory := filepath.Dir(current)
	repository := filepath.Dir(filepath.Dir(directory))
	migrationPath := filepath.Join(repository, "internal", "platform", "migration", "migration.go")
	migration, err := parser.ParseFile(token.NewFileSet(), migrationPath, nil, 0)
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
		t.Fatalf("credential rotation writer cannot activate at release max %q", releaseMax)
	}

	allowedCandidateDirectories := map[string]bool{
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationapprovalv2")): true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationpgv2")):       true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationwriterv2")):   true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationwriterpgv2")): true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscredentialrotationhttpv2")):     true,
	}
	allowedCandidateFiles := map[string]bool{
		filepath.Clean(filepath.Join(repository, "cmd", "api", "admin_step_up_actions.go")):           true,
		filepath.Clean(filepath.Join(repository, "cmd", "api", "admin_witness_credential_routes.go")): true,
	}
	forbidden := []string{
		"internal/finalityanchorwitnesscredentialrotationapprovalv2",
		"internal/finalityanchorwitnesscredentialrotationpgv2",
		"internal/finalityanchorwitnesscredentialrotationwriterv2",
		"internal/finalityanchorwitnesscredentialrotationwriterpgv2",
		"internal/finalityanchorwitnesscredentialrotationhttpv2",
		"/api/admin/v1/platform/witness-credentials/actions/rotate",
		"w2cpay_finality_anchor_witness_credential_rotation_pg_v2",
		"w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2",
		"register_security_approval_v2",
		"register_operations_approval_v2",
		"rotate_approved_client_credential_v2",
		"load_approved_writer_command_v2",
		"execute_writer_rotation_v2",
		"RegisterAdminWitnessCredentialRoutes",
		"AuthorizeAndExecuteV2",
		"CredentialProvisionerV2",
		"CredentialProofLeaseV2",
		"NewStoreForWriterV2",
		"ExecuteAuthorizedV2",
	}
	err = filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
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
		if allowedCandidateDirectories[filepath.Clean(filepath.Dir(path))] ||
			allowedCandidateFiles[cleanPath] ||
			strings.HasSuffix(path, "_test.go") ||
			(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, marker := range forbidden {
			if strings.Contains(string(raw), marker) {
				t.Fatalf("credential rotation writer activated outside candidate: %s contains %q", path, marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
