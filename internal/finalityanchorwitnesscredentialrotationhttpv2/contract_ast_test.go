package finalityanchorwitnesscredentialrotationhttpv2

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

func TestHTTPAdapterProductionShapeV2(t *testing.T) {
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
	pkg := packages["finalityanchorwitnesscredentialrotationhttpv2"]
	if pkg == nil {
		t.Fatal("HTTP package unavailable")
	}
	authorizeCalls := 0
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
			if path == "database/sql" || strings.Contains(path, "pgx") ||
				strings.Contains(path, "credentialrotationwriterpgv2") ||
				strings.Contains(path, "internal/tenant") || strings.Contains(path, "crypto/tls") ||
				strings.Contains(path, "crypto/x509") {
				t.Fatalf("HTTP adapter imported forbidden authority: %s", path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.GoStmt:
				t.Fatalf("HTTP adapter launched goroutine at %s", set.Position(value.Pos()))
			case *ast.CallExpr:
				if selector, ok := value.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "AuthorizeAndExecuteV2" {
					authorizeCalls++
				}
			}
			return true
		})
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				credentialHTTPCollectExportedDeclarationV2(
					declaration, exportedTypes, exportedAliases, exportedConstants, exportedVariables,
					exportedFields, exportedInterfaceMethods,
				)
				continue
			}
			if !ast.IsExported(function.Name.Name) {
				continue
			}
			if function.Recv == nil {
				exportedFunctions[function.Name.Name] = true
			} else if receiver := credentialHTTPReceiverV2(function); receiver != "" && ast.IsExported(receiver) {
				exportedMethods[receiver+"."+function.Name.Name] = true
			}
		}
	}
	if authorizeCalls != 1 {
		t.Fatalf("AuthorizeAndExecuteV2 call count drifted: %d", authorizeCalls)
	}
	credentialHTTPAssertExactNamesV2(t, "functions", exportedFunctions, []string{"DefaultOptionsV2", "RouteV2", "NewV2"})
	credentialHTTPAssertExactNamesV2(t, "methods", exportedMethods, []string{"HandlerV2.ServeHTTP"})
	credentialHTTPAssertExactNamesV2(t, "types", exportedTypes, []string{"OptionsV2", "HandlerV2"})
	credentialHTTPAssertExactNamesV2(t, "aliases", exportedAliases, nil)
	credentialHTTPAssertExactNamesV2(t, "constants", exportedConstants, []string{
		"StepUpProofHeaderName", "IdempotencyHeaderName", "RequestIDHeaderName", "DefaultOperationTimeoutV2",
	})
	credentialHTTPAssertExactNamesV2(t, "variables", exportedVariables, []string{"ErrInvalidHTTPConfigV2"})
	credentialHTTPAssertExactNamesV2(t, "fields", exportedFields, []string{
		"OptionsV2.OperationTimeout", "OptionsV2.RequestIDEntropy",
	})
	credentialHTTPAssertExactNamesV2(t, "interface methods", exportedInterfaceMethods, nil)
}

func credentialHTTPCollectExportedDeclarationV2(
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
			credentialHTTPCollectExportedTypeSurfaceV2(value.Name.Name, value.Type, fields, interfaceMethods)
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

func credentialHTTPCollectExportedTypeSurfaceV2(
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

func credentialHTTPReceiverV2(function *ast.FuncDecl) string {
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

func credentialHTTPAssertExactNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("credential rotation HTTP exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("credential rotation HTTP exported %s missing %s: %v", label, name, got)
		}
	}
}

func TestHTTPAdapterHasOnlyExactRouteConsumerBeforeAssemblyV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("package path unavailable")
	}
	directory := filepath.Dir(current)
	repository := filepath.Dir(filepath.Dir(directory))
	const importPath = "internal/finalityanchorwitnesscredentialrotationhttpv2"
	allowed := filepath.Clean(filepath.Join(repository, "cmd", "api", "admin_witness_credential_routes.go"))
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
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), importPath) && filepath.Clean(path) != allowed {
			t.Fatalf("HTTP adapter wired before trusted assembly exists: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
