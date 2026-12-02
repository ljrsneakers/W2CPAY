package finalityanchorwitnesscredentialrotationwriterpgv2

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriterPGCallGraphV2(t *testing.T) {
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, ".", func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesscredentialrotationwriterpgv2"]
	if pkg == nil {
		t.Fatal("writer PG package unavailable")
	}
	writerPGAssertExportedSurfaceV2(t, pkg)
	execute := findFunctionV2(pkg, "ExecuteAuthorizedV2")
	if execute == nil || execute.Body == nil {
		t.Fatal("ExecuteAuthorizedV2 unavailable")
	}
	counts := map[string]int{}
	positions := map[string]token.Pos{}
	for _, file := range pkg.Files {
		ast.Inspect(file, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.GoStmt:
				t.Fatalf("writer PG launched goroutine at %s", set.Position(value.Pos()))
			case *ast.ForStmt, *ast.RangeStmt:
				if execute.Pos() <= value.Pos() && value.Pos() <= execute.End() {
					t.Fatalf("writer execution introduced retry loop at %s", set.Position(value.Pos()))
				}
			}
			return true
		})
	}
	ast.Inspect(execute.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := calledNameV2(call.Fun)
		switch name {
		case "ViewAuthorizedV2", "BeginV2", "Exec", "VerifyCanonicalRawV2", "ViewV2", "validateRotationV2", "FieldsV2", "acquireCredentialProofV2", "proveCredentialPrivateKeyV2", "Commit":
			counts[name]++
			positions[name] = call.Pos()
		case "QueryRow":
			if len(call.Args) < 2 {
				t.Fatalf("QueryRow lost its fixed SQL argument at %s", set.Position(call.Pos()))
			}
			identifier, ok := call.Args[1].(*ast.Ident)
			if !ok || (identifier.Name != "loadApprovedWriterCommandSQLV2" && identifier.Name != "executeWriterRotationSQLV2") {
				t.Fatalf("writer execution called unexpected QueryRow SQL at %s", set.Position(call.Pos()))
			}
			counts[identifier.Name]++
			positions[identifier.Name] = call.Pos()
		}
		return true
	})
	for _, name := range []string{
		"ViewAuthorizedV2", "BeginV2", "Exec", "loadApprovedWriterCommandSQLV2",
		"VerifyCanonicalRawV2", "ViewV2", "validateRotationV2", "FieldsV2",
		"acquireCredentialProofV2", "proveCredentialPrivateKeyV2",
		"executeWriterRotationSQLV2", "Commit",
	} {
		if counts[name] != 1 {
			t.Fatalf("writer execution call count drifted for %s: %d", name, counts[name])
		}
	}
	ordered := []string{
		"ViewAuthorizedV2", "BeginV2", "Exec", "loadApprovedWriterCommandSQLV2",
		"VerifyCanonicalRawV2", "ViewV2", "validateRotationV2", "FieldsV2",
		"acquireCredentialProofV2", "proveCredentialPrivateKeyV2",
		"executeWriterRotationSQLV2", "Commit",
	}
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("writer execution order drifted: %s must precede %s", ordered[index-1], ordered[index])
		}
	}
}

func writerPGAssertExportedSurfaceV2(t *testing.T, pkg *ast.Package) {
	t.Helper()
	functions := map[string]bool{}
	methods := map[string]bool{}
	types := map[string]bool{}
	aliases := map[string]bool{}
	constants := map[string]bool{}
	variables := map[string]bool{}
	fields := map[string]bool{}
	interfaceMethods := map[string]bool{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				writerPGCollectExportedDeclarationV2(declaration, types, aliases, constants, variables, fields, interfaceMethods)
				continue
			}
			if !ast.IsExported(function.Name.Name) {
				continue
			}
			if function.Recv == nil {
				functions[function.Name.Name] = true
			} else if receiver := writerPGReceiverV2(function); receiver != "" && ast.IsExported(receiver) {
				methods[receiver+"."+function.Name.Name] = true
			}
		}
	}
	writerPGAssertExactNamesV2(t, "functions", functions, []string{"NewFactory"})
	writerPGAssertExactNamesV2(t, "methods", methods, []string{"FactoryV2.NewStoreForWriterV2"})
	writerPGAssertExactNamesV2(t, "types", types, []string{"ConfigV2", "FactoryV2"})
	writerPGAssertExactNamesV2(t, "aliases", aliases, nil)
	writerPGAssertExactNamesV2(t, "constants", constants, nil)
	writerPGAssertExactNamesV2(t, "variables", variables, []string{
		"ErrConflictV2", "ErrInvariantV2", "ErrUnavailableV2", "ErrCommitUnknownV2",
	})
	writerPGAssertExactNamesV2(t, "fields", fields, []string{
		"ConfigV2.PrincipalID", "ConfigV2.Verifier", "ConfigV2.Provisioner",
	})
	writerPGAssertExactNamesV2(t, "interface methods", interfaceMethods, nil)
}

func writerPGCollectExportedDeclarationV2(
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
			writerPGCollectExportedTypeSurfaceV2(value.Name.Name, value.Type, fields, interfaceMethods)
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

func writerPGCollectExportedTypeSurfaceV2(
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

func writerPGReceiverV2(function *ast.FuncDecl) string {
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

func writerPGAssertExactNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("writer PG exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("writer PG exported %s missing %s: %v", label, name, got)
		}
	}
}

func findFunctionV2(pkg *ast.Package, name string) *ast.FuncDecl {
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if ok && function.Name.Name == name {
				return function
			}
		}
	}
	return nil
}

func calledNameV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return value.Sel.Name
	default:
		return ""
	}
}

func enclosingFunctionV2(file *ast.File, position token.Pos) string {
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if ok && function.Body != nil && function.Pos() <= position && position <= function.End() {
			return function.Name.Name
		}
	}
	return ""
}

func TestWriterPGHasNoUnexpectedProductionConsumerV2(t *testing.T) {
	repository := filepath.Clean(filepath.Join("..", ".."))
	const importPath = "internal/finalityanchorwitnesscredentialrotationwriterpgv2"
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
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), importPath) {
			t.Fatalf("unexpected production writer PG consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
