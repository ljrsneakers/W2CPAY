package finalityanchorexactledgerv2

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestProductionContractShapeV2 freezes security-relevant API negative space.
// It is deliberately AST based: a future convenience field or dependency must
// fail review rather than silently restoring caller-controlled policy/time or
// a process-local synchronization claim.
func TestProductionContractShapeV2(t *testing.T) {
	t.Parallel()
	files, fileSet := productionASTV2(t)

	call := requireTypeSpecV2(t, files, "AuthenticatedCallFieldsV2")
	callStruct, ok := call.Type.(*ast.StructType)
	if !ok || callStruct.Fields == nil || len(callStruct.Fields.List) != 1 ||
		len(callStruct.Fields.List[0].Names) != 1 || callStruct.Fields.List[0].Names[0].Name != "PrincipalID" ||
		renderNodeV2(t, fileSet, callStruct.Fields.List[0].Type) != "string" {
		t.Fatal("AuthenticatedCallFieldsV2 must contain only PrincipalID string")
	}

	store := requireTypeSpecV2(t, files, "TransactionalStoreV2")
	storeInterface, ok := store.Type.(*ast.InterfaceType)
	if !ok || interfaceMethodsV2(t, fileSet, storeInterface)["WithLinearizableKeyTransaction"] !=
		"func(context.Context, KeyV2, func(TransactionV2) error) error" {
		t.Fatal("TransactionalStoreV2 callback contract drifted")
	}

	tx := requireTypeSpecV2(t, files, "TransactionV2")
	txInterface, ok := tx.Type.(*ast.InterfaceType)
	if !ok {
		t.Fatal("TransactionV2 must remain an interface")
	}
	methods := interfaceMethodsV2(t, fileSet, txInterface)
	for _, required := range []string{
		"LoadProtectedVerificationForShare", "ProtectedNow", "LookupSlot", "ReserveMissingKey",
		"LoadStateForUpdate", "AssertStateVersionAncestor", "Publish",
	} {
		if methods[required] == "" {
			t.Fatalf("TransactionV2 missing %s", required)
		}
	}

	factory := requireTypeSpecV2(t, files, "ResultFactoryV2")
	if got := renderNodeV2(t, fileSet, factory.Type); got !=
		"func(context.Context, StateV2, []byte, SigningContextV2) (ResultMaterialV2, error)" {
		t.Fatalf("ResultFactoryV2 contract drifted: %s", got)
	}

	execute := requireFunctionV2(t, files, "Execute")
	resolve := requireFunctionV2(t, files, "Resolve")
	for name, declaration := range map[string]*ast.FuncDecl{"Execute": execute, "Resolve": resolve} {
		signature := renderNodeV2(t, fileSet, declaration.Type)
		for _, forbidden := range []string{"ProtectedVerificationV2", "ProtectedVerificationFieldsV2", "time.Time"} {
			if strings.Contains(signature, forbidden) {
				t.Fatalf("%s accepts caller-controlled protected input %s", name, forbidden)
			}
		}
	}

	for path, file := range files {
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if importPath == "sync" || strings.HasPrefix(importPath, "sync/") ||
				importPath == "net" || strings.HasPrefix(importPath, "net/") ||
				importPath == "database/sql" || strings.HasPrefix(importPath, "database/sql/") {
				t.Fatalf("production exact-ledger candidate imports forbidden authority %q in %s", importPath, path)
			}
		}
	}
}

func productionASTV2(t *testing.T) (map[string]*ast.File, *token.FileSet) {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate AST contract test")
	}
	directory := filepath.Dir(source)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(directory, name)
		file, parseErr := parser.ParseFile(fileSet, path, nil, parser.ParseComments)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", name, parseErr)
		}
		files[path] = file
	}
	if len(files) == 0 {
		t.Fatal("no production Go files found")
	}
	return files, fileSet
}

func requireTypeSpecV2(t *testing.T, files map[string]*ast.File, name string) *ast.TypeSpec {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok || general.Tok != token.TYPE {
				continue
			}
			for _, spec := range general.Specs {
				value, ok := spec.(*ast.TypeSpec)
				if ok && value.Name.Name == name {
					return value
				}
			}
		}
	}
	t.Fatalf("type %s not found", name)
	return nil
}

func requireFunctionV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			value, ok := declaration.(*ast.FuncDecl)
			if ok && value.Name.Name == name {
				return value
			}
		}
	}
	t.Fatalf("function %s not found", name)
	return nil
}

func interfaceMethodsV2(t *testing.T, fileSet *token.FileSet, value *ast.InterfaceType) map[string]string {
	t.Helper()
	methods := map[string]string{}
	if value == nil || value.Methods == nil {
		return methods
	}
	for _, field := range value.Methods.List {
		if len(field.Names) != 1 {
			continue
		}
		var output bytes.Buffer
		if err := format.Node(&output, fileSet, field.Type); err != nil {
			t.Fatal(err)
		}
		methods[field.Names[0].Name] = output.String()
	}
	return methods
}

func renderNodeV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
