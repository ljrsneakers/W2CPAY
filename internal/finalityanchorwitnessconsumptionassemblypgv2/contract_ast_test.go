package finalityanchorwitnessconsumptionassemblypgv2

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestThreePoolAssemblyHasExactSurfaceAndCallOrderV2(t *testing.T) {
	directory := assemblyPGDirectoryV2(t)
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, filepath.Join(directory, "assembly.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	exportedFunctions := []string{}
	exportedTypes := []string{}
	var constructor *ast.FuncDecl
	for _, declaration := range file.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				exportedFunctions = append(exportedFunctions, value.Name.Name)
			}
			if value.Name.Name == "New" {
				constructor = value
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				typeSpec, ok := specification.(*ast.TypeSpec)
				if ok && ast.IsExported(typeSpec.Name.Name) {
					exportedTypes = append(exportedTypes, typeSpec.Name.Name)
				}
			}
		}
	}
	if strings.Join(exportedFunctions, ",") != "New" || strings.Join(exportedTypes, ",") != "ConfigV2" || constructor == nil {
		t.Fatalf("exported surface drifted: functions=%v types=%v", exportedFunctions, exportedTypes)
	}
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(constructor.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := assemblyPGCallNameV2(value.Fun)
			calls[name]++
			if positions[name] == 0 {
				positions[name] = value.Pos()
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("assembly must not retry, loop, or spawn: %T", value)
		}
		return true
	})
	order := []string{
		"finalityanchorwitnessadmissionpgv2.New",
		"finalityanchorwitnessdispatchfencepgv2.NewConsumptionResolverV2",
		"finalityanchorwitnessworkflowauthoritypgv2.New",
		"finalityanchorwitnessconsumptionassemblyv2.NewAssemblerV2",
		"finalityanchorwitnessconsumptionassemblyv2.NewWorkflowCoordinatorV2",
	}
	for index, name := range order {
		if calls[name] != 1 || index > 0 && positions[order[index-1]] >= positions[name] {
			t.Fatalf("assembly calls/order drifted: calls=%v positions=%v", calls, positions)
		}
	}
	for _, forbidden := range []string{"CredentialProviderV2", "LockedCredentialLocatorV2", "WithCurrentEndpointForDispatch"} {
		if strings.Contains(string(mustReadAssemblyPGV2(t, filepath.Join(directory, "assembly.go"))), forbidden) {
			t.Fatalf("assembly acquired dispatch/HSM capability: %s", forbidden)
		}
	}
	allowedImports := map[string]bool{
		"github.com/jackc/pgx/v5/pgxpool":                                                      true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionpgv2":         true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencepgv2":     true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthoritypgv2": true,
	}
	for _, imported := range file.Imports {
		path, unquoteErr := strconv.Unquote(imported.Path.Value)
		if unquoteErr != nil || !allowedImports[path] {
			t.Fatalf("unexpected assembly import: %q", path)
		}
	}
}

func TestThreePoolAssemblyHasNoProductionConsumerV2(t *testing.T) {
	directory := assemblyPGDirectoryV2(t)
	repository := filepath.Dir(filepath.Dir(directory))
	needle := "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblypgv2"
	err := filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Dir(path) == directory || strings.HasSuffix(path, "_test.go") || !strings.HasSuffix(path, ".go") {
			return nil
		}
		if strings.Contains(string(mustReadAssemblyPGV2(t, path)), needle) {
			t.Fatalf("three-pool candidate activated by production package: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func assemblyPGDirectoryV2(t *testing.T) string {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("assembly PostgreSQL source unavailable")
	}
	return filepath.Dir(current)
}

func assemblyPGCallNameV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return assemblyPGCallNameV2(value.X) + "." + value.Sel.Name
	}
	return ""
}

func mustReadAssemblyPGV2(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
