package finalityanchorwitnesshsmbrokerv3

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

func TestBrokerContractV3(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime caller unavailable")
	}
	directory := filepath.Dir(file)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"context": true, "errors": true, "sync": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2":   true,
	}
	var constructor, create, dispatch, submit *ast.FuncDecl
	exportedFunctions := map[string]bool{}
	exportedMethods := map[string]bool{}
	exportedTypes := map[string]bool{}
	exportedAliases := map[string]bool{}
	exportedConstants := map[string]bool{}
	exportedVariables := map[string]bool{}
	exportedFields := map[string]bool{}
	exportedInterfaceMethods := map[string]bool{}
	for _, source := range packages["finalityanchorwitnesshsmbrokerv3"].Files {
		for _, imported := range source.Imports {
			path, _ := strconv.Unquote(imported.Path.Value)
			if !allowed[path] {
				t.Fatalf("broker import is not frozen: %s", path)
			}
		}
		for _, declaration := range source.Decls {
			function, isFunction := declaration.(*ast.FuncDecl)
			if !isFunction {
				brokerCollectExportedDeclarationV3(
					declaration,
					exportedTypes,
					exportedAliases,
					exportedConstants,
					exportedVariables,
					exportedFields,
					exportedInterfaceMethods,
				)
				continue
			}
			if ast.IsExported(function.Name.Name) {
				if function.Recv == nil {
					exportedFunctions[function.Name.Name] = true
				} else if receiver := brokerReceiverV3(function); receiver != "" && ast.IsExported(receiver) {
					exportedMethods[receiver+"."+function.Name.Name] = true
				}
			}
			switch function.Name.Name {
			case "NewV3":
				constructor = function
			case "CreateV3":
				create = function
			case "DispatchV3":
				dispatch = function
			case "SubmitV3":
				submit = function
			}
		}
	}
	if constructor == nil || create == nil || dispatch == nil || submit == nil {
		t.Fatal("trusted broker pipeline function missing")
	}
	brokerAssertExactNamesV3(t, "functions", exportedFunctions, []string{"NewV3"})
	brokerAssertExactNamesV3(t, "methods", exportedMethods, []string{
		"ResultV3.StatusV3", "BrokerV3.SubmitV3", "BrokerV3.ShutdownV3",
	})
	brokerAssertExactNamesV3(t, "types", exportedTypes, []string{"StatusV3", "ResultV3", "BrokerV3"})
	brokerAssertExactNamesV3(t, "aliases", exportedAliases, nil)
	brokerAssertExactNamesV3(t, "constants", exportedConstants, []string{
		"StatusDispatchedV3", "StatusResolveOnlyV3", "StatusUnknownV3", "StatusUnavailableV3", "StatusConflictManualV3",
	})
	brokerAssertExactNamesV3(t, "variables", exportedVariables, []string{"ErrBrokerInvariantV3"})
	brokerAssertExactNamesV3(t, "fields", exportedFields, nil)
	brokerAssertExactNamesV3(t, "interface methods", exportedInterfaceMethods, nil)
	constructorCalls, _ := brokerCallsV3(t, constructor)
	createCalls, _ := brokerCallsV3(t, create)
	dispatchCalls, _ := brokerCallsV3(t, dispatch)
	calls, positions := brokerCallsV3(t, submit)
	if constructorCalls["newBrokerV3"] != 1 {
		t.Fatal("only NewV3 may assemble the concrete trusted broker")
	}
	if createCalls["pipeline.creator.Create"] != 1 {
		t.Fatal("concrete pipeline must create exactly once")
	}
	if dispatchCalls["pipeline.dispatcher.Dispatch"] != 1 {
		t.Fatal("concrete pipeline must dispatch exactly once")
	}
	if calls["pipeline.CreateV3"] != 1 || calls["pipeline.DispatchV3"] != 1 ||
		positions["pipeline.CreateV3"] >= positions["pipeline.DispatchV3"] {
		t.Fatal("broker must create once before its only dispatch call")
	}
}

func brokerCollectExportedDeclarationV3(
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
			if ast.IsExported(value.Name.Name) {
				types[value.Name.Name] = true
				if value.Assign.IsValid() {
					aliases[value.Name.Name] = true
				}
				brokerCollectExportedTypeSurfaceV3(value.Name.Name, value.Type, fields, interfaceMethods)
			}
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

func brokerCollectExportedTypeSurfaceV3(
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

func brokerReceiverV3(function *ast.FuncDecl) string {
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

func brokerAssertExactNamesV3(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("broker exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("broker exported %s missing %s: %v", label, name, got)
		}
	}
}

func brokerCallsV3(t *testing.T, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	t.Helper()
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("broker authority %s retries or spawns: %T", function.Name.Name, value)
		case *ast.CallExpr:
			name := brokerExpressionV3(value.Fun)
			calls[name]++
			if _, exists := positions[name]; !exists {
				positions[name] = value.Pos()
			}
		}
		return true
	})
	return calls, positions
}

func brokerExpressionV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		prefix := brokerExpressionV3(value.X)
		if prefix == "" {
			return value.Sel.Name
		}
		return prefix + "." + value.Sel.Name
	default:
		return ""
	}
}
