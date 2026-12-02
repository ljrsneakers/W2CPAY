package finalityanchorwitnesshsmbrokerhttpv3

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

func TestHTTPBoundaryContractV3(t *testing.T) {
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
		"bytes":           true,
		"crypto/sha256":   true,
		"crypto/tls":      true,
		"crypto/x509":     true,
		"encoding/base64": true,
		"encoding/hex":    true,
		"encoding/json":   true,
		"errors":          true,
		"io":              true,
		"net/http":        true,
		"strings":         true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerv3": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2":    true,
	}
	var serve *ast.FuncDecl
	exportedFunctions := map[string]bool{}
	exportedMethods := map[string]bool{}
	exportedTypes := map[string]bool{}
	exportedAliases := map[string]bool{}
	exportedConstants := map[string]bool{}
	exportedVariables := map[string]bool{}
	exportedFields := map[string]bool{}
	exportedInterfaceMethods := map[string]bool{}
	for _, source := range packages["finalityanchorwitnesshsmbrokerhttpv3"].Files {
		for _, imported := range source.Imports {
			path, _ := strconv.Unquote(imported.Path.Value)
			if !allowed[path] {
				t.Fatalf("HTTP boundary import is not frozen: %s", path)
			}
		}
		for _, declaration := range source.Decls {
			function, isFunction := declaration.(*ast.FuncDecl)
			if !isFunction {
				httpCollectExportedDeclarationV3(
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
				} else if receiver := httpReceiverV3(function); receiver != "" && ast.IsExported(receiver) {
					exportedMethods[receiver+"."+function.Name.Name] = true
				}
			}
			if function.Name.Name == "ServeHTTP" {
				serve = function
			}
		}
	}
	if serve == nil {
		t.Fatal("ServeHTTP missing")
	}
	httpAssertExactNamesV3(t, "functions", exportedFunctions, []string{"NewV3", "NewMTLSPeerAuthorityV3"})
	httpAssertExactNamesV3(t, "methods", exportedMethods, []string{
		"HandlerV3.ServeHTTP", "MTLSPeerAuthorityV3.ServerTLSConfigV3", "MTLSPeerAuthorityV3.CurrentPeerV3",
	})
	httpAssertExactNamesV3(t, "types", exportedTypes, []string{
		"PeerV3", "PeerAuthorityV3", "HandlerV3", "PeerBindingV3", "MTLSConfigV3", "MTLSPeerAuthorityV3",
	})
	httpAssertExactNamesV3(t, "aliases", exportedAliases, nil)
	httpAssertExactNamesV3(t, "constants", exportedConstants, []string{
		"SubmitPathV3", "MaximumRequestV3", "MaximumPeerIDV3", "MaximumPrincipalV3",
		"MaximumClientRootsV3", "MaximumClientRootBytesV3", "MaximumPeerBindingsV3", "BrokerHTTPProtocolV3",
	})
	httpAssertExactNamesV3(t, "variables", exportedVariables, []string{"ErrHTTPInvariantV3"})
	httpAssertExactNamesV3(t, "fields", exportedFields, []string{
		"PeerV3.PeerID", "PeerV3.AllowedPrincipalID",
		"PeerBindingV3.ClientSPKISHA256", "PeerBindingV3.PeerID", "PeerBindingV3.AllowedPrincipalID",
		"MTLSConfigV3.ClientRootCertificatesDER", "MTLSConfigV3.PeerBindings",
	})
	httpAssertExactNamesV3(t, "interface methods", exportedInterfaceMethods, []string{
		"PeerAuthorityV3.CurrentPeerV3",
	})
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(serve.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("HTTP broker authority retries or spawns: %T", value)
		case *ast.CallExpr:
			name := httpExpressionV3(value.Fun)
			calls[name]++
			if _, exists := positions[name]; !exists {
				positions[name] = value.Pos()
			}
		}
		return true
	})
	peerCall := "handler.peers.CurrentPeerV3"
	sealCall := "intent.NewIntentSpecV2"
	submitCall := "handler.submitter.SubmitStatusV3"
	if calls[peerCall] != 1 || calls[sealCall] != 1 || calls[submitCall] != 1 ||
		positions[peerCall] >= positions[sealCall] || positions[sealCall] >= positions[submitCall] {
		t.Fatal("HTTP boundary must authenticate once, seal once, then submit once")
	}
}

func httpCollectExportedDeclarationV3(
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
				httpCollectExportedTypeSurfaceV3(value.Name.Name, value.Type, fields, interfaceMethods)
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

func httpCollectExportedTypeSurfaceV3(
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

func httpReceiverV3(function *ast.FuncDecl) string {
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

func httpAssertExactNamesV3(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("HTTP broker exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("HTTP broker exported %s missing %s: %v", label, name, got)
		}
	}
}

func httpExpressionV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		prefix := httpExpressionV3(value.X)
		if prefix == "" {
			return value.Sel.Name
		}
		return prefix + "." + value.Sel.Name
	default:
		return ""
	}
}
