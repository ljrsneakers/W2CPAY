package finalityanchorwitnessdispatchfencepgv2

import (
	"bytes"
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

func TestPublicSurfaceAndCallGraphIsolationV2(t *testing.T) {
	directory := packageDirectoryV2(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessdispatchfencepgv2"]
	if pkg == nil {
		t.Fatal("production package missing")
	}
	exportedFunctions := map[string]bool{}
	exportedMethods := map[string]bool{}
	exportedTypes := map[string]bool{}
	exportedAliases := map[string]bool{}
	exportedConstants := map[string]bool{}
	exportedVariables := map[string]bool{}
	exportedFields := map[string]bool{}
	exportedInterfaceMethods := map[string]bool{}
	var armedMethod, armMethod, publicMethod, consumptionMethod, narrowConstructor, narrowBuilder *ast.FuncDecl
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				dispatchFencePGCollectExportedDeclarationV2(
					declaration, exportedTypes, exportedAliases, exportedConstants, exportedVariables,
					exportedFields, exportedInterfaceMethods,
				)
				continue
			}
			if function.Recv == nil && ast.IsExported(function.Name.Name) {
				exportedFunctions[function.Name.Name] = true
			}
			if receiver := dispatchFencePGReceiverV2(function); receiver != "" &&
				ast.IsExported(receiver) && ast.IsExported(function.Name.Name) {
				exportedMethods[receiver+"."+function.Name.Name] = true
			}
			switch function.Name.Name {
			case "NewConsumptionResolverV2":
				narrowConstructor = function
			case "newConsumptionResolverV2":
				narrowBuilder = function
			case "WithCurrentEndpointForDispatch":
				publicMethod = function
			case "WithArmedCurrentEndpointForDispatch":
				armedMethod = function
			case "WithLinearizableFenceArm":
				armMethod = function
			case "WithLinearizableFenceConsumption":
				consumptionMethod = function
			}
		}
	}
	if len(exportedFunctions) != 2 || !exportedFunctions["New"] || !exportedFunctions["NewConsumptionResolverV2"] {
		t.Fatalf("exported constructors/functions=%v", exportedFunctions)
	}
	dispatchFencePGAssertExactNamesV2(t, "methods", exportedMethods, []string{
		"LockedCredentialLocatorV2.CredentialLocatorV2",
		"LockedCredentialLocatorV2.PrincipalIDV2",
		"LockedCredentialLocatorV2.MappingGenerationV2",
		"LockedCredentialLocatorV2.ClientCertificateSPKISHA256V2",
		"LockedCredentialLocatorV2.Format",
		"LockedCredentialLocatorV2.String",
		"LockedCredentialLocatorV2.MarshalJSON",
		"LockedCredentialLocatorV2.UnmarshalJSON",
		"LockedCredentialLocatorV2.MarshalText",
		"LockedCredentialLocatorV2.UnmarshalText",
		"LockedCredentialLocatorV2.MarshalBinary",
		"LockedCredentialLocatorV2.UnmarshalBinary",
		"StoreV2.WithCurrentEndpointForDispatch",
	})
	dispatchFencePGAssertExactNamesV2(t, "types", exportedTypes, []string{
		"ModeV2", "ConfigV2", "LockedCredentialLocatorV2", "CredentialLeaseV2", "CredentialProviderV2", "StoreV2",
	})
	dispatchFencePGAssertExactNamesV2(t, "aliases", exportedAliases, nil)
	dispatchFencePGAssertExactNamesV2(t, "constants", exportedConstants, []string{
		"CandidateSchemaV2", "ModeFencedDispatcherV2", "ArmCompletionReserveV2",
		"AcquisitionBudgetV2", "CredentialLoadBudgetV2", "CompletionBudgetV2",
	})
	dispatchFencePGAssertExactNamesV2(t, "variables", exportedVariables, []string{
		"ErrInvalidConfigurationV2", "ErrPreCommitUnavailableV2", "ErrCompletionUnknownV2",
		"ErrStoreInvariantV2", "ErrNotSerializableV2",
	})
	dispatchFencePGAssertExactNamesV2(t, "fields", exportedFields, []string{
		"ConfigV2.PrincipalID", "ConfigV2.Mode",
	})
	dispatchFencePGAssertExactNamesV2(t, "interface methods", exportedInterfaceMethods, []string{
		"CredentialLeaseV2.SignerV2", "CredentialLeaseV2.ReleaseV2",
		"CredentialProviderV2.AcquireSignerForLockedCredentialV2",
	})
	dispatchFencePGAssertExportedSignaturesV2(t, pkg)
	if armedMethod == nil || armMethod == nil || publicMethod == nil || consumptionMethod == nil ||
		narrowConstructor == nil || narrowBuilder == nil {
		t.Fatal("raw internal methods missing")
	}
	narrowCalls, _ := inspectCallsV2(t, set, narrowConstructor)
	narrowBuilderCalls, _ := inspectCallsV2(t, set, narrowBuilder)
	if narrowCalls["newConsumptionResolverV2"] != 1 ||
		narrowBuilderCalls["finalityanchorwitnessdispatchfencev2.NewConsumptionResolverV2"] != 1 {
		t.Fatalf("narrow consumption constructor drifted: public=%v builder=%v", narrowCalls, narrowBuilderCalls)
	}
	for _, forbidden := range []string{
		"newStoreV2", "newCredentialBrokerV2", "finalityanchorwitnessdispatchfencev2.NewArmEngineV2",
		"finalityanchorwitnessdispatchfencev2.NewFencedCurrentEndpointStoreV2",
	} {
		if narrowCalls[forbidden] != 0 || narrowBuilderCalls[forbidden] != 0 {
			t.Fatalf("narrow consumption constructor acquired dispatch/HSM capability %s", forbidden)
		}
	}
	publicCalls, _ := inspectCallsV2(t, set, publicMethod)
	if publicCalls["store.fenced.WithCurrentEndpointForDispatch"] != 1 {
		t.Fatalf("public wrapper calls=%v", publicCalls)
	}
	armedCalls, armedPositions := inspectCallsV2(t, set, armedMethod)
	if armedCalls["store.engine.ConsumePermitForFenceV2"] != 1 || armedCalls["store.starter.BeginTx"] != 1 ||
		armedCalls["dbtx.Commit"] != 0 || armedCalls["rollbackTransactionV2"] != 2 || armedCalls["fn"] != 1 ||
		armedPositions["store.engine.ConsumePermitForFenceV2"] >= armedPositions["store.starter.BeginTx"] ||
		armedPositions["store.engine.ConsumePermitForFenceV2"] >= armedPositions["fn"] {
		t.Fatalf("armed calls=%v positions=%v", armedCalls, armedPositions)
	}
	armCalls, _ := inspectCallsV2(t, set, armMethod)
	if armCalls["fn"] != 1 || armCalls["dbtx.Commit"] != 1 {
		t.Fatalf("arm calls=%v", armCalls)
	}
	consumptionCalls, _ := inspectCallsV2(t, set, consumptionMethod)
	if consumptionCalls["fn"] != 1 || consumptionCalls["dbtx.Commit"] != 1 ||
		consumptionCalls["dbtx.Rollback"] != 5 {
		t.Fatalf("consumption calls=%v", consumptionCalls)
	}

	allowedImports := map[string]bool{
		"bytes": true, "context": true, "crypto": true, "crypto/hmac": true,
		"crypto/rand": true, "crypto/sha256": true, "encoding/binary": true,
		"crypto/subtle": true, "crypto/tls": true, "crypto/x509": true,
		"encoding/hex": true, "errors": true, "fmt": true, "io": true,
		"math": true, "net": true, "reflect": true, "regexp": true,
		"strings": true, "sync/atomic": true, "time": true,
		"github.com/jackc/pgx/v5":         true,
		"github.com/jackc/pgx/v5/pgconn":  true,
		"github.com/jackc/pgx/v5/pgxpool": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2":     true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2":          true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2":        true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2":      true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2": true,
	}
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, _ := strconv.Unquote(imported.Path.Value)
			if !allowedImports[path] {
				t.Fatalf("production import is not frozen: %s", path)
			}
		}
	}
	assertPrivateRawTypesV2(t, pkg)
	assertCredentialProviderIsBrokerOnlyV2(t, set, pkg)
	assertRepositoryIsolationV2(t, directory)
}

func dispatchFencePGAssertExportedSignaturesV2(t *testing.T, pkg *ast.Package) {
	t.Helper()
	got := map[string]string{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(value.Name.Name) {
					continue
				}
				key := value.Name.Name
				if receiver := dispatchFencePGReceiverV2(value); receiver != "" {
					if !ast.IsExported(receiver) {
						continue
					}
					key = receiver + "." + key
				}
				got[key] = dispatchFencePGRenderFunctionTypeV2(value.Type)
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					typeSpec, ok := specification.(*ast.TypeSpec)
					if !ok || !ast.IsExported(typeSpec.Name.Name) {
						continue
					}
					switch typeValue := typeSpec.Type.(type) {
					case *ast.StructType:
						for _, field := range typeValue.Fields.List {
							for _, name := range field.Names {
								if ast.IsExported(name.Name) {
									got[typeSpec.Name.Name+"."+name.Name] = dispatchFencePGRenderTypeV2(field.Type)
								}
							}
						}
					case *ast.InterfaceType:
						for _, method := range typeValue.Methods.List {
							for _, name := range method.Names {
								if ast.IsExported(name.Name) {
									got[typeSpec.Name.Name+"."+name.Name] = dispatchFencePGRenderTypeV2(method.Type)
								}
							}
						}
					case *ast.Ident:
						got[typeSpec.Name.Name+".<underlying>"] = typeValue.Name
					}
				}
			}
		}
	}
	want := map[string]string{
		"New":                      "func(*pgxpool.Pool,CredentialProviderV2,ConfigV2)(*StoreV2,error)",
		"NewConsumptionResolverV2": "func(*pgxpool.Pool,string)(*finalityanchorwitnessdispatchfencev2.ConsumptionResolverV2,error)",
		"ModeV2.<underlying>":      "string",
		"ConfigV2.PrincipalID":     "string",
		"ConfigV2.Mode":            "ModeV2",
		"LockedCredentialLocatorV2.CredentialLocatorV2":           "func()string",
		"LockedCredentialLocatorV2.PrincipalIDV2":                 "func()string",
		"LockedCredentialLocatorV2.MappingGenerationV2":           "func()uint64",
		"LockedCredentialLocatorV2.ClientCertificateSPKISHA256V2": "func()string",
		"LockedCredentialLocatorV2.Format":                        "func(fmt.State,rune)",
		"LockedCredentialLocatorV2.String":                        "func()string",
		"LockedCredentialLocatorV2.MarshalJSON":                   "func()([]byte,error)",
		"LockedCredentialLocatorV2.UnmarshalJSON":                 "func([]byte)error",
		"LockedCredentialLocatorV2.MarshalText":                   "func()([]byte,error)",
		"LockedCredentialLocatorV2.UnmarshalText":                 "func([]byte)error",
		"LockedCredentialLocatorV2.MarshalBinary":                 "func()([]byte,error)",
		"LockedCredentialLocatorV2.UnmarshalBinary":               "func([]byte)error",
		"CredentialLeaseV2.SignerV2":                              "func()crypto.Signer",
		"CredentialLeaseV2.ReleaseV2":                             "func(context.Context)error",
		"CredentialProviderV2.AcquireSignerForLockedCredentialV2": "func(context.Context,LockedCredentialLocatorV2)(CredentialLeaseV2,error)",
		"StoreV2.WithCurrentEndpointForDispatch":                  "func(context.Context,finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2)error)error",
	}
	if len(got) != len(want) {
		t.Fatalf("dispatch fence PostgreSQL exported signatures drifted: %v", got)
	}
	for name, signature := range want {
		if got[name] != signature {
			t.Fatalf("dispatch fence PostgreSQL exported signature %s=%q want=%q", name, got[name], signature)
		}
	}
}

func dispatchFencePGRenderFunctionTypeV2(function *ast.FuncType) string {
	return "func(" + strings.Join(dispatchFencePGRenderFieldTypesV2(function.Params), ",") + ")" +
		dispatchFencePGRenderResultsV2(function.Results)
}

func dispatchFencePGRenderResultsV2(results *ast.FieldList) string {
	values := dispatchFencePGRenderFieldTypesV2(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func dispatchFencePGRenderFieldTypesV2(fields *ast.FieldList) []string {
	if fields == nil {
		return nil
	}
	values := []string{}
	for _, field := range fields.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		for index := 0; index < count; index++ {
			values = append(values, dispatchFencePGRenderTypeV2(field.Type))
		}
	}
	return values
}

func dispatchFencePGRenderTypeV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return dispatchFencePGRenderTypeV2(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + dispatchFencePGRenderTypeV2(value.X)
	case *ast.ArrayType:
		return "[]" + dispatchFencePGRenderTypeV2(value.Elt)
	case *ast.FuncType:
		return dispatchFencePGRenderFunctionTypeV2(value)
	case *ast.Ellipsis:
		return "..." + dispatchFencePGRenderTypeV2(value.Elt)
	default:
		return "<unsupported>"
	}
}

func dispatchFencePGCollectExportedDeclarationV2(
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
			dispatchFencePGCollectExportedTypeSurfaceV2(value.Name.Name, value.Type, fields, interfaceMethods)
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

func dispatchFencePGCollectExportedTypeSurfaceV2(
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

func dispatchFencePGReceiverV2(function *ast.FuncDecl) string {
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

func dispatchFencePGAssertExactNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("dispatch fence PostgreSQL exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("dispatch fence PostgreSQL exported %s missing %s: %v", label, name, got)
		}
	}
}

func assertCredentialProviderIsBrokerOnlyV2(t *testing.T, set *token.FileSet, pkg *ast.Package) {
	t.Helper()
	providerCalls := 0
	brokerConstructors := 0
	for filename, file := range pkg.Files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			calls := map[string]int{}
			positions := map[string]token.Pos{}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := renderExpressionV2(set, call.Fun)
				calls[name]++
				if positions[name] == token.NoPos {
					positions[name] = call.Pos()
				}
				return true
			})
			for name, count := range calls {
				if strings.HasSuffix(name, ".AcquireSignerForLockedCredentialV2") {
					providerCalls += count
					if filepath.Base(filename) != "credential_broker.go" || function.Name.Name != "acquireV2" ||
						positions[name] <= positions["ticket.state.consumed.CompareAndSwap"] {
						t.Fatalf("credential provider bypasses broker CAS: file=%s function=%s calls=%v positions=%v", filename, function.Name.Name, calls, positions)
					}
				}
			}
			if calls["newCredentialBrokerV2"] > 0 {
				brokerConstructors += calls["newCredentialBrokerV2"]
				if filepath.Base(filename) != "store.go" || function.Name.Name != "newStoreV2" {
					t.Fatalf("credential broker constructed outside trusted factory: file=%s function=%s", filename, function.Name.Name)
				}
			}
		}
	}
	if providerCalls != 1 || brokerConstructors != 1 {
		t.Fatalf("credential authority call graph drifted: provider_calls=%d broker_constructors=%d", providerCalls, brokerConstructors)
	}
}

func TestAuthorityMethodsHaveNoRetrySpawnOrDirectRawCompletionV2(t *testing.T) {
	directory := packageDirectoryV2(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessdispatchfencepgv2"]
	directCommit, directRollback := 0, 0
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				switch value := node.(type) {
				case *ast.CallExpr:
					name := renderExpressionV2(set, value.Fun)
					if strings.HasSuffix(name, ".Commit") {
						directCommit++
					}
					if strings.HasSuffix(name, ".Rollback") {
						directRollback++
					}
				case *ast.GoStmt:
					t.Fatalf("production authority spawns goroutine in %s", function.Name.Name)
				}
				return true
			})
		}
	}
	if directCommit != 2 || directRollback != 9 {
		t.Fatalf("direct transaction completion calls commit=%d rollback=%d", directCommit, directRollback)
	}
}

func TestConsumptionAuthorityCallShapeV2(t *testing.T) {
	directory := packageDirectoryV2(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessdispatchfencepgv2"]
	if pkg == nil {
		t.Fatal("production package missing")
	}
	functions := map[string]*ast.FuncDecl{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if ok {
				functions[function.Name.Name] = function
			}
		}
	}
	transaction := functions["WithLinearizableFenceConsumption"]
	loadStored := functions["LoadExactStoredConsumptionForUpdate"]
	loadFence := functions["LoadFenceForConsumptionForUpdate"]
	consume := functions["ConsumeArmedFence"]
	exactStored := functions["exactStoredConsumptionV2"]
	if transaction == nil || loadStored == nil || loadFence == nil || consume == nil || exactStored == nil {
		t.Fatal("consumption authority method missing")
	}

	assertExactCallsAndOrderV2(t, set, transaction, map[string]int{
		"store.starter.BeginTx": 1,
		"dbtx.Exec":             1,
		"fn":                    1,
		"ctx.Deadline":          1,
		"dbtx.Commit":           1,
		"classifyCommitErrorV2": 1,
	}, []string{"store.starter.BeginTx", "dbtx.Exec", "fn", "ctx.Deadline", "dbtx.Commit", "classifyCommitErrorV2"})
	assertExactCallsAndOrderV2(t, set, loadStored, map[string]int{
		"tx.expectationArgs":       1,
		"tx.dbtx.Query":            1,
		"exactStoredConsumptionV2": 1,
	}, []string{"tx.expectationArgs", "tx.dbtx.Query", "exactStoredConsumptionV2"})
	assertExactCallsAndOrderV2(t, set, loadFence, map[string]int{
		"tx.expectationArgs": 1,
		"tx.dbtx.Query":      1,
		"finalityanchorwitnessdispatchfencev2.ParseCanonicalArmedFenceV2": 1,
	}, []string{"tx.expectationArgs", "tx.dbtx.Query", "finalityanchorwitnessdispatchfencev2.ParseCanonicalArmedFenceV2"})
	assertExactCallsAndOrderV2(t, set, consume, map[string]int{
		"finalityanchorwitnessdispatchfencev2.NewConsumedFenceV2": 1,
		"candidate.CanonicalCopyV2":                               1,
		"candidate.SHA256V2":                                      1,
		"tx.expectationArgs":                                      1,
		"tx.dbtx.Query":                                           1,
		"bytes.Equal":                                             1,
		"finalityanchorwitnessdispatchfencev2.ParseCanonicalConsumedFenceV2": 1,
	}, []string{
		"finalityanchorwitnessdispatchfencev2.NewConsumedFenceV2", "candidate.CanonicalCopyV2",
		"candidate.SHA256V2", "tx.expectationArgs", "tx.dbtx.Query", "bytes.Equal",
		"finalityanchorwitnessdispatchfencev2.ParseCanonicalConsumedFenceV2",
	})
	assertStoredConsumptionScanWidthV2(t, set, exactStored, 31)
}

func assertExactCallsAndOrderV2(
	t *testing.T,
	set *token.FileSet,
	function *ast.FuncDecl,
	want map[string]int,
	order []string,
) {
	t.Helper()
	calls, positions := inspectCallsV2(t, set, function)
	for name, count := range want {
		if calls[name] != count {
			t.Fatalf("%s call count %s=%d want=%d", function.Name.Name, name, calls[name], count)
		}
	}
	for index := 1; index < len(order); index++ {
		before, after := positions[order[index-1]], positions[order[index]]
		if before == token.NoPos || after == token.NoPos || before >= after {
			t.Fatalf("%s call order drifted: %s !< %s", function.Name.Name, order[index-1], order[index])
		}
	}
}

func assertStoredConsumptionScanWidthV2(t *testing.T, set *token.FileSet, function *ast.FuncDecl, want int) {
	t.Helper()
	found := 0
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || renderExpressionV2(set, call.Fun) != "rows.Scan" {
			return true
		}
		found++
		if len(call.Args) != want {
			t.Fatalf("authoritative StoredConsumption scan width=%d want=%d", len(call.Args), want)
		}
		return true
	})
	if found != 1 {
		t.Fatalf("authoritative StoredConsumption scans=%d want=1", found)
	}
}

func assertPrivateRawTypesV2(t *testing.T, pkg *ast.Package) {
	t.Helper()
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok || general.Tok != token.TYPE {
				continue
			}
			for _, spec := range general.Specs {
				typeSpec, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if (strings.Contains(typeSpec.Name.Name, "armStore") ||
					strings.Contains(typeSpec.Name.Name, "armedEndpointStore") ||
					strings.Contains(typeSpec.Name.Name, "armTransaction")) && ast.IsExported(typeSpec.Name.Name) {
					t.Fatalf("raw authority type exported: %s", typeSpec.Name.Name)
				}
			}
		}
	}
}

func assertRepositoryIsolationV2(t *testing.T, directory string) {
	t.Helper()
	repositoryRoot := filepath.Dir(filepath.Dir(directory))
	allowedCandidate := filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessconsumptionassemblypgv2")
	allowedExactPaidAssembly := filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessconsumptionassemblyexactpaidpgv1")
	forbiddenImport := []byte("github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencepgv2")
	forbiddenOldAdapter := []byte("github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchpgv2")
	err := filepath.WalkDir(repositoryRoot, func(path string, entry os.DirEntry, walkErr error) error {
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
		if filepath.Dir(path) != directory && filepath.Dir(path) != allowedCandidate &&
			filepath.Dir(path) != allowedExactPaidAssembly && bytes.Contains(raw, forbiddenImport) {
			t.Fatalf("production consumer bypasses isolated factory: %s", path)
		}
		if filepath.Dir(path) != filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessdispatchpgv2") &&
			bytes.Contains(raw, forbiddenOldAdapter) {
			t.Fatalf("production imports unfenced raw PG dispatch adapter: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNoConsumptionOrShadowTerminalProductionSurfaceV2(t *testing.T) {
	directory := packageDirectoryV2(t)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, forbidden := range []string{
			"stored_consumption_shadow", "stored_consumption_copy",
		} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("%s contains forbidden terminal surface %q", entry.Name(), forbidden)
			}
		}
	}
}

func TestAuthoritativeConsumptionJoinIsNotProductionActivatedV2(t *testing.T) {
	directory := packageDirectoryV2(t)
	repositoryRoot := filepath.Dir(filepath.Dir(directory))
	migrationPath := filepath.Join(repositoryRoot, "internal", "platform", "migration", "migration.go")
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, migrationPath, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	releaseMax := ""
	for _, declaration := range file.Decls {
		general, ok := declaration.(*ast.GenDecl)
		if !ok || general.Tok != token.CONST {
			continue
		}
		for _, specification := range general.Specs {
			values, ok := specification.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for index, name := range values.Names {
				if name.Name != "ReleaseSchemaMax" || index >= len(values.Values) {
					continue
				}
				literal, ok := values.Values[index].(*ast.BasicLit)
				if !ok || literal.Kind != token.INT {
					t.Fatal("ReleaseSchemaMax is no longer a fixed integer constant")
				}
				releaseMax = literal.Value
			}
		}
	}
	if releaseMax != "54" {
		t.Fatalf("authoritative consumption join cannot activate at release max %q", releaseMax)
	}

	forbidden := [][]byte{
		[]byte("w2cpay_finality_anchor_witness_admission_pg_v2"),
		[]byte("w2cpay_finality_anchor_witness_dispatch_fence_pg_v2"),
		[]byte("internal/finalityanchorwitnessdispatchfencepgv2"),
		[]byte("_load_exact_stored_consumption_v2"),
		[]byte("load_exact_stored_consumption_v2"),
		[]byte("consume_armed_fence_v2"),
		[]byte("consumption_fences"),
	}
	allowedCandidateDirectories := map[string]bool{
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessadmissionpgv2")):                    true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessdispatchfencepgv2")):                true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessconsumptionassemblypgv2")):          true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessconsumptionassemblyexactpaidpgv1")): true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityanchorwitnesscoordinatorpgv1")):                  true,
	}
	allowedExactPaidProductionFiles := map[string]bool{
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_admission_fence_pg.go")):          true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_source_pg.go")):             true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_reread_queries_pg.go")): true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityauthoritysql", "schema56_authority_identity_foundation_v1.sql")):                   true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityauthoritysql", "schema56_admission_authority_relations_v1.sql")):                   true,
		filepath.Clean(filepath.Join(repositoryRoot, "db", "provision-finality-authority.sql")):                                                              true,
		filepath.Clean(filepath.Join(repositoryRoot, "migrations", "000056_finality_authority_foundation.up.sql")):                                           true,
		filepath.Clean(filepath.Join(repositoryRoot, "migrations", "000057_v28_exact_paid_runtime_cutover.up.sql")):                                          true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "platform", "migration", "schema57_postgres_preflight.go")):                                 true,
		filepath.Clean(filepath.Join(repositoryRoot, "internal", "platform", "migration", "schema56_postgres_admin_plane_target_catalog_audit.go")):          true,
	}
	err = filepath.WalkDir(repositoryRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if filepath.Clean(path) == filepath.Clean(filepath.Join(repositoryRoot, "internal", "finalityauthoritysql")) {
				return filepath.SkipDir
			}
			switch entry.Name() {
			case ".git", "vendor", "tests":
				return filepath.SkipDir
			}
			return nil
		}
		if allowedCandidateDirectories[filepath.Clean(filepath.Dir(path))] ||
			allowedExactPaidProductionFiles[filepath.Clean(path)] ||
			strings.HasSuffix(path, "_test.go") ||
			(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, marker := range forbidden {
			if bytes.Contains(raw, marker) {
				t.Fatalf("authoritative consumption join activated outside candidate: %s contains %q", path, marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func inspectCallsV2(
	t *testing.T,
	set *token.FileSet,
	function *ast.FuncDecl,
) (map[string]int, map[string]token.Pos) {
	t.Helper()
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := renderExpressionV2(set, value.Fun)
			calls[name]++
			if positions[name] == 0 {
				positions[name] = value.Pos()
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("%s must not loop/retry/spawn: %T", function.Name.Name, value)
		}
		return true
	})
	return calls, positions
}

func renderExpressionV2(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return renderExpressionV2(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return renderExpressionV2(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func packageDirectoryV2(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller unavailable")
	}
	return filepath.Dir(file)
}
