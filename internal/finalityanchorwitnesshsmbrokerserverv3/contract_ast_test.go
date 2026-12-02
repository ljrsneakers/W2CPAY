package finalityanchorwitnesshsmbrokerserverv3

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

func TestServerContractV3(t *testing.T) {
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
		"bytes": true, "context": true, "crypto": true, "crypto/tls": true, "crypto/x509": true,
		"errors": true, "io": true, "log": true, "net": true, "net/http": true,
		"reflect": true, "sync": true, "time": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerhttpv3": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerv3":     true,
	}
	var constructor, serve, shutdown *ast.FuncDecl
	exportedFunctions := map[string]bool{}
	exportedMethods := map[string]bool{}
	exportedTypes := map[string]bool{}
	exportedAliases := map[string]bool{}
	exportedConstants := map[string]bool{}
	exportedVariables := map[string]bool{}
	exportedFields := map[string]bool{}
	exportedInterfaceMethods := map[string]bool{}
	for _, source := range packages["finalityanchorwitnesshsmbrokerserverv3"].Files {
		for _, imported := range source.Imports {
			path, _ := strconv.Unquote(imported.Path.Value)
			if !allowed[path] {
				t.Fatalf("server import is not frozen: %s", path)
			}
		}
		ast.Inspect(source, func(node ast.Node) bool {
			if _, found := node.(*ast.GoStmt); found {
				t.Fatal("production server must not create hidden goroutines")
			}
			return true
		})
		for _, declaration := range source.Decls {
			function, isFunction := declaration.(*ast.FuncDecl)
			if !isFunction {
				serverCollectExportedDeclarationV3(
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
				} else if receiver := serverReceiverV3(function); receiver != "" && ast.IsExported(receiver) {
					exportedMethods[receiver+"."+function.Name.Name] = true
				}
			}
			switch function.Name.Name {
			case "NewV3":
				constructor = function
			case "Serve":
				serve = function
			case "ShutdownV3":
				shutdown = function
			}
		}
	}
	if constructor == nil || serve == nil || shutdown == nil {
		t.Fatal("NewV3, Serve, or ShutdownV3 missing")
	}
	serverAssertExactNamesV3(t, "functions", exportedFunctions, []string{"NewV3"})
	serverAssertExactNamesV3(t, "methods", exportedMethods, []string{
		"ServerV3.Serve", "ServerV3.ShutdownV3", "ServerV3.Close",
	})
	serverAssertExactNamesV3(t, "types", exportedTypes, []string{"ServerIdentityLeaseV3", "ServerV3"})
	serverAssertExactNamesV3(t, "aliases", exportedAliases, nil)
	serverAssertExactNamesV3(t, "constants", exportedConstants, []string{
		"ReadHeaderTimeoutV3", "ReadTimeoutV3", "WriteTimeoutV3", "IdleTimeoutV3",
		"ShutdownBudgetV3", "MaximumHeaderBytesV3", "MaximumServerChainV3", "MaximumServerCertsV3",
	})
	serverAssertExactNamesV3(t, "variables", exportedVariables, []string{"ErrServerInvariantV3"})
	serverAssertExactNamesV3(t, "fields", exportedFields, nil)
	serverAssertExactNamesV3(t, "interface methods", exportedInterfaceMethods, []string{
		"ServerIdentityLeaseV3.CertificateV3", "ServerIdentityLeaseV3.Close",
	})
	for _, authority := range []*ast.FuncDecl{constructor, serve, shutdown} {
		ast.Inspect(authority.Body, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
				t.Fatalf("server authority %s retries or spawns: %T", authority.Name.Name, value)
			}
			return true
		})
	}
	constructorCalls := callsV3(constructor)
	if constructorCalls["brokerhttp.NewV3"] != 1 || constructorCalls["authority.ServerTLSConfigV3"] != 1 {
		t.Fatal("constructor must build one concrete handler and TLS config")
	}
	serveCalls := callsV3(serve)
	if serveCalls["server.httpServer.Serve"] != 1 || serveCalls["tls.NewListener"] != 1 ||
		serveCalls["server.tlsConfig.Clone"] != 1 {
		t.Fatal("server must perform one bounded Serve over one cloned TLS listener")
	}
	shutdownCalls, positions := callsAndPositionsV3(shutdown)
	if shutdownCalls["httpServer.Shutdown"] != 1 || shutdownCalls["lifecycle.ShutdownV3"] != 1 ||
		shutdownCalls["identity.Close"] != 1 || positions["httpServer.Shutdown"] >= positions["lifecycle.ShutdownV3"] ||
		positions["lifecycle.ShutdownV3"] >= positions["identity.Close"] {
		t.Fatal("HTTP handlers, broker, and identity must drain in exact order")
	}
}

func serverCollectExportedDeclarationV3(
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
				serverCollectExportedTypeSurfaceV3(value.Name.Name, value.Type, fields, interfaceMethods)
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

func serverCollectExportedTypeSurfaceV3(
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

func serverReceiverV3(function *ast.FuncDecl) string {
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

func serverAssertExactNamesV3(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("broker server exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("broker server exported %s missing %s: %v", label, name, got)
		}
	}
}

func TestBrokerCompositionHasNoProductionAssemblyV3(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("broker server caller unavailable")
	}
	serverDirectory := filepath.Dir(current)
	repository := filepath.Dir(filepath.Dir(serverDirectory))
	brokerDirectory := filepath.Join(repository, "internal", "finalityanchorwitnesshsmbrokerv3")
	httpDirectory := filepath.Join(repository, "internal", "finalityanchorwitnesshsmbrokerhttpv3")
	allowed := map[string]map[string]bool{
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerv3": {
			httpDirectory:   true,
			serverDirectory: true,
		},
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerhttpv3": {
			serverDirectory: true,
		},
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerserverv3": {},
	}
	packageDirectories := map[string]bool{brokerDirectory: true, httpDirectory: true, serverDirectory: true}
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
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imported := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(imported.Path.Value)
			consumers, protected := allowed[importPath]
			if unquoteErr != nil || !protected {
				continue
			}
			consumerDirectory := filepath.Dir(path)
			if packageDirectories[consumerDirectory] && consumerDirectory == filepath.Join(repository, strings.TrimPrefix(importPath, "github.com/w2cpay/w2c-crypto-pay/")) {
				continue
			}
			if !consumers[consumerDirectory] {
				t.Fatalf("Witness HSM broker authority has an unauthorized production consumer: %s imports %s", path, importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHSMBrokerOneShotIsNotProductionActivatedV3(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("broker server caller unavailable")
	}
	serverDirectory := filepath.Dir(current)
	repository := filepath.Dir(filepath.Dir(serverDirectory))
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
		t.Fatalf("HSM broker one-shot boundary cannot activate at release max %q", releaseMax)
	}

	allowedCandidateDirectories := map[string]bool{
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessdispatchfencepgv2")): true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesshsmbrokerv3")):       true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesshsmbrokerhttpv3")):   true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesshsmbrokerserverv3")): true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscoordinatorpgv1")):   true,
	}
	allowedExactPaidProductionFiles := map[string]bool{
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_admission_fence_pg.go")):          true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_reread_queries_pg.go")): true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_authority_identity_foundation_v1.sql")):                   true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_fence_authority_relations_v1.sql")):                       true,
		filepath.Clean(filepath.Join(repository, "db", "provision-finality-authority.sql")):                                                              true,
		filepath.Clean(filepath.Join(repository, "migrations", "000056_finality_authority_foundation.up.sql")):                                           true,
		filepath.Clean(filepath.Join(repository, "migrations", "000057_v28_exact_paid_runtime_cutover.up.sql")):                                          true,
		filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema57_postgres_preflight.go")):                                 true,
		filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_target_catalog_audit.go")):          true,
	}
	forbidden := []string{
		"internal/finalityanchorwitnesshsmbrokerv3",
		"internal/finalityanchorwitnesshsmbrokerhttpv3",
		"internal/finalityanchorwitnesshsmbrokerserverv3",
		"/internal/v3/witness-dispatch/submit",
		"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2",
		"load_arm_authority_v2",
		"insert_or_load_armed_fence_v2",
		"begin_armed_current_endpoint_dispatch_v2",
		"newCredentialBrokerV2",
		"credentialBrokerTicketV2",
		"ServerIdentityLeaseV3",
		"NewMTLSPeerAuthorityV3",
		"SubmitPathV3",
		"BrokerHTTPProtocolV3",
	}
	err = filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if filepath.Clean(path) == filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql")) {
				return filepath.SkipDir
			}
			switch entry.Name() {
			case ".git", "vendor", "tests":
				return filepath.SkipDir
			}
			return nil
		}
		if allowedCandidateDirectories[filepath.Clean(filepath.Dir(path))] || allowedExactPaidProductionFiles[filepath.Clean(path)] ||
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
				t.Fatalf("HSM broker one-shot boundary activated outside candidate: %s contains %q", path, marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func callsV3(function *ast.FuncDecl) map[string]int {
	calls, _ := callsAndPositionsV3(function)
	return calls
}

func callsAndPositionsV3(function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, isCall := node.(*ast.CallExpr)
		if !isCall {
			return true
		}
		name := expressionV3(call.Fun)
		calls[name]++
		if _, exists := positions[name]; !exists {
			positions[name] = call.Pos()
		}
		return true
	})
	return calls, positions
}

func expressionV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		prefix := expressionV3(value.X)
		if prefix == "" {
			return value.Sel.Name
		}
		return prefix + "." + value.Sel.Name
	default:
		return ""
	}
}
