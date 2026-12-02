package finalityanchorwitnessadmissionv2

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

func TestAdmissionProductionContractShapeV2(t *testing.T) {
	files, fileSet, directory := productionASTAdmissionV2(t)
	store := requireTypeAdmissionV2(t, files, "TransactionalStoreV2")
	storeInterface, ok := store.Type.(*ast.InterfaceType)
	storeMethod := ""
	if ok {
		storeMethod = strings.Join(strings.Fields(interfaceMethodsAdmissionV2(t, fileSet, storeInterface)["WithLinearizableAdmissionTransaction"]), " ")
		storeMethod = strings.ReplaceAll(storeMethod, "func( ", "func(")
		storeMethod = strings.ReplaceAll(storeMethod, ", )", ")")
	}
	if !ok || storeMethod !=
		"func(context.Context, IntentHandleV2, finalityanchorexactledgerv2.KeyV2, func(TransactionV2) error) error" {
		t.Fatalf("transaction must lock an independent intent handle and exact Record key: %q", storeMethod)
	}
	tx := requireTypeAdmissionV2(t, files, "TransactionV2")
	txInterface, ok := tx.Type.(*ast.InterfaceType)
	if !ok {
		t.Fatal("TransactionV2 must remain an interface")
	}
	methods := interfaceMethodsAdmissionV2(t, fileSet, txInterface)
	for _, required := range []string{
		"LoadResolveOnlyIntentForUpdate", "LoadProtectedPolicyForAdmission",
		"LoadCurrentStateForUpdate", "ProtectedNow", "ConsumeVerified",
	} {
		if methods[required] == "" {
			t.Fatalf("TransactionV2 missing %s", required)
		}
	}

	intent := requireTypeAdmissionV2(t, files, "ResolveOnlyIntentFieldsV2")
	for _, field := range []string{
		"IntentID", "DurableIntentSHA256", "EffectID", "PrincipalID", "StateNamespace", "Operation", "IdempotencyKey",
		"CanonicalRequestRaw", "MutationRequestSHA256", "ObservedRecordRaw", "ObservedRecordSHA256",
		"Phase", "WitnessEndpointPolicySHA256",
		"WitnessPolicyRevision",
	} {
		if !structHasFieldAdmissionV2(intent, field) {
			t.Fatalf("protected resolve-only intent missing %s", field)
		}
	}
	policy := requireTypeAdmissionV2(t, files, "ProtectedPolicyFieldsV2")
	for _, field := range []string{"CurrentPolicyRevision", "WitnessEndpointPolicySHA256"} {
		if !structHasFieldAdmissionV2(policy, field) {
			t.Fatalf("protected policy missing %s", field)
		}
	}
	resolverStore := requireTypeAdmissionV2(t, files, "ConsumptionResolverStoreV2")
	resolverStoreInterface, ok := resolverStore.Type.(*ast.InterfaceType)
	resolverStoreMethod := ""
	if ok {
		resolverStoreMethod = strings.Join(strings.Fields(interfaceMethodsAdmissionV2(t, fileSet, resolverStoreInterface)["WithLinearizableConsumptionResolution"]), " ")
		resolverStoreMethod = strings.ReplaceAll(resolverStoreMethod, "func( ", "func(")
		resolverStoreMethod = strings.ReplaceAll(resolverStoreMethod, ", )", ")")
	}
	if !ok || resolverStoreMethod !=
		"func(context.Context, IntentHandleV2, finalityanchorexactledgerv2.KeyV2, func(ConsumptionResolutionTransactionV2) error) error" {
		t.Fatalf("resolver must use the same exact KeyV2 barrier as Admit: %q", resolverStoreMethod)
	}
	stored := requireTypeAdmissionV2(t, files, "StoredConsumptionFieldsV2")
	for _, field := range []string{
		"IntentID", "DurableIntentSHA256", "IntentSHA256", "EffectID", "RecordRaw", "RecordSHA256",
		"WitnessPolicyRevision", "BeforeStateRaw", "BeforeStateSHA256", "AfterStateRaw", "AfterStateSHA256",
		"OutboxID", "OutboxIntentID", "OutboxEffectID", "OutboxPayloadRaw", "OutboxPayloadSHA256",
		"VerifiedAt", "ValidThrough", "AdmittedAt", "OutcomeSHA256",
	} {
		if !structHasFieldAdmissionV2(stored, field) {
			t.Fatalf("durable consumption outcome missing %s", field)
		}
	}
	locked := requireTypeAdmissionV2(t, files, "LockedConsumptionIntentFieldsV2")
	for _, field := range []string{"IntentID", "DurableIntentSHA256", "ObservedRecordSHA256", "Phase"} {
		if !structHasFieldAdmissionV2(locked, field) {
			t.Fatalf("locked consumption intent missing %s", field)
		}
	}
	for _, accessor := range []string{"DurableIntentSHA256V2", "LockedConsumptionIntentSHA256V2"} {
		if requireFunctionAdmissionV2(t, files, accessor).Recv == nil {
			t.Fatalf("verified admission digest accessor %s must remain a method", accessor)
		}
	}

	admit := requireFunctionAdmissionV2(t, files, "Admit")
	if admit.Recv == nil || admit.Type.Params == nil || len(admit.Type.Params.List) != 3 ||
		renderAdmissionV2(t, fileSet, admit.Type.Params.List[0].Type) != "context.Context" ||
		renderAdmissionV2(t, fileSet, admit.Type.Params.List[1].Type) != "IntentHandleV2" ||
		renderAdmissionV2(t, fileSet, admit.Type.Params.List[2].Type) != "finalityanchorexactledgerv2.RecordV2" {
		t.Fatal("Admit must accept only context, sealed intent locator, and RecordV2")
	}
	signature := renderAdmissionV2(t, fileSet, admit.Type)
	for _, forbidden := range []string{"ProtectedPolicy", "ResolveOnlyIntentV2", "AudienceV2", "time.Time"} {
		if strings.Contains(signature, forbidden) {
			t.Fatalf("Admit accepts caller-owned authority/callback %s", forbidden)
		}
	}
	calls := map[string]int{}
	ast.Inspect(admit.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			calls[renderAdmissionV2(t, fileSet, value.Fun)]++
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("Admit must not loop, retry, or spawn work: %T", value)
		}
		return true
	})
	for name, want := range map[string]int{
		"engine.store.WithLinearizableAdmissionTransaction": 1,
		"tx.LoadResolveOnlyIntentForUpdate":                 1,
		"tx.LoadProtectedPolicyForAdmission":                1,
		"tx.LoadCurrentStateForUpdate":                      1,
		"protectedNowV2":                                    2,
		"verifyAtAdmissionV2":                               2,
		"tx.ConsumeVerified":                                1,
	} {
		if calls[name] != want {
			t.Fatalf("Admit call count %s=%d want=%d", name, calls[name], want)
		}
	}

	resolve := requireFunctionAdmissionV2(t, files, "ResolveConsumption")
	if resolve.Recv == nil || resolve.Type.Params == nil || len(resolve.Type.Params.List) != 3 ||
		renderAdmissionV2(t, fileSet, resolve.Type.Params.List[0].Type) != "context.Context" ||
		renderAdmissionV2(t, fileSet, resolve.Type.Params.List[1].Type) != "IntentHandleV2" ||
		renderAdmissionV2(t, fileSet, resolve.Type.Params.List[2].Type) != "ExpectedConsumptionV2" {
		t.Fatal("ResolveConsumption must accept only fresh context, sealed intent locator, and exact expectation")
	}
	resolveCalls := map[string]int{}
	ast.Inspect(resolve.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			resolveCalls[renderAdmissionV2(t, fileSet, value.Fun)]++
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("ResolveConsumption must not loop, retry, or spawn work: %T", value)
		}
		return true
	})
	for name, want := range map[string]int{
		"resolver.store.WithLinearizableConsumptionResolution": 1,
		"tx.LoadExistingIntentAndEffectForUpdate":              1,
		"tx.LoadExactConsumptionForUpdate":                     1,
	} {
		if resolveCalls[name] != want {
			t.Fatalf("ResolveConsumption call count %s=%d want=%d", name, resolveCalls[name], want)
		}
	}
	for _, forbidden := range []string{
		"resolver.ResolveConsumption", "engine.Admit", "tx.ProtectedNow",
		"VerifyPrepareExactResultAtAdmissionV2", "VerifyFinalizeExactResultAtAdmissionV2",
	} {
		if resolveCalls[forbidden] != 0 {
			t.Fatalf("resolver contains forbidden authority/retry call %s", forbidden)
		}
	}

	databaseSQLImport := "database/" + "sql"
	for path, file := range files {
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if importPath == "net" || strings.HasPrefix(importPath, "net/") ||
				importPath == databaseSQLImport || strings.HasPrefix(importPath, databaseSQLImport+"/") ||
				strings.Contains(importPath, "workflow") || strings.Contains(importPath, "witnessclient") ||
				strings.Contains(importPath, "witnesshttp") {
				t.Fatalf("admission candidate imports forbidden authority %q in %s", importPath, path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if ok && (selector.Sel.Name == "VerifyPrepareExactResultV2" || selector.Sel.Name == "VerifyFinalizeExactResultV2") {
				t.Fatalf("historical verifier used in current admission: %s", selector.Sel.Name)
			}
			return true
		})
	}
	assertNoProductionImportAdmissionV2(t, directory)
}

func productionASTAdmissionV2(t *testing.T) (map[string]*ast.File, *token.FileSet, string) {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate admission AST test")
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
	return files, fileSet, directory
}

func assertNoProductionImportAdmissionV2(t *testing.T, directory string) {
	t.Helper()
	internalRoot := filepath.Dir(directory)
	allowedImportDirectories := map[string]bool{
		filepath.Join(internalRoot, "finalityanchorwitnessconsumptionassemblyv2"):            true,
		filepath.Join(internalRoot, "finalityanchorwitnessconsumptionassemblyexactpaidpgv1"): true,
		filepath.Join(internalRoot, "finalityanchorwitnessdispatchfencev2"):                  true,
		filepath.Join(internalRoot, "finalityanchorwitnessdispatchfencepgv2"):                true,
		filepath.Join(internalRoot, "finalityanchorwitnessadmissionpgv2"):                    true,
		filepath.Join(internalRoot, "finalityanchorwitnesscoordinatorpgv1"):                  true,
	}
	forbidden := "github.com/w2cpay/w2c-crypto-pay/internal/" + "finalityanchorwitnessadmissionv2"
	err := filepath.WalkDir(internalRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			filepath.Dir(path) == directory || allowedImportDirectories[filepath.Dir(path)] {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("production package imports isolated admission candidate: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func requireTypeAdmissionV2(t *testing.T, files map[string]*ast.File, name string) *ast.TypeSpec {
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

func requireFunctionAdmissionV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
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

func structHasFieldAdmissionV2(spec *ast.TypeSpec, name string) bool {
	value, ok := spec.Type.(*ast.StructType)
	if !ok || value.Fields == nil {
		return false
	}
	for _, field := range value.Fields.List {
		for _, candidate := range field.Names {
			if candidate.Name == name {
				return true
			}
		}
	}
	return false
}

func interfaceMethodsAdmissionV2(t *testing.T, fileSet *token.FileSet, value *ast.InterfaceType) map[string]string {
	t.Helper()
	methods := map[string]string{}
	for _, field := range value.Methods.List {
		if len(field.Names) == 1 {
			methods[field.Names[0].Name] = renderAdmissionV2(t, fileSet, field.Type)
		}
	}
	return methods
}

func renderAdmissionV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
