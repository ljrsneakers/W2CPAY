package finalityanchorwitnessdispatchfencev2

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

func TestDispatchFenceProductionContractShapeV2(t *testing.T) {
	files, fileSet, directory := productionASTDispatchFenceV2(t)

	spec := requireTypeDispatchFenceV2(t, files, "FenceSpecFieldsV2")
	for _, field := range []string{
		"DurableIntentSHA256", "IntentID", "EffectID", "PrincipalID", "WitnessNamespace",
		"Operation", "IdempotencyKey", "MutationRequestSHA256",
		"WitnessEndpointManifestSHA256", "WitnessPolicyRevision",
	} {
		if !structHasFieldDispatchFenceV2(spec, field) {
			t.Fatalf("fence spec omitted selector field %s", field)
		}
	}
	expectation := requireTypeDispatchFenceV2(t, files, "ConsumptionExpectationFieldsV2")
	for _, field := range []string{
		"IntentID", "DurableIntentSHA256", "IntentSHA256", "EffectID", "PrincipalID",
		"StateNamespace", "Operation", "IdempotencyKey", "MutationRequestSHA256",
		"WitnessEndpointPolicySHA256", "WitnessPolicyRevision", "RecordSHA256",
		"StoredConsumptionOutcomeSHA256",
	} {
		if !structHasFieldDispatchFenceV2(expectation, field) {
			t.Fatalf("consumption expectation omitted exact field %s", field)
		}
	}

	delegate := requireTypeDispatchFenceV2(t, files, "ArmedEndpointStoreV2")
	delegateInterface, ok := delegate.Type.(*ast.InterfaceType)
	if !ok {
		t.Fatal("ArmedEndpointStoreV2 must remain an interface")
	}
	delegateMethods := interfaceMethodsDispatchFenceV2(t, fileSet, delegateInterface)
	if delegateMethods["BoundArmEngineV2"] != "func() *ArmEngineV2" {
		t.Fatalf("delegate does not expose exact trusted engine pointer: %q", delegateMethods["BoundArmEngineV2"])
	}
	armedMethod := strings.Join(strings.Fields(delegateMethods["WithArmedCurrentEndpointForDispatch"]), " ")
	if !strings.Contains(armedMethod, "context.Context, ArmedFenceV2, ArmedDispatchPermitV2") ||
		!strings.Contains(armedMethod, "func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error") {
		t.Fatalf("armed delegate must receive fence plus unconsumed opaque permit: %q", armedMethod)
	}

	arm := requireFunctionDispatchFenceV2(t, files, "Arm")
	armCalls, _ := inspectFunctionDispatchFenceV2(t, fileSet, arm)
	for name, want := range map[string]int{
		"engine.store.WithLinearizableFenceArm": 1,
		"tx.LoadCurrentArmAuthorityForUpdate":   1,
		"tx.InsertOrLoadArmedFence":             1,
		"gate.invokeV2":                         1,
		"gate.closeV2":                          1,
		"gate.waitV2":                           1,
		"newArmedDispatchPermitV2":              1,
		"newArmResultWithLifecycleV2":           2,
	} {
		if armCalls[name] != want {
			t.Fatalf("Arm call count %s=%d want=%d", name, armCalls[name], want)
		}
	}
	_, armPositions := inspectFunctionDispatchFenceV2(t, fileSet, arm)
	if armPositions["engine.store.WithLinearizableFenceArm"] >= armPositions["gate.closeV2"] ||
		armPositions["gate.closeV2"] >= armPositions["gate.waitV2"] ||
		armPositions["gate.waitV2"] >= armPositions["newArmedDispatchPermitV2"] ||
		armPositions["newArmedDispatchPermitV2"] >= armPositions["newArmResultWithLifecycleV2"] {
		t.Fatal("Arm must return from Store, close, wait, then and only then mint")
	}

	wrapper := requireFunctionDispatchFenceV2(t, files, "WithCurrentEndpointForDispatch")
	wrapperCalls, wrapperPositions := inspectFunctionDispatchFenceV2(t, fileSet, wrapper)
	for name, want := range map[string]int{
		"context.WithTimeout": 1,
		"store.armer.Arm":     1,
		"store.delegate.WithArmedCurrentEndpointForDispatch": 1,
	} {
		if wrapperCalls[name] != want {
			t.Fatalf("fenced wrapper call count %s=%d want=%d", name, wrapperCalls[name], want)
		}
	}
	if wrapperCalls["permit.ConsumeForArmedFenceV2"] != 0 ||
		wrapperCalls["store.armer.ConsumePermitForFenceV2"] != 0 {
		t.Fatal("wrapper consumed the permit before the trusted delegate")
	}
	if wrapperPositions["context.WithTimeout"] >= wrapperPositions["store.armer.Arm"] ||
		wrapperPositions["store.armer.Arm"] >= wrapperPositions["store.delegate.WithArmedCurrentEndpointForDispatch"] {
		t.Fatal("wrapper order must be bounded Arm then delegate")
	}
	if wrapperCalls["time.Until"] != 2 {
		t.Fatalf("wrapper must check budget before and after Arm: time.Until=%d", wrapperCalls["time.Until"])
	}

	consumePermit := requireFunctionDispatchFenceV2(t, files, "ConsumePermitForFenceV2")
	permitCalls, _ := inspectFunctionDispatchFenceV2(t, fileSet, consumePermit)
	for name, want := range map[string]int{
		"permit.fingerprintV2":                 1,
		"fence.SHA256V2":                       1,
		"permit.state.consumed.CompareAndSwap": 1,
	} {
		if permitCalls[name] != want {
			t.Fatalf("trusted permit gate call count %s=%d want=%d", name, permitCalls[name], want)
		}
	}

	resolve := requireFunctionDispatchFenceV2(t, files, "ResolveConsumption")
	resolveCalls, resolvePositions := inspectFunctionDispatchFenceV2(t, fileSet, resolve)
	for name, want := range map[string]int{
		"resolver.store.WithLinearizableFenceConsumption": 1,
		"tx.LoadFenceForConsumptionForUpdate":             1,
		"tx.LoadExactStoredConsumptionForUpdate":          1,
		"tx.ConsumeArmedFence":                            1,
		"gate.invokeV2":                                   1,
		"gate.closeV2":                                    1,
		"gate.waitV2":                                     1,
	} {
		if resolveCalls[name] != want {
			t.Fatalf("ResolveConsumption call count %s=%d want=%d", name, resolveCalls[name], want)
		}
	}
	if resolvePositions["resolver.store.WithLinearizableFenceConsumption"] >= resolvePositions["gate.closeV2"] ||
		resolvePositions["gate.closeV2"] >= resolvePositions["gate.waitV2"] {
		t.Fatal("resolver must return from Store, close callback admission, then wait")
	}
	if resolvePositions["tx.LoadExactStoredConsumptionForUpdate"] >=
		resolvePositions["tx.LoadFenceForConsumptionForUpdate"] ||
		resolvePositions["tx.LoadFenceForConsumptionForUpdate"] >= resolvePositions["tx.ConsumeArmedFence"] {
		t.Fatal("resolver lock order must be authoritative admission join, fence last, then consume")
	}

	allowedImports := map[string]bool{
		"bytes": true, "context": true, "crypto/hmac": true, "crypto/rand": true,
		"crypto/sha256": true, "crypto/subtle": true, "encoding/binary": true,
		"encoding/hex": true, "encoding/json": true, "errors": true, "fmt": true,
		"io": true, "regexp": true, "strings": true, "sync": true,
		"sync/atomic": true, "time": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2":      true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2":  true,
	}
	for path, file := range files {
		for _, imported := range file.Imports {
			importPath, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if !allowedImports[importPath] {
				t.Fatalf("pure fence core import is outside exact allowlist %q in %s", importPath, path)
			}
		}
	}
	assertDispatchFenceImportAllowlistV2(t, directory)
}

func inspectFunctionDispatchFenceV2(
	t *testing.T,
	fileSet *token.FileSet,
	function *ast.FuncDecl,
) (map[string]int, map[string]token.Pos) {
	t.Helper()
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := renderDispatchFenceV2(t, fileSet, value.Fun)
			calls[name]++
			if positions[name] == 0 {
				positions[name] = value.Pos()
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("%s must not loop, retry, or spawn work: %T", function.Name.Name, value)
		}
		return true
	})
	return calls, positions
}

func assertDispatchFenceImportAllowlistV2(t *testing.T, directory string) {
	t.Helper()
	internalRoot := filepath.Dir(directory)
	allowed := map[string]bool{
		filepath.Join(internalRoot, "finalityanchorwitnessconsumptionassemblyv2"): true,
		filepath.Join(internalRoot, "finalityanchorwitnessdispatchfencepgv2"):     true,
	}
	importPath := "github.com/w2cpay/w2c-crypto-pay/internal/" + "finalityanchorwitnessdispatchfencev2"
	err := filepath.WalkDir(internalRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			filepath.Dir(path) == directory {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(raw, []byte(importPath)) && !allowed[filepath.Dir(path)] {
			t.Fatalf("production package imports dispatch fence outside exact adapter allowlist: %s", path)
		}
		if bytes.Contains(raw, []byte(importPath)) &&
			(bytes.Contains(raw, []byte("finalityanchorwitnessclientv2")) ||
				bytes.Contains(raw, []byte("finalityanchorwitnesshttpv2"))) {
			t.Fatalf("dispatch fence adapter bypasses fenced wrapper into raw client/http authority: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func productionASTDispatchFenceV2(t *testing.T) (map[string]*ast.File, *token.FileSet, string) {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate dispatch fence AST test")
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

func requireTypeDispatchFenceV2(t *testing.T, files map[string]*ast.File, name string) *ast.TypeSpec {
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

func requireFunctionDispatchFenceV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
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

func structHasFieldDispatchFenceV2(spec *ast.TypeSpec, name string) bool {
	value, ok := spec.Type.(*ast.StructType)
	if !ok {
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

func interfaceMethodsDispatchFenceV2(
	t *testing.T,
	fileSet *token.FileSet,
	value *ast.InterfaceType,
) map[string]string {
	t.Helper()
	methods := map[string]string{}
	for _, field := range value.Methods.List {
		if len(field.Names) == 1 {
			methods[field.Names[0].Name] = renderDispatchFenceV2(t, fileSet, field.Type)
		}
	}
	return methods
}

func renderDispatchFenceV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
