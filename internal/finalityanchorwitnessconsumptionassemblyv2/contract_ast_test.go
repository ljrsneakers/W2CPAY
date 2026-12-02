package finalityanchorwitnessconsumptionassemblyv2

import (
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

func TestAssemblyHasOneAdmissionResolveThenOneFenceTerminalizationV2(t *testing.T) {
	files, fileSet, directory := assemblyProductionASTV2(t)
	complete := assemblyFunctionV2(t, files, "Complete")
	if complete.Recv == nil {
		t.Fatal("Complete must remain an AssemblerV2 method")
	}
	signature := assemblyRenderV2(t, fileSet, complete.Type)
	if strings.Contains(signature, "StoredConsumptionV2") || strings.Contains(signature, "ConsumptionResultV2") {
		t.Fatalf("caller can inject or extract raw consumption authority: %s", signature)
	}
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(complete.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := assemblyRenderV2(t, fileSet, value.Fun)
			calls[name]++
			if positions[name] == 0 {
				positions[name] = value.Pos()
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("Complete must not retry, loop, or spawn: %T", value)
		}
		return true
	})
	if calls["assembler.admission.ResolveConsumption"] != 1 ||
		calls["assembler.fence.ResolveConsumption"] != 1 ||
		positions["assembler.admission.ResolveConsumption"] >= positions["assembler.fence.ResolveConsumption"] {
		t.Fatalf("assembly call graph drifted: calls=%v positions=%v", calls, positions)
	}

	allowedImports := map[string]bool{
		"bytes": true, "context": true, "crypto/rand": true, "crypto/sha256": true, "crypto/subtle": true,
		"encoding/binary": true, "encoding/hex": true, "encoding/json": true, "errors": true, "fmt": true, "io": true,
		"math/big": true, "net": true, "net/netip": true, "reflect": true, "regexp": true, "sort": true, "strconv": true, "strings": true, "time": true,
		"github.com/jackc/pgx/v5":                                                            true,
		"github.com/jackc/pgx/v5/pgconn":                                                     true,
		"github.com/jackc/pgx/v5/pgtype":                                                     true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2":              true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2":         true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2":     true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2":            true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection":                       true,
	}
	for path, file := range files {
		for _, imported := range file.Imports {
			name, err := strconv.Unquote(imported.Path.Value)
			if err != nil || !allowedImports[name] {
				t.Fatalf("operational import %q in %s", name, path)
			}
			if name == "github.com/w2cpay/w2c-crypto-pay/internal/schema56projection" &&
				filepath.Base(path) != "exact_paid_generation_plan.go" &&
				filepath.Base(path) != "exact_paid_generation_materializer.go" &&
				filepath.Base(path) != "exact_paid_owner_identity_generator_pg.go" &&
				filepath.Base(path) != "exact_paid_permanent_observation_pg.go" &&
				filepath.Base(path) != "exact_paid_permanent_history_projection.go" &&
				filepath.Base(path) != "exact_paid_permanent_outbox_projection.go" &&
				filepath.Base(path) != "exact_paid_post_lock_source_projector.go" &&
				filepath.Base(path) != "exact_paid_sealed_authority.go" &&
				filepath.Base(path) != "exact_paid_effect_locator.go" &&
				filepath.Base(path) != "exact_paid_replay_conformance.go" {
				t.Fatalf("pure exact-paid projection import escaped its exact candidate file: %s", path)
			}
			if name == "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2" &&
				filepath.Base(path) != "exact_paid_owner_mechanics.go" &&
				filepath.Base(path) != "exact_paid_owner_source_projection.go" {
				t.Fatalf("durable-intent authority import escaped the exact owner-source files: %s", path)
			}
			if name == "github.com/jackc/pgx/v5/pgtype" &&
				filepath.Base(path) != "exact_paid_activation_attestation_request_pg.go" &&
				filepath.Base(path) != "exact_paid_commerce_pg.go" &&
				filepath.Base(path) != "exact_paid_effect_suffix_pg.go" &&
				filepath.Base(path) != "exact_paid_existing_allocations_pg.go" &&
				filepath.Base(path) != "exact_paid_payment_intent_invoice_pg.go" &&
				filepath.Base(path) != "exact_paid_post_lock_evidence_pg.go" &&
				filepath.Base(path) != "exact_paid_post_lock_complete_reread_pg.go" &&
				filepath.Base(path) != "exact_paid_post_lock_source_projector.go" &&
				filepath.Base(path) != "exact_paid_reservation_suffix_policy_pg.go" &&
				filepath.Base(path) != "exact_paid_chain_asset_pg.go" &&
				filepath.Base(path) != "exact_paid_finality_decision_pg.go" &&
				filepath.Base(path) != "exact_paid_legacy_discovery_pg.go" &&
				filepath.Base(path) != "exact_paid_locked_facts_pg_loader.go" &&
				filepath.Base(path) != "exact_paid_owner_identity_generator_pg.go" &&
				filepath.Base(path) != "exact_paid_permanent_observation_pg.go" &&
				filepath.Base(path) != "exact_paid_permanent_history_projection.go" &&
				filepath.Base(path) != "exact_paid_permanent_outbox_projection.go" &&
				filepath.Base(path) != "exact_paid_observations_groups_manifests_pg.go" &&
				filepath.Base(path) != "exact_paid_provider_topology_pg.go" &&
				filepath.Base(path) != "exact_paid_provenance_aggregation_promotion_pg.go" &&
				filepath.Base(path) != "exact_paid_transaction_policy_pg.go" {
				t.Fatalf("PostgreSQL raw type import escaped the exact row-ABI file: %s", path)
			}
			if name == "net/netip" && filepath.Base(path) != "exact_paid_activation_attestation_request_pg.go" &&
				filepath.Base(path) != "exact_paid_payment_intent_invoice_pg.go" {
				t.Fatalf("PostgreSQL inet type import escaped the exact A10 row-ABI file: %s", path)
			}
			if name == "net" && filepath.Base(path) != "exact_paid_effect_suffix_pg.go" {
				t.Fatalf("PostgreSQL inet type import escaped the exact A15 row-ABI file: %s", path)
			}
			if name == "math/big" && filepath.Base(path) != "exact_paid_existing_allocations_pg.go" &&
				filepath.Base(path) != "exact_paid_post_lock_source_projector.go" &&
				filepath.Base(path) != "exact_paid_whole_transaction_retry.go" {
				t.Fatalf("allocation sum type escaped the exact A14 row-ABI file: %s", path)
			}
			if name == "github.com/jackc/pgx/v5" &&
				filepath.Base(path) != "exact_paid_existing_allocations_pg.go" &&
				filepath.Base(path) != "exact_paid_effect_suffix_pg.go" &&
				filepath.Base(path) != "exact_paid_legacy_discovery_pg.go" &&
				filepath.Base(path) != "exact_paid_locked_facts_pg_loader.go" {
				t.Fatalf("PostgreSQL row iterator escaped the exact A14/A15 row-ABI files: %s", path)
			}
			if name == "crypto/rand" && filepath.Base(path) != "exact_paid_whole_transaction_retry.go" {
				t.Fatalf("retry jitter entropy escaped the exact whole-transaction runner: %s", path)
			}
			if name == "fmt" && filepath.Base(path) != "exact_paid_whole_transaction_retry.go" {
				t.Fatalf("commit-unknown sealing escaped the exact whole-transaction runner: %s", path)
			}
			if name == "github.com/jackc/pgx/v5/pgconn" && filepath.Base(path) != "exact_paid_whole_transaction_retry.go" {
				t.Fatalf("retry SQLSTATE inspection escaped the exact whole-transaction runner: %s", path)
			}
			if name == "reflect" && filepath.Base(path) != "exact_paid_post_lock_complete_reread_pg.go" &&
				filepath.Base(path) != "exact_paid_generation_materializer.go" &&
				filepath.Base(path) != "exact_paid_fresh_locked_facts_trace_pg.go" &&
				filepath.Base(path) != "exact_paid_replay_locked_facts_trace_pg.go" &&
				filepath.Base(path) != "exact_paid_authoritative_consumption_join.go" {
				t.Fatalf("exact raw reread comparison escaped complete-A25: %s", path)
			}
			if name == "sort" && filepath.Base(path) != "exact_paid_locked_facts_trace.go" &&
				filepath.Base(path) != "exact_paid_locked_facts_pg_loader.go" {
				t.Fatalf("locked-facts trace sorting escaped its exact candidate file: %s", path)
			}
			if name == "strings" && filepath.Base(path) != "exact_paid_locked_facts_trace.go" &&
				filepath.Base(path) != "exact_paid_post_lock_source_projector.go" &&
				filepath.Base(path) != "exact_paid_whole_transaction_retry.go" {
				t.Fatalf("locked-facts trace key validation escaped its exact candidate file: %s", path)
			}
		}
	}
	assertAssemblyHasNoProductionConsumerV2(t, directory)
}

func TestWorkflowAssemblyDerivesEffectAfterConsumptionAndCallsWorkflowOnceV2(t *testing.T) {
	files, fileSet, _ := assemblyProductionASTV2(t)
	method := assemblyMethodV2(t, files, "WorkflowCoordinatorV2", "CompleteAndApply")
	if method.Recv == nil {
		t.Fatal("CompleteAndApply must remain a WorkflowCoordinatorV2 method")
	}
	signature := assemblyRenderV2(t, fileSet, method.Type)
	for _, forbidden := range []string{"EffectHandleV2", "StoredConsumptionV2", "ConsumedFenceV2", "EffectPayloadV2"} {
		if strings.Contains(signature, forbidden) {
			t.Fatalf("caller can inject workflow authority %s through %s", forbidden, signature)
		}
	}
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(method.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := assemblyRenderV2(t, fileSet, value.Fun)
			calls[name]++
			if positions[name] == 0 {
				positions[name] = value.Pos()
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("CompleteAndApply must not retry, loop, or spawn: %T", value)
		}
		return true
	})
	if calls["coordinator.assembler.Complete"] != 1 || calls["coordinator.workflow.ApplyOrResolve"] != 1 ||
		positions["coordinator.assembler.Complete"] >= positions["coordinator.workflow.ApplyOrResolve"] {
		t.Fatalf("workflow assembly call graph drifted: calls=%v positions=%v", calls, positions)
	}
}

func assertAssemblyHasNoProductionConsumerV2(t *testing.T, directory string) {
	t.Helper()
	root := filepath.Dir(directory)
	allowedCandidate := filepath.Join(root, "finalityanchorwitnessconsumptionassemblypgv2")
	allowedExactPaidAssembly := filepath.Join(root, "finalityanchorwitnessconsumptionassemblyexactpaidpgv1")
	allowedExactPaidCoordinator := filepath.Join(root, "finalityanchorwitnesscoordinatorpgv1")
	allowedExactPaidStore := filepath.Join(root, "finalityanchorwitnessworkflowauthorityexactpaidpgv1")
	importPath := "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Dir(path) == directory || filepath.Dir(path) == allowedCandidate ||
			filepath.Dir(path) == allowedExactPaidAssembly || filepath.Dir(path) == allowedExactPaidCoordinator ||
			filepath.Dir(path) == allowedExactPaidStore ||
			strings.HasSuffix(path, "_test.go") ||
			!strings.HasSuffix(path, ".go") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(raw), importPath) {
			t.Fatalf("assembly activated by production package: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func assemblyMethodV2(
	t *testing.T,
	files map[string]*ast.File,
	receiver,
	name string,
) *ast.FuncDecl {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Name.Name != name || function.Recv == nil || len(function.Recv.List) != 1 {
				continue
			}
			receiverType := function.Recv.List[0].Type
			if pointer, ok := receiverType.(*ast.StarExpr); ok {
				receiverType = pointer.X
			}
			identifier, ok := receiverType.(*ast.Ident)
			if ok && identifier.Name == receiver {
				return function
			}
		}
	}
	t.Fatalf("method %s.%s missing", receiver, name)
	return nil
}

func assemblyProductionASTV2(t *testing.T) (map[string]*ast.File, *token.FileSet, string) {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("assembly source unavailable")
	}
	directory := filepath.Dir(current)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		file, parseErr := parser.ParseFile(fileSet, path, nil, 0)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		files[path] = file
	}
	return files, fileSet, directory
}

func assemblyFunctionV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if ok && function.Name.Name == name {
				return function
			}
		}
	}
	t.Fatalf("function %s missing", name)
	return nil
}

func assemblyRenderV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output strings.Builder
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
