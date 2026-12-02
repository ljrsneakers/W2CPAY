package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const exactPaidAssemblyImportPathV1 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"

func TestExactPaidExportedSurfaceAndApprovedLibraryConsumersRemainClosedV1(t *testing.T) {
	files, fileSet, directory := assemblyProductionASTV2(t)
	surface, topLevel := exactPaidExportedSurfaceV1(t, files, fileSet)
	digest := sha256.Sum256([]byte(strings.Join(surface, "\n")))
	if got, want := hex.EncodeToString(digest[:]), "d536a68590ad7a86f18132d92a47adc8e6296eaa3fd9e94e7108c33b82cfecf8"; got != want {
		t.Fatalf("exact-paid assembly exported surface drifted: got %s want %s\n%s", got, want, strings.Join(surface, "\n"))
	}

	wantTopLevel := []string{
		"AdmissionResolverV2",
		"AssemblerV2",
		"CompletionConflictManualV2",
		"CompletionExistingExactV2",
		"CompletionKnownNewV2",
		"CompletionRolledBackResolveOnlyV2",
		"CompletionStatusV2",
		"CompletionUnavailableV2",
		"CompletionUnknownV2",
		"CompletionV2",
		"ErrAssemblyInvariantV2",
		"ErrExactPaidReceiptV1",
		"ExactPaidAppliedV1",
		"ExactPaidApplyResultV1",
		"ExactPaidApplyStatusV1",
		"ExactPaidManualConflictV1",
		"ExactPaidOperationKindV1",
		"ExactPaidReceiptFieldsV1",
		"ExactPaidReceiptSchemaV1",
		"ExactPaidReceiptV1",
		"ExactPaidUnavailableV1",
		"ExactPaidUnknownCommitV1",
		"ExactPaidWorkflowApplierV1",
		"ExactPaidWorkflowContinuationV1",
		"ExactPaidWorkflowCoordinatorV1",
		"ExactPaidWorkflowLifecycleResultV1",
		"ExactPaidWorkflowOutcomeV1",
		"FenceTerminalizerV2",
		"NewAssemblerV2",
		"NewExactPaidAppliedResultV1",
		"NewExactPaidReceiptV1",
		"NewExactPaidTerminalResultV1",
		"NewExactPaidWorkflowCoordinatorV1",
		"NewWorkflowCoordinatorV2",
		"ParseCanonicalExactPaidReceiptV1",
		"WorkflowAppliedExactV2",
		"WorkflowApplierV2",
		"WorkflowConflictManualV2",
		"WorkflowCoordinatorV2",
		"WorkflowOutcomeV2",
		"WorkflowRolledBackResolveOnlyV2",
		"WorkflowStatusV2",
		"WorkflowUnavailableV2",
		"WorkflowUnknownV2",
	}
	if strings.Join(topLevel, "\n") != strings.Join(wantTopLevel, "\n") {
		t.Fatalf("exact-paid assembly top-level export set drifted:\ngot:\n%s\nwant:\n%s", strings.Join(topLevel, "\n"), strings.Join(wantTopLevel, "\n"))
	}

	exactPaidAssertOnlyApprovedAssemblyConsumersV1(t, filepath.Dir(directory))
}

func TestExactPaidRawActivationGuardRejectsProductionEscapeV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	allowedExactPaidFiles := map[string]bool{
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_activation_attestation_request_pg.go":                    true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_authoritative_consumption_join.go":                       true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_admission_fence_pg.go":                                   true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_chain_asset_pg.go":                                       true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_business_root_binding_pg.go":                             true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_commerce_pg.go":                                          true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_effect_suffix_pg.go":                                     true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_existing_allocations_pg.go":                              true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_generation_materializer.go":                              true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_payment_intent_invoice_pg.go":                            true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_permanent_observation_pg.go":                             true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_permanent_history_projection.go":                         true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_permanent_outbox_projection.go":                          true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_replay_locked_facts_trace_pg.go":                         true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_post_lock_evidence_pg.go":                                true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_post_lock_complete_reread_pg.go":                         true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_post_lock_source_projector.go":                           true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_post_lock_owner_clock_pg.go":                             true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_identity_generator_pg.go":                          true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_post_lock_reread_queries_pg.go":                          true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_reservation_suffix_policy_pg.go":                         true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_sealed_authority_pg.go":                                  true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_transaction_policy_pg.go":                                true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_whole_transaction_retry.go":                              true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_effect_envelope.go":                                      true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_effect_envelope_carrier_requirements.go":                 true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_effect_locator.go":                                       true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_finality_decision_pg.go":                                 true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_fresh_locked_facts_trace_pg.go":                          true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_generation_plan.go":                                      true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_lifecycle.go":                                            true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_locked_facts_trace.go":                                   true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_locked_facts_pg_loader.go":                               true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_legacy_discovery_pg.go":                                  true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_derived_envelope_mechanics_source_candidate_a1.go": true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_derived_envelope_source_requirements.go":           true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_carrier.go":                                        true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_envelope.go":                                       true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_mechanics.go":                                      true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_provisioner.go":                                    true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_source_projection.go":                              true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_observations_groups_manifests_pg.go":                     true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_source_pg.go":                                      true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_owner_only_provisioner_requirements.go":                  true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_pg_row_abi_loader_requirements.go":                       true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_provider_topology_pg.go":                                 true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_provenance_aggregation_promotion_pg.go":                  true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_physical_carrier_candidate_a.go":                         true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_receipt.go":                                              true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_replay_conformance.go":                                   true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_replay_locked_facts_trace.go":                            true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_sealed_authority.go":                                     true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_sql_source_requirements.go":                              true,
		"internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_workflow.go":                                             true,
		"internal/finalityanchorwitnessconsumptionassemblyexactpaidpgv1/assembly.go":                                             true,
		"internal/finalityanchorwitnesscoordinatorpgv1/service.go":                                                               true,
		"internal/finalityanchorwitnesscoordinatorpgv1/delivery.go":                                                              true,
		"internal/finalityanchorwitnesscoordinatorpgv1/runtime_capability.go":                                                    true,
		"internal/finalityauthoritysql/schema56_intent_owner_entries_v1.sql":                                                     true,
		"internal/finalityauthoritysql/schema56_dispatch_owner_entries_v1.sql":                                                   true,
		"internal/finalityauthoritysql/schema56_admission_owner_entries_v1.sql":                                                  true,
		"internal/finalityauthoritysql/schema56_fence_owner_entries_v1.sql":                                                      true,
		"internal/finalityauthoritysql/schema56_workflow_owner_entries_v1.sql":                                                   true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_codec_v1.sql":                                                     true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_authority_locator_v1.sql":                                         true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_money_head_v1.sql":                                                true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_provider_topology_v1.sql":                                         true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_provenance_v1.sql":                                                true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_observation_activation_v1.sql":                                    true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_commerce_v1.sql":                                                  true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_intent_reservation_v1.sql":                                        true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_effect_sets_v1.sql":                                               true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_v3_legacy_projection_v1.sql":                                      true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_post_lock_decision_v1.sql":                                        true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_owner_identity_v1.sql":                                            true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_history_projection_v1.sql":                                        true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_hold_projection_v1.sql":                                           true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_allocation_projection_v1.sql":                                     true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_outbox_projection_v1.sql":                                         true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_invoice_projection_v1.sql":                                        true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_receipt_v1.sql":                                                   true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_transaction_ack_v1.sql":                                           true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_money_apply_v1.sql":                                               true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_allocation_assertion_v1.sql":                                      true,
		"internal/finalityauthoritysql/schema57_v28_exact_paid_facade_v1.sql":                                                    true,
		"internal/finalityanchorwitnessworkflowauthorityexactpaidpgv1/store.go":                                                  true,
		"cmd/finality-exact-paid-coordinator/main.go":                                                                            true,
		"internal/platform/process/finality_exact_paid_coordinator.go":                                                           true,
		"internal/platform/migration/candidate_source.go":                                                                        true,
		"internal/platform/migration/schema57_postgres_preflight.go":                                                             true,
		"internal/platform/migration/schema56_postgres_admin_plane_target_catalog_audit.go":                                      true,
		"migrations/000056_finality_authority_foundation.down.sql":                                                               true,
		"migrations/000056_finality_authority_foundation.up.sql":                                                                 true,
		"migrations/000057_v28_exact_paid_runtime_cutover.down.sql":                                                              true,
		"migrations/000057_v28_exact_paid_runtime_cutover.up.sql":                                                                true,
		"internal/schema56projection/exact_paid_allocation.go":                                                                   true,
		"internal/schema56projection/exact_paid_history.go":                                                                      true,
		"internal/schema56projection/exact_paid_hold.go":                                                                         true,
		"internal/schema56projection/exact_paid_invoice.go":                                                                      true,
		"internal/schema56projection/exact_paid_outbox.go":                                                                       true,
	}
	legacyExactPaidReasonFiles := map[string]bool{
		"internal/platform/migration/migration.go": true,
		"internal/platform/migration/schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit.go": true,
		"migrations/000028_finalized_payment_matcher.down.sql":                                                        true,
		"migrations/000028_finalized_payment_matcher.up.sql":                                                          true,
	}

	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return nil
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			relative, relativeErr := filepath.Rel(root, path)
			if relativeErr != nil {
				return relativeErr
			}
			relative = filepath.ToSlash(relative)
			text := string(raw)
			lower := strings.ToLower(text)
			if strings.Contains(lower, "apply_or_resolve_v28_exact_paid_v1") &&
				relative != "internal/finalityanchorwitnessworkflowauthorityexactpaidpgv1/store.go" &&
				!strings.HasPrefix(relative, "internal/finalityauthoritysql/") &&
				relative != "internal/finalityanchorwitnesscoordinatorpgv1/runtime_capability.go" &&
				relative != "internal/platform/migration/schema57_postgres_preflight.go" &&
				relative != "migrations/000057_v28_exact_paid_runtime_cutover.up.sql" {
				t.Fatalf("unapproved exact-paid facade or caller escaped into production: %s", relative)
			}
			if strings.HasPrefix(relative, "internal/finalityauthoritysql/") {
				return nil
			}
			if allowedExactPaidFiles[relative] {
				return nil
			}
			if legacyExactPaidReasonFiles[relative] {
				lower = strings.ReplaceAll(lower, "v28_finalized_exact_paid", "")
			}
			if marker := exactPaidRawActivationMarkerV1(lower); marker != "" {
				t.Fatalf("unapproved exact-paid production surface escaped: marker=%s path=%s", marker, relative)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	for name, source := range map[string]string{
		"renamed-wrapper":  "func NewV28ExactPaidCarrier() {}",
		"raw-sql-facade":   "CREATE FUNCTION apply_or_resolve_v28_exact_paid_v1(text,text)",
		"exported-alias":   "type ExactPaidRows = []byte",
		"loader-interface": "type ExactPaidLoader interface { Load() }",
	} {
		if marker := exactPaidRawActivationMarkerV1(strings.ToLower(source)); marker == "" {
			t.Fatalf("raw activation guard missed %s", name)
		}
	}
}

func exactPaidExportedSurfaceV1(t *testing.T, files map[string]*ast.File, fileSet *token.FileSet) ([]string, []string) {
	t.Helper()
	var surface []string
	topLevelSet := map[string]bool{}
	for _, file := range files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.GenDecl:
				for _, rawSpec := range value.Specs {
					switch spec := rawSpec.(type) {
					case *ast.TypeSpec:
						if spec.Name.IsExported() {
							topLevelSet[spec.Name.Name] = true
							surface = append(surface, "type "+exactPaidRenderASTV1(t, fileSet, spec))
						}
					case *ast.ValueSpec:
						for index, name := range spec.Names {
							if !name.IsExported() {
								continue
							}
							topLevelSet[name.Name] = true
							entry := value.Tok.String() + " " + name.Name
							if spec.Type != nil {
								entry += " " + exactPaidRenderASTV1(t, fileSet, spec.Type)
							}
							if len(spec.Values) == len(spec.Names) {
								entry += " = " + exactPaidRenderASTV1(t, fileSet, spec.Values[index])
							} else if len(spec.Values) == 1 {
								entry += " = " + exactPaidRenderASTV1(t, fileSet, spec.Values[0])
							}
							surface = append(surface, entry)
						}
					}
				}
			case *ast.FuncDecl:
				if !value.Name.IsExported() {
					continue
				}
				signature := strings.TrimPrefix(exactPaidRenderASTV1(t, fileSet, value.Type), "func")
				if value.Recv == nil {
					topLevelSet[value.Name.Name] = true
					surface = append(surface, "func "+value.Name.Name+signature)
					continue
				}
				receiver := exactPaidRenderASTV1(t, fileSet, value.Recv.List[0].Type)
				surface = append(surface, "method "+receiver+"."+value.Name.Name+signature)
			}
		}
	}
	sort.Strings(surface)
	topLevel := make([]string, 0, len(topLevelSet))
	for name := range topLevelSet {
		topLevel = append(topLevel, name)
	}
	sort.Strings(topLevel)
	return surface, topLevel
}

func exactPaidAssertOnlyApprovedAssemblyConsumersV1(t *testing.T, internalRoot string) {
	t.Helper()
	allowedSelectors := map[string]map[string]bool{
		filepath.Join(internalRoot, "finalityanchorwitnessconsumptionassemblypgv2"): {
			"ErrAssemblyInvariantV2": true, "NewAssemblerV2": true,
			"NewWorkflowCoordinatorV2": true, "WorkflowCoordinatorV2": true,
		},
		filepath.Join(internalRoot, "finalityanchorwitnessconsumptionassemblyexactpaidpgv1"): {
			"ErrAssemblyInvariantV2": true, "NewAssemblerV2": true,
			"NewExactPaidWorkflowCoordinatorV1": true, "ExactPaidWorkflowCoordinatorV1": true,
			"ExactPaidWorkflowContinuationV1": true, "ExactPaidWorkflowLifecycleResultV1": true,
		},
		filepath.Join(internalRoot, "finalityanchorwitnessworkflowauthorityexactpaidpgv1"): {
			"ErrAssemblyInvariantV2": true, "ExactPaidApplyResultV1": true,
			"ExactPaidApplyStatusV1": true, "ExactPaidAppliedV1": true,
			"ExactPaidManualConflictV1": true, "ExactPaidUnavailableV1": true,
			"ExactPaidUnknownCommitV1": true, "NewExactPaidAppliedResultV1": true,
			"NewExactPaidTerminalResultV1": true, "ParseCanonicalExactPaidReceiptV1": true,
		},
		filepath.Join(internalRoot, "finalityanchorwitnesscoordinatorpgv1"): {
			"ExactPaidWorkflowContinuationV1": true, "ExactPaidWorkflowCoordinatorV1": true,
			"ExactPaidWorkflowLifecycleResultV1": true,
			"WorkflowAppliedExactV2":             true, "WorkflowConflictManualV2": true,
			"WorkflowRolledBackResolveOnlyV2": true, "WorkflowUnavailableV2": true,
			"WorkflowUnknownV2": true,
		},
	}
	importers := map[string]bool{}
	err := filepath.WalkDir(internalRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || strings.HasSuffix(path, "_test.go") || !strings.HasSuffix(path, ".go") {
			return nil
		}
		fileSet := token.NewFileSet()
		file, parseErr := parser.ParseFile(fileSet, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		alias := ""
		for _, imported := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil {
				return unquoteErr
			}
			if importPath != exactPaidAssemblyImportPathV1 {
				continue
			}
			_, approved := allowedSelectors[filepath.Dir(path)]
			if !approved {
				t.Fatalf("exact-paid assembly acquired an unreviewed production consumer: %s", path)
			}
			if imported.Name != nil && (imported.Name.Name == "." || imported.Name.Name == "_") {
				t.Fatalf("assembly consumer hides imported authority behind %q: %s", imported.Name.Name, path)
			}
			alias = "finalityanchorwitnessconsumptionassemblyv2"
			if imported.Name != nil {
				alias = imported.Name.Name
			}
			importers[path] = true
		}
		if alias == "" {
			return nil
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			identifier, ok := selector.X.(*ast.Ident)
			selectors := allowedSelectors[filepath.Dir(path)]
			if ok && identifier.Name == alias && !selectors[selector.Sel.Name] {
				t.Fatalf("candidate assembly consumer reached non-generic symbol %s in %s", selector.Sel.Name, path)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(importers) != 5 {
		t.Fatalf("exact-paid assembly importer cardinality drifted: %v", importers)
	}
}

func exactPaidRawActivationMarkerV1(lower string) string {
	for _, marker := range []string{
		"apply_or_resolve_v28_exact_paid_v1",
		"exactpaid",
		"exact_paid",
		"exact-paid",
		"v28_exact_paid",
	} {
		if strings.Contains(lower, marker) {
			return marker
		}
	}
	return ""
}

func exactPaidRenderASTV1(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output strings.Builder
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func TestExactPaidSurfaceCollectorDetectsAliasFieldInterfaceAndMethodV1(t *testing.T) {
	fileSet := token.NewFileSet()
	source := `package synthetic
type hidden struct{}
type ExactPaidAlias = hidden
type ExactPaidStruct struct { RawRows []byte; private string }
type ExactPaidInterface interface { LoadExactPaid() error }
func (hidden) ApplyExactPaid() {}
`
	file, err := parser.ParseFile(fileSet, "synthetic.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	surface, topLevel := exactPaidExportedSurfaceV1(t, map[string]*ast.File{"synthetic.go": file}, fileSet)
	joined := strings.Join(surface, "\n")
	for _, expected := range []string{"ExactPaidAlias", "RawRows", "LoadExactPaid", "ApplyExactPaid"} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("surface collector missed %s:\n%s", expected, joined)
		}
	}
	if got := strings.Join(topLevel, ","); got != "ExactPaidAlias,ExactPaidInterface,ExactPaidStruct" {
		t.Fatalf("synthetic top-level surface drifted: %s", got)
	}
}
