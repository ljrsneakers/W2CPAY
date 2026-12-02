package finalityanchorwitnessworkflowauthorityv2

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

func TestWorkflowAuthorityCoreHasNoOperationalImportsOrProductionConsumersV2(t *testing.T) {
	_, current, _, _ := runtime.Caller(0)
	packageDirectory := filepath.Dir(current)
	entries, err := os.ReadDir(packageDirectory)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"bytes": true, "context": true, "crypto/sha256": true, "crypto/subtle": true,
		"encoding/hex": true, "encoding/json": true, "errors": true,
		"io": true, "regexp": true, "time": true,
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), filepath.Join(packageDirectory, entry.Name()), nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		for _, imported := range file.Imports {
			path, _ := strconv.Unquote(imported.Path.Value)
			if !allowed[path] {
				t.Fatalf("operational import %q in %s", path, entry.Name())
			}
		}
	}

	repository := filepath.Clean(filepath.Join(packageDirectory, "..", ".."))
	importPath := "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
	allowedConsumers := map[string]bool{
		filepath.Join(repository, "internal", "finalityanchorwitnessworkflowauthoritypgv2"):          true,
		filepath.Join(repository, "internal", "finalityanchorwitnessworkflowauthorityexactpaidpgv1"): true,
		filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblyv2"):          true,
	}
	err = filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Dir(path) == packageDirectory {
			return nil
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imported := range file.Imports {
			candidate, _ := strconv.Unquote(imported.Path.Value)
			if candidate == importPath && !allowedConsumers[filepath.Dir(path)] {
				t.Fatalf("unexpected production consumer: %s", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	workflowAuthorityAssertNotProductionActivatedV2(t, repository)
}

func workflowAuthorityAssertNotProductionActivatedV2(t *testing.T, repository string) {
	t.Helper()
	migrationPath := filepath.Join(repository, "internal", "platform", "migration", "migration.go")
	file, err := parser.ParseFile(token.NewFileSet(), migrationPath, nil, 0)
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
		t.Fatalf("workflow authority cannot activate at release max %q", releaseMax)
	}

	forbidden := []string{
		"w2cpay_finality_anchor_witness_workflow_authority_pg_v2",
		"internal/finalityanchorwitnessworkflowauthoritypgv2",
		"apply_or_resolve_v2",
		"finality_journal_projections",
		"workflow_effect_receipts",
		"consumer_outbox_acks",
	}
	allowedCandidateDirectories := map[string]bool{
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessworkflowauthoritypgv2")):          true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessworkflowauthorityexactpaidpgv1")): true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblypgv2")):        true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesscoordinatorpgv1")):                true,
	}
	allowedExactPaidProductionFiles := map[string]bool{
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_business_root_binding_pg.go")):    true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_permanent_observation_pg.go")):    true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_reread_queries_pg.go")): true,
		filepath.Clean(filepath.Join(repository, "db", "provision-finality-exact-paid-logins.sql")):                                                      true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_authority_identity_foundation_v1.sql")):                   true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_intent_core_types_v1.sql")):                               true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_intent_authority_relations_v1.sql")):                      true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_intent_owner_entries_v1.sql")):                            true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_dispatch_owner_entries_v1.sql")):                          true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_admission_owner_entries_v1.sql")):                         true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_fence_owner_entries_v1.sql")):                             true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_workflow_owner_entries_v1.sql")):                          true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_dispatch_authority_relations_v1.sql")):                    true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_fence_authority_relations_v1.sql")):                       true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_admission_authority_relations_v1.sql")):                   true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema56_workflow_authority_relations_v1.sql")):                    true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_codec_v1.sql")):                            true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_authority_locator_v1.sql")):                true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_money_head_v1.sql")):                       true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_provider_topology_v1.sql")):                true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_provenance_v1.sql")):                       true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_observation_activation_v1.sql")):           true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_commerce_v1.sql")):                         true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_intent_reservation_v1.sql")):               true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_effect_sets_v1.sql")):                      true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_v3_legacy_projection_v1.sql")):             true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_post_lock_decision_v1.sql")):               true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_owner_identity_v1.sql")):                   true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_history_projection_v1.sql")):               true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_hold_projection_v1.sql")):                  true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_allocation_projection_v1.sql")):            true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_outbox_projection_v1.sql")):                true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_invoice_projection_v1.sql")):               true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_receipt_v1.sql")):                          true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_transaction_ack_v1.sql")):                  true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_money_apply_v1.sql")):                      true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_allocation_assertion_v1.sql")):             true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_facade_v1.sql")):                           true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_owner_grants_v1.sql")):                     true,
		filepath.Clean(filepath.Join(repository, "db", "provision-finality-authority.sql")):                                                              true,
		filepath.Clean(filepath.Join(repository, "migrations", "000056_finality_authority_foundation.up.sql")):                                           true,
		filepath.Clean(filepath.Join(repository, "migrations", "000057_v28_exact_paid_runtime_cutover.up.sql")):                                          true,
		filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema57_postgres_preflight.go")):                                 true,
		filepath.Clean(filepath.Join(repository, "internal", "platform", "migration", "schema56_postgres_admin_plane_target_catalog_audit.go")):          true,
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
				t.Fatalf("workflow authority activated outside candidate: %s contains %q", path, marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWorkflowAuthorityCoreSurfaceIsComparatorOnlyV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("workflow authority caller unavailable")
	}
	directory := filepath.Dir(current)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessworkflowauthorityv2"]
	if pkg == nil {
		t.Fatal("workflow authority production package missing")
	}

	wantFunctions := map[string]bool{
		"NewEffectPayloadV2":            true,
		"ParseCanonicalEffectPayloadV2": true,
		"NewEffectHandleV2":             true,
		"NewEffectReceiptV2":            true,
		"ParseCanonicalEffectReceiptV2": true,
		"NewAppliedResultV2":            true,
		"NewTerminalResultV2":           true,
	}
	gotFunctions := map[string]bool{}
	var storeInterface *ast.InterfaceType
	var handleBinding *ast.StructType
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if value.Recv == nil && ast.IsExported(value.Name.Name) {
					gotFunctions[value.Name.Name] = true
				}
				if value.Body != nil {
					ast.Inspect(value.Body, func(node ast.Node) bool {
						switch statement := node.(type) {
						case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
							t.Fatalf("workflow authority core %s retries or spawns: %T", value.Name.Name, statement)
						}
						return true
					})
				}
			case *ast.GenDecl:
				if value.Tok != token.TYPE {
					continue
				}
				for _, specification := range value.Specs {
					typeSpec, isType := specification.(*ast.TypeSpec)
					if !isType {
						continue
					}
					switch typeSpec.Name.Name {
					case "StoreV2":
						storeInterface, _ = typeSpec.Type.(*ast.InterfaceType)
					case "handleBindingV2":
						handleBinding, _ = typeSpec.Type.(*ast.StructType)
					}
				}
			}
		}
	}
	if len(gotFunctions) != len(wantFunctions) {
		t.Fatalf("workflow authority exported functions=%v", gotFunctions)
	}
	for name := range wantFunctions {
		if !gotFunctions[name] {
			t.Fatalf("workflow authority exported function missing: %s", name)
		}
	}
	workflowAuthorityAssertStoreShapeV2(t, storeInterface)
	workflowAuthorityAssertHandleBindingV2(t, handleBinding)
	workflowAuthorityAssertCompleteExportedSurfaceV2(t, pkg)
}

func workflowAuthorityAssertCompleteExportedSurfaceV2(t *testing.T, pkg *ast.Package) {
	t.Helper()
	functions := map[string]string{}
	methods := map[string]string{}
	types := map[string]bool{}
	aliases := map[string]bool{}
	constants := map[string]bool{}
	variables := map[string]bool{}
	fields := map[string]string{}
	fieldTags := map[string]string{}
	interfaceMethods := map[string]string{}
	underlying := map[string]string{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(value.Name.Name) {
					continue
				}
				signature := workflowAuthorityFunctionTypeV2(value.Type)
				if value.Recv == nil {
					functions[value.Name.Name] = signature
					continue
				}
				receiver := workflowAuthorityReceiverV2(value)
				if ast.IsExported(receiver) {
					methods[receiver+"."+value.Name.Name] = signature
				}
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typeValue := specification.(type) {
					case *ast.TypeSpec:
						if !ast.IsExported(typeValue.Name.Name) {
							continue
						}
						types[typeValue.Name.Name] = true
						if typeValue.Assign.IsValid() {
							aliases[typeValue.Name.Name] = true
						}
						switch shape := typeValue.Type.(type) {
						case *ast.StructType:
							for _, field := range shape.Fields.List {
								if len(field.Names) == 0 {
									fields[typeValue.Name.Name+".<embedded>"] = workflowAuthorityTypeV2(field.Type)
								}
								for _, name := range field.Names {
									if ast.IsExported(name.Name) {
										key := typeValue.Name.Name + "." + name.Name
										fields[key] = workflowAuthorityTypeV2(field.Type)
										if field.Tag != nil {
											fieldTags[key] = field.Tag.Value
										}
									}
								}
							}
						case *ast.InterfaceType:
							for _, method := range shape.Methods.List {
								if len(method.Names) == 0 {
									interfaceMethods[typeValue.Name.Name+".<embedded>"] = workflowAuthorityTypeV2(method.Type)
								}
								for _, name := range method.Names {
									if ast.IsExported(name.Name) {
										interfaceMethods[typeValue.Name.Name+"."+name.Name] = workflowAuthorityTypeV2(method.Type)
									}
								}
							}
						case *ast.Ident:
							underlying[typeValue.Name.Name] = shape.Name
						}
					case *ast.ValueSpec:
						for _, name := range typeValue.Names {
							if !ast.IsExported(name.Name) {
								continue
							}
							if value.Tok == token.CONST {
								constants[name.Name] = true
							} else if value.Tok == token.VAR {
								variables[name.Name] = true
							}
						}
					}
				}
			}
		}
	}

	workflowAuthorityAssertExactStringsV2(t, "functions", functions, map[string]string{
		"NewEffectPayloadV2":            "func(EffectPayloadFieldsV2)(EffectPayloadV2,error)",
		"ParseCanonicalEffectPayloadV2": "func([]byte)(EffectPayloadV2,error)",
		"NewEffectHandleV2":             "func(string,string)(EffectHandleV2,error)",
		"NewEffectReceiptV2":            "func(EffectReceiptFieldsV2)(EffectReceiptV2,error)",
		"ParseCanonicalEffectReceiptV2": "func([]byte)(EffectReceiptV2,error)",
		"NewAppliedResultV2":            "func(EffectReceiptV2)(ResultV2,error)",
		"NewTerminalResultV2":           "func(ResultStatusV2)(ResultV2,error)",
	})
	workflowAuthorityAssertExactStringsV2(t, "methods", methods, map[string]string{
		"EffectPayloadV2.FieldsV2":        "func()(EffectPayloadFieldsV2,error)",
		"EffectPayloadV2.CanonicalCopyV2": "func()([]byte,error)",
		"EffectPayloadV2.SHA256V2":        "func()(string,error)",
		"EffectHandleV2.FieldsV2":         "func()(string,string,error)",
		"EffectReceiptV2.FieldsV2":        "func()(EffectReceiptFieldsV2,error)",
		"EffectReceiptV2.CanonicalCopyV2": "func()([]byte,error)",
		"EffectReceiptV2.SHA256V2":        "func()(string,error)",
		"ResultV2.StatusV2":               "func()(ResultStatusV2,error)",
		"ResultV2.ReceiptV2":              "func()(EffectReceiptV2,error)",
	})
	workflowAuthorityAssertExactNamesV2(t, "types", types, []string{
		"EffectPayloadFieldsV2", "EffectPayloadV2", "EffectHandleV2", "EffectReceiptFieldsV2",
		"EffectReceiptV2", "ResultStatusV2", "ResultV2", "StoreV2",
	})
	workflowAuthorityAssertExactNamesV2(t, "aliases", aliases, nil)
	workflowAuthorityAssertExactNamesV2(t, "constants", constants, []string{
		"EffectPayloadSchemaV2", "EffectReceiptSchemaV2", "EffectOperationV2", "MaximumPayloadV2",
		"ResultAppliedExactV2", "ResultManualConflictV2", "ResultUnavailableV2", "ResultUnknownCommitV2",
	})
	workflowAuthorityAssertExactNamesV2(t, "variables", variables, []string{
		"ErrPayloadInvariantV2", "ErrHandleInvariantV2", "ErrReceiptInvariantV2", "ErrResultInvariantV2",
	})
	wantFields := map[string]string{
		"EffectPayloadFieldsV2.Schema": "string", "EffectPayloadFieldsV2.BusinessRootID": "string",
		"EffectPayloadFieldsV2.EffectID": "string", "EffectPayloadFieldsV2.IntentID": "string",
		"EffectPayloadFieldsV2.DurableIntentSHA256": "string", "EffectPayloadFieldsV2.MutationRequestSHA256": "string",
		"EffectPayloadFieldsV2.OperationID": "string", "EffectPayloadFieldsV2.OperationKind": "string",
		"EffectPayloadFieldsV2.TargetAggregateID": "string", "EffectPayloadFieldsV2.ExpectedAggregateVersion": "uint64",
		"EffectPayloadFieldsV2.ExpectedAggregateStateSHA256": "string", "EffectPayloadFieldsV2.NextAggregateVersion": "uint64",
		"EffectPayloadFieldsV2.NextAggregateStateSHA256": "string",
		"EffectReceiptFieldsV2.Schema":                   "string", "EffectReceiptFieldsV2.BusinessRootID": "string",
		"EffectReceiptFieldsV2.EffectID": "string", "EffectReceiptFieldsV2.IntentID": "string",
		"EffectReceiptFieldsV2.DurableIntentSHA256": "string", "EffectReceiptFieldsV2.MutationRequestSHA256": "string",
		"EffectReceiptFieldsV2.PayloadSHA256": "string", "EffectReceiptFieldsV2.RecordSHA256": "string",
		"EffectReceiptFieldsV2.StoredConsumptionOutcomeSHA256": "string", "EffectReceiptFieldsV2.ConsumedFenceSHA256": "string",
		"EffectReceiptFieldsV2.TargetAggregateID": "string", "EffectReceiptFieldsV2.PreviousAggregateVersion": "uint64",
		"EffectReceiptFieldsV2.PreviousAggregateStateSHA256": "string", "EffectReceiptFieldsV2.AppliedAggregateVersion": "uint64",
		"EffectReceiptFieldsV2.AppliedAggregateStateSHA256": "string", "EffectReceiptFieldsV2.AppliedAt": "string",
	}
	workflowAuthorityAssertExactStringsV2(t, "fields", fields, wantFields)
	workflowAuthorityAssertExactStringsV2(t, "field tags", fieldTags, map[string]string{
		"EffectPayloadFieldsV2.Schema":                         "`json:\"schema\"`",
		"EffectPayloadFieldsV2.BusinessRootID":                 "`json:\"business_root_id\"`",
		"EffectPayloadFieldsV2.EffectID":                       "`json:\"effect_id\"`",
		"EffectPayloadFieldsV2.IntentID":                       "`json:\"intent_id\"`",
		"EffectPayloadFieldsV2.DurableIntentSHA256":            "`json:\"durable_intent_sha256\"`",
		"EffectPayloadFieldsV2.MutationRequestSHA256":          "`json:\"mutation_request_sha256\"`",
		"EffectPayloadFieldsV2.OperationID":                    "`json:\"operation_id\"`",
		"EffectPayloadFieldsV2.OperationKind":                  "`json:\"operation_kind\"`",
		"EffectPayloadFieldsV2.TargetAggregateID":              "`json:\"target_aggregate_id\"`",
		"EffectPayloadFieldsV2.ExpectedAggregateVersion":       "`json:\"expected_aggregate_version\"`",
		"EffectPayloadFieldsV2.ExpectedAggregateStateSHA256":   "`json:\"expected_aggregate_state_sha256\"`",
		"EffectPayloadFieldsV2.NextAggregateVersion":           "`json:\"next_aggregate_version\"`",
		"EffectPayloadFieldsV2.NextAggregateStateSHA256":       "`json:\"next_aggregate_state_sha256\"`",
		"EffectReceiptFieldsV2.Schema":                         "`json:\"schema\"`",
		"EffectReceiptFieldsV2.BusinessRootID":                 "`json:\"business_root_id\"`",
		"EffectReceiptFieldsV2.EffectID":                       "`json:\"effect_id\"`",
		"EffectReceiptFieldsV2.IntentID":                       "`json:\"intent_id\"`",
		"EffectReceiptFieldsV2.DurableIntentSHA256":            "`json:\"durable_intent_sha256\"`",
		"EffectReceiptFieldsV2.MutationRequestSHA256":          "`json:\"mutation_request_sha256\"`",
		"EffectReceiptFieldsV2.PayloadSHA256":                  "`json:\"payload_sha256\"`",
		"EffectReceiptFieldsV2.RecordSHA256":                   "`json:\"record_sha256\"`",
		"EffectReceiptFieldsV2.StoredConsumptionOutcomeSHA256": "`json:\"stored_consumption_outcome_sha256\"`",
		"EffectReceiptFieldsV2.ConsumedFenceSHA256":            "`json:\"consumed_fence_sha256\"`",
		"EffectReceiptFieldsV2.TargetAggregateID":              "`json:\"target_aggregate_id\"`",
		"EffectReceiptFieldsV2.PreviousAggregateVersion":       "`json:\"previous_aggregate_version\"`",
		"EffectReceiptFieldsV2.PreviousAggregateStateSHA256":   "`json:\"previous_aggregate_state_sha256\"`",
		"EffectReceiptFieldsV2.AppliedAggregateVersion":        "`json:\"applied_aggregate_version\"`",
		"EffectReceiptFieldsV2.AppliedAggregateStateSHA256":    "`json:\"applied_aggregate_state_sha256\"`",
		"EffectReceiptFieldsV2.AppliedAt":                      "`json:\"applied_at\"`",
	})
	workflowAuthorityAssertExactStringsV2(t, "interface methods", interfaceMethods, map[string]string{
		"StoreV2.ApplyOrResolve": "func(context.Context,EffectHandleV2)ResultV2",
	})
	workflowAuthorityAssertExactStringsV2(t, "underlying types", underlying, map[string]string{
		"ResultStatusV2": "string",
	})
}

func workflowAuthorityReceiverV2(function *ast.FuncDecl) string {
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

func workflowAuthorityAssertExactNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("workflow authority exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("workflow authority exported %s missing %s: %v", label, name, got)
		}
	}
}

func workflowAuthorityAssertExactStringsV2(t *testing.T, label string, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("workflow authority exported %s drifted: %v", label, got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Fatalf("workflow authority exported %s %s=%q want=%q", label, name, got[name], value)
		}
	}
}

func workflowAuthorityAssertStoreShapeV2(t *testing.T, store *ast.InterfaceType) {
	t.Helper()
	if store == nil || store.Methods == nil || len(store.Methods.List) != 1 {
		t.Fatal("StoreV2 must expose exactly one method")
	}
	method := store.Methods.List[0]
	function, ok := method.Type.(*ast.FuncType)
	if !ok || len(method.Names) != 1 || method.Names[0].Name != "ApplyOrResolve" ||
		function.Params == nil || len(function.Params.List) != 2 ||
		workflowAuthorityTypeV2(function.Params.List[0].Type) != "context.Context" ||
		workflowAuthorityTypeV2(function.Params.List[1].Type) != "EffectHandleV2" ||
		function.Results == nil || len(function.Results.List) != 1 ||
		workflowAuthorityTypeV2(function.Results.List[0].Type) != "ResultV2" {
		t.Fatal("StoreV2 authority signature drifted")
	}
}

func workflowAuthorityAssertHandleBindingV2(t *testing.T, binding *ast.StructType) {
	t.Helper()
	if binding == nil || binding.Fields == nil || len(binding.Fields.List) != 3 {
		t.Fatal("EffectHandleV2 binding must contain exactly three sealed locator fields")
	}
	want := []string{"businessRootID", "effectID", "seal"}
	for index, field := range binding.Fields.List {
		if len(field.Names) != 1 || field.Names[0].Name != want[index] || workflowAuthorityTypeV2(field.Type) != "string" {
			t.Fatalf("EffectHandleV2 binding field %d drifted", index)
		}
	}
}

func workflowAuthorityTypeV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return workflowAuthorityTypeV2(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + workflowAuthorityTypeV2(value.X)
	case *ast.ParenExpr:
		return workflowAuthorityTypeV2(value.X)
	case *ast.ArrayType:
		return "[]" + workflowAuthorityTypeV2(value.Elt)
	case *ast.FuncType:
		return workflowAuthorityFunctionTypeV2(value)
	case *ast.Ellipsis:
		return "..." + workflowAuthorityTypeV2(value.Elt)
	}
	return ""
}

func workflowAuthorityFunctionTypeV2(function *ast.FuncType) string {
	return "func(" + strings.Join(workflowAuthorityFieldTypesV2(function.Params), ",") + ")" +
		workflowAuthorityResultTypesV2(function.Results)
}

func workflowAuthorityResultTypesV2(results *ast.FieldList) string {
	values := workflowAuthorityFieldTypesV2(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func workflowAuthorityFieldTypesV2(fields *ast.FieldList) []string {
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
			values = append(values, workflowAuthorityTypeV2(field.Type))
		}
	}
	return values
}
