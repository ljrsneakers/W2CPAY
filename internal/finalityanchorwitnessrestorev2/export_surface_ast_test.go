package finalityanchorwitnessrestorev2

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRestoreCoreExportedSurfaceIsExactV2(t *testing.T) {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("restore core caller unavailable")
	}
	directory := filepath.Dir(current)
	packages, err := parser.ParseDir(token.NewFileSet(), directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessrestorev2"]
	if pkg == nil {
		t.Fatal("restore core production package missing")
	}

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
				signature := restoreExportFunctionTypeV2(value.Type)
				if value.Recv == nil {
					functions[value.Name.Name] = signature
					continue
				}
				receiver := restoreExportReceiverV2(value)
				if ast.IsExported(receiver) {
					methods[receiver+"."+value.Name.Name] = signature
				}
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if !ast.IsExported(typed.Name.Name) {
							continue
						}
						types[typed.Name.Name] = true
						if typed.Assign.IsValid() {
							aliases[typed.Name.Name] = true
						}
						switch shape := typed.Type.(type) {
						case *ast.StructType:
							for _, field := range shape.Fields.List {
								if len(field.Names) == 0 {
									fields[typed.Name.Name+".<embedded>"] = restoreExportTypeV2(field.Type)
								}
								for _, name := range field.Names {
									if !ast.IsExported(name.Name) {
										continue
									}
									key := typed.Name.Name + "." + name.Name
									fields[key] = restoreExportTypeV2(field.Type)
									if field.Tag != nil {
										fieldTags[key] = field.Tag.Value
									}
								}
							}
						case *ast.InterfaceType:
							for _, method := range shape.Methods.List {
								if len(method.Names) == 0 {
									interfaceMethods[typed.Name.Name+".<embedded>"] = restoreExportTypeV2(method.Type)
								}
								for _, name := range method.Names {
									if ast.IsExported(name.Name) {
										interfaceMethods[typed.Name.Name+"."+name.Name] = restoreExportTypeV2(method.Type)
									}
								}
							}
						case *ast.Ident:
							underlying[typed.Name.Name] = shape.Name
						}
					case *ast.ValueSpec:
						for _, name := range typed.Names {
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

	restoreExportAssertStringsV2(t, "functions", functions, map[string]string{
		"NewReconciliationManifestV2":                     "func(ReconciliationManifestFieldsV2)(ReconciliationManifestV2,error)",
		"ParseCanonicalReconciliationManifestV2":          "func([]byte)(ReconciliationManifestV2,error)",
		"NewControllerAttestationV2":                      "func(string,ReconciliationManifestV2,ed25519.PrivateKey)(ControllerAttestationV2,error)",
		"ParseCanonicalControllerAttestationV2":           "func([]byte)(ControllerAttestationV2,error)",
		"VerifyControllerAttestationV2":                   "func(ControllerAttestationV2,string,ed25519.PublicKey,uint64)(VerifiedControllerAttestationV2,error)",
		"NewControllerVerifierV2":                         "func(TransactionalControllerVerifierStoreV2)(*ControllerVerifierV2,error)",
		"ControllerVerificationSelectorFromAttestationV2": "func(ControllerAttestationV2)(ControllerVerificationSelectorV2,error)",
		"NewControllerResolverV2":                         "func(ControllerResolutionStoreV2)(*ControllerResolverV2,error)",
	})
	restoreExportAssertStringsV2(t, "methods", methods, map[string]string{
		"ReconciliationManifestV2.FieldsV2":          "func()(ReconciliationManifestFieldsV2,error)",
		"ReconciliationManifestV2.CanonicalCopyV2":   "func()([]byte,error)",
		"ReconciliationManifestV2.SHA256V2":          "func()(string,error)",
		"ControllerAttestationV2.FieldsV2":           "func()(ControllerAttestationFieldsV2,error)",
		"ControllerAttestationV2.CanonicalCopyV2":    "func()([]byte,error)",
		"ControllerAttestationV2.SHA256V2":           "func()(string,error)",
		"VerifiedControllerAttestationV2.SnapshotV2": "func()(ReconciliationManifestV2,string,uint64,uint64,error)",
		"ControllerVerifierV2.VerifyAndRecordV2":     "func(context.Context,ControllerAttestationV2)(VerifiedControllerAttestationV2,error)",
		"ControllerResolverV2.ResolveV2":             "func(context.Context,ControllerAttestationV2)(ControllerResolutionStatusV2,VerifiedControllerAttestationV2,error)",
	})
	restoreExportAssertNamesV2(t, "types", types, []string{
		"ControllerAttestationFieldsV2", "ControllerAttestationV2", "ControllerResolutionRowV2",
		"ControllerResolutionStatusV2", "ControllerResolutionStoreV2", "ControllerResolverV2",
		"ControllerVerificationSelectorV2", "ControllerVerifierV2", "LockedControllerAuthorityV2",
		"ReconciliationManifestFieldsV2", "ReconciliationManifestV2", "RestorePhaseV2",
		"TransactionalControllerVerifierStoreV2", "VerifiedControllerAttestationV2",
	})
	restoreExportAssertNamesV2(t, "aliases", aliases, nil)
	restoreExportAssertNamesV2(t, "constants", constants, []string{
		"ReconciliationManifestSchemaV2", "MaximumReconciliationManifestV2", "MaximumInteroperableUintV2",
		"ControllerAttestationSchemaV2", "MaximumControllerAttestationV2", "RestoreDisabledV2",
		"RestoreReconcilingV2", "RestoreReconciledV2", "RestoreEnabledV2", "ControllerResolutionMissingV2",
		"ControllerResolutionExactV2", "ControllerResolutionConflictV2", "ControllerResolutionUnavailableV2",
	})
	restoreExportAssertNamesV2(t, "variables", variables, []string{
		"ErrRestoreManifestV2", "ErrControllerConflictV2", "ErrControllerUnavailableV2",
		"ErrControllerCommitUnknownV2", "ErrControllerStoreV2",
	})
	wantFields := map[string]string{
		"ReconciliationManifestFieldsV2.DeploymentRootID":               "string",
		"ReconciliationManifestFieldsV2.ExternalIncarnation":            "uint64",
		"ReconciliationManifestFieldsV2.BackupIdentitySHA256":           "string",
		"ReconciliationManifestFieldsV2.DatabaseClusterIdentitySHA256":  "string",
		"ReconciliationManifestFieldsV2.PrincipalID":                    "string",
		"ReconciliationManifestFieldsV2.WitnessAuthorizationGeneration": "uint64",
		"ReconciliationManifestFieldsV2.WitnessPolicyRevision":          "uint64",
		"ReconciliationManifestFieldsV2.WitnessPolicySHA256":            "string",
		"ReconciliationManifestFieldsV2.EndpointManifestSHA256":         "string",
		"ReconciliationManifestFieldsV2.ServerCAGeneration":             "uint64",
		"ReconciliationManifestFieldsV2.ServerCABundleSHA256":           "string",
		"ReconciliationManifestFieldsV2.ClientMappingGeneration":        "uint64",
		"ReconciliationManifestFieldsV2.ClientCertificateSPKISHA256":    "string",
		"ReconciliationManifestFieldsV2.UnresolvedIntentsSHA256":        "string",
		"ReconciliationManifestFieldsV2.DispatchFencesSHA256":           "string",
		"ReconciliationManifestFieldsV2.AdmissionHighWaterSHA256":       "string",
		"ReconciliationManifestFieldsV2.WitnessResultsHighWaterSHA256":  "string",
		"ReconciliationManifestFieldsV2.EvidenceIssuedAtUnixMicros":     "uint64",
		"ReconciliationManifestFieldsV2.EvidenceValidThroughUnixMicros": "uint64",
		"ControllerAttestationFieldsV2.ControllerKeyID":                 "string",
		"ControllerAttestationFieldsV2.ManifestSHA256":                  "string",
		"ControllerAttestationFieldsV2.ManifestRaw":                     "[]byte",
		"ControllerAttestationFieldsV2.Signature":                       "[]byte",
		"ControllerVerificationSelectorV2.DeploymentRootID":             "string",
		"ControllerVerificationSelectorV2.PrincipalID":                  "string",
		"ControllerVerificationSelectorV2.ExternalIncarnation":          "uint64",
		"ControllerVerificationSelectorV2.ControllerKeyID":              "string",
		"ControllerVerificationSelectorV2.ManifestSHA256":               "string",
		"ControllerVerificationSelectorV2.AttestationSHA256":            "string",
		"ControllerVerificationSelectorV2.AttestationRaw":               "[]byte",
		"LockedControllerAuthorityV2.ControllerKeyID":                   "string",
		"LockedControllerAuthorityV2.ControllerKeyGeneration":           "uint64",
		"LockedControllerAuthorityV2.PublicKey":                         "ed25519.PublicKey",
		"LockedControllerAuthorityV2.VerifiedAtUnixMicros":              "uint64",
		"ControllerResolutionRowV2.Status":                              "ControllerResolutionStatusV2",
		"ControllerResolutionRowV2.ControllerKeyID":                     "string",
		"ControllerResolutionRowV2.ControllerKeyGeneration":             "uint64",
		"ControllerResolutionRowV2.PublicKey":                           "[]byte",
		"ControllerResolutionRowV2.VerifiedAtUnixMicros":                "uint64",
		"ControllerResolutionRowV2.ValidThroughUnixMicros":              "uint64",
	}
	restoreExportAssertStringsV2(t, "fields", fields, wantFields)
	restoreExportAssertStringsV2(t, "field tags", fieldTags, nil)
	restoreExportAssertStringsV2(t, "interface methods", interfaceMethods, map[string]string{
		"TransactionalControllerVerifierStoreV2.WithCurrentControllerAuthorityV2": "func(context.Context,ControllerVerificationSelectorV2,func(LockedControllerAuthorityV2)(VerifiedControllerAttestationV2,error))(VerifiedControllerAttestationV2,error)",
		"ControllerResolutionStoreV2.ResolveControllerVerificationV2":             "func(context.Context,ControllerVerificationSelectorV2)(ControllerResolutionRowV2,error)",
	})
	restoreExportAssertStringsV2(t, "underlying types", underlying, map[string]string{
		"RestorePhaseV2": "string", "ControllerResolutionStatusV2": "string",
	})
}

func restoreExportReceiverV2(function *ast.FuncDecl) string {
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

func restoreExportFunctionTypeV2(function *ast.FuncType) string {
	return "func(" + strings.Join(restoreExportFieldTypesV2(function.Params), ",") + ")" + restoreExportResultsV2(function.Results)
}

func restoreExportResultsV2(results *ast.FieldList) string {
	values := restoreExportFieldTypesV2(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func restoreExportFieldTypesV2(fields *ast.FieldList) []string {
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
			values = append(values, restoreExportTypeV2(field.Type))
		}
	}
	return values
}

func restoreExportTypeV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return restoreExportTypeV2(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + restoreExportTypeV2(value.X)
	case *ast.ParenExpr:
		return restoreExportTypeV2(value.X)
	case *ast.ArrayType:
		return "[]" + restoreExportTypeV2(value.Elt)
	case *ast.FuncType:
		return restoreExportFunctionTypeV2(value)
	case *ast.Ellipsis:
		return "..." + restoreExportTypeV2(value.Elt)
	default:
		return "<unsupported>"
	}
}

func restoreExportAssertNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("restore core exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("restore core exported %s missing %s: %v", label, name, got)
		}
	}
}

func restoreExportAssertStringsV2(t *testing.T, label string, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("restore core exported %s drifted: %v", label, got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Fatalf("restore core exported %s %s=%q want=%q", label, name, got[name], value)
		}
	}
}
