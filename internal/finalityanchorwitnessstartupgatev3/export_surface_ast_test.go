package finalityanchorwitnessstartupgatev3

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func TestRestorePromotionAssemblyExportedSurfacesAreExactV3(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("startup gate caller unavailable")
	}
	repository := filepath.Dir(filepath.Dir(filepath.Dir(current)))
	for packageName, want := range map[string][]string{
		"finalityanchorwitnesspromotionv3":         promotionCoreSurfaceV3(),
		"finalityanchorwitnesspromotionpgv3":       promotionPGSurfaceV3(),
		"finalityanchorwitnesspromotionenablev3":   promotionEnableCoreSurfaceV3(),
		"finalityanchorwitnesspromotionenablepgv3": promotionEnablePGSurfaceV3(),
		"finalityanchorwitnessstartupgatev3":       startupGateSurfaceV3(),
	} {
		directory := filepath.Join(repository, "internal", packageName)
		got := exportedSurfaceV3(t, directory, packageName)
		assertExportedSurfaceV3(t, packageName, got, want)
	}
}

func exportedSurfaceV3(t *testing.T, directory, packageName string) []string {
	t.Helper()
	packages, err := parser.ParseDir(token.NewFileSet(), directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages[packageName]
	if pkg == nil {
		t.Fatalf("production package missing: %s", packageName)
	}
	entries := []string{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(value.Name.Name) {
					continue
				}
				signature := exportedFunctionTypeV3(value.Type)
				if value.Recv == nil {
					entries = append(entries, "function "+value.Name.Name+" "+signature)
					continue
				}
				receiver := exportedReceiverV3(value)
				if receiver != "" {
					entries = append(entries, "method "+receiver+"."+value.Name.Name+" "+signature)
				}
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if !ast.IsExported(typed.Name.Name) {
							continue
						}
						entries = append(entries, "type "+typed.Name.Name)
						if typed.Assign.IsValid() {
							entries = append(entries, "alias "+typed.Name.Name)
						}
						switch shape := typed.Type.(type) {
						case *ast.StructType:
							for _, field := range shape.Fields.List {
								if len(field.Names) == 0 {
									entries = append(entries, "embedded "+typed.Name.Name+" "+exportedTypeV3(field.Type))
								}
								for _, name := range field.Names {
									if !ast.IsExported(name.Name) {
										continue
									}
									entry := "field " + typed.Name.Name + "." + name.Name + " " + exportedTypeV3(field.Type)
									if field.Tag != nil {
										entry += " tag=" + field.Tag.Value
									}
									entries = append(entries, entry)
								}
							}
						case *ast.InterfaceType:
							for _, method := range shape.Methods.List {
								if len(method.Names) == 0 {
									entries = append(entries, "interface-embedded "+typed.Name.Name+" "+exportedTypeV3(method.Type))
								}
								for _, name := range method.Names {
									if ast.IsExported(name.Name) {
										entries = append(entries, "interface "+typed.Name.Name+"."+name.Name+" "+exportedTypeV3(method.Type))
									}
								}
							}
						case *ast.Ident:
							entries = append(entries, "underlying "+typed.Name.Name+" "+shape.Name)
						}
					case *ast.ValueSpec:
						for _, name := range typed.Names {
							if !ast.IsExported(name.Name) {
								continue
							}
							if value.Tok == token.CONST {
								entries = append(entries, "constant "+name.Name)
							} else if value.Tok == token.VAR {
								entries = append(entries, "variable "+name.Name)
							}
						}
					}
				}
			}
		}
	}
	sort.Strings(entries)
	return entries
}

func assertExportedSurfaceV3(t *testing.T, packageName string, got, want []string) {
	t.Helper()
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s exported surface drifted\ngot:\n%s\nwant:\n%s", packageName, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func exportedReceiverV3(function *ast.FuncDecl) string {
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

func exportedFunctionTypeV3(function *ast.FuncType) string {
	return "func(" + strings.Join(exportedFieldTypesV3(function.Params), ",") + ")" + exportedResultsV3(function.Results)
}

func exportedResultsV3(results *ast.FieldList) string {
	values := exportedFieldTypesV3(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func exportedFieldTypesV3(fields *ast.FieldList) []string {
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
			values = append(values, exportedTypeV3(field.Type))
		}
	}
	return values
}

func exportedTypeV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return exportedTypeV3(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + exportedTypeV3(value.X)
	case *ast.ParenExpr:
		return exportedTypeV3(value.X)
	case *ast.ArrayType:
		if value.Len == nil {
			return "[]" + exportedTypeV3(value.Elt)
		}
		return "[fixed]" + exportedTypeV3(value.Elt)
	case *ast.FuncType:
		return exportedFunctionTypeV3(value)
	case *ast.Ellipsis:
		return "..." + exportedTypeV3(value.Elt)
	default:
		return "<unsupported>"
	}
}

func promotionCoreSurfaceV3() []string {
	return []string{
		"function NewAdvanceRequestV3 func(AdvanceRequestFieldsV3)(AdvanceRequestV3,error)",
		"function ParseCanonicalAdvanceRequestV3 func([]byte)(AdvanceRequestV3,error)",
		"function NewAdvanceReceiptV3 func(AdvanceRequestV3,string,uint64,uint64,ed25519.PrivateKey)(AdvanceReceiptV3,error)",
		"function ParseCanonicalAdvanceReceiptV3 func([]byte)(AdvanceReceiptV3,error)",
		"function VerifyAdvanceReceiptV3 func(AdvanceReceiptV3,string,ed25519.PublicKey,finalityanchorwitnessrestorev2.ReconciliationManifestV2,uint64)(VerifiedAdvanceV3,error)",
		"function NewLockedAdvanceAuthorityV3 func(LockedAdvanceAuthorityFieldsV3)(LockedAdvanceAuthorityV3,error)",
		"function NewAdvanceEngineV3 func(TransactionalAdvanceStoreV3,ProtectedWitnessSignerProviderV3)(*AdvanceEngineV3,error)",
		"function NewAdvanceResolverV3 func(AdvanceResolutionStoreV3)(*AdvanceResolverV3,error)",
		"method AdvanceRequestV3.FieldsV3 func()(AdvanceRequestFieldsV3,error)",
		"method AdvanceRequestV3.CanonicalCopyV3 func()([]byte,error)",
		"method AdvanceRequestV3.SHA256V3 func()(string,error)",
		"method AdvanceReceiptV3.FieldsV3 func()(AdvanceReceiptFieldsV3,error)",
		"method AdvanceReceiptV3.CanonicalCopyV3 func()([]byte,error)",
		"method AdvanceReceiptV3.SHA256V3 func()(string,error)",
		"method VerifiedAdvanceV3.SnapshotV3 func()(AdvanceRequestV3,string,uint64,uint64,error)",
		"method VerifiedAdvanceV3.ReceiptSHA256V3 func()(string,error)",
		"method LockedAdvanceAuthorityV3.FieldsV3 func()(LockedAdvanceAuthorityFieldsV3,error)",
		"method AdvanceEngineV3.AdvanceV3 func(context.Context,AdvanceRequestV3,uint64)(AdvanceReceiptV3,error)",
		"method AdvanceResolverV3.ResolveExactV3 func(context.Context,AdvanceRequestV3,finalityanchorwitnessrestorev2.ReconciliationManifestV2)(AdvanceResolutionStatusV3,VerifiedAdvanceV3,error)",
		"type AdvanceRequestFieldsV3", "type AdvanceReceiptFieldsV3", "type AdvanceRequestV3", "type AdvanceReceiptV3",
		"type VerifiedAdvanceV3", "type LockedAdvanceAuthorityFieldsV3", "type LockedAdvanceAuthorityV3",
		"type AdvanceTransactionV3", "type TransactionalAdvanceStoreV3", "type SignerLeaseV3",
		"type ProtectedWitnessSignerProviderV3", "type AdvanceEngineV3", "type AdvanceResolutionStatusV3",
		"type AdvanceResolutionRowV3", "type AdvanceResolutionStoreV3", "type AdvanceResolverV3",
		"underlying AdvanceResolutionStatusV3 string",
		"constant AdvanceRequestSchemaV3", "constant AdvanceReceiptSchemaV3", "constant MaximumAdvanceDocumentV3",
		"constant MaximumInteroperableUintV3", "constant AdvanceResolutionMissingV3", "constant AdvanceResolutionExactV3",
		"constant AdvanceResolutionConflictV3", "constant AdvanceResolutionUnavailableV3",
		"variable ErrPromotionEvidenceV3", "variable ErrAdvanceConflictV3", "variable ErrAdvanceUnavailableV3",
		"variable ErrAdvanceCommitUnknownV3", "variable ErrAdvanceStoreInvariantV3",
		"field AdvanceRequestFieldsV3.Schema string tag=`json:\"schema\"`",
		"field AdvanceRequestFieldsV3.DeploymentRootID string tag=`json:\"deployment_root_id\"`",
		"field AdvanceRequestFieldsV3.PrincipalID string tag=`json:\"principal_id\"`",
		"field AdvanceRequestFieldsV3.ExternalIncarnation uint64 tag=`json:\"external_incarnation\"`",
		"field AdvanceRequestFieldsV3.PreviousClusterEpoch uint64 tag=`json:\"previous_cluster_epoch\"`",
		"field AdvanceRequestFieldsV3.NewClusterEpoch uint64 tag=`json:\"new_cluster_epoch\"`",
		"field AdvanceRequestFieldsV3.PreviousAuthorizationGeneration uint64 tag=`json:\"previous_authorization_generation\"`",
		"field AdvanceRequestFieldsV3.NewAuthorizationGeneration uint64 tag=`json:\"new_authorization_generation\"`",
		"field AdvanceRequestFieldsV3.RestoreManifestSHA256 string tag=`json:\"restore_manifest_sha256\"`",
		"field AdvanceRequestFieldsV3.NonceSHA256 string tag=`json:\"nonce_sha256\"`",
		"field AdvanceReceiptFieldsV3.Schema string tag=`json:\"schema\"`",
		"field AdvanceReceiptFieldsV3.WitnessKeyID string tag=`json:\"witness_key_id\"`",
		"field AdvanceReceiptFieldsV3.AdvanceRequestSHA256 string tag=`json:\"advance_request_sha256\"`",
		"field AdvanceReceiptFieldsV3.AdvanceRequestBase64 string tag=`json:\"advance_request_base64\"`",
		"field AdvanceReceiptFieldsV3.WitnessAppliedAtUnixMicros uint64 tag=`json:\"witness_applied_at_unix_micros\"`",
		"field AdvanceReceiptFieldsV3.EvidenceValidThroughUnixMicros uint64 tag=`json:\"evidence_valid_through_unix_micros\"`",
		"field AdvanceReceiptFieldsV3.SignatureBase64 string tag=`json:\"signature_base64\"`",
		"field LockedAdvanceAuthorityFieldsV3.DeploymentRootID string",
		"field LockedAdvanceAuthorityFieldsV3.CurrentClusterEpoch uint64",
		"field LockedAdvanceAuthorityFieldsV3.CurrentAuthorizationGeneration uint64",
		"field LockedAdvanceAuthorityFieldsV3.WitnessKeyID string",
		"field LockedAdvanceAuthorityFieldsV3.Ed25519PublicKey []byte",
		"field LockedAdvanceAuthorityFieldsV3.DatabaseNowUnixMicros uint64",
		"field AdvanceResolutionRowV3.Status AdvanceResolutionStatusV3",
		"field AdvanceResolutionRowV3.WitnessKeyID string", "field AdvanceResolutionRowV3.Ed25519PublicKey []byte",
		"field AdvanceResolutionRowV3.ReceiptRaw []byte", "field AdvanceResolutionRowV3.DatabaseNowUnixMicros uint64",
		"interface AdvanceTransactionV3.LoadCurrentAdvanceAuthorityForUpdateV3 func(context.Context,AdvanceRequestV3)(LockedAdvanceAuthorityV3,error)",
		"interface AdvanceTransactionV3.PersistAdvanceReceiptV3 func(context.Context,AdvanceRequestV3,AdvanceReceiptV3)error",
		"interface TransactionalAdvanceStoreV3.WithAdvanceTransactionV3 func(context.Context,AdvanceRequestV3,func(AdvanceTransactionV3)error)error",
		"interface SignerLeaseV3.SignerV3 func()crypto.Signer", "interface SignerLeaseV3.ReleaseV3 func(context.Context)error",
		"interface ProtectedWitnessSignerProviderV3.AcquireWitnessSignerV3 func(context.Context,string)(SignerLeaseV3,error)",
		"interface AdvanceResolutionStoreV3.ResolveAdvanceV3 func(context.Context,AdvanceRequestV3)(AdvanceResolutionRowV3,error)",
	}
}

func promotionPGSurfaceV3() []string {
	return []string{
		"function New func(*pgxpool.Pool,ConfigV3)(*StoreV3,error)",
		"method StoreV3.WithAdvanceTransactionV3 func(context.Context,finalityanchorwitnesspromotionv3.AdvanceRequestV3,func(finalityanchorwitnesspromotionv3.AdvanceTransactionV3)error)error",
		"method StoreV3.ResolveAdvanceV3 func(context.Context,finalityanchorwitnesspromotionv3.AdvanceRequestV3)(finalityanchorwitnesspromotionv3.AdvanceResolutionRowV3,error)",
		"method transactionV3.LoadCurrentAdvanceAuthorityForUpdateV3 func(context.Context,finalityanchorwitnesspromotionv3.AdvanceRequestV3)(finalityanchorwitnesspromotionv3.LockedAdvanceAuthorityV3,error)",
		"method transactionV3.PersistAdvanceReceiptV3 func(context.Context,finalityanchorwitnesspromotionv3.AdvanceRequestV3,finalityanchorwitnesspromotionv3.AdvanceReceiptV3)error",
		"type ConfigV3", "type StoreV3", "field ConfigV3.DeploymentRootID string",
	}
}

func promotionEnableCoreSurfaceV3() []string {
	return []string{
		"function NewEnablerV3 func(TransactionalEnableStoreV3)(*EnablerV3,error)",
		"function NewResolverV3 func(EnableResolutionStoreV3)(*ResolverV3,error)",
		"method EnablerV3.EnableV3 func(context.Context,finalityanchorwitnessrestorev2.ReconciliationManifestV2,finalityanchorwitnesspromotionv3.VerifiedAdvanceV3,finalityanchorwitnesspromotionv3.AdvanceReceiptV3)error",
		"method ResolverV3.ResolveV3 func(context.Context,finalityanchorwitnessrestorev2.ReconciliationManifestV2,finalityanchorwitnesspromotionv3.VerifiedAdvanceV3,finalityanchorwitnesspromotionv3.AdvanceReceiptV3)(EnableResolutionStatusV3,error)",
		"type EnableExpectationV3", "type TransactionalEnableStoreV3", "type EnableResolutionStatusV3",
		"type EnableResolutionStoreV3", "type EnablerV3", "type ResolverV3", "underlying EnableResolutionStatusV3 string",
		"constant EnableResolutionExactEnabledV3", "constant EnableResolutionNotCommittedV3", "constant EnableResolutionConflictV3",
		"variable ErrEnableConflictV3", "variable ErrEnableUnavailableV3", "variable ErrEnableCommitUnknownV3", "variable ErrEnableStoreInvariantV3",
		"field EnableExpectationV3.DeploymentRootID string", "field EnableExpectationV3.PrincipalID string",
		"field EnableExpectationV3.ExternalIncarnation uint64", "field EnableExpectationV3.ManifestSHA256 string",
		"field EnableExpectationV3.AdvanceRequestSHA256 string", "field EnableExpectationV3.NewClusterEpoch uint64",
		"field EnableExpectationV3.NewAuthorizationGeneration uint64",
		"interface TransactionalEnableStoreV3.EnableWithExactPromotionV3 func(context.Context,EnableExpectationV3,[]byte,[]byte)error",
		"interface EnableResolutionStoreV3.ResolveEnableV3 func(context.Context,EnableExpectationV3,[]byte,[]byte)(EnableResolutionStatusV3,error)",
	}
}

func promotionEnablePGSurfaceV3() []string {
	return []string{
		"function New func(*pgxpool.Pool,ConfigV3)(*StoreV3,error)",
		"function NewResolver func(*pgxpool.Pool,ConfigV3)(*ResolverStoreV3,error)",
		"method StoreV3.EnableWithExactPromotionV3 func(context.Context,finalityanchorwitnesspromotionenablev3.EnableExpectationV3,[]byte,[]byte)error",
		"method ResolverStoreV3.ResolveEnableV3 func(context.Context,finalityanchorwitnesspromotionenablev3.EnableExpectationV3,[]byte,[]byte)(finalityanchorwitnesspromotionenablev3.EnableResolutionStatusV3,error)",
		"type ConfigV3", "type StoreV3", "type ResolverStoreV3",
		"field ConfigV3.DeploymentRootID string", "field ConfigV3.PrincipalID string",
	}
}

func startupGateSurfaceV3() []string {
	return []string{
		"function NewV3 func(AuthorityV3,EnableResolverV3)(*GateV3,error)",
		"method GateV3.OpenV3 func(context.Context,SelectorV3,func(context.Context)(RuntimeV3,error))(*OpenedV3,error)",
		"method OpenedV3.RuntimeV3 func()(RuntimeV3,error)", "method OpenedV3.Close func()error",
		"type SelectorV3", "type EvidenceV3", "type EnableResolverV3", "type AuthorityLeaseV3", "type AuthorityV3",
		"type RuntimeV3", "type GateV3", "type OpenedV3",
		"variable ErrStartupDisabledV3", "variable ErrStartupUnavailableV3", "variable ErrStartupAuthorityUnknownV3",
		"variable ErrStartupAssemblyV3", "variable ErrStartupInvariantV3",
		"field SelectorV3.DeploymentRootID string", "field SelectorV3.PrincipalID string",
		"field EvidenceV3.Manifest restore.ReconciliationManifestV2", "field EvidenceV3.Advance promotion.VerifiedAdvanceV3",
		"field EvidenceV3.Receipt promotion.AdvanceReceiptV3",
		"interface EnableResolverV3.ResolveV3 func(context.Context,restore.ReconciliationManifestV2,promotion.VerifiedAdvanceV3,promotion.AdvanceReceiptV3)(enable.EnableResolutionStatusV3,error)",
		"interface AuthorityLeaseV3.EvidenceV3 func()(EvidenceV3,error)", "interface AuthorityLeaseV3.Close func()error",
		"interface AuthorityV3.AcquireCurrentFenceV3 func(context.Context,SelectorV3)(AuthorityLeaseV3,error)",
		"interface RuntimeV3.Close func()error",
	}
}
