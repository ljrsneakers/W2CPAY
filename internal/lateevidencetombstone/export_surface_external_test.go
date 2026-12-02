package lateevidencetombstone_test

import (
	"crypto/sha256"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	tombstone "github.com/w2cpay/w2c-crypto-pay/internal/lateevidencetombstone"
)

func TestExternalSurfaceBuildsCommandsButExposesNoExecutor(t *testing.T) {
	commandID, err := tombstone.ParseCommandID("018f3f5d-7c7e-7a00-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	rootID, _ := tombstone.ParseBusinessRootID("018f3f5d-7c7e-7a00-8000-000000000002")
	invoiceID, _ := tombstone.ParseInvoiceID("018f3f5d-7c7e-7a00-8000-000000000003")
	root, _ := tombstone.NewBusinessRootIdentity(
		rootID, 1, sha256.Sum256([]byte("intent")), sha256.Sum256([]byte("authority")),
	)
	invoice, _ := tombstone.NewInvoiceIdentity(
		invoiceID, 1, 1, sha256.Sum256([]byte("invoice-intent")),
		sha256.Sum256([]byte("invoice-authority")),
	)
	if _, err := tombstone.NewCloseNoValidPaymentCommand(commandID, root, invoice); err != nil {
		t.Fatal(err)
	}
	transactionID, _ := tombstone.ParseBlockchainTransactionID(
		"018f3f5d-7c7e-7a00-8000-000000000004",
	)
	evidence, err := tombstone.NewEvidenceRootIdentity(
		transactionID, 1, sha256.Sum256([]byte("transaction-intent")),
		sha256.Sum256([]byte("transaction-authority")), 1,
		sha256.Sum256([]byte("untrusted-candidate-universe-commitment")),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tombstone.NewRecordLateEvidenceCommand(commandID, evidence); err != nil {
		t.Fatal(err)
	}

	for _, value := range []any{
		tombstone.CloseNoValidPaymentCommand{}, tombstone.RecordLateEvidenceCommand{},
		tombstone.CloseCommandView{}, tombstone.LateEvidenceCommandView{},
	} {
		typeOfValue := reflect.TypeOf(value)
		for index := range typeOfValue.NumField() {
			if token.IsExported(typeOfValue.Field(index).Name) {
				t.Fatalf("external caller can write %s.%s", typeOfValue, typeOfValue.Field(index).Name)
			}
		}
	}

}

func TestProductionExportInventoryHasNoExecutionFacade(t *testing.T) {
	allowedTypes := names(
		"IsolationLevel", "CommandKind", "InvoiceStatus", "EpochOperation",
		"CommitStatus", "ResolutionMode", "EvidenceClassification", "AmountRelation",
		"PaymentShape", "CandidateAmbiguity", "CaseEffectMode", "CommandID",
		"BusinessRootID", "InvoiceID", "BlockchainTransactionID", "ChainAssetID",
		"TombstoneID", "DispositionID", "RecordID", "BusinessRootIdentity",
		"InvoiceIdentity", "EvidenceRootIdentity", "ExactMatchTupleProof",
		"SafeThroughProof", "GlobalEpochProof", "LockedScopeProof",
		"AbsencePredicateProof", "PaidSideEffectEscapeProof", "EvidenceSnapshotProof",
		"OriginalResolution", "LateInvoiceTransitionProof", "CurrentInvoiceState",
		"CurrentStateReadbackProof", "ClosureEffectSet",
		"ImmutabilityProof", "TombstoneIdentity", "ProvenanceEpochProof",
		"EvidenceBoundaryProof", "EvidenceAmountProof", "EvidenceDisposition",
		"ManualReviewEffectSet", "ForbiddenSettlementEffects", "LateDispositionResult",
		"LateCandidateSelectionProof", "AuthoritySnapshot", "DurabilityWitness",
		"CloseReceipt", "LateEvidenceReceipt", "CloseNoValidPaymentCommand",
		"RecordLateEvidenceCommand", "CloseCommandView", "LateEvidenceCommandView",
	)
	allowedConstants := names(
		"ContractVersion", "OwnerCommandABIVersion", "MaximumRetryAttempts",
		"MaximumDispositions", "MaximumDerivedScopes", "MaximumCandidateFacts",
		"MaximumIndependentProviders", "IsolationSerializable", "IsolationReadCommitted",
		"CanonicalSearchPath", "RequiredCurrentUser", "CloseSessionUser",
		"LateEvidenceSessionUser", "ResolverSessionUser", "CloseOwnerCommand",
		"LateEvidenceOwnerCommand", "ResolverCommand", "RequiredSynchronousCommit",
		"OfficialTRONUSDTContract", "TRONMainnetChainID", "USDTDecimals",
		"SQLStateStaleEpoch", "SQLStateDeadlockDetected", "SQLStateBusinessInvariant",
		"MinimumIndependentProviders", "CommandCloseNoValidPayment",
		"CommandRecordLateEvidence", "InvoiceStatusExpired", "InvoiceStatusManualReview",
		"EpochExclusiveAdvance", "EpochSharedValidation", "CommitStatusCommitted",
		"ResolutionAcknowledgedLedger", "ResolutionAmbiguousLedger",
		"ClassificationCurrentEligible", "ClassificationCurrentPartial",
		"ClassificationCurrentOverpaid", "ClassificationLateTombstoned",
		"ClassificationAmbiguousCutover", "ClassificationUnrelated",
		"AmountUnderpaid", "AmountExact", "AmountOverpaid", "PaymentSingle",
		"PaymentSplit", "AmbiguityNone", "AmbiguityAddressReuse", "AmbiguityAmountReuse",
		"AmbiguityWindowOverlap", "AmbiguityGenerationUnproven",
		"AmbiguityBoundaryUnproven", "AmbiguityMultipleInvoices", "CaseCreated",
		"CaseAppended",
	)
	allowedFunctions := map[string]bool{
		"ParseCommandID":                true,
		"ParseBusinessRootID":           true,
		"ParseInvoiceID":                true,
		"ParseBlockchainTransactionID":  true,
		"ParseChainAssetID":             true,
		"ParseTombstoneID":              true,
		"ParseDispositionID":            true,
		"ParseRecordID":                 true,
		"NewBusinessRootIdentity":       true,
		"NewInvoiceIdentity":            true,
		"NewEvidenceRootIdentity":       true,
		"NewCloseNoValidPaymentCommand": true,
		"NewRecordLateEvidenceCommand":  true,
		"IsContractError":               true,
	}
	allowedMethods := names(
		"CommandID.Bytes", "BusinessRootID.Bytes", "InvoiceID.Bytes",
		"BlockchainTransactionID.Bytes", "ChainAssetID.Bytes", "TombstoneID.Bytes",
		"DispositionID.Bytes", "RecordID.Bytes", "CommandID.String",
		"BusinessRootID.String", "InvoiceID.String", "BlockchainTransactionID.String",
		"ChainAssetID.String", "TombstoneID.String", "DispositionID.String",
		"RecordID.String", "BusinessRootIdentity.ID", "BusinessRootIdentity.Generation",
		"BusinessRootIdentity.IntentDigest", "BusinessRootIdentity.AuthorityDigest",
		"InvoiceIdentity.ID", "InvoiceIdentity.Version",
		"InvoiceIdentity.SettlementGeneration", "InvoiceIdentity.IntentDigest",
		"InvoiceIdentity.AuthorityDigest", "EvidenceRootIdentity.ID",
		"EvidenceRootIdentity.Generation", "EvidenceRootIdentity.IntentDigest",
		"EvidenceRootIdentity.AuthorityDigest", "CloseCommandView.CommandID",
		"CloseCommandView.BusinessRoot", "CloseCommandView.Invoice",
		"CloseCommandView.Fingerprint", "LateEvidenceCommandView.CommandID",
		"LateEvidenceCommandView.EvidenceRoot", "LateEvidenceCommandView.Fingerprint",
	)
	allowedInterfaceMethods := names(
		"repository.CloseNoValidPayment", "repository.RecordLateEvidence",
		"binaryWriter.Write",
	)
	fileSet := token.NewFileSet()
	packages, err := parser.ParseDir(fileSet, ".", func(info fs.FileInfo) bool {
		return strings.HasSuffix(info.Name(), ".go") && !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	parsed := packages["lateevidencetombstone"]
	if parsed == nil {
		t.Fatal("production package not found")
	}
	for _, file := range parsed.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch spec := specification.(type) {
					case *ast.TypeSpec:
						if token.IsExported(spec.Name.Name) && !allowedTypes[spec.Name.Name] {
							t.Fatalf("unreviewed exported type %s", spec.Name.Name)
						}
						if token.IsExported(spec.Name.Name) && containsCapabilityType(spec.Type) {
							t.Fatalf("exported type %s leaks a capability type", spec.Name.Name)
						}
						if publicInterface, ok := spec.Type.(*ast.InterfaceType); ok {
							checkInterfaceSurface(t, spec.Name.Name, publicInterface,
								allowedInterfaceMethods)
						}
					case *ast.ValueSpec:
						for _, name := range spec.Names {
							if !token.IsExported(name.Name) {
								continue
							}
							if value.Tok == token.VAR {
								t.Fatalf("exported mutable sentinel/variable %s", name.Name)
							}
							if value.Tok != token.CONST || !allowedConstants[name.Name] {
								t.Fatalf("unreviewed exported value %s", name.Name)
							}
						}
					}
				}
			case *ast.FuncDecl:
				if !token.IsExported(value.Name.Name) {
					continue
				}
				if value.Recv == nil {
					if !allowedFunctions[value.Name.Name] {
						t.Fatalf("unreviewed exported function %s", value.Name.Name)
					}
					if containsCapabilitySignature(value.Type) {
						t.Fatalf("exported function %s leaks a capability type", value.Name.Name)
					}
					continue
				}
				receiver := receiverName(value.Recv)
				key := receiver + "." + value.Name.Name
				if !allowedMethods[key] || containsCapabilitySignature(value.Type) {
					t.Fatalf("unreviewed exported method signature %s", key)
				}
			}
		}
	}
}

func TestCapabilityScannerRejectsFunctionAndChannelFields(t *testing.T) {
	for _, source := range []string{
		"package candidate; type Value struct { Hook func() }",
		"package candidate; type Value struct { Results chan int }",
		"package candidate; type Value func()",
		"package candidate; type Value chan int",
	} {
		parsed, err := parser.ParseFile(token.NewFileSet(), "candidate.go", source, 0)
		if err != nil {
			t.Fatal(err)
		}
		typeSpec := parsed.Decls[0].(*ast.GenDecl).Specs[0].(*ast.TypeSpec)
		if !containsCapabilityType(typeSpec.Type) {
			t.Fatalf("capability scanner accepted %s", source)
		}
	}

	for _, test := range []struct {
		source    string
		forbidden bool
	}{
		{"package candidate; func Value(callback func()) error { return nil }", true},
		{"package candidate; func Value(results chan int) error { return nil }", true},
		{"package candidate; func Value(value string) error { return nil }", false},
	} {
		parsed, err := parser.ParseFile(token.NewFileSet(), "candidate.go", test.source, 0)
		if err != nil {
			t.Fatal(err)
		}
		signature := parsed.Decls[0].(*ast.FuncDecl).Type
		if containsCapabilitySignature(signature) != test.forbidden {
			t.Fatalf("unexpected capability scan for %s", test.source)
		}
	}
}

func names(values ...string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}

func receiverName(fields *ast.FieldList) string {
	if fields == nil || len(fields.List) != 1 {
		return ""
	}
	expression := fields.List[0].Type
	if pointer, ok := expression.(*ast.StarExpr); ok {
		expression = pointer.X
	}
	if identifier, ok := expression.(*ast.Ident); ok {
		return identifier.Name
	}
	return ""
}

func containsCapabilityType(expression ast.Expr) bool {
	return containsCapabilityTypeWithRootFunction(expression, false)
}

func containsCapabilitySignature(expression ast.Expr) bool {
	return containsCapabilityTypeWithRootFunction(expression, true)
}

func containsCapabilityTypeWithRootFunction(
	expression ast.Expr,
	allowRootFunction bool,
) bool {
	rootFunction, rootIsFunction := expression.(*ast.FuncType)
	forbidden := map[string]bool{
		"repository": true, "closeDatabaseResult": true,
		"lateEvidenceDatabaseResult": true, "coordinator": true,
	}
	found := false
	ast.Inspect(expression, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.FuncType:
			if !(allowRootFunction && rootIsFunction && value == rootFunction) {
				found = true
				return false
			}
		case *ast.ChanType:
			found = true
			return false
		}
		if identifier, ok := node.(*ast.Ident); ok && forbidden[identifier.Name] {
			found = true
			return false
		}
		if selector, ok := node.(*ast.SelectorExpr); ok {
			if pkg, ok := selector.X.(*ast.Ident); ok &&
				(pkg.Name == "context" || pkg.Name == "sql" || pkg.Name == "http") {
				found = true
				return false
			}
		}
		return !found
	})
	return found
}

func checkInterfaceSurface(
	t *testing.T,
	interfaceName string,
	value *ast.InterfaceType,
	allowed map[string]bool,
) {
	t.Helper()
	for _, field := range value.Methods.List {
		for _, method := range field.Names {
			if !token.IsExported(method.Name) {
				continue
			}
			key := interfaceName + "." + method.Name
			if !allowed[key] {
				t.Fatalf("unreviewed exported interface method %s", key)
			}
		}
	}
}
