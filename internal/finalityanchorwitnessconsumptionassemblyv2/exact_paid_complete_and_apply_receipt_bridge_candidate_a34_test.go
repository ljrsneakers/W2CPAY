package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const exactPaidCompleteAndApplyReceiptBridgeCandidateA34V1 = "A34_TEST_ONLY_SINGLE_COMPLETE_AND_APPLY_SEALED_RECEIPT_VARIANT_V1"

var errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1 = errors.New("exact-paid A34 CompleteAndApply receipt bridge invariant")

type exactPaidCompleteAndApplyApplyKindCandidateA34V1 uint8

const (
	exactPaidCompleteAndApplyGenericCandidateA34V1 exactPaidCompleteAndApplyApplyKindCandidateA34V1 = iota + 1
	exactPaidCompleteAndApplyExactPaidCandidateA34V1
	exactPaidCompleteAndApplyTerminalCandidateA34V1
)

// exactPaidCompleteAndApplyApplyResultCandidateA34V1 is a sealed, test-only
// model of the coordinator's internal applier result. The selected adapter
// fixes the variant; no per-call flag, caller receipt bytes, dual parser or
// fallback path can select generic versus exact-paid handling.
type exactPaidCompleteAndApplyApplyResultCandidateA34V1 struct {
	kind       exactPaidCompleteAndApplyApplyKindCandidateA34V1
	status     WorkflowStatusV2
	receiptRaw []byte
	receiptSHA string
	seal       string
}

func newExactPaidCompleteAndApplyGenericCandidateA34V1(
	result workflow.ResultV2,
) (exactPaidCompleteAndApplyApplyResultCandidateA34V1, error) {
	status, err := result.StatusV2()
	if err != nil {
		return exactPaidCompleteAndApplyApplyResultCandidateA34V1{}, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	switch status {
	case workflow.ResultAppliedExactV2:
		receipt, receiptErr := result.ReceiptV2()
		raw, rawErr := receipt.CanonicalCopyV2()
		sha, shaErr := receipt.SHA256V2()
		if receiptErr != nil || rawErr != nil || shaErr != nil {
			return exactPaidCompleteAndApplyApplyResultCandidateA34V1{}, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
		}
		return sealExactPaidCompleteAndApplyApplyResultCandidateA34V1(
			exactPaidCompleteAndApplyGenericCandidateA34V1, WorkflowAppliedExactV2, raw, sha,
		)
	case workflow.ResultManualConflictV2:
		return newExactPaidCompleteAndApplyTerminalCandidateA34V1(WorkflowConflictManualV2)
	case workflow.ResultUnavailableV2:
		return newExactPaidCompleteAndApplyTerminalCandidateA34V1(WorkflowUnavailableV2)
	case workflow.ResultUnknownCommitV2:
		return newExactPaidCompleteAndApplyTerminalCandidateA34V1(WorkflowUnknownV2)
	default:
		return exactPaidCompleteAndApplyApplyResultCandidateA34V1{}, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
}

func newExactPaidCompleteAndApplyExactPaidCandidateA34V1(
	receipt ExactPaidReceiptV1,
) (exactPaidCompleteAndApplyApplyResultCandidateA34V1, error) {
	raw, rawErr := receipt.CanonicalCopyV1()
	sha, shaErr := receipt.SHA256V1()
	if rawErr != nil || shaErr != nil {
		return exactPaidCompleteAndApplyApplyResultCandidateA34V1{}, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	return sealExactPaidCompleteAndApplyApplyResultCandidateA34V1(
		exactPaidCompleteAndApplyExactPaidCandidateA34V1, WorkflowAppliedExactV2, raw, sha,
	)
}

func newExactPaidCompleteAndApplyTerminalCandidateA34V1(
	status WorkflowStatusV2,
) (exactPaidCompleteAndApplyApplyResultCandidateA34V1, error) {
	if status != WorkflowConflictManualV2 && status != WorkflowUnavailableV2 && status != WorkflowUnknownV2 {
		return exactPaidCompleteAndApplyApplyResultCandidateA34V1{}, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	return sealExactPaidCompleteAndApplyApplyResultCandidateA34V1(
		exactPaidCompleteAndApplyTerminalCandidateA34V1, status, nil, "",
	)
}

func sealExactPaidCompleteAndApplyApplyResultCandidateA34V1(
	kind exactPaidCompleteAndApplyApplyKindCandidateA34V1,
	status WorkflowStatusV2,
	receiptRaw []byte,
	receiptSHA string,
) (exactPaidCompleteAndApplyApplyResultCandidateA34V1, error) {
	if kind == exactPaidCompleteAndApplyTerminalCandidateA34V1 {
		if len(receiptRaw) != 0 || receiptSHA != "" {
			return exactPaidCompleteAndApplyApplyResultCandidateA34V1{}, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
		}
	} else if status != WorkflowAppliedExactV2 || len(receiptRaw) == 0 || !exactPaidDigestV1.MatchString(receiptSHA) {
		return exactPaidCompleteAndApplyApplyResultCandidateA34V1{}, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	material := exactPaidCompleteAndApplyApplyMaterialCandidateA34V1(kind, status, receiptSHA)
	digest := sha256.Sum256(material)
	return exactPaidCompleteAndApplyApplyResultCandidateA34V1{
		kind: kind, status: status, receiptRaw: append([]byte(nil), receiptRaw...), receiptSHA: receiptSHA,
		seal: hex.EncodeToString(digest[:]),
	}, nil
}

func exactPaidCompleteAndApplyApplyMaterialCandidateA34V1(
	kind exactPaidCompleteAndApplyApplyKindCandidateA34V1,
	status WorkflowStatusV2,
	receiptSHA string,
) []byte {
	return []byte("W2CPAY_V28_EXACT_PAID_COMPLETE_AND_APPLY_A34\x00" + string(rune(kind)) + "\x00" + string(status) + "\x00" + receiptSHA)
}

func (value exactPaidCompleteAndApplyApplyResultCandidateA34V1) snapshotCandidateA34V1() (
	exactPaidCompleteAndApplyApplyKindCandidateA34V1,
	WorkflowStatusV2,
	[]byte,
	string,
	error,
) {
	rebuilt, err := sealExactPaidCompleteAndApplyApplyResultCandidateA34V1(
		value.kind, value.status, value.receiptRaw, value.receiptSHA,
	)
	if err != nil || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 {
		return 0, "", nil, "", errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	switch value.kind {
	case exactPaidCompleteAndApplyGenericCandidateA34V1:
		receipt, parseErr := workflow.ParseCanonicalEffectReceiptV2(value.receiptRaw)
		sha, shaErr := receipt.SHA256V2()
		if parseErr != nil || shaErr != nil || subtle.ConstantTimeCompare([]byte(sha), []byte(value.receiptSHA)) != 1 {
			return 0, "", nil, "", errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
		}
	case exactPaidCompleteAndApplyExactPaidCandidateA34V1:
		receipt, parseErr := ParseCanonicalExactPaidReceiptV1(value.receiptRaw)
		sha, shaErr := receipt.SHA256V1()
		if parseErr != nil || shaErr != nil || subtle.ConstantTimeCompare([]byte(sha), []byte(value.receiptSHA)) != 1 {
			return 0, "", nil, "", errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
		}
	case exactPaidCompleteAndApplyTerminalCandidateA34V1:
	default:
		return 0, "", nil, "", errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	return value.kind, value.status, append([]byte(nil), value.receiptRaw...), value.receiptSHA, nil
}

type exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1 struct {
	kind       exactPaidCompleteAndApplyApplyKindCandidateA34V1
	status     WorkflowStatusV2
	receiptRaw []byte
	receiptSHA string
	seal       string
}

func bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(
	result exactPaidCompleteAndApplyApplyResultCandidateA34V1,
) (exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1, error) {
	kind, status, raw, receiptSHA, err := result.snapshotCandidateA34V1()
	if err != nil {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, err
	}
	digest := sha256.Sum256(exactPaidCompleteAndApplyApplyMaterialCandidateA34V1(kind, status, receiptSHA))
	return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{
		kind: kind, status: status, receiptRaw: raw, receiptSHA: receiptSHA, seal: hex.EncodeToString(digest[:]),
	}, nil
}

func (value exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1) snapshotCandidateA34V1() (
	exactPaidCompleteAndApplyApplyKindCandidateA34V1,
	WorkflowStatusV2,
	[]byte,
	string,
	error,
) {
	digest := sha256.Sum256(exactPaidCompleteAndApplyApplyMaterialCandidateA34V1(value.kind, value.status, value.receiptSHA))
	if subtle.ConstantTimeCompare([]byte(value.seal), []byte(hex.EncodeToString(digest[:]))) != 1 {
		return 0, "", nil, "", errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	sealed, err := sealExactPaidCompleteAndApplyApplyResultCandidateA34V1(value.kind, value.status, value.receiptRaw, value.receiptSHA)
	if err != nil {
		return 0, "", nil, "", err
	}
	return sealed.snapshotCandidateA34V1()
}

func (value exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1) statusCandidateA34V1() (WorkflowStatusV2, error) {
	_, status, _, _, err := value.snapshotCandidateA34V1()
	return status, err
}

func (value exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1) genericReceiptCandidateA34V1() (workflow.EffectReceiptV2, error) {
	kind, _, raw, _, err := value.snapshotCandidateA34V1()
	if err != nil || kind != exactPaidCompleteAndApplyGenericCandidateA34V1 {
		return workflow.EffectReceiptV2{}, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	return workflow.ParseCanonicalEffectReceiptV2(raw)
}

// exactPaidReceiptSHA256CandidateA34V1 deliberately exposes only sealed
// evidence. It does not return exact receipt bytes and cannot coerce them into
// the generic Workflow receipt ABI.
func (value exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1) exactPaidReceiptSHA256CandidateA34V1() (string, error) {
	kind, _, _, receiptSHA, err := value.snapshotCandidateA34V1()
	if err != nil || kind != exactPaidCompleteAndApplyExactPaidCandidateA34V1 {
		return "", errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1
	}
	return receiptSHA, nil
}

func TestExactPaidCompleteAndApplyReceiptBridgeCandidateA34MutuallyExclusiveVariantsV1(t *testing.T) {
	exactReceipt, err := NewExactPaidReceiptV1(exactPaidReceiptFixtureV1())
	if err != nil {
		t.Fatal(err)
	}
	exactResult, err := newExactPaidCompleteAndApplyExactPaidCandidateA34V1(exactReceipt)
	if err != nil {
		t.Fatal(err)
	}
	exactOutcome, err := bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(exactResult)
	if err != nil {
		t.Fatal(err)
	}
	status, statusErr := exactOutcome.statusCandidateA34V1()
	wantSHA, _ := exactReceipt.SHA256V1()
	gotSHA, shaErr := exactOutcome.exactPaidReceiptSHA256CandidateA34V1()
	if statusErr != nil || shaErr != nil || status != WorkflowAppliedExactV2 || gotSHA != wantSHA {
		t.Fatalf("exact status=%s sha=%s want=%s statusErr=%v shaErr=%v", status, gotSHA, wantSHA, statusErr, shaErr)
	}
	if _, genericErr := exactOutcome.genericReceiptCandidateA34V1(); !errors.Is(genericErr, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
		t.Fatalf("exact receipt crossed into generic accessor: %v", genericErr)
	}

	genericReceipt, err := workflow.NewEffectReceiptV2(workflow.EffectReceiptFieldsV2{
		Schema: workflow.EffectReceiptSchemaV2, BusinessRootID: "root.finality.primary",
		EffectID: strings.Repeat("e", 64), IntentID: "intent.a34.generic",
		DurableIntentSHA256: strings.Repeat("a", 64), MutationRequestSHA256: strings.Repeat("b", 64),
		PayloadSHA256: strings.Repeat("c", 64), RecordSHA256: strings.Repeat("d", 64),
		StoredConsumptionOutcomeSHA256: strings.Repeat("1", 64), ConsumedFenceSHA256: strings.Repeat("2", 64),
		TargetAggregateID: "journal.a34.generic", PreviousAggregateVersion: 7,
		PreviousAggregateStateSHA256: strings.Repeat("3", 64), AppliedAggregateVersion: 8,
		AppliedAggregateStateSHA256: strings.Repeat("4", 64), AppliedAt: "2026-08-24T12:00:00.000000Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	genericWorkflowResult, err := workflow.NewAppliedResultV2(genericReceipt)
	if err != nil {
		t.Fatal(err)
	}
	genericResult, err := newExactPaidCompleteAndApplyGenericCandidateA34V1(genericWorkflowResult)
	if err != nil {
		t.Fatal(err)
	}
	genericOutcome, err := bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(genericResult)
	if err != nil {
		t.Fatal(err)
	}
	returnedGeneric, genericErr := genericOutcome.genericReceiptCandidateA34V1()
	returnedRaw, rawErr := returnedGeneric.CanonicalCopyV2()
	wantRaw, _ := genericReceipt.CanonicalCopyV2()
	if genericErr != nil || rawErr != nil || !bytes.Equal(returnedRaw, wantRaw) {
		t.Fatalf("generic receipt changed: genericErr=%v rawErr=%v", genericErr, rawErr)
	}
	if _, exactErr := genericOutcome.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(exactErr, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
		t.Fatalf("generic receipt crossed into exact accessor: %v", exactErr)
	}
}

func TestExactPaidCompleteAndApplyReceiptBridgeCandidateA34TerminalAndTamperV1(t *testing.T) {
	for _, status := range []WorkflowStatusV2{WorkflowConflictManualV2, WorkflowUnavailableV2, WorkflowUnknownV2} {
		result, err := newExactPaidCompleteAndApplyTerminalCandidateA34V1(status)
		if err != nil {
			t.Fatal(err)
		}
		outcome, err := bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(result)
		if err != nil {
			t.Fatal(err)
		}
		got, statusErr := outcome.statusCandidateA34V1()
		if statusErr != nil || got != status {
			t.Fatalf("terminal got=%s want=%s err=%v", got, status, statusErr)
		}
		if _, receiptErr := outcome.genericReceiptCandidateA34V1(); !errors.Is(receiptErr, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
			t.Fatalf("terminal exposed generic receipt: %v", receiptErr)
		}
		if _, receiptErr := outcome.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(receiptErr, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
			t.Fatalf("terminal exposed exact receipt: %v", receiptErr)
		}
	}

	receipt, _ := NewExactPaidReceiptV1(exactPaidReceiptFixtureV1())
	result, _ := newExactPaidCompleteAndApplyExactPaidCandidateA34V1(receipt)
	result.receiptRaw[0] ^= 1
	if _, err := bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(result); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
		t.Fatalf("tampered apply result accepted: %v", err)
	}
	result, _ = newExactPaidCompleteAndApplyExactPaidCandidateA34V1(receipt)
	outcome, _ := bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(result)
	outcome.seal = strings.Repeat("0", 64)
	if _, err := outcome.statusCandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
		t.Fatalf("tampered bridge outcome accepted: %v", err)
	}
}

func TestExactPaidCompleteAndApplyReceiptBridgeCandidateA34KeepsSingleProductionSurfaceV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	workflowSource, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "workflow.go"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(workflowSource)
	if strings.Count(text, "func (coordinator *WorkflowCoordinatorV2) CompleteAndApply(") != 1 ||
		strings.Contains(text, "CompleteAndApplyExactPaid") || strings.Contains(text, "ExactPaidWorkflowCoordinator") {
		t.Fatal("A34 candidate changed or duplicated the production CompleteAndApply surface")
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A34 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_AND_APPLY_RECEIPT_BRIDGE_A34_OK|1")
}
