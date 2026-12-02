package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const exactPaidSQLFacadeResultBridgeCandidateA38V1 = "A38_TEST_ONLY_LITERAL_FACADE_ROW_ABI_TO_A34_SEALED_EXACT_RESULT_V1"

const exactPaidSQLFacadeCallCandidateA38V1 = `SELECT
  status,
  receipt_raw,
  commit_required
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1($1,$2)`

var errExactPaidSQLFacadeResultBridgeCandidateA38V1 = errors.New("exact-paid A38 SQL facade result bridge invariant")

type exactPaidSQLFacadeQueryerCandidateA38V1 interface {
	QueryRow(context.Context, string, ...any) exactPaidRawScannerCandidateA2V1
}

type exactPaidSQLFacadeRawCandidateA38V1 struct {
	Status         string
	ReceiptRaw     []byte
	CommitRequired bool
}

func scanExactPaidSQLFacadeRawCandidateA38V1(
	row exactPaidRawScannerCandidateA2V1,
) (exactPaidSQLFacadeRawCandidateA38V1, error) {
	var value exactPaidSQLFacadeRawCandidateA38V1
	if row == nil {
		return value, errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	if err := row.Scan(&value.Status, &value.ReceiptRaw, &value.CommitRequired); err != nil {
		return exactPaidSQLFacadeRawCandidateA38V1{}, errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	return value, nil
}

// callExactPaidSQLFacadeCandidateA38V1 fixes both sides of the future facade
// ABI. The two text arguments come only from the revalidated handle; callers
// cannot provide receipt bytes, a fresh/replay selector, or business facts.
func callExactPaidSQLFacadeCandidateA38V1(
	ctx context.Context,
	queryer exactPaidSQLFacadeQueryerCandidateA38V1,
	handle workflow.EffectHandleV2,
) (exactPaidSQLFacadeResultCandidateA38V1, error) {
	root, effectID, err := handle.FieldsV2()
	if err != nil || queryer == nil {
		return exactPaidSQLFacadeResultCandidateA38V1{}, errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	raw, err := scanExactPaidSQLFacadeRawCandidateA38V1(
		queryer.QueryRow(ctx, exactPaidSQLFacadeCallCandidateA38V1, root, effectID),
	)
	if err != nil {
		return exactPaidSQLFacadeResultCandidateA38V1{}, errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	return projectExactPaidSQLFacadeResultCandidateA38V1(handle, raw)
}

type exactPaidSQLFacadeResultCandidateA38V1 struct {
	apply          exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1
	commitRequired bool
	receiptSHA     string
	seal           string
}

func projectExactPaidSQLFacadeResultCandidateA38V1(
	handle workflow.EffectHandleV2,
	raw exactPaidSQLFacadeRawCandidateA38V1,
) (exactPaidSQLFacadeResultCandidateA38V1, error) {
	root, effectID, handleErr := handle.FieldsV2()
	receipt, parseErr := ParseCanonicalExactPaidReceiptV1(raw.ReceiptRaw)
	fields, fieldsErr := receipt.FieldsV1()
	receiptSHA, shaErr := receipt.SHA256V1()
	if handleErr != nil || parseErr != nil || fieldsErr != nil || shaErr != nil ||
		raw.Status != string(workflow.ResultAppliedExactV2) ||
		!exactPaidA1ConstantStringV1(fields.BusinessRootID, root) ||
		!exactPaidA1ConstantStringV1(fields.EffectID, effectID) {
		return exactPaidSQLFacadeResultCandidateA38V1{}, errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	applyResult, err := newExactPaidCompleteAndApplyExactPaidCandidateA34V1(receipt)
	if err != nil {
		return exactPaidSQLFacadeResultCandidateA38V1{}, errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	apply, err := bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(applyResult)
	if err != nil {
		return exactPaidSQLFacadeResultCandidateA38V1{}, errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	value := exactPaidSQLFacadeResultCandidateA38V1{
		apply: apply, commitRequired: raw.CommitRequired, receiptSHA: receiptSHA,
	}
	value.seal = exactPaidSQLFacadeResultSealCandidateA38V1(value.commitRequired, value.receiptSHA)
	return value, nil
}

func exactPaidSQLFacadeResultSealCandidateA38V1(commitRequired bool, receiptSHA string) string {
	commit := "0"
	if commitRequired {
		commit = "1"
	}
	digest := sha256.Sum256([]byte("W2CPAY_V28_EXACT_PAID_SQL_FACADE_RESULT_A38\x00" + commit + "\x00" + receiptSHA))
	return hex.EncodeToString(digest[:])
}

func (value exactPaidSQLFacadeResultCandidateA38V1) snapshotCandidateA38V1() (
	exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	bool,
	string,
	error,
) {
	gotSHA, err := value.apply.exactPaidReceiptSHA256CandidateA34V1()
	wantSeal := exactPaidSQLFacadeResultSealCandidateA38V1(value.commitRequired, value.receiptSHA)
	if err != nil || !exactPaidA1ConstantStringV1(gotSHA, value.receiptSHA) ||
		subtle.ConstantTimeCompare([]byte(wantSeal), []byte(value.seal)) != 1 {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, false, "", errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	return value.apply, value.commitRequired, value.receiptSHA, nil
}

type exactPaidSQLFacadeScannerCandidateA38V1 struct {
	value exactPaidSQLFacadeRawCandidateA38V1
	err   error
}

func (row *exactPaidSQLFacadeScannerCandidateA38V1) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != 3 {
		return errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	status, statusOK := destinations[0].(*string)
	receiptRaw, receiptOK := destinations[1].(*[]byte)
	commitRequired, commitOK := destinations[2].(*bool)
	if !statusOK || !receiptOK || !commitOK {
		return errExactPaidSQLFacadeResultBridgeCandidateA38V1
	}
	*status = row.value.Status
	*receiptRaw = append([]byte(nil), row.value.ReceiptRaw...)
	*commitRequired = row.value.CommitRequired
	return nil
}

type exactPaidSQLFacadeQueryerFakeCandidateA38V1 struct {
	row   *exactPaidSQLFacadeScannerCandidateA38V1
	query string
	args  []any
}

func (queryer *exactPaidSQLFacadeQueryerFakeCandidateA38V1) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) exactPaidRawScannerCandidateA2V1 {
	queryer.query = query
	queryer.args = append([]any(nil), args...)
	return queryer.row
}

func exactPaidSQLFacadeFixtureCandidateA38V1(t *testing.T, commitRequired bool) (
	workflow.EffectHandleV2,
	exactPaidSQLFacadeRawCandidateA38V1,
	ExactPaidReceiptV1,
) {
	t.Helper()
	receipt, err := NewExactPaidReceiptV1(exactPaidReceiptFixtureV1())
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := receipt.FieldsV1()
	handle, err := workflow.NewEffectHandleV2(fields.BusinessRootID, fields.EffectID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := receipt.CanonicalCopyV1()
	return handle, exactPaidSQLFacadeRawCandidateA38V1{
		Status: string(workflow.ResultAppliedExactV2), ReceiptRaw: raw, CommitRequired: commitRequired,
	}, receipt
}

func TestExactPaidSQLFacadeResultBridgeCandidateA38FixesCallAndRowABIV1(t *testing.T) {
	handle, raw, receipt := exactPaidSQLFacadeFixtureCandidateA38V1(t, true)
	queryer := &exactPaidSQLFacadeQueryerFakeCandidateA38V1{
		row: &exactPaidSQLFacadeScannerCandidateA38V1{value: raw},
	}
	result, err := callExactPaidSQLFacadeCandidateA38V1(context.Background(), queryer, handle)
	if err != nil {
		t.Fatal(err)
	}
	_, commitRequired, gotSHA, err := result.snapshotCandidateA38V1()
	wantSHA, _ := receipt.SHA256V1()
	root, effectID, _ := handle.FieldsV2()
	if err != nil || !commitRequired || gotSHA != wantSHA ||
		queryer.query != exactPaidSQLFacadeCallCandidateA38V1 || len(queryer.args) != 2 ||
		queryer.args[0] != root || queryer.args[1] != effectID {
		t.Fatalf("literal facade binding changed: commit=%v sha=%s err=%v query=%q args=%v", commitRequired, gotSHA, err, queryer.query, queryer.args)
	}
	if strings.Count(exactPaidSQLFacadeCallCandidateA38V1, "$1") != 1 ||
		strings.Count(exactPaidSQLFacadeCallCandidateA38V1, "$2") != 1 ||
		strings.Contains(exactPaidSQLFacadeCallCandidateA38V1, "$3") ||
		strings.Contains(exactPaidSQLFacadeCallCandidateA38V1, "*") ||
		strings.Contains(strings.ToLower(exactPaidSQLFacadeCallCandidateA38V1), "json") {
		t.Fatal("A38 facade query is not the literal two-input, three-column ABI")
	}
}

func TestExactPaidSQLFacadeResultBridgeCandidateA38FreshReplayShareExactReceiptV1(t *testing.T) {
	handle, freshRaw, receipt := exactPaidSQLFacadeFixtureCandidateA38V1(t, true)
	replayRaw := freshRaw
	replayRaw.CommitRequired = false
	fresh, freshErr := projectExactPaidSQLFacadeResultCandidateA38V1(handle, freshRaw)
	replay, replayErr := projectExactPaidSQLFacadeResultCandidateA38V1(handle, replayRaw)
	freshApply, freshCommit, freshSHA, freshSnapshotErr := fresh.snapshotCandidateA38V1()
	replayApply, replayCommit, replaySHA, replaySnapshotErr := replay.snapshotCandidateA38V1()
	wantSHA, _ := receipt.SHA256V1()
	freshApplySHA, freshApplyErr := freshApply.exactPaidReceiptSHA256CandidateA34V1()
	replayApplySHA, replayApplyErr := replayApply.exactPaidReceiptSHA256CandidateA34V1()
	if freshErr != nil || replayErr != nil || freshSnapshotErr != nil || replaySnapshotErr != nil ||
		freshApplyErr != nil || replayApplyErr != nil || !freshCommit || replayCommit ||
		freshSHA != wantSHA || replaySHA != wantSHA || freshApplySHA != wantSHA || replayApplySHA != wantSHA {
		t.Fatalf("fresh/replay divergence: fresh=%v replay=%v sha=%s/%s apply=%s/%s errs=%v/%v/%v/%v/%v/%v", freshCommit, replayCommit, freshSHA, replaySHA, freshApplySHA, replayApplySHA, freshErr, replayErr, freshSnapshotErr, replaySnapshotErr, freshApplyErr, replayApplyErr)
	}
	if _, err := freshApply.genericReceiptCandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
		t.Fatalf("exact facade receipt crossed into generic ABI: %v", err)
	}
}

func TestExactPaidSQLFacadeResultBridgeCandidateA38RejectsDriftAndTamperV1(t *testing.T) {
	genericReceipt, err := workflow.NewEffectReceiptV2(workflow.EffectReceiptFieldsV2{
		Schema: workflow.EffectReceiptSchemaV2, BusinessRootID: "root.finality.primary",
		EffectID: strings.Repeat("a", 64), IntentID: "intent.v28.exact-paid",
		DurableIntentSHA256: strings.Repeat("b", 64), MutationRequestSHA256: strings.Repeat("c", 64),
		PayloadSHA256: strings.Repeat("4", 64), RecordSHA256: strings.Repeat("d", 64),
		StoredConsumptionOutcomeSHA256: strings.Repeat("e", 64), ConsumedFenceSHA256: strings.Repeat("f", 64),
		TargetAggregateID: "effect.v28.generic", PreviousAggregateVersion: 1,
		PreviousAggregateStateSHA256: strings.Repeat("1", 64), AppliedAggregateVersion: 2,
		AppliedAggregateStateSHA256: strings.Repeat("2", 64), AppliedAt: "2026-08-24T12:00:00.000000Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	genericReceiptRaw, err := genericReceipt.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*exactPaidSQLFacadeRawCandidateA38V1){
		"status": func(value *exactPaidSQLFacadeRawCandidateA38V1) {
			value.Status = string(workflow.ResultUnknownCommitV2)
		},
		"noncanonical receipt": func(value *exactPaidSQLFacadeRawCandidateA38V1) {
			value.ReceiptRaw = append(value.ReceiptRaw, ' ')
		},
		"root splice": func(value *exactPaidSQLFacadeRawCandidateA38V1) {
			fields := exactPaidReceiptFixtureV1()
			fields.BusinessRootID = "root.finality.other"
			receipt, _ := NewExactPaidReceiptV1(fields)
			value.ReceiptRaw, _ = receipt.CanonicalCopyV1()
		},
		"effect splice": func(value *exactPaidSQLFacadeRawCandidateA38V1) {
			fields := exactPaidReceiptFixtureV1()
			fields.EffectID = strings.Repeat("9", 64)
			receipt, _ := NewExactPaidReceiptV1(fields)
			value.ReceiptRaw, _ = receipt.CanonicalCopyV1()
		},
		"generic receipt": func(value *exactPaidSQLFacadeRawCandidateA38V1) {
			value.ReceiptRaw = append([]byte(nil), genericReceiptRaw...)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			handle, raw, _ := exactPaidSQLFacadeFixtureCandidateA38V1(t, true)
			mutate(&raw)
			if _, err := projectExactPaidSQLFacadeResultCandidateA38V1(handle, raw); !errors.Is(err, errExactPaidSQLFacadeResultBridgeCandidateA38V1) {
				t.Fatalf("drift accepted: %v", err)
			}
		})
	}

	handle, raw, _ := exactPaidSQLFacadeFixtureCandidateA38V1(t, true)
	result, _ := projectExactPaidSQLFacadeResultCandidateA38V1(handle, raw)
	result.commitRequired = false
	if _, _, _, err := result.snapshotCandidateA38V1(); !errors.Is(err, errExactPaidSQLFacadeResultBridgeCandidateA38V1) {
		t.Fatalf("commit bit tamper accepted: %v", err)
	}
	result, _ = projectExactPaidSQLFacadeResultCandidateA38V1(handle, raw)
	result.receiptSHA = strings.Repeat("0", 64)
	if _, _, _, err := result.snapshotCandidateA38V1(); !errors.Is(err, errExactPaidSQLFacadeResultBridgeCandidateA38V1) {
		t.Fatalf("receipt digest tamper accepted: %v", err)
	}

	queryer := &exactPaidSQLFacadeQueryerFakeCandidateA38V1{
		row: &exactPaidSQLFacadeScannerCandidateA38V1{err: errors.New("scan failed")},
	}
	if _, err := callExactPaidSQLFacadeCandidateA38V1(context.Background(), queryer, handle); !errors.Is(err, errExactPaidSQLFacadeResultBridgeCandidateA38V1) {
		t.Fatalf("scan failure accepted: %v", err)
	}
}

func TestExactPaidSQLFacadeResultBridgeCandidateA38RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A38 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_RESULT_BRIDGE_A38_OK|1")
}
