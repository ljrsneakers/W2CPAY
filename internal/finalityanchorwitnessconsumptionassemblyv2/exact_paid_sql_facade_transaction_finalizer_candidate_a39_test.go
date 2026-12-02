package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const exactPaidSQLFacadeTransactionFinalizerCandidateA39V1 = "A39_TEST_ONLY_A38_EXPLICIT_TRANSACTION_FINALIZATION_V1"

const exactPaidSQLFacadeRollbackTimeoutCandidateA39V1 = 2 * time.Second

var (
	errExactPaidSQLFacadeTransactionInvariantCandidateA39V1     = errors.New("exact-paid A39 SQL facade transaction invariant")
	errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1   = errors.New("exact-paid A39 SQL facade transaction unavailable")
	errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 = errors.New("exact-paid A39 SQL facade transaction commit unknown")
)

type exactPaidSQLFacadeTransactionCandidateA39V1 interface {
	exactPaidSQLFacadeQueryerCandidateA38V1
	Commit(context.Context) error
	Rollback(context.Context) error
}

type exactPaidSQLFacadeTransactionStarterCandidateA39V1 interface {
	BeginPinnedCurrentPrimarySerializableCandidateA39V1(context.Context) (exactPaidSQLFacadeTransactionCandidateA39V1, error)
}

type exactPaidSQLFacadeTransactionOutcomeKindCandidateA39V1 uint8

const (
	exactPaidSQLFacadeFreshCommittedCandidateA39V1 exactPaidSQLFacadeTransactionOutcomeKindCandidateA39V1 = iota + 1
	exactPaidSQLFacadeReplayObservedCandidateA39V1
	exactPaidSQLFacadeCommitUnknownCandidateA39V1
)

// exactPaidSQLFacadeTransactionOutcomeCandidateA39V1 is sealed after the
// transaction finalizer. Fresh and replay outcomes retain A34 exact evidence;
// UNKNOWN deliberately retains only its digest and cannot expose receipt bytes.
type exactPaidSQLFacadeTransactionOutcomeCandidateA39V1 struct {
	kind       exactPaidSQLFacadeTransactionOutcomeKindCandidateA39V1
	apply      exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1
	receiptSHA string
	seal       string
}

// runExactPaidSQLFacadeTransactionCandidateA39V1 owns exactly one explicit
// transaction and invokes the literal A38 facade exactly once. A fresh result
// becomes observable only after an acknowledged commit. A replay result has no
// business mutation and is returned only after an acknowledged rollback.
func runExactPaidSQLFacadeTransactionCandidateA39V1(
	ctx context.Context,
	starter exactPaidSQLFacadeTransactionStarterCandidateA39V1,
	handle workflow.EffectHandleV2,
) (exactPaidSQLFacadeTransactionOutcomeCandidateA39V1, error) {
	if ctx == nil || starter == nil || ctx.Err() != nil {
		return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
	}
	if _, _, err := handle.FieldsV2(); err != nil {
		return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
	}
	tx, err := starter.BeginPinnedCurrentPrimarySerializableCandidateA39V1(ctx)
	if err != nil || tx == nil {
		return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1
	}
	result, err := callExactPaidSQLFacadeCandidateA38V1(ctx, tx, handle)
	if err != nil {
		_ = rollbackExactPaidSQLFacadeTransactionCandidateA39V1(ctx, tx)
		return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1
	}
	apply, commitRequired, receiptSHA, err := result.snapshotCandidateA38V1()
	if err != nil {
		_ = rollbackExactPaidSQLFacadeTransactionCandidateA39V1(ctx, tx)
		return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
	}
	if !commitRequired {
		if err := rollbackExactPaidSQLFacadeTransactionCandidateA39V1(ctx, tx); err != nil {
			return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1
		}
		return sealExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(
			exactPaidSQLFacadeReplayObservedCandidateA39V1, apply, receiptSHA,
		)
	}
	if err := tx.Commit(ctx); err != nil {
		unknown, sealErr := sealExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(
			exactPaidSQLFacadeCommitUnknownCandidateA39V1,
			exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{},
			receiptSHA,
		)
		if sealErr != nil {
			return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
		}
		return unknown, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1
	}
	return sealExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(
		exactPaidSQLFacadeFreshCommittedCandidateA39V1, apply, receiptSHA,
	)
}

func rollbackExactPaidSQLFacadeTransactionCandidateA39V1(
	ctx context.Context,
	tx exactPaidSQLFacadeTransactionCandidateA39V1,
) error {
	rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), exactPaidSQLFacadeRollbackTimeoutCandidateA39V1)
	defer cancel()
	return tx.Rollback(rollbackContext)
}

func sealExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(
	kind exactPaidSQLFacadeTransactionOutcomeKindCandidateA39V1,
	apply exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	receiptSHA string,
) (exactPaidSQLFacadeTransactionOutcomeCandidateA39V1, error) {
	if !validExactPaidDigestV1(receiptSHA) {
		return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
	}
	switch kind {
	case exactPaidSQLFacadeFreshCommittedCandidateA39V1, exactPaidSQLFacadeReplayObservedCandidateA39V1:
		gotSHA, err := apply.exactPaidReceiptSHA256CandidateA34V1()
		if err != nil || !exactPaidA1ConstantStringV1(gotSHA, receiptSHA) {
			return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
		}
	case exactPaidSQLFacadeCommitUnknownCandidateA39V1:
		if !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) {
			return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
		}
	default:
		return exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{}, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
	}
	value := exactPaidSQLFacadeTransactionOutcomeCandidateA39V1{kind: kind, apply: apply, receiptSHA: receiptSHA}
	value.seal = exactPaidSQLFacadeTransactionSealCandidateA39V1(kind, receiptSHA)
	return value, nil
}

func exactPaidSQLFacadeTransactionSealCandidateA39V1(
	kind exactPaidSQLFacadeTransactionOutcomeKindCandidateA39V1,
	receiptSHA string,
) string {
	digest := sha256.Sum256([]byte("W2CPAY_V28_EXACT_PAID_SQL_FACADE_TRANSACTION_A39\x00" + string(rune(kind)) + "\x00" + receiptSHA))
	return hex.EncodeToString(digest[:])
}

func zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(
	value exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
) bool {
	return value.kind == 0 && value.status == "" && len(value.receiptRaw) == 0 && value.receiptSHA == "" && value.seal == ""
}

func zeroExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(
	value exactPaidSQLFacadeTransactionOutcomeCandidateA39V1,
) bool {
	return value.kind == 0 && zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(value.apply) &&
		value.receiptSHA == "" && value.seal == ""
}

func (value exactPaidSQLFacadeTransactionOutcomeCandidateA39V1) snapshotCandidateA39V1() (
	exactPaidSQLFacadeTransactionOutcomeKindCandidateA39V1,
	exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	string,
	error,
) {
	rebuilt, err := sealExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(value.kind, value.apply, value.receiptSHA)
	if err != nil || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 {
		return 0, exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, "", errExactPaidSQLFacadeTransactionInvariantCandidateA39V1
	}
	return value.kind, value.apply, value.receiptSHA, nil
}

type exactPaidSQLFacadeTransactionFakeCandidateA39V1 struct {
	row         *exactPaidSQLFacadeScannerCandidateA38V1
	calls       *[]string
	query       string
	args        []any
	commitErr   error
	rollbackErr error
}

func (value *exactPaidSQLFacadeTransactionFakeCandidateA39V1) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) exactPaidRawScannerCandidateA2V1 {
	*value.calls = append(*value.calls, "query-a38")
	value.query = query
	value.args = append([]any(nil), args...)
	return value.row
}

func (value *exactPaidSQLFacadeTransactionFakeCandidateA39V1) Commit(context.Context) error {
	*value.calls = append(*value.calls, "commit")
	return value.commitErr
}

func (value *exactPaidSQLFacadeTransactionFakeCandidateA39V1) Rollback(ctx context.Context) error {
	*value.calls = append(*value.calls, "rollback")
	if ctx == nil || ctx.Err() != nil {
		return errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1
	}
	return value.rollbackErr
}

type exactPaidSQLFacadeTransactionStarterFakeCandidateA39V1 struct {
	tx       *exactPaidSQLFacadeTransactionFakeCandidateA39V1
	calls    []string
	beginErr error
}

func (value *exactPaidSQLFacadeTransactionStarterFakeCandidateA39V1) BeginPinnedCurrentPrimarySerializableCandidateA39V1(
	context.Context,
) (exactPaidSQLFacadeTransactionCandidateA39V1, error) {
	value.calls = append(value.calls, "begin-pinned-current-primary-serializable")
	if value.beginErr != nil {
		return nil, value.beginErr
	}
	value.tx.calls = &value.calls
	return value.tx, nil
}

func exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(
	t *testing.T,
	commitRequired bool,
) (workflow.EffectHandleV2, *exactPaidSQLFacadeTransactionStarterFakeCandidateA39V1, ExactPaidReceiptV1) {
	t.Helper()
	handle, raw, receipt := exactPaidSQLFacadeFixtureCandidateA38V1(t, commitRequired)
	starter := &exactPaidSQLFacadeTransactionStarterFakeCandidateA39V1{
		tx: &exactPaidSQLFacadeTransactionFakeCandidateA39V1{
			row: &exactPaidSQLFacadeScannerCandidateA38V1{value: raw},
		},
	}
	return handle, starter, receipt
}

func TestExactPaidSQLFacadeTransactionFinalizerCandidateA39FreshCommitsBeforeExposureV1(t *testing.T) {
	handle, starter, receipt := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	outcome, err := runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), starter, handle)
	kind, apply, gotSHA, snapshotErr := outcome.snapshotCandidateA39V1()
	wantSHA, _ := receipt.SHA256V1()
	applySHA, applyErr := apply.exactPaidReceiptSHA256CandidateA34V1()
	root, effectID, _ := handle.FieldsV2()
	if err != nil || snapshotErr != nil || applyErr != nil || kind != exactPaidSQLFacadeFreshCommittedCandidateA39V1 ||
		gotSHA != wantSHA || applySHA != wantSHA || strings.Join(starter.calls, ",") !=
		"begin-pinned-current-primary-serializable,query-a38,commit" ||
		starter.tx.query != exactPaidSQLFacadeCallCandidateA38V1 || len(starter.tx.args) != 2 ||
		starter.tx.args[0] != root || starter.tx.args[1] != effectID {
		t.Fatalf("fresh finalization drifted: kind=%d sha=%s apply=%s calls=%v err=%v snapshot=%v applyErr=%v", kind, gotSHA, applySHA, starter.calls, err, snapshotErr, applyErr)
	}
}

func TestExactPaidSQLFacadeTransactionFinalizerCandidateA39ReplayRollsBackBeforeExposureV1(t *testing.T) {
	handle, starter, receipt := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, false)
	outcome, err := runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), starter, handle)
	kind, apply, gotSHA, snapshotErr := outcome.snapshotCandidateA39V1()
	wantSHA, _ := receipt.SHA256V1()
	applySHA, applyErr := apply.exactPaidReceiptSHA256CandidateA34V1()
	if err != nil || snapshotErr != nil || applyErr != nil || kind != exactPaidSQLFacadeReplayObservedCandidateA39V1 ||
		gotSHA != wantSHA || applySHA != wantSHA || strings.Join(starter.calls, ",") !=
		"begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("replay finalization drifted: kind=%d sha=%s apply=%s calls=%v err=%v snapshot=%v applyErr=%v", kind, gotSHA, applySHA, starter.calls, err, snapshotErr, applyErr)
	}
}

func TestExactPaidSQLFacadeTransactionFinalizerCandidateA39CommitUnknownHidesReceiptV1(t *testing.T) {
	handle, starter, receipt := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	starter.tx.commitErr = io.EOF
	outcome, err := runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), starter, handle)
	kind, apply, gotSHA, snapshotErr := outcome.snapshotCandidateA39V1()
	wantSHA, _ := receipt.SHA256V1()
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) || snapshotErr != nil ||
		kind != exactPaidSQLFacadeCommitUnknownCandidateA39V1 || gotSHA != wantSHA ||
		!zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,commit" {
		t.Fatalf("commit unknown leaked or retried: kind=%d sha=%s zero=%v calls=%v err=%v snapshot=%v", kind, gotSHA, zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply), starter.calls, err, snapshotErr)
	}
	if _, err := apply.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
		t.Fatalf("commit unknown exposed exact receipt evidence: %v", err)
	}
}

func TestExactPaidSQLFacadeTransactionFinalizerCandidateA39FailuresAndTamperFailClosedV1(t *testing.T) {
	handle, starter, _ := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	starter.tx.row.err = errors.New("transport")
	if outcome, err := runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), starter, handle); !errors.Is(err, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1) || !zeroExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(outcome) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("query failure did not fail closed: outcome=%+v calls=%v err=%v", outcome, starter.calls, err)
	}

	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, false)
	starter.tx.rollbackErr = errors.New("rollback")
	if outcome, err := runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), starter, handle); !errors.Is(err, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1) || !zeroExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(outcome) {
		t.Fatalf("replay rollback failure exposed receipt: outcome=%+v err=%v", outcome, err)
	}

	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	starter.beginErr = errors.New("begin")
	if outcome, err := runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), starter, handle); !errors.Is(err, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1) || !zeroExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(outcome) {
		t.Fatalf("begin failure accepted: outcome=%+v err=%v", outcome, err)
	}

	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	outcome, err := runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), starter, handle)
	if err != nil {
		t.Fatal(err)
	}
	outcome.kind = exactPaidSQLFacadeReplayObservedCandidateA39V1
	if _, _, _, err := outcome.snapshotCandidateA39V1(); !errors.Is(err, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1) {
		t.Fatalf("outcome kind tamper accepted: %v", err)
	}
	outcome, _ = runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, true), handle)
	outcome.receiptSHA = strings.Repeat("0", 64)
	if _, _, _, err := outcome.snapshotCandidateA39V1(); !errors.Is(err, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1) {
		t.Fatalf("outcome digest tamper accepted: %v", err)
	}
}

func exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(
	t *testing.T,
	handle workflow.EffectHandleV2,
	commitRequired bool,
) *exactPaidSQLFacadeTransactionStarterFakeCandidateA39V1 {
	t.Helper()
	fields := exactPaidReceiptFixtureV1()
	root, effectID, err := handle.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	fields.BusinessRootID, fields.EffectID = root, effectID
	receipt, err := NewExactPaidReceiptV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := receipt.CanonicalCopyV1()
	return &exactPaidSQLFacadeTransactionStarterFakeCandidateA39V1{
		tx: &exactPaidSQLFacadeTransactionFakeCandidateA39V1{
			row: &exactPaidSQLFacadeScannerCandidateA38V1{value: exactPaidSQLFacadeRawCandidateA38V1{
				Status: string(workflow.ResultAppliedExactV2), ReceiptRaw: raw, CommitRequired: commitRequired,
			}},
		},
	}
}

func TestExactPaidSQLFacadeTransactionFinalizerCandidateA39RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A39 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_TRANSACTION_FINALIZER_A39_OK|1")
}
