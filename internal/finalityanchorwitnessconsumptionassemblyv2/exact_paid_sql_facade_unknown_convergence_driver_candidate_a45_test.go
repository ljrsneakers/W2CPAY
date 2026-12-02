package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const exactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1 = "A45_TEST_ONLY_A43_UNKNOWN_ONE_A39_TRANSACTION_FRESH_REPLAY_OR_NEW_UNKNOWN_HEAD_V1"

var errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1 = errors.New("exact-paid A45 SQL facade unknown convergence driver invariant")

type exactPaidSQLFacadeUnknownConvergenceKindCandidateA45V1 uint8

const (
	exactPaidSQLFacadeUnknownConvergedFreshCandidateA45V1 exactPaidSQLFacadeUnknownConvergenceKindCandidateA45V1 = iota + 1
	exactPaidSQLFacadeUnknownConvergedReplayCandidateA45V1
	exactPaidSQLFacadeUnknownRemainsUnknownCandidateA45V1
)

// exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1 retains both the
// validated prior UNKNOWN and the one-shot current A43-shaped outcome. A
// repeated commit-unknown therefore returns a new sealed Current head that a
// later explicit call can use without an automatic loop.
type exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1 struct {
	PriorUnknown exactPaidSQLFacadeSingleInvocationResultCandidateA43V1
	Current      exactPaidSQLFacadeSingleInvocationResultCandidateA43V1
	kind         exactPaidSQLFacadeUnknownConvergenceKindCandidateA45V1
	seal         string
}

// continueExactPaidSQLFacadeUnknownCandidateA45V1 performs one caller-started
// convergence invocation. An acknowledged fresh commit and an exact replay
// both resolve the prior UNKNOWN when their receipt SHA is identical. A new
// commit-unknown returns a receipt-free, sealed Current head plus the same
// commit-unknown sentinel. There is no internal retry or second transaction.
func continueExactPaidSQLFacadeUnknownCandidateA45V1(
	ctx context.Context,
	starter exactPaidSQLFacadeTransactionStarterCandidateA39V1,
	handle workflow.EffectHandleV2,
	prior exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
) (exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1, error) {
	_, unknown, err := exactPaidSQLFacadePriorUnknownCandidateA44V1(prior)
	if err != nil {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	_, oldInvocation, _, _, _, err := unknown.snapshotCandidateA40V1()
	if err != nil {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	invocation, err := newExactPaidSQLFacadeProcessInvocationTokenCandidateA41V1()
	if err != nil || invocation == oldInvocation {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	finalized, finalizeErr := runExactPaidSQLFacadeTransactionCandidateA39V1(ctx, starter, handle)
	if finalizeErr != nil && finalizeErr != errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, finalizeErr
	}
	bound, err := bindExactPaidSQLFacadeInvocationCandidateA40V1(invocation, finalized, finalizeErr)
	if err != nil {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	complete, err := bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(bound, finalizeErr)
	if err != nil {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	current, err := sealExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(complete, bound)
	if err != nil {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	result, err := sealExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(prior, current)
	if err != nil {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, err
	}
	if finalizeErr != nil {
		return result, finalizeErr
	}
	return result, nil
}

func sealExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(
	prior exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
	current exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
) (exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1, error) {
	_, unknown, err := exactPaidSQLFacadePriorUnknownCandidateA44V1(prior)
	if err != nil {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	_, oldInvocation, _, _, priorSHA, priorErr := unknown.snapshotCandidateA40V1()
	complete, currentInvocation, currentErr := current.snapshotCandidateA43V1()
	currentStatus, newInvocation, currentPrior, currentApply, currentSHA, invocationErr := currentInvocation.snapshotCandidateA40V1()
	completeStatus, completeErr := complete.statusCandidateA34V1()
	if priorErr != nil || currentErr != nil || invocationErr != nil || completeErr != nil ||
		newInvocation == oldInvocation || currentPrior != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) ||
		subtle.ConstantTimeCompare([]byte(priorSHA), []byte(currentSHA)) != 1 {
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	var kind exactPaidSQLFacadeUnknownConvergenceKindCandidateA45V1
	switch currentStatus {
	case exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1:
		kind = exactPaidSQLFacadeUnknownConvergedFreshCandidateA45V1
	case exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1:
		kind = exactPaidSQLFacadeUnknownConvergedReplayCandidateA45V1
	case exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1:
		kind = exactPaidSQLFacadeUnknownRemainsUnknownCandidateA45V1
		if completeStatus != WorkflowUnknownV2 || !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(currentApply) {
			return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
		}
	default:
		return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	if kind != exactPaidSQLFacadeUnknownRemainsUnknownCandidateA45V1 {
		completeSHA, completeSHAErr := complete.exactPaidReceiptSHA256CandidateA34V1()
		applySHA, applySHAErr := currentApply.exactPaidReceiptSHA256CandidateA34V1()
		if completeStatus != WorkflowAppliedExactV2 || completeSHAErr != nil || applySHAErr != nil ||
			subtle.ConstantTimeCompare([]byte(completeSHA), []byte(currentSHA)) != 1 ||
			subtle.ConstantTimeCompare([]byte(applySHA), []byte(currentSHA)) != 1 {
			return exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{}, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
		}
	}
	value := exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{PriorUnknown: prior, Current: current, kind: kind}
	value.seal = exactPaidSQLFacadeUnknownConvergenceSealCandidateA45V1(kind, prior.seal, current.seal)
	return value, nil
}

func exactPaidSQLFacadeUnknownConvergenceSealCandidateA45V1(
	kind exactPaidSQLFacadeUnknownConvergenceKindCandidateA45V1,
	priorSeal string,
	currentSeal string,
) string {
	digest := sha256.Sum256([]byte("W2CPAY_V28_EXACT_PAID_SQL_FACADE_UNKNOWN_CONVERGENCE_A45\x00" + string(rune(kind)) + "\x00" + priorSeal + "\x00" + currentSeal))
	return hex.EncodeToString(digest[:])
}

func (value exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1) snapshotCandidateA45V1() (
	exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
	exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
	exactPaidSQLFacadeUnknownConvergenceKindCandidateA45V1,
	error,
) {
	rebuilt, err := sealExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(value.PriorUnknown, value.Current)
	if err != nil || rebuilt.kind != value.kind || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, 0,
			errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1
	}
	return value.PriorUnknown, value.Current, value.kind, nil
}

func TestExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45FreshReplayAndUnknownHeadV1(t *testing.T) {
	tests := []struct {
		name           string
		commitRequired bool
		commitErr      error
		wantKind       exactPaidSQLFacadeUnknownConvergenceKindCandidateA45V1
		wantInvocation exactPaidSQLFacadeInvocationStatusCandidateA40V1
		wantComplete   WorkflowStatusV2
		wantCalls      string
		wantErr        error
		wantReceipt    bool
	}{
		{name: "fresh", commitRequired: true, wantKind: exactPaidSQLFacadeUnknownConvergedFreshCandidateA45V1, wantInvocation: exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1, wantComplete: WorkflowAppliedExactV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,commit", wantReceipt: true},
		{name: "replay", commitRequired: false, wantKind: exactPaidSQLFacadeUnknownConvergedReplayCandidateA45V1, wantInvocation: exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1, wantComplete: WorkflowAppliedExactV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,rollback", wantReceipt: true},
		{name: "unknown", commitRequired: true, commitErr: io.EOF, wantKind: exactPaidSQLFacadeUnknownRemainsUnknownCandidateA45V1, wantInvocation: exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1, wantComplete: WorkflowUnknownV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,commit", wantErr: errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handle, prior := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)
			_, priorInvocation, err := exactPaidSQLFacadePriorUnknownCandidateA44V1(prior)
			if err != nil {
				t.Fatal(err)
			}
			_, oldToken, _, _, priorSHA, err := priorInvocation.snapshotCandidateA40V1()
			if err != nil {
				t.Fatal(err)
			}
			starter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, test.commitRequired)
			starter.tx.commitErr = test.commitErr
			result, err := continueExactPaidSQLFacadeUnknownCandidateA45V1(t.Context(), starter, handle, prior)
			sealedPrior, current, kind, snapshotErr := result.snapshotCandidateA45V1()
			_, priorAfter, priorAfterErr := sealedPrior.snapshotCandidateA43V1()
			_, priorAfterToken, _, _, priorAfterSHA, priorInvocationErr := priorAfter.snapshotCandidateA40V1()
			complete, invocation, currentErr := current.snapshotCandidateA43V1()
			completeStatus, completeErr := complete.statusCandidateA34V1()
			invocationStatus, newToken, currentPrior, apply, currentSHA, invocationErr := invocation.snapshotCandidateA40V1()
			if !sameExactPaidA43Error(err, test.wantErr) || snapshotErr != nil || priorAfterErr != nil || priorInvocationErr != nil ||
				currentErr != nil || completeErr != nil || invocationErr != nil || kind != test.wantKind ||
				completeStatus != test.wantComplete || invocationStatus != test.wantInvocation || newToken == oldToken ||
				currentPrior != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) || priorAfterToken != oldToken ||
				priorAfterSHA != priorSHA || currentSHA != priorSHA || strings.Join(starter.calls, ",") != test.wantCalls {
				t.Fatalf("one-shot convergence drifted: kind=%d complete=%s invocation=%d tokens=%x/%x prior=%x sha=%s/%s/%s calls=%v errs=%v/%v/%v/%v/%v/%v",
					kind, completeStatus, invocationStatus, oldToken, newToken, currentPrior, priorSHA, priorAfterSHA, currentSHA,
					starter.calls, err, snapshotErr, priorAfterErr, priorInvocationErr, currentErr, invocationErr)
			}
			if test.wantReceipt {
				completeSHA, completeSHAErr := complete.exactPaidReceiptSHA256CandidateA34V1()
				applySHA, applySHAErr := apply.exactPaidReceiptSHA256CandidateA34V1()
				if completeSHAErr != nil || applySHAErr != nil || completeSHA != priorSHA || applySHA != priorSHA {
					t.Fatalf("converged receipt drifted: complete=%s apply=%s prior=%s errs=%v/%v", completeSHA, applySHA, priorSHA, completeSHAErr, applySHAErr)
				}
			} else {
				if !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) {
					t.Fatal("repeated commit unknown exposed apply evidence")
				}
				if _, err := complete.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
					t.Fatalf("repeated commit unknown exposed receipt: %v", err)
				}
			}
		})
	}
}

func TestExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45RepeatedUnknownThenReplayV1(t *testing.T) {
	handle, prior := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)
	unknownStarter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, true)
	unknownStarter.tx.commitErr = io.EOF
	first, err := continueExactPaidSQLFacadeUnknownCandidateA45V1(t.Context(), unknownStarter, handle, prior)
	_, nextHead, firstKind, firstSnapshotErr := first.snapshotCandidateA45V1()
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) || firstSnapshotErr != nil ||
		firstKind != exactPaidSQLFacadeUnknownRemainsUnknownCandidateA45V1 {
		t.Fatalf("repeated unknown did not return a sealed head: kind=%d err=%v snapshot=%v", firstKind, err, firstSnapshotErr)
	}

	replayStarter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	resolved, err := continueExactPaidSQLFacadeUnknownCandidateA45V1(t.Context(), replayStarter, handle, nextHead)
	resolvedPrior, current, kind, snapshotErr := resolved.snapshotCandidateA45V1()
	_, priorInvocation, priorErr := resolvedPrior.snapshotCandidateA43V1()
	_, oldToken, _, _, priorSHA, priorInvocationErr := priorInvocation.snapshotCandidateA40V1()
	complete, invocation, currentErr := current.snapshotCandidateA43V1()
	completeSHA, completeSHAErr := complete.exactPaidReceiptSHA256CandidateA34V1()
	status, newToken, _, _, currentSHA, invocationErr := invocation.snapshotCandidateA40V1()
	if err != nil || snapshotErr != nil || priorErr != nil || priorInvocationErr != nil || currentErr != nil ||
		completeSHAErr != nil || invocationErr != nil || kind != exactPaidSQLFacadeUnknownConvergedReplayCandidateA45V1 ||
		status != exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1 || newToken == oldToken ||
		priorSHA != currentSHA || completeSHA != currentSHA ||
		strings.Join(replayStarter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("new unknown head did not converge by later replay: kind=%d status=%d tokens=%x/%x sha=%s/%s/%s calls=%v errs=%v/%v/%v/%v/%v/%v",
			kind, status, oldToken, newToken, priorSHA, currentSHA, completeSHA, replayStarter.calls,
			err, snapshotErr, priorErr, priorInvocationErr, currentErr, invocationErr)
	}
}

func TestExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45FailuresAndTamperFailClosedV1(t *testing.T) {
	handle, prior := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	starter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err := continueExactPaidSQLFacadeUnknownCandidateA45V1(cancelled, starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1) ||
		!zeroExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(result) || len(starter.calls) != 0 {
		t.Fatalf("cancelled convergence entered transaction: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	starter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	starter.tx.row.err = errors.New("transport")
	result, err = continueExactPaidSQLFacadeUnknownCandidateA45V1(t.Context(), starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1) ||
		!zeroExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(result) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("query failure escaped convergence: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	starter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	fields := exactPaidReceiptFixtureV1()
	rootID, effectID, fieldsErr := handle.FieldsV2()
	if fieldsErr != nil {
		t.Fatal(fieldsErr)
	}
	fields.BusinessRootID, fields.EffectID = rootID, effectID
	fields.PaidPayloadSHA256 = strings.Repeat("8", 64)
	crossReceipt, crossErr := NewExactPaidReceiptV1(fields)
	if crossErr != nil {
		t.Fatal(crossErr)
	}
	starter.tx.row.value.ReceiptRaw, _ = crossReceipt.CanonicalCopyV1()
	result, err = continueExactPaidSQLFacadeUnknownCandidateA45V1(t.Context(), starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1) ||
		!zeroExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(result) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("cross-receipt replay converged unknown: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	prior.seal = strings.Repeat("0", 64)
	starter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err = continueExactPaidSQLFacadeUnknownCandidateA45V1(t.Context(), starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1) ||
		!zeroExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(result) || len(starter.calls) != 0 {
		t.Fatalf("tampered prior entered convergence transaction: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	handle, prior = exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)
	starter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err = continueExactPaidSQLFacadeUnknownCandidateA45V1(t.Context(), starter, handle, prior)
	if err != nil {
		t.Fatal(err)
	}
	result.seal = strings.Repeat("0", 64)
	if _, _, _, err := result.snapshotCandidateA45V1(); !errors.Is(err, errExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1) {
		t.Fatalf("A45 result tamper accepted: %v", err)
	}
}

func zeroExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(
	value exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1,
) bool {
	return zeroExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(value.PriorUnknown) &&
		zeroExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(value.Current) && value.kind == 0 && value.seal == ""
}

func TestExactPaidSQLFacadeUnknownConvergenceDriverCandidateA45OrderAndNonactivationV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sql_facade_unknown_convergence_driver_candidate_a45_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "continueExactPaidSQLFacadeUnknownCandidateA45V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(
		t, source,
		"exactPaidSQLFacadePriorUnknownCandidateA44V1",
		"newExactPaidSQLFacadeProcessInvocationTokenCandidateA41V1",
		"runExactPaidSQLFacadeTransactionCandidateA39V1",
		"bindExactPaidSQLFacadeInvocationCandidateA40V1",
		"bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1",
		"sealExactPaidSQLFacadeSingleInvocationResultCandidateA43V1",
		"sealExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1",
	)
	for _, forbidden := range []string{
		"resolveExactPaidSQLFacade", "executeExactPaidSQLFacadeSingleInvocationCandidateA43V1",
		"for {", "go func(", "time.Sleep", "CompleteAndApplyExactPaid",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("A45 convergence driver acquired automatic retry, nested invocation, or alternate surface %q", forbidden)
		}
	}
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(candidatePath string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(candidatePath, "_test.go") ||
				(!strings.HasSuffix(candidatePath, ".go") && !strings.HasSuffix(candidatePath, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(candidatePath)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(raw), exactPaidSQLFacadeUnknownConvergenceDriverCandidateA45V1) ||
				strings.Contains(string(raw), "continueExactPaidSQLFacadeUnknownCandidateA45V1") {
				t.Fatalf("test-only A45 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A45 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_UNKNOWN_CONVERGENCE_DRIVER_A45_OK|1")
}
