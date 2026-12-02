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

const exactPaidSQLFacadeLifecycleDriverCandidateA46V1 = "A46_TEST_ONLY_A43_INITIAL_A45_CONVERGENCE_SINGLE_OPAQUE_CONTINUATION_SURFACE_V1"

var errExactPaidSQLFacadeLifecycleDriverCandidateA46V1 = errors.New("exact-paid A46 SQL facade lifecycle driver invariant")

type exactPaidSQLFacadeLifecycleModeCandidateA46V1 uint8

const (
	exactPaidSQLFacadeLifecycleInitialCandidateA46V1 exactPaidSQLFacadeLifecycleModeCandidateA46V1 = iota + 1
	exactPaidSQLFacadeLifecycleContinuedCandidateA46V1
)

// exactPaidSQLFacadeContinuationCandidateA46V1 is the only state accepted by a
// later invocation. It contains a sealed receipt-free A43 UNKNOWN head, never
// a caller-selected token, digest, status or transaction capability.
type exactPaidSQLFacadeContinuationCandidateA46V1 struct {
	head exactPaidSQLFacadeSingleInvocationResultCandidateA43V1
	seal string
}

// exactPaidSQLFacadeLifecycleResultCandidateA46V1 exposes one A34 completion
// through snapshotCandidateA46V1. A continuation is present only for UNKNOWN.
// Continued results retain A45's sealed prior/current transition for audit.
type exactPaidSQLFacadeLifecycleResultCandidateA46V1 struct {
	mode         exactPaidSQLFacadeLifecycleModeCandidateA46V1
	current      exactPaidSQLFacadeSingleInvocationResultCandidateA43V1
	transition   exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1
	continuation exactPaidSQLFacadeContinuationCandidateA46V1
	seal         string
}

// executeExactPaidSQLFacadeLifecycleCandidateA46V1 is the single candidate
// process surface. A zero continuation starts one A43 invocation; a valid
// opaque continuation starts one A45 invocation. The caller cannot select a
// fresh/replay path, supply invocation evidence, or trigger an internal loop.
func executeExactPaidSQLFacadeLifecycleCandidateA46V1(
	ctx context.Context,
	starter exactPaidSQLFacadeTransactionStarterCandidateA39V1,
	handle workflow.EffectHandleV2,
	continuation exactPaidSQLFacadeContinuationCandidateA46V1,
) (exactPaidSQLFacadeLifecycleResultCandidateA46V1, error) {
	if zeroExactPaidSQLFacadeContinuationCandidateA46V1(continuation) {
		current, invocationErr := executeExactPaidSQLFacadeSingleInvocationCandidateA43V1(ctx, starter, handle)
		if invocationErr != nil && invocationErr != errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 {
			return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, invocationErr
		}
		result, err := sealExactPaidSQLFacadeLifecycleResultCandidateA46V1(
			exactPaidSQLFacadeLifecycleInitialCandidateA46V1,
			current,
			exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1{},
		)
		if err != nil {
			return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, err
		}
		if invocationErr != nil {
			return result, invocationErr
		}
		return result, nil
	}
	head, err := continuation.snapshotCandidateA46V1()
	if err != nil {
		return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, err
	}
	transition, invocationErr := continueExactPaidSQLFacadeUnknownCandidateA45V1(ctx, starter, handle, head)
	if invocationErr != nil && invocationErr != errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 {
		return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, invocationErr
	}
	_, current, _, err := transition.snapshotCandidateA45V1()
	if err != nil {
		return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	result, err := sealExactPaidSQLFacadeLifecycleResultCandidateA46V1(
		exactPaidSQLFacadeLifecycleContinuedCandidateA46V1,
		current,
		transition,
	)
	if err != nil {
		return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, err
	}
	if invocationErr != nil {
		return result, invocationErr
	}
	return result, nil
}

func sealExactPaidSQLFacadeContinuationCandidateA46V1(
	head exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
) (exactPaidSQLFacadeContinuationCandidateA46V1, error) {
	if _, _, err := exactPaidSQLFacadePriorUnknownCandidateA44V1(head); err != nil {
		return exactPaidSQLFacadeContinuationCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	value := exactPaidSQLFacadeContinuationCandidateA46V1{head: head}
	value.seal = exactPaidSQLFacadeContinuationSealCandidateA46V1(head.seal)
	return value, nil
}

func exactPaidSQLFacadeContinuationSealCandidateA46V1(headSeal string) string {
	digest := sha256.Sum256([]byte("W2CPAY_V28_EXACT_PAID_SQL_FACADE_CONTINUATION_A46\x00" + headSeal))
	return hex.EncodeToString(digest[:])
}

func (value exactPaidSQLFacadeContinuationCandidateA46V1) snapshotCandidateA46V1() (
	exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
	error,
) {
	rebuilt, err := sealExactPaidSQLFacadeContinuationCandidateA46V1(value.head)
	if err != nil || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	return value.head, nil
}

func zeroExactPaidSQLFacadeContinuationCandidateA46V1(value exactPaidSQLFacadeContinuationCandidateA46V1) bool {
	return zeroExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(value.head) && value.seal == ""
}

func sealExactPaidSQLFacadeLifecycleResultCandidateA46V1(
	mode exactPaidSQLFacadeLifecycleModeCandidateA46V1,
	current exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
	transition exactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1,
) (exactPaidSQLFacadeLifecycleResultCandidateA46V1, error) {
	complete, invocation, err := current.snapshotCandidateA43V1()
	if err != nil {
		return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	completeStatus, completeErr := complete.statusCandidateA34V1()
	invocationStatus, _, _, _, _, invocationErr := invocation.snapshotCandidateA40V1()
	if completeErr != nil || invocationErr != nil {
		return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	switch mode {
	case exactPaidSQLFacadeLifecycleInitialCandidateA46V1:
		if !zeroExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(transition) {
			return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
		}
	case exactPaidSQLFacadeLifecycleContinuedCandidateA46V1:
		_, transitionedCurrent, kind, transitionErr := transition.snapshotCandidateA45V1()
		if transitionErr != nil || subtle.ConstantTimeCompare([]byte(transitionedCurrent.seal), []byte(current.seal)) != 1 ||
			!exactPaidSQLFacadeLifecycleTransitionMatchesCandidateA46V1(kind, invocationStatus) {
			return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
		}
	default:
		return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	var continuation exactPaidSQLFacadeContinuationCandidateA46V1
	switch invocationStatus {
	case exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1,
		exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1:
		if completeStatus != WorkflowAppliedExactV2 {
			return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
		}
	case exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1:
		if completeStatus != WorkflowUnknownV2 {
			return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
		}
		continuation, err = sealExactPaidSQLFacadeContinuationCandidateA46V1(current)
		if err != nil {
			return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, err
		}
	default:
		return exactPaidSQLFacadeLifecycleResultCandidateA46V1{}, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	value := exactPaidSQLFacadeLifecycleResultCandidateA46V1{
		mode: mode, current: current, transition: transition, continuation: continuation,
	}
	value.seal = exactPaidSQLFacadeLifecycleResultSealCandidateA46V1(
		mode, current.seal, transition.seal, continuation.seal,
	)
	return value, nil
}

func exactPaidSQLFacadeLifecycleTransitionMatchesCandidateA46V1(
	kind exactPaidSQLFacadeUnknownConvergenceKindCandidateA45V1,
	status exactPaidSQLFacadeInvocationStatusCandidateA40V1,
) bool {
	return (kind == exactPaidSQLFacadeUnknownConvergedFreshCandidateA45V1 && status == exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1) ||
		(kind == exactPaidSQLFacadeUnknownConvergedReplayCandidateA45V1 && status == exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1) ||
		(kind == exactPaidSQLFacadeUnknownRemainsUnknownCandidateA45V1 && status == exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1)
}

func exactPaidSQLFacadeLifecycleResultSealCandidateA46V1(
	mode exactPaidSQLFacadeLifecycleModeCandidateA46V1,
	currentSeal string,
	transitionSeal string,
	continuationSeal string,
) string {
	digest := sha256.Sum256([]byte("W2CPAY_V28_EXACT_PAID_SQL_FACADE_LIFECYCLE_A46\x00" + string(rune(mode)) + "\x00" + currentSeal + "\x00" + transitionSeal + "\x00" + continuationSeal))
	return hex.EncodeToString(digest[:])
}

func (value exactPaidSQLFacadeLifecycleResultCandidateA46V1) snapshotCandidateA46V1() (
	exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	exactPaidSQLFacadeContinuationCandidateA46V1,
	bool,
	error,
) {
	rebuilt, err := sealExactPaidSQLFacadeLifecycleResultCandidateA46V1(value.mode, value.current, value.transition)
	if err != nil || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 ||
		subtle.ConstantTimeCompare([]byte(rebuilt.continuation.seal), []byte(value.continuation.seal)) != 1 {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, exactPaidSQLFacadeContinuationCandidateA46V1{}, false,
			errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	if !zeroExactPaidSQLFacadeContinuationCandidateA46V1(value.continuation) {
		head, continuationErr := value.continuation.snapshotCandidateA46V1()
		if continuationErr != nil || subtle.ConstantTimeCompare([]byte(head.seal), []byte(value.current.seal)) != 1 {
			return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, exactPaidSQLFacadeContinuationCandidateA46V1{}, false,
				errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
		}
	}
	complete, _, err := value.current.snapshotCandidateA43V1()
	if err != nil {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, exactPaidSQLFacadeContinuationCandidateA46V1{}, false,
			errExactPaidSQLFacadeLifecycleDriverCandidateA46V1
	}
	hasContinuation := !zeroExactPaidSQLFacadeContinuationCandidateA46V1(value.continuation)
	return complete, value.continuation, hasContinuation, nil
}

func TestExactPaidSQLFacadeLifecycleDriverCandidateA46InitialVariantsV1(t *testing.T) {
	tests := []struct {
		name           string
		commitRequired bool
		commitErr      error
		wantStatus     WorkflowStatusV2
		wantCalls      string
		wantContinue   bool
		wantErr        error
	}{
		{name: "fresh", commitRequired: true, wantStatus: WorkflowAppliedExactV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,commit"},
		{name: "replay", commitRequired: false, wantStatus: WorkflowAppliedExactV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,rollback"},
		{name: "unknown", commitRequired: true, commitErr: io.EOF, wantStatus: WorkflowUnknownV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,commit", wantContinue: true, wantErr: errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handle, starter, receipt := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, test.commitRequired)
			starter.tx.commitErr = test.commitErr
			result, err := executeExactPaidSQLFacadeLifecycleCandidateA46V1(
				t.Context(), starter, handle, exactPaidSQLFacadeContinuationCandidateA46V1{},
			)
			complete, continuation, hasContinuation, snapshotErr := result.snapshotCandidateA46V1()
			status, statusErr := complete.statusCandidateA34V1()
			if !sameExactPaidA43Error(err, test.wantErr) || snapshotErr != nil || statusErr != nil || status != test.wantStatus ||
				hasContinuation != test.wantContinue || strings.Join(starter.calls, ",") != test.wantCalls {
				t.Fatalf("initial lifecycle drifted: status=%s continuation=%v calls=%v err=%v wantErr=%v snapshot=%v statusErr=%v",
					status, hasContinuation, starter.calls, err, test.wantErr, snapshotErr, statusErr)
			}
			if test.wantContinue {
				if _, err := continuation.snapshotCandidateA46V1(); err != nil {
					t.Fatalf("initial unknown lost opaque continuation: %v", err)
				}
				if _, err := complete.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
					t.Fatalf("initial unknown exposed receipt: %v", err)
				}
			} else {
				wantSHA, _ := receipt.SHA256V1()
				gotSHA, receiptErr := complete.exactPaidReceiptSHA256CandidateA34V1()
				if receiptErr != nil || gotSHA != wantSHA || !zeroExactPaidSQLFacadeContinuationCandidateA46V1(continuation) {
					t.Fatalf("initial terminal result drifted: sha=%s/%s continuation=%+v err=%v", gotSHA, wantSHA, continuation, receiptErr)
				}
			}
		})
	}
}

func TestExactPaidSQLFacadeLifecycleDriverCandidateA46ContinuesFreshReplayAndRotatesUnknownV1(t *testing.T) {
	tests := []struct {
		name           string
		commitRequired bool
		commitErr      error
		wantStatus     WorkflowStatusV2
		wantCalls      string
		wantContinue   bool
		wantErr        error
	}{
		{name: "fresh", commitRequired: true, wantStatus: WorkflowAppliedExactV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,commit"},
		{name: "replay", commitRequired: false, wantStatus: WorkflowAppliedExactV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,rollback"},
		{name: "unknown", commitRequired: true, commitErr: io.EOF, wantStatus: WorkflowUnknownV2, wantCalls: "begin-pinned-current-primary-serializable,query-a38,commit", wantContinue: true, wantErr: errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handle, priorHead := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)
			continuation, err := sealExactPaidSQLFacadeContinuationCandidateA46V1(priorHead)
			if err != nil {
				t.Fatal(err)
			}
			starter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, test.commitRequired)
			starter.tx.commitErr = test.commitErr
			result, err := executeExactPaidSQLFacadeLifecycleCandidateA46V1(t.Context(), starter, handle, continuation)
			complete, next, hasNext, snapshotErr := result.snapshotCandidateA46V1()
			status, statusErr := complete.statusCandidateA34V1()
			if !sameExactPaidA43Error(err, test.wantErr) || snapshotErr != nil || statusErr != nil || status != test.wantStatus ||
				hasNext != test.wantContinue || strings.Join(starter.calls, ",") != test.wantCalls {
				t.Fatalf("continued lifecycle drifted: status=%s continuation=%v calls=%v err=%v wantErr=%v snapshot=%v statusErr=%v",
					status, hasNext, starter.calls, err, test.wantErr, snapshotErr, statusErr)
			}
			if test.wantContinue {
				if _, err := next.snapshotCandidateA46V1(); err != nil || next.seal == continuation.seal {
					t.Fatalf("repeated unknown did not rotate opaque continuation: old=%s new=%s err=%v", continuation.seal, next.seal, err)
				}
			} else if !zeroExactPaidSQLFacadeContinuationCandidateA46V1(next) {
				t.Fatalf("terminal continued outcome retained continuation: %+v", next)
			}
		})
	}
}

func TestExactPaidSQLFacadeLifecycleDriverCandidateA46RepeatedUnknownThenReplayV1(t *testing.T) {
	handle, starter, _ := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	starter.tx.commitErr = io.EOF
	first, err := executeExactPaidSQLFacadeLifecycleCandidateA46V1(
		t.Context(), starter, handle, exactPaidSQLFacadeContinuationCandidateA46V1{},
	)
	_, firstContinuation, hasFirst, firstSnapshotErr := first.snapshotCandidateA46V1()
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) || firstSnapshotErr != nil || !hasFirst {
		t.Fatalf("first unknown did not produce continuation: has=%v err=%v snapshot=%v", hasFirst, err, firstSnapshotErr)
	}

	unknownStarter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, true)
	unknownStarter.tx.commitErr = io.EOF
	second, err := executeExactPaidSQLFacadeLifecycleCandidateA46V1(t.Context(), unknownStarter, handle, firstContinuation)
	_, secondContinuation, hasSecond, secondSnapshotErr := second.snapshotCandidateA46V1()
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) || secondSnapshotErr != nil || !hasSecond ||
		secondContinuation.seal == firstContinuation.seal {
		t.Fatalf("second unknown did not rotate continuation: has=%v old=%s new=%s err=%v snapshot=%v",
			hasSecond, firstContinuation.seal, secondContinuation.seal, err, secondSnapshotErr)
	}

	replayStarter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	resolved, err := executeExactPaidSQLFacadeLifecycleCandidateA46V1(t.Context(), replayStarter, handle, secondContinuation)
	complete, terminalContinuation, hasTerminal, snapshotErr := resolved.snapshotCandidateA46V1()
	status, statusErr := complete.statusCandidateA34V1()
	if err != nil || snapshotErr != nil || statusErr != nil || status != WorkflowAppliedExactV2 || hasTerminal ||
		!zeroExactPaidSQLFacadeContinuationCandidateA46V1(terminalContinuation) ||
		strings.Join(replayStarter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("rotated continuation did not converge: status=%s has=%v calls=%v err=%v snapshot=%v statusErr=%v",
			status, hasTerminal, replayStarter.calls, err, snapshotErr, statusErr)
	}
}

func TestExactPaidSQLFacadeLifecycleDriverCandidateA46FailuresAndTamperFailClosedV1(t *testing.T) {
	handle, priorHead := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)
	continuation, err := sealExactPaidSQLFacadeContinuationCandidateA46V1(priorHead)
	if err != nil {
		t.Fatal(err)
	}
	continuation.seal = strings.Repeat("0", 64)
	starter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err := executeExactPaidSQLFacadeLifecycleCandidateA46V1(t.Context(), starter, handle, continuation)
	if !errors.Is(err, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1) ||
		!zeroExactPaidSQLFacadeLifecycleResultCandidateA46V1(result) || len(starter.calls) != 0 {
		t.Fatalf("tampered continuation entered transaction: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	result, err = executeExactPaidSQLFacadeLifecycleCandidateA46V1(
		cancelled, starter, handle, exactPaidSQLFacadeContinuationCandidateA46V1{},
	)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1) ||
		!zeroExactPaidSQLFacadeLifecycleResultCandidateA46V1(result) || len(starter.calls) != 0 {
		t.Fatalf("cancelled lifecycle entered transaction: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	starter.tx.row.err = errors.New("transport")
	result, err = executeExactPaidSQLFacadeLifecycleCandidateA46V1(
		t.Context(), starter, handle, exactPaidSQLFacadeContinuationCandidateA46V1{},
	)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1) ||
		!zeroExactPaidSQLFacadeLifecycleResultCandidateA46V1(result) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("lifecycle query failure escaped: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	result, err = executeExactPaidSQLFacadeLifecycleCandidateA46V1(
		t.Context(), starter, handle, exactPaidSQLFacadeContinuationCandidateA46V1{},
	)
	if err != nil {
		t.Fatal(err)
	}
	result.seal = strings.Repeat("0", 64)
	if _, _, _, err := result.snapshotCandidateA46V1(); !errors.Is(err, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1) {
		t.Fatalf("A46 result tamper accepted: %v", err)
	}

	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	starter.tx.commitErr = io.EOF
	result, err = executeExactPaidSQLFacadeLifecycleCandidateA46V1(
		t.Context(), starter, handle, exactPaidSQLFacadeContinuationCandidateA46V1{},
	)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) {
		t.Fatal(err)
	}
	result.continuation.head.seal = strings.Repeat("0", 64)
	if _, _, _, err := result.snapshotCandidateA46V1(); !errors.Is(err, errExactPaidSQLFacadeLifecycleDriverCandidateA46V1) {
		t.Fatalf("A46 continuation-head tamper accepted: %v", err)
	}
}

func zeroExactPaidSQLFacadeLifecycleResultCandidateA46V1(value exactPaidSQLFacadeLifecycleResultCandidateA46V1) bool {
	return value.mode == 0 && zeroExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(value.current) &&
		zeroExactPaidSQLFacadeUnknownConvergenceResultCandidateA45V1(value.transition) &&
		zeroExactPaidSQLFacadeContinuationCandidateA46V1(value.continuation) && value.seal == ""
}

func TestExactPaidSQLFacadeLifecycleDriverCandidateA46OrderSupersessionAndNonactivationV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sql_facade_lifecycle_driver_candidate_a46_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "executeExactPaidSQLFacadeLifecycleCandidateA46V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(
		t, source,
		"executeExactPaidSQLFacadeSingleInvocationCandidateA43V1",
		"continuation.snapshotCandidateA46V1",
		"continueExactPaidSQLFacadeUnknownCandidateA45V1",
	)
	for _, forbidden := range []string{
		"resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1", "resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1",
		"runExactPaidSQLFacadeTransactionCandidateA39V1", "for {", "go func(", "time.Sleep", "CompleteAndApplyExactPaid",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("A46 lifecycle surface acquired superseded resolver, nested transaction, retry, or alternate surface %q", forbidden)
		}
	}
	if strings.Count(source, "executeExactPaidSQLFacadeSingleInvocationCandidateA43V1") != 1 ||
		strings.Count(source, "continueExactPaidSQLFacadeUnknownCandidateA45V1") != 1 {
		t.Fatal("A46 lifecycle surface duplicated an initial or convergence driver")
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
			if strings.Contains(string(raw), exactPaidSQLFacadeLifecycleDriverCandidateA46V1) ||
				strings.Contains(string(raw), "executeExactPaidSQLFacadeLifecycleCandidateA46V1") {
				t.Fatalf("test-only A46 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A46 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_LIFECYCLE_DRIVER_A46_OK|1")
}
