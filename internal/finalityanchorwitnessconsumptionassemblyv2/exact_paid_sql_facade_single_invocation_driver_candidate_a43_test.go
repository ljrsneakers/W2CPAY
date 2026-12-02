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

const exactPaidSQLFacadeSingleInvocationDriverCandidateA43V1 = "A43_TEST_ONLY_A39_A41_A42_ONE_FACADE_TRANSACTION_DRIVER_V1"

var errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1 = errors.New("exact-paid A43 SQL facade single invocation driver invariant")

// exactPaidSQLFacadeSingleInvocationResultCandidateA43V1 keeps the private
// invocation evidence paired with the single A34 response. UNKNOWN retains its
// digest only inside Invocation while Complete remains receipt-free.
type exactPaidSQLFacadeSingleInvocationResultCandidateA43V1 struct {
	Complete   exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1
	Invocation exactPaidSQLFacadeInvocationOutcomeCandidateA40V1
	seal       string
}

// executeExactPaidSQLFacadeSingleInvocationCandidateA43V1 performs exactly one
// A39 facade transaction, issues one process-owned A41 identity, then maps the
// result through A42. It deliberately never invokes the A40/A41 resolver; a
// commit-unknown exits this invocation as UNKNOWN.
func executeExactPaidSQLFacadeSingleInvocationCandidateA43V1(
	ctx context.Context,
	starter exactPaidSQLFacadeTransactionStarterCandidateA39V1,
	handle workflow.EffectHandleV2,
) (exactPaidSQLFacadeSingleInvocationResultCandidateA43V1, error) {
	finalized, finalizeErr := runExactPaidSQLFacadeTransactionCandidateA39V1(ctx, starter, handle)
	if finalizeErr != nil && finalizeErr != errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, finalizeErr
	}
	invocation, invocationErr := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(finalized, finalizeErr)
	if finalizeErr == nil && invocationErr != nil {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
	}
	if finalizeErr == errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 &&
		invocationErr != errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
	}
	complete, bridgeErr := bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(invocation, invocationErr)
	if bridgeErr != nil {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
	}
	result, err := sealExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(complete, invocation)
	if err != nil {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, err
	}
	if invocationErr != nil {
		return result, invocationErr
	}
	return result, nil
}

func sealExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(
	complete exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	invocation exactPaidSQLFacadeInvocationOutcomeCandidateA40V1,
) (exactPaidSQLFacadeSingleInvocationResultCandidateA43V1, error) {
	completeStatus, completeErr := complete.statusCandidateA34V1()
	invocationStatus, _, _, apply, invocationSHA, invocationErr := invocation.snapshotCandidateA40V1()
	if completeErr != nil || invocationErr != nil {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
	}
	switch invocationStatus {
	case exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1,
		exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1:
		completeSHA, completeSHAErr := complete.exactPaidReceiptSHA256CandidateA34V1()
		applySHA, applySHAErr := apply.exactPaidReceiptSHA256CandidateA34V1()
		if completeStatus != WorkflowAppliedExactV2 || completeSHAErr != nil || applySHAErr != nil ||
			subtle.ConstantTimeCompare([]byte(completeSHA), []byte(invocationSHA)) != 1 ||
			subtle.ConstantTimeCompare([]byte(applySHA), []byte(invocationSHA)) != 1 {
			return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
		}
	case exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1:
		if completeStatus != WorkflowUnknownV2 || !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) {
			return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
		}
		if _, err := complete.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
			return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
		}
	default:
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
	}
	value := exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{Complete: complete, Invocation: invocation}
	value.seal = exactPaidSQLFacadeSingleInvocationSealCandidateA43V1(complete.seal, invocation.seal)
	return value, nil
}

func exactPaidSQLFacadeSingleInvocationSealCandidateA43V1(completeSeal, invocationSeal string) string {
	digest := sha256.Sum256([]byte("W2CPAY_V28_EXACT_PAID_SQL_FACADE_SINGLE_INVOCATION_A43\x00" + completeSeal + "\x00" + invocationSeal))
	return hex.EncodeToString(digest[:])
}

func (value exactPaidSQLFacadeSingleInvocationResultCandidateA43V1) snapshotCandidateA43V1() (
	exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	exactPaidSQLFacadeInvocationOutcomeCandidateA40V1,
	error,
) {
	rebuilt, err := sealExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(value.Complete, value.Invocation)
	if err != nil || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{},
			errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1
	}
	return value.Complete, value.Invocation, nil
}

func TestExactPaidSQLFacadeSingleInvocationDriverCandidateA43FreshReplayAndUnknownOneShotV1(t *testing.T) {
	tests := []struct {
		name           string
		commitRequired bool
		commitErr      error
		wantCalls      string
		wantComplete   WorkflowStatusV2
		wantInvocation exactPaidSQLFacadeInvocationStatusCandidateA40V1
		wantErr        error
	}{
		{name: "fresh", commitRequired: true, wantCalls: "begin-pinned-current-primary-serializable,query-a38,commit", wantComplete: WorkflowAppliedExactV2, wantInvocation: exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1},
		{name: "replay", commitRequired: false, wantCalls: "begin-pinned-current-primary-serializable,query-a38,rollback", wantComplete: WorkflowAppliedExactV2, wantInvocation: exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1},
		{name: "unknown", commitRequired: true, commitErr: io.EOF, wantCalls: "begin-pinned-current-primary-serializable,query-a38,commit", wantComplete: WorkflowUnknownV2, wantInvocation: exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1, wantErr: errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handle, starter, _ := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, test.commitRequired)
			starter.tx.commitErr = test.commitErr
			result, err := executeExactPaidSQLFacadeSingleInvocationCandidateA43V1(t.Context(), starter, handle)
			complete, invocation, snapshotErr := result.snapshotCandidateA43V1()
			completeStatus, completeErr := complete.statusCandidateA34V1()
			invocationStatus, _, prior, apply, invocationSHA, invocationErr := invocation.snapshotCandidateA40V1()
			if !sameExactPaidA43Error(err, test.wantErr) || snapshotErr != nil || completeErr != nil || invocationErr != nil ||
				completeStatus != test.wantComplete || invocationStatus != test.wantInvocation ||
				prior != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) || strings.Join(starter.calls, ",") != test.wantCalls {
				t.Fatalf("one-shot path drifted: complete=%s invocation=%d prior=%x sha=%s calls=%v err=%v wantErr=%v snapshot=%v completeErr=%v invocationErr=%v",
					completeStatus, invocationStatus, prior, invocationSHA, starter.calls, err, test.wantErr, snapshotErr, completeErr, invocationErr)
			}
			if test.wantComplete == WorkflowUnknownV2 {
				if !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) {
					t.Fatal("one-shot unknown retained A34 apply evidence")
				}
				if _, err := complete.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
					t.Fatalf("one-shot unknown exposed receipt: %v", err)
				}
			}
		})
	}
}

func sameExactPaidA43Error(got, want error) bool {
	if want == nil {
		return got == nil
	}
	return got == want
}

func TestExactPaidSQLFacadeSingleInvocationDriverCandidateA43FailuresAndTamperFailClosedV1(t *testing.T) {
	handle, starter, _ := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	starter.tx.row.err = errors.New("transport")
	result, err := executeExactPaidSQLFacadeSingleInvocationCandidateA43V1(t.Context(), starter, handle)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1) ||
		!zeroExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(result) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("pre-finalization failure escaped: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	result, err = executeExactPaidSQLFacadeSingleInvocationCandidateA43V1(t.Context(), starter, handle)
	if err != nil {
		t.Fatal(err)
	}
	result.seal = strings.Repeat("0", 64)
	if _, _, err := result.snapshotCandidateA43V1(); !errors.Is(err, errExactPaidSQLFacadeSingleInvocationDriverCandidateA43V1) {
		t.Fatalf("paired seal tamper accepted: %v", err)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	handle, starter, _ = exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	result, err = executeExactPaidSQLFacadeSingleInvocationCandidateA43V1(cancelled, starter, handle)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1) ||
		!zeroExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(result) || len(starter.calls) != 0 {
		t.Fatalf("cancelled invocation entered transaction: result=%+v calls=%v err=%v", result, starter.calls, err)
	}
}

func zeroExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(
	value exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
) bool {
	return zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(value.Complete) &&
		zeroExactPaidSQLFacadeInvocationOutcomeCandidateA41V1(value.Invocation) && value.seal == ""
}

func TestExactPaidSQLFacadeSingleInvocationDriverCandidateA43OrderAndNonactivationV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sql_facade_single_invocation_driver_candidate_a43_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "executeExactPaidSQLFacadeSingleInvocationCandidateA43V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(
		t, source,
		"runExactPaidSQLFacadeTransactionCandidateA39V1",
		"bindExactPaidSQLFacadeProcessInvocationCandidateA41V1",
		"bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1",
	)
	for _, forbidden := range []string{
		"resolveExactPaidSQLFacade", "for {", "go func(", "time.Sleep", "CompleteAndApplyExactPaid",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("A43 one-shot driver acquired resolution, retry, or alternate surface %q", forbidden)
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
			if strings.Contains(string(raw), exactPaidSQLFacadeSingleInvocationDriverCandidateA43V1) ||
				strings.Contains(string(raw), "executeExactPaidSQLFacadeSingleInvocationCandidateA43V1") {
				t.Fatalf("test-only A43 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A43 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_SINGLE_INVOCATION_DRIVER_A43_OK|1")
}
