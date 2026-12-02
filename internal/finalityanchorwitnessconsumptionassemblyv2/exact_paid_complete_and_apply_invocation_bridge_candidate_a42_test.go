package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exactPaidCompleteAndApplyInvocationBridgeCandidateA42V1 = "A42_TEST_ONLY_A40_FINALIZED_INVOCATION_TO_SINGLE_A34_OUTCOME_V1"

var errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1 = errors.New("exact-paid A42 CompleteAndApply invocation bridge invariant")

// bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1 is the final
// semantic boundary between process-owned invocation state and A34's single
// CompleteAndApply outcome. It performs no SQL, transaction, retry or runtime
// dispatch. Commit-unknown is deliberately reduced to a receipt-free UNKNOWN.
func bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(
	invocation exactPaidSQLFacadeInvocationOutcomeCandidateA40V1,
	invocationErr error,
) (exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1, error) {
	status, _, _, apply, _, err := invocation.snapshotCandidateA40V1()
	if err != nil {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1
	}
	switch status {
	case exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1,
		exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1,
		exactPaidSQLFacadeInvocationUnknownResolvedCandidateA40V1:
		if invocationErr != nil {
			return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1
		}
		kind, workflowStatus, raw, _, err := apply.snapshotCandidateA34V1()
		if err != nil || kind != exactPaidCompleteAndApplyExactPaidCandidateA34V1 || workflowStatus != WorkflowAppliedExactV2 {
			return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1
		}
		receipt, err := ParseCanonicalExactPaidReceiptV1(raw)
		if err != nil {
			return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1
		}
		result, err := newExactPaidCompleteAndApplyExactPaidCandidateA34V1(receipt)
		if err != nil {
			return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1
		}
		return bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(result)
	case exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1:
		if invocationErr != errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 ||
			!zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) {
			return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1
		}
		result, err := newExactPaidCompleteAndApplyTerminalCandidateA34V1(WorkflowUnknownV2)
		if err != nil {
			return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1
		}
		return bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(result)
	default:
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1
	}
}

func exactPaidInvocationVariantsFixtureCandidateA42V1(t *testing.T) map[string]struct {
	invocation exactPaidSQLFacadeInvocationOutcomeCandidateA40V1
	err        error
	wantStatus WorkflowStatusV2
	wantSHA    string
} {
	t.Helper()
	freshA39, err := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(freshA39, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, freshSHA, _ := fresh.snapshotCandidateA40V1()

	replayA39, err := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(replayA39, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, replaySHA, _ := replay.snapshotCandidateA40V1()

	unknownA39, unknownFinalizeErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, io.EOF)
	unknown, unknownErr := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(unknownA39, unknownFinalizeErr)
	if !errors.Is(unknownErr, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) {
		t.Fatal(unknownErr)
	}
	resolved, err := resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1(unknown, replayA39, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, resolvedSHA, _ := resolved.snapshotCandidateA40V1()

	return map[string]struct {
		invocation exactPaidSQLFacadeInvocationOutcomeCandidateA40V1
		err        error
		wantStatus WorkflowStatusV2
		wantSHA    string
	}{
		"fresh":    {invocation: fresh, wantStatus: WorkflowAppliedExactV2, wantSHA: freshSHA},
		"replay":   {invocation: replay, wantStatus: WorkflowAppliedExactV2, wantSHA: replaySHA},
		"resolved": {invocation: resolved, wantStatus: WorkflowAppliedExactV2, wantSHA: resolvedSHA},
		"unknown":  {invocation: unknown, err: unknownErr, wantStatus: WorkflowUnknownV2},
	}
}

func TestExactPaidCompleteAndApplyInvocationBridgeCandidateA42MapsFinalizedVariantsV1(t *testing.T) {
	for name, test := range exactPaidInvocationVariantsFixtureCandidateA42V1(t) {
		t.Run(name, func(t *testing.T) {
			outcome, err := bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(test.invocation, test.err)
			status, statusErr := outcome.statusCandidateA34V1()
			if err != nil || statusErr != nil || status != test.wantStatus {
				t.Fatalf("variant mapping drifted: status=%s want=%s err=%v statusErr=%v", status, test.wantStatus, err, statusErr)
			}
			if test.wantStatus == WorkflowUnknownV2 {
				if _, err := outcome.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
					t.Fatalf("commit unknown exposed exact receipt: %v", err)
				}
				if _, err := outcome.genericReceiptCandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
					t.Fatalf("commit unknown exposed generic receipt: %v", err)
				}
				return
			}
			sha, shaErr := outcome.exactPaidReceiptSHA256CandidateA34V1()
			if shaErr != nil || sha != test.wantSHA {
				t.Fatalf("exact receipt evidence changed: sha=%s want=%s err=%v", sha, test.wantSHA, shaErr)
			}
			if _, err := outcome.genericReceiptCandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
				t.Fatalf("exact receipt crossed into generic ABI: %v", err)
			}
		})
	}
}

func TestExactPaidCompleteAndApplyInvocationBridgeCandidateA42RejectsStatusErrorAndSealSplicesV1(t *testing.T) {
	variants := exactPaidInvocationVariantsFixtureCandidateA42V1(t)
	fresh := variants["fresh"]
	if outcome, err := bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(fresh.invocation, errors.New("caller")); !errors.Is(err, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1) || !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(outcome) {
		t.Fatalf("fresh with error accepted: outcome=%+v err=%v", outcome, err)
	}
	unknown := variants["unknown"]
	if outcome, err := bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(unknown.invocation, nil); !errors.Is(err, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1) || !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(outcome) {
		t.Fatalf("unknown without exact sentinel accepted: outcome=%+v err=%v", outcome, err)
	}
	if outcome, err := bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(
		unknown.invocation, errors.Join(errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1, errors.New("mixed")),
	); !errors.Is(err, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1) || !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(outcome) {
		t.Fatalf("mixed unknown error tree accepted: outcome=%+v err=%v", outcome, err)
	}
	tampered := fresh.invocation
	tampered.seal = strings.Repeat("0", 64)
	if outcome, err := bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(tampered, nil); !errors.Is(err, errExactPaidCompleteAndApplyInvocationBridgeCandidateA42V1) || !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(outcome) {
		t.Fatalf("tampered invocation accepted: outcome=%+v err=%v", outcome, err)
	}
}

func TestExactPaidCompleteAndApplyInvocationBridgeCandidateA42KeepsSingleSurfaceAndRemainsTestOnlyV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_complete_and_apply_invocation_bridge_candidate_a42_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1")
	for _, forbidden := range []string{
		"QueryRow(", ".Query(", ".Exec(", ".Commit(", ".Rollback(", "crypto/rand", "for {", "go func(",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("A42 bridge acquired SQL, transaction, identity, or retry authority %q", forbidden)
		}
	}
	workflowSource, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "workflow.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(workflowSource), "func (coordinator *WorkflowCoordinatorV2) CompleteAndApply(") != 1 ||
		strings.Contains(string(workflowSource), "CompleteAndApplyExactPaid") {
		t.Fatal("A42 candidate changed or duplicated the production CompleteAndApply surface")
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A42 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_COMPLETE_AND_APPLY_INVOCATION_BRIDGE_A42_OK|1")
}
