package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exactPaidSQLFacadeInvocationResolutionCandidateA40V1 = "A40_TEST_ONLY_A39_DISTINCT_INVOCATION_EXACT_REPLAY_RESOLUTION_V1"

var errExactPaidSQLFacadeInvocationResolutionCandidateA40V1 = errors.New("exact-paid A40 SQL facade invocation resolution invariant")

type exactPaidSQLFacadeInvocationTokenCandidateA40V1 = exactPaidInvocationTokenCandidateA33V1

type exactPaidSQLFacadeInvocationStatusCandidateA40V1 uint8

const (
	exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1 exactPaidSQLFacadeInvocationStatusCandidateA40V1 = iota + 1
	exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1
	exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1
	exactPaidSQLFacadeInvocationUnknownResolvedCandidateA40V1
)

// exactPaidSQLFacadeInvocationOutcomeCandidateA40V1 binds A39 finalization to
// one invocation identity. UNKNOWN retains no A34 receipt. A resolved outcome
// seals both distinct invocation identities and the exact replay receipt SHA.
type exactPaidSQLFacadeInvocationOutcomeCandidateA40V1 struct {
	status          exactPaidSQLFacadeInvocationStatusCandidateA40V1
	invocation      exactPaidSQLFacadeInvocationTokenCandidateA40V1
	priorInvocation exactPaidSQLFacadeInvocationTokenCandidateA40V1
	apply           exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1
	receiptSHA      string
	seal            string
}

func bindExactPaidSQLFacadeInvocationCandidateA40V1(
	invocation exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	finalized exactPaidSQLFacadeTransactionOutcomeCandidateA39V1,
	finalizeErr error,
) (exactPaidSQLFacadeInvocationOutcomeCandidateA40V1, error) {
	if invocation == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
	}
	kind, apply, receiptSHA, err := finalized.snapshotCandidateA39V1()
	if err != nil {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
	}
	var status exactPaidSQLFacadeInvocationStatusCandidateA40V1
	switch {
	case kind == exactPaidSQLFacadeFreshCommittedCandidateA39V1 && finalizeErr == nil:
		status = exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1
	case kind == exactPaidSQLFacadeReplayObservedCandidateA39V1 && finalizeErr == nil:
		status = exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1
	case kind == exactPaidSQLFacadeCommitUnknownCandidateA39V1 && finalizeErr == errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1:
		status = exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1
	default:
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
	}
	return sealExactPaidSQLFacadeInvocationOutcomeCandidateA40V1(
		status, invocation, exactPaidSQLFacadeInvocationTokenCandidateA40V1{}, apply, receiptSHA,
	)
}

// resolveExactPaidSQLFacadeUnknownCandidateA40V1 is semantic only. The caller
// must separately execute A39 under a new invocation; this function accepts
// only its acknowledged replay outcome and performs no SQL or retry itself.
func resolveExactPaidSQLFacadeUnknownCandidateA40V1(
	unknown exactPaidSQLFacadeInvocationOutcomeCandidateA40V1,
	newInvocation exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	replayed exactPaidSQLFacadeTransactionOutcomeCandidateA39V1,
	replayErr error,
) (exactPaidSQLFacadeInvocationOutcomeCandidateA40V1, error) {
	status, oldInvocation, priorInvocation, _, expectedSHA, err := unknown.snapshotCandidateA40V1()
	if err != nil || status != exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1 ||
		priorInvocation != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) ||
		newInvocation == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) || newInvocation == oldInvocation || replayErr != nil {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
	}
	kind, apply, receiptSHA, err := replayed.snapshotCandidateA39V1()
	if err != nil || kind != exactPaidSQLFacadeReplayObservedCandidateA39V1 ||
		subtle.ConstantTimeCompare([]byte(receiptSHA), []byte(expectedSHA)) != 1 {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
	}
	return sealExactPaidSQLFacadeInvocationOutcomeCandidateA40V1(
		exactPaidSQLFacadeInvocationUnknownResolvedCandidateA40V1,
		newInvocation,
		oldInvocation,
		apply,
		receiptSHA,
	)
}

func sealExactPaidSQLFacadeInvocationOutcomeCandidateA40V1(
	status exactPaidSQLFacadeInvocationStatusCandidateA40V1,
	invocation exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	priorInvocation exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	apply exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	receiptSHA string,
) (exactPaidSQLFacadeInvocationOutcomeCandidateA40V1, error) {
	if invocation == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) || !validExactPaidDigestV1(receiptSHA) {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
	}
	switch status {
	case exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1, exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1:
		if priorInvocation != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) ||
			!exactPaidA40ApplyMatchesReceiptSHA(apply, receiptSHA) {
			return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
		}
	case exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1:
		if priorInvocation != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) ||
			!zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) {
			return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
		}
	case exactPaidSQLFacadeInvocationUnknownResolvedCandidateA40V1:
		if priorInvocation == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) || priorInvocation == invocation ||
			!exactPaidA40ApplyMatchesReceiptSHA(apply, receiptSHA) {
			return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
		}
	default:
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
	}
	value := exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{
		status: status, invocation: invocation, priorInvocation: priorInvocation, apply: apply, receiptSHA: receiptSHA,
	}
	value.seal = exactPaidSQLFacadeInvocationSealCandidateA40V1(status, invocation, priorInvocation, receiptSHA)
	return value, nil
}

func exactPaidA40ApplyMatchesReceiptSHA(
	apply exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	receiptSHA string,
) bool {
	gotSHA, err := apply.exactPaidReceiptSHA256CandidateA34V1()
	return err == nil && subtle.ConstantTimeCompare([]byte(gotSHA), []byte(receiptSHA)) == 1
}

func exactPaidSQLFacadeInvocationSealCandidateA40V1(
	status exactPaidSQLFacadeInvocationStatusCandidateA40V1,
	invocation exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	priorInvocation exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	receiptSHA string,
) string {
	material := append([]byte("W2CPAY_V28_EXACT_PAID_SQL_FACADE_INVOCATION_A40\x00"+string(rune(status))+"\x00"), invocation[:]...)
	material = append(material, 0)
	material = append(material, priorInvocation[:]...)
	material = append(material, 0)
	material = append(material, receiptSHA...)
	digest := sha256.Sum256(material)
	return hex.EncodeToString(digest[:])
}

func (value exactPaidSQLFacadeInvocationOutcomeCandidateA40V1) snapshotCandidateA40V1() (
	exactPaidSQLFacadeInvocationStatusCandidateA40V1,
	exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	string,
	error,
) {
	rebuilt, err := sealExactPaidSQLFacadeInvocationOutcomeCandidateA40V1(
		value.status, value.invocation, value.priorInvocation, value.apply, value.receiptSHA,
	)
	if err != nil || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 {
		return 0, exactPaidSQLFacadeInvocationTokenCandidateA40V1{}, exactPaidSQLFacadeInvocationTokenCandidateA40V1{},
			exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, "", errExactPaidSQLFacadeInvocationResolutionCandidateA40V1
	}
	return value.status, value.invocation, value.priorInvocation, value.apply, value.receiptSHA, nil
}

func exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(
	t *testing.T,
	commitRequired bool,
	commitErr error,
) (exactPaidSQLFacadeTransactionOutcomeCandidateA39V1, error) {
	t.Helper()
	handle, starter, _ := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, commitRequired)
	starter.tx.commitErr = commitErr
	return runExactPaidSQLFacadeTransactionCandidateA39V1(t.Context(), starter, handle)
}

func TestExactPaidSQLFacadeInvocationResolutionCandidateA40BindsFinalizedVariantsV1(t *testing.T) {
	fresh, freshErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, nil)
	replay, replayErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, false, nil)
	unknown, unknownErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, io.EOF)
	if freshErr != nil || replayErr != nil || !errors.Is(unknownErr, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) {
		t.Fatalf("A39 fixtures drifted: fresh=%v replay=%v unknown=%v", freshErr, replayErr, unknownErr)
	}
	tests := []struct {
		name        string
		finalized   exactPaidSQLFacadeTransactionOutcomeCandidateA39V1
		finalizeErr error
		want        exactPaidSQLFacadeInvocationStatusCandidateA40V1
	}{
		{name: "fresh", finalized: fresh, want: exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1},
		{name: "replay", finalized: replay, want: exactPaidSQLFacadeInvocationReplayObservedCandidateA40V1},
		{name: "unknown", finalized: unknown, finalizeErr: unknownErr, want: exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			token := exactPaidInvocationTokenFixtureCandidateA33V1(byte(index + 1))
			bound, err := bindExactPaidSQLFacadeInvocationCandidateA40V1(token, test.finalized, test.finalizeErr)
			status, invocation, prior, apply, _, snapshotErr := bound.snapshotCandidateA40V1()
			if err != nil || snapshotErr != nil || status != test.want || invocation != token ||
				prior != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) {
				t.Fatalf("bound variant drifted: status=%d invocation=%x prior=%x err=%v snapshot=%v", status, invocation, prior, err, snapshotErr)
			}
			if test.want == exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1 {
				if !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) {
					t.Fatal("unknown binding retained receipt evidence")
				}
			} else if _, err := apply.exactPaidReceiptSHA256CandidateA34V1(); err != nil {
				t.Fatalf("final exact binding lost A34 evidence: %v", err)
			}
		})
	}
}

func TestExactPaidSQLFacadeInvocationResolutionCandidateA40RequiresDistinctExactReplayV1(t *testing.T) {
	unknownA39, unknownErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, io.EOF)
	first := exactPaidInvocationTokenFixtureCandidateA33V1(1)
	unknown, err := bindExactPaidSQLFacadeInvocationCandidateA40V1(first, unknownA39, unknownErr)
	if err != nil {
		t.Fatal(err)
	}
	replayA39, replayErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, false, nil)
	second := exactPaidInvocationTokenFixtureCandidateA33V1(2)
	resolved, err := resolveExactPaidSQLFacadeUnknownCandidateA40V1(unknown, second, replayA39, replayErr)
	status, invocation, prior, apply, resolvedSHA, snapshotErr := resolved.snapshotCandidateA40V1()
	applySHA, applyErr := apply.exactPaidReceiptSHA256CandidateA34V1()
	if err != nil || snapshotErr != nil || applyErr != nil ||
		status != exactPaidSQLFacadeInvocationUnknownResolvedCandidateA40V1 || invocation != second || prior != first ||
		resolvedSHA != applySHA {
		t.Fatalf("distinct replay resolution drifted: status=%d invocation=%x prior=%x sha=%s apply=%s err=%v snapshot=%v applyErr=%v", status, invocation, prior, resolvedSHA, applySHA, err, snapshotErr, applyErr)
	}
}

func TestExactPaidSQLFacadeInvocationResolutionCandidateA40RejectsSplicesAndTamperV1(t *testing.T) {
	unknownA39, unknownErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, io.EOF)
	freshA39, _ := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, nil)
	replayA39, _ := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, false, nil)
	first := exactPaidInvocationTokenFixtureCandidateA33V1(1)
	second := exactPaidInvocationTokenFixtureCandidateA33V1(2)
	unknown, err := bindExactPaidSQLFacadeInvocationCandidateA40V1(first, unknownA39, unknownErr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolveExactPaidSQLFacadeUnknownCandidateA40V1(unknown, first, replayA39, nil); !errors.Is(err, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1) {
		t.Fatalf("same invocation resolved unknown: %v", err)
	}
	if _, err := resolveExactPaidSQLFacadeUnknownCandidateA40V1(unknown, second, freshA39, nil); !errors.Is(err, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1) {
		t.Fatalf("fresh result resolved unknown: %v", err)
	}
	crossFields := exactPaidReceiptFixtureV1()
	crossFields.PaidPayloadSHA256 = strings.Repeat("8", 64)
	crossReceipt, err := NewExactPaidReceiptV1(crossFields)
	if err != nil {
		t.Fatal(err)
	}
	crossApplyResult, err := newExactPaidCompleteAndApplyExactPaidCandidateA34V1(crossReceipt)
	if err != nil {
		t.Fatal(err)
	}
	crossApply, err := bridgeExactPaidCompleteAndApplyReceiptCandidateA34V1(crossApplyResult)
	if err != nil {
		t.Fatal(err)
	}
	crossSHA, _ := crossReceipt.SHA256V1()
	crossReplay, err := sealExactPaidSQLFacadeTransactionOutcomeCandidateA39V1(
		exactPaidSQLFacadeReplayObservedCandidateA39V1, crossApply, crossSHA,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolveExactPaidSQLFacadeUnknownCandidateA40V1(unknown, second, crossReplay, nil); !errors.Is(err, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1) {
		t.Fatalf("cross-receipt replay resolved unknown: %v", err)
	}
	if _, err := resolveExactPaidSQLFacadeUnknownCandidateA40V1(unknown, second, replayA39, errors.New("replay")); !errors.Is(err, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1) {
		t.Fatalf("errored replay resolved unknown: %v", err)
	}
	if _, err := bindExactPaidSQLFacadeInvocationCandidateA40V1(first, unknownA39, nil); !errors.Is(err, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1) {
		t.Fatalf("unknown without exact sentinel accepted: %v", err)
	}
	if _, err := bindExactPaidSQLFacadeInvocationCandidateA40V1(first, freshA39, unknownErr); !errors.Is(err, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1) {
		t.Fatalf("fresh result with unknown sentinel accepted: %v", err)
	}

	resolved, err := resolveExactPaidSQLFacadeUnknownCandidateA40V1(unknown, second, replayA39, nil)
	if err != nil {
		t.Fatal(err)
	}
	resolved.priorInvocation = second
	if _, _, _, _, _, err := resolved.snapshotCandidateA40V1(); !errors.Is(err, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1) {
		t.Fatalf("invocation splice accepted: %v", err)
	}
	resolved, _ = resolveExactPaidSQLFacadeUnknownCandidateA40V1(unknown, second, replayA39, nil)
	resolved.receiptSHA = strings.Repeat("0", 64)
	if _, _, _, _, _, err := resolved.snapshotCandidateA40V1(); !errors.Is(err, errExactPaidSQLFacadeInvocationResolutionCandidateA40V1) {
		t.Fatalf("receipt splice accepted: %v", err)
	}
}

func TestExactPaidSQLFacadeInvocationResolutionCandidateA40RemainsSemanticAndTestOnlyV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sql_facade_invocation_resolution_candidate_a40_test.go")
	for _, functionName := range []string{
		"bindExactPaidSQLFacadeInvocationCandidateA40V1",
		"resolveExactPaidSQLFacadeUnknownCandidateA40V1",
	} {
		source := exactPaidFunctionSourceCandidateA18V1(t, path, functionName)
		for _, forbidden := range []string{
			"QueryRow(", ".Query(", ".Exec(", ".Commit(", ".Rollback(",
			"runExactPaidSQLFacadeTransactionCandidateA39V1", "for {", "go func(",
		} {
			if strings.Contains(source, forbidden) {
				t.Fatalf("A40 semantic resolver acquired SQL, transaction, or retry authority %q", forbidden)
			}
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
			if strings.Contains(string(raw), exactPaidSQLFacadeInvocationResolutionCandidateA40V1) ||
				strings.Contains(string(raw), "resolveExactPaidSQLFacadeUnknownCandidateA40V1") {
				t.Fatalf("test-only A40 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A40 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_INVOCATION_RESOLUTION_A40_OK|1")
}
