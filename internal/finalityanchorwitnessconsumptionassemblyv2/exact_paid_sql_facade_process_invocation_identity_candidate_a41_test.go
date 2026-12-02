package finalityanchorwitnessconsumptionassemblyv2

import (
	cryptorand "crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1 = "A41_TEST_ONLY_CRYPTOGRAPHIC_PROCESS_OWNED_INVOCATION_IDENTITIES_V1"

var errExactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1 = errors.New("exact-paid A41 process invocation identity invariant")

// newExactPaidSQLFacadeProcessInvocationTokenCandidateA41V1 has no caller
// input. The token is process-local control evidence and never becomes a SQL
// argument, business identifier, replay key, or receipt field.
func newExactPaidSQLFacadeProcessInvocationTokenCandidateA41V1() (
	exactPaidSQLFacadeInvocationTokenCandidateA40V1,
	error,
) {
	var token exactPaidSQLFacadeInvocationTokenCandidateA40V1
	if _, err := io.ReadFull(cryptorand.Reader, token[:]); err != nil ||
		token == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) {
		return exactPaidSQLFacadeInvocationTokenCandidateA40V1{}, errExactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1
	}
	return token, nil
}

// bindExactPaidSQLFacadeProcessInvocationCandidateA41V1 removes A40's token
// parameter from the future caller boundary. A valid commit-unknown remains an
// error outcome, while its sealed A40 evidence is retained for a later call.
func bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(
	finalized exactPaidSQLFacadeTransactionOutcomeCandidateA39V1,
	finalizeErr error,
) (exactPaidSQLFacadeInvocationOutcomeCandidateA40V1, error) {
	token, err := newExactPaidSQLFacadeProcessInvocationTokenCandidateA41V1()
	if err != nil {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, err
	}
	bound, err := bindExactPaidSQLFacadeInvocationCandidateA40V1(token, finalized, finalizeErr)
	if err != nil {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1
	}
	if finalizeErr == errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1 {
		return bound, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1
	}
	if finalizeErr != nil {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1
	}
	return bound, nil
}

// resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1 always issues a
// new identity internally before applying A40's exact replay comparator.
func resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1(
	unknown exactPaidSQLFacadeInvocationOutcomeCandidateA40V1,
	replayed exactPaidSQLFacadeTransactionOutcomeCandidateA39V1,
	replayErr error,
) (exactPaidSQLFacadeInvocationOutcomeCandidateA40V1, error) {
	token, err := newExactPaidSQLFacadeProcessInvocationTokenCandidateA41V1()
	if err != nil {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, err
	}
	resolved, err := resolveExactPaidSQLFacadeUnknownCandidateA40V1(unknown, token, replayed, replayErr)
	if err != nil {
		return exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1
	}
	return resolved, nil
}

func TestExactPaidSQLFacadeProcessInvocationIdentityCandidateA41IsNonzeroAndUniqueV1(t *testing.T) {
	seen := make(map[exactPaidSQLFacadeInvocationTokenCandidateA40V1]struct{}, 64)
	for index := 0; index < 64; index++ {
		token, err := newExactPaidSQLFacadeProcessInvocationTokenCandidateA41V1()
		if err != nil || token == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) {
			t.Fatalf("token %d invalid: %x err=%v", index, token, err)
		}
		if _, duplicate := seen[token]; duplicate {
			t.Fatalf("process invocation token repeated at %d", index)
		}
		seen[token] = struct{}{}
	}
}

func TestExactPaidSQLFacadeProcessInvocationIdentityCandidateA41BindsWithoutCallerTokenV1(t *testing.T) {
	freshA39, err := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(freshA39, nil)
	firstStatus, firstToken, firstPrior, _, firstSHA, firstSnapshotErr := first.snapshotCandidateA40V1()
	second, err2 := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(freshA39, nil)
	secondStatus, secondToken, secondPrior, _, secondSHA, secondSnapshotErr := second.snapshotCandidateA40V1()
	if err != nil || err2 != nil || firstSnapshotErr != nil || secondSnapshotErr != nil ||
		firstStatus != exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1 ||
		secondStatus != exactPaidSQLFacadeInvocationFreshCommittedCandidateA40V1 ||
		firstToken == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) || firstToken == secondToken ||
		firstPrior != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) ||
		secondPrior != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) || firstSHA != secondSHA {
		t.Fatalf("process-owned binding drifted: first=%d/%x/%x/%s second=%d/%x/%x/%s errs=%v/%v/%v/%v",
			firstStatus, firstToken, firstPrior, firstSHA, secondStatus, secondToken, secondPrior, secondSHA,
			err, err2, firstSnapshotErr, secondSnapshotErr)
	}
}

func TestExactPaidSQLFacadeProcessInvocationIdentityCandidateA41UnknownUsesNewOwnedResolutionTokenV1(t *testing.T) {
	unknownA39, unknownErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, io.EOF)
	unknown, err := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(unknownA39, unknownErr)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) {
		t.Fatalf("commit unknown classification lost: %v", err)
	}
	unknownStatus, unknownToken, _, unknownApply, unknownSHA, snapshotErr := unknown.snapshotCandidateA40V1()
	if snapshotErr != nil || unknownStatus != exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1 ||
		unknownToken == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) ||
		!zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(unknownApply) {
		t.Fatalf("owned unknown drifted: status=%d token=%x sha=%s err=%v", unknownStatus, unknownToken, unknownSHA, snapshotErr)
	}
	replayA39, replayErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, false, nil)
	resolved, err := resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1(unknown, replayA39, replayErr)
	status, resolvedToken, priorToken, apply, resolvedSHA, resolvedSnapshotErr := resolved.snapshotCandidateA40V1()
	applySHA, applyErr := apply.exactPaidReceiptSHA256CandidateA34V1()
	if err != nil || resolvedSnapshotErr != nil || applyErr != nil ||
		status != exactPaidSQLFacadeInvocationUnknownResolvedCandidateA40V1 || resolvedToken == unknownToken ||
		priorToken != unknownToken || resolvedSHA != unknownSHA || applySHA != unknownSHA {
		t.Fatalf("owned resolution drifted: status=%d token=%x prior=%x sha=%s/%s/%s errs=%v/%v/%v",
			status, resolvedToken, priorToken, resolvedSHA, unknownSHA, applySHA, err, resolvedSnapshotErr, applyErr)
	}
}

func TestExactPaidSQLFacadeProcessInvocationIdentityCandidateA41RejectsInvalidFinalizationV1(t *testing.T) {
	freshA39, err := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(freshA39, errors.New("caller")); !errors.Is(err, errExactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1) || !zeroExactPaidSQLFacadeInvocationOutcomeCandidateA41V1(outcome) {
		t.Fatalf("mismatched finalization accepted: outcome=%+v err=%v", outcome, err)
	}

	unknownA39, unknownErr := exactPaidSQLFacadeFinalizedFixtureCandidateA40V1(t, true, io.EOF)
	unknown, err := bindExactPaidSQLFacadeProcessInvocationCandidateA41V1(unknownA39, unknownErr)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) {
		t.Fatal(err)
	}
	if outcome, err := resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1(unknown, freshA39, nil); !errors.Is(err, errExactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1) || !zeroExactPaidSQLFacadeInvocationOutcomeCandidateA41V1(outcome) {
		t.Fatalf("fresh result resolved unknown: outcome=%+v err=%v", outcome, err)
	}
}

func zeroExactPaidSQLFacadeInvocationOutcomeCandidateA41V1(
	value exactPaidSQLFacadeInvocationOutcomeCandidateA40V1,
) bool {
	return value.status == 0 && value.invocation == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) &&
		value.priorInvocation == (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) &&
		zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(value.apply) && value.receiptSHA == "" && value.seal == ""
}

func TestExactPaidSQLFacadeProcessInvocationIdentityCandidateA41RemainsProcessOwnedAndTestOnlyV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sql_facade_process_invocation_identity_candidate_a41_test.go")
	for _, functionName := range []string{
		"bindExactPaidSQLFacadeProcessInvocationCandidateA41V1",
		"resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1",
	} {
		source := exactPaidFunctionSourceCandidateA18V1(t, path, functionName)
		for _, forbidden := range []string{
			"invocation exactPaidSQLFacadeInvocationToken", "newInvocation exactPaidSQLFacadeInvocationToken",
			"QueryRow(", ".Query(", ".Exec(", ".Commit(", ".Rollback(", "for {", "go func(",
		} {
			if strings.Contains(source, forbidden) {
				t.Fatalf("A41 process-owned wrapper acquired caller token, SQL, transaction, or retry authority %q", forbidden)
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
			if strings.Contains(string(raw), exactPaidSQLFacadeProcessInvocationIdentityCandidateA41V1) ||
				strings.Contains(string(raw), "bindExactPaidSQLFacadeProcessInvocationCandidateA41V1") {
				t.Fatalf("test-only A41 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A41 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_PROCESS_INVOCATION_IDENTITY_A41_OK|1")
}
