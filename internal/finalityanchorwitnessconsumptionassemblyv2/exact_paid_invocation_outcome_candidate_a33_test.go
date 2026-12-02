package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exactPaidInvocationOutcomeCandidateA33V1 = "A33_TEST_ONLY_A31_COMMIT_UNKNOWN_NEW_INVOCATION_A32_REPLAY_V1"

var errExactPaidInvocationOutcomeCandidateA33V1 = errors.New("exact-paid A33 invocation outcome invariant")

type exactPaidInvocationTokenCandidateA33V1 = exactPaidWholeTransactionInvocationCandidateA31V1

type exactPaidInvocationOutcomeStatusCandidateA33V1 uint8

const (
	exactPaidInvocationFreshCommittedCandidateA33V1 exactPaidInvocationOutcomeStatusCandidateA33V1 = iota + 1
	exactPaidInvocationCommitUnknownCandidateA33V1
	exactPaidInvocationReplayResolvedCandidateA33V1
)

// exactPaidInvocationOutcomeCandidateA33ResultV1 is a test-only conformance
// value. UNKNOWN retains only a private receipt digest so a later independent
// replay cannot resolve it with a cross-generation permanent receipt.
type exactPaidInvocationOutcomeCandidateA33ResultV1 struct {
	status        exactPaidInvocationOutcomeStatusCandidateA33V1
	invocation    exactPaidInvocationTokenCandidateA33V1
	receiptRaw    []byte
	receiptSHA256 string
}

func (value exactPaidInvocationOutcomeCandidateA33ResultV1) snapshotV1() (
	exactPaidInvocationOutcomeStatusCandidateA33V1,
	[]byte,
	string,
	error,
) {
	if value.invocation == (exactPaidInvocationTokenCandidateA33V1{}) {
		return 0, nil, "", errExactPaidInvocationOutcomeCandidateA33V1
	}
	digestBytes, err := hex.DecodeString(value.receiptSHA256)
	if err != nil || len(digestBytes) != 32 {
		return 0, nil, "", errExactPaidInvocationOutcomeCandidateA33V1
	}
	switch value.status {
	case exactPaidInvocationCommitUnknownCandidateA33V1:
		if len(value.receiptRaw) != 0 {
			return 0, nil, "", errExactPaidInvocationOutcomeCandidateA33V1
		}
		return value.status, nil, value.receiptSHA256, nil
	case exactPaidInvocationFreshCommittedCandidateA33V1, exactPaidInvocationReplayResolvedCandidateA33V1:
		receipt, parseErr := ParseCanonicalExactPaidReceiptV1(value.receiptRaw)
		if parseErr != nil {
			return 0, nil, "", errExactPaidInvocationOutcomeCandidateA33V1
		}
		digest, digestErr := receipt.SHA256V1()
		if digestErr != nil || subtle.ConstantTimeCompare([]byte(digest), []byte(value.receiptSHA256)) != 1 {
			return 0, nil, "", errExactPaidInvocationOutcomeCandidateA33V1
		}
		return value.status, append([]byte(nil), value.receiptRaw...), digest, nil
	default:
		return 0, nil, "", errExactPaidInvocationOutcomeCandidateA33V1
	}
}

// acknowledgeExactPaidFreshCommitCandidateA33V1 is called only after the A31
// transaction owner has an acknowledged successful commit. It does not commit,
// retry, resolve, or expose a transaction capability.
func acknowledgeExactPaidFreshCommitCandidateA33V1(
	committed exactPaidWholeTransactionResultCandidateA31V1,
	joined exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1,
) (exactPaidInvocationOutcomeCandidateA33ResultV1, error) {
	path, receiptRaw, receiptSHA, commitRequired, writeOrder, err := joined.snapshotV1()
	if err != nil || committed.Invocation == (exactPaidWholeTransactionInvocationCandidateA31V1{}) ||
		committed.unknownSeal != "" || committed.Attempts == 0 ||
		!exactPaidWholeTransactionArtifactExactA31V1(committed.JoinA32, committed.Attempts, "authoritative-consumption-join-a32") ||
		subtle.ConstantTimeCompare([]byte(committed.JoinA32.ReceiptSHA256), []byte(receiptSHA)) != 1 ||
		path != exactPaidAuthoritativeConsumptionFreshCandidateA32V1 || !commitRequired ||
		len(writeOrder) != len(exactPaidGenerationWriteOrderV1) {
		return exactPaidInvocationOutcomeCandidateA33ResultV1{}, errExactPaidInvocationOutcomeCandidateA33V1
	}
	result := exactPaidInvocationOutcomeCandidateA33ResultV1{
		status: exactPaidInvocationFreshCommittedCandidateA33V1, invocation: committed.Invocation,
		receiptRaw: append([]byte(nil), receiptRaw...), receiptSHA256: receiptSHA,
	}
	if _, _, _, err = result.snapshotV1(); err != nil {
		return exactPaidInvocationOutcomeCandidateA33ResultV1{}, err
	}
	return result, nil
}

// recordExactPaidFreshCommitUnknownCandidateA33V1 accepts only A31's classified
// commit-ambiguity error. It returns no receipt bytes and performs no internal
// resolution; a new caller invocation must observe permanent facts through A32.
func recordExactPaidFreshCommitUnknownCandidateA33V1(
	unknown exactPaidWholeTransactionResultCandidateA31V1,
	commitErr error,
) (exactPaidInvocationOutcomeCandidateA33ResultV1, error) {
	invocation, _, receiptSHA, err := exactPaidWholeTransactionCommitUnknownSnapshotCandidateA31V1(unknown, commitErr)
	if err != nil {
		return exactPaidInvocationOutcomeCandidateA33ResultV1{}, errExactPaidInvocationOutcomeCandidateA33V1
	}
	result := exactPaidInvocationOutcomeCandidateA33ResultV1{
		status: exactPaidInvocationCommitUnknownCandidateA33V1, invocation: invocation,
		receiptSHA256: receiptSHA,
	}
	if _, _, _, err = result.snapshotV1(); err != nil {
		return exactPaidInvocationOutcomeCandidateA33ResultV1{}, err
	}
	return result, nil
}

// resolveExactPaidUnknownByReplayCandidateA33V1 requires a distinct invocation
// token and an A32 replay result with the exact receipt digest hidden by the
// earlier UNKNOWN. Replay carries no commit and no business write order.
func resolveExactPaidUnknownByReplayCandidateA33V1(
	unknown exactPaidInvocationOutcomeCandidateA33ResultV1,
	newInvocation exactPaidInvocationTokenCandidateA33V1,
	replayed exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1,
) (exactPaidInvocationOutcomeCandidateA33ResultV1, error) {
	status, raw, expectedSHA, err := unknown.snapshotV1()
	if err != nil || status != exactPaidInvocationCommitUnknownCandidateA33V1 || len(raw) != 0 ||
		newInvocation == (exactPaidInvocationTokenCandidateA33V1{}) || newInvocation == unknown.invocation {
		return exactPaidInvocationOutcomeCandidateA33ResultV1{}, errExactPaidInvocationOutcomeCandidateA33V1
	}
	path, receiptRaw, receiptSHA, commitRequired, writeOrder, err := replayed.snapshotV1()
	if err != nil || path != exactPaidAuthoritativeConsumptionReplayCandidateA32V1 || commitRequired ||
		len(writeOrder) != 0 || subtle.ConstantTimeCompare([]byte(receiptSHA), []byte(expectedSHA)) != 1 {
		return exactPaidInvocationOutcomeCandidateA33ResultV1{}, errExactPaidInvocationOutcomeCandidateA33V1
	}
	result := exactPaidInvocationOutcomeCandidateA33ResultV1{
		status: exactPaidInvocationReplayResolvedCandidateA33V1, invocation: newInvocation,
		receiptRaw: append([]byte(nil), receiptRaw...), receiptSHA256: receiptSHA,
	}
	if _, _, _, err = result.snapshotV1(); err != nil {
		return exactPaidInvocationOutcomeCandidateA33ResultV1{}, err
	}
	return result, nil
}

func exactPaidInvocationTokenFixtureCandidateA33V1(value byte) exactPaidInvocationTokenCandidateA33V1 {
	var token exactPaidInvocationTokenCandidateA33V1
	token[len(token)-1] = value
	return token
}

func TestExactPaidInvocationOutcomeCandidateA33FreshUnknownAndNewReplayV1(t *testing.T) {
	fresh := exactPaidAuthoritativeConsumptionFreshFixtureCandidateA32V1(t, "a33-converge")
	joinedFresh, err := joinExactPaidAuthoritativeConsumptionCandidateA32V1(fresh)
	if err != nil {
		t.Fatal(err)
	}
	first := exactPaidInvocationTokenFixtureCandidateA33V1(1)
	_, _, freshSHA, _, _, err := joinedFresh.snapshotV1()
	if err != nil {
		t.Fatal(err)
	}
	committedA31 := committedA31FixtureCandidateA33V1(t, first, freshSHA)
	committed, err := acknowledgeExactPaidFreshCommitCandidateA33V1(committedA31, joinedFresh)
	committedStatus, committedRaw, committedSHA, snapshotErr := committed.snapshotV1()
	if err != nil || snapshotErr != nil || committedStatus != exactPaidInvocationFreshCommittedCandidateA33V1 ||
		len(committedRaw) == 0 || committedSHA == "" {
		t.Fatalf("acknowledged fresh outcome drifted: status=%d raw=%d sha=%s err=%v snapshot=%v",
			committedStatus, len(committedRaw), committedSHA, err, snapshotErr)
	}

	unknownA31, unknownCommitErr := unknownA31FixtureCandidateA33V1(t, first, freshSHA)
	unknown, err := recordExactPaidFreshCommitUnknownCandidateA33V1(unknownA31, unknownCommitErr)
	unknownStatus, unknownRaw, unknownSHA, snapshotErr := unknown.snapshotV1()
	if err != nil || snapshotErr != nil || unknownStatus != exactPaidInvocationCommitUnknownCandidateA33V1 ||
		len(unknownRaw) != 0 || unknownSHA != committedSHA {
		t.Fatalf("unknown fresh outcome drifted: status=%d raw=%d sha=%s err=%v snapshot=%v",
			unknownStatus, len(unknownRaw), unknownSHA, err, snapshotErr)
	}

	anchor, permanent, expectedRaw, expectedSHA := exactPaidReplayFixtureV1(t, "a33-converge", nil)
	joinedReplay, err := validateExactPaidAuthoritativeReplayJoinCandidateA32V1(
		anchor, permanent, exactPaidReplayLockedFactsTraceFixtureV1(t, anchor, permanent),
	)
	if err != nil || expectedSHA != committedSHA {
		t.Fatalf("fresh/replay fixture did not converge: fresh=%s replay=%s err=%v", committedSHA, expectedSHA, err)
	}
	resolved, err := resolveExactPaidUnknownByReplayCandidateA33V1(
		unknown, exactPaidInvocationTokenFixtureCandidateA33V1(2), joinedReplay,
	)
	resolvedStatus, resolvedRaw, resolvedSHA, snapshotErr := resolved.snapshotV1()
	if err != nil || snapshotErr != nil || resolvedStatus != exactPaidInvocationReplayResolvedCandidateA33V1 ||
		!bytes.Equal(resolvedRaw, expectedRaw) || resolvedSHA != expectedSHA {
		t.Fatalf("new-invocation replay did not resolve UNKNOWN: status=%d sha=%s err=%v snapshot=%v",
			resolvedStatus, resolvedSHA, err, snapshotErr)
	}
	resolvedRaw[0] ^= 1
	_, immutableRaw, _, err := resolved.snapshotV1()
	if err != nil || bytes.Equal(resolvedRaw, immutableRaw) {
		t.Fatal("A33 replay outcome did not retain an immutable receipt copy")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_INVOCATION_OUTCOME_A33_OK|1")
}

func TestExactPaidInvocationOutcomeCandidateA33RejectsSameInvocationAndCrossReceiptV1(t *testing.T) {
	fresh := exactPaidAuthoritativeConsumptionFreshFixtureCandidateA32V1(t, "a33-refuse")
	joinedFresh, err := joinExactPaidAuthoritativeConsumptionCandidateA32V1(fresh)
	if err != nil {
		t.Fatal(err)
	}
	first := exactPaidInvocationTokenFixtureCandidateA33V1(1)
	_, _, freshSHA, _, _, err := joinedFresh.snapshotV1()
	if err != nil {
		t.Fatal(err)
	}
	unknownA31, unknownCommitErr := unknownA31FixtureCandidateA33V1(t, first, freshSHA)
	unknown, err := recordExactPaidFreshCommitUnknownCandidateA33V1(unknownA31, unknownCommitErr)
	if err != nil {
		t.Fatal(err)
	}
	anchor, permanent, _, _ := exactPaidReplayFixtureV1(t, "a33-refuse", nil)
	joinedReplay, err := validateExactPaidAuthoritativeReplayJoinCandidateA32V1(
		anchor, permanent, exactPaidReplayLockedFactsTraceFixtureV1(t, anchor, permanent),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = resolveExactPaidUnknownByReplayCandidateA33V1(unknown, first, joinedReplay); !errors.Is(err, errExactPaidInvocationOutcomeCandidateA33V1) {
		t.Fatalf("A33 accepted same-invocation replay: %v", err)
	}
	crossAnchor, crossPermanent, _, _ := exactPaidReplayFixtureV1(t, "a33-cross-receipt", nil)
	crossReplay, err := validateExactPaidAuthoritativeReplayJoinCandidateA32V1(
		crossAnchor, crossPermanent, exactPaidReplayLockedFactsTraceFixtureV1(t, crossAnchor, crossPermanent),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = resolveExactPaidUnknownByReplayCandidateA33V1(
		unknown, exactPaidInvocationTokenFixtureCandidateA33V1(2), crossReplay,
	); !errors.Is(err, errExactPaidInvocationOutcomeCandidateA33V1) {
		t.Fatalf("A33 accepted cross-receipt resolution: %v", err)
	}
	if _, err = resolveExactPaidUnknownByReplayCandidateA33V1(
		unknown, exactPaidInvocationTokenFixtureCandidateA33V1(2), joinedFresh,
	); !errors.Is(err, errExactPaidInvocationOutcomeCandidateA33V1) {
		t.Fatalf("A33 accepted fresh output as replay resolution: %v", err)
	}
	if _, err = recordExactPaidFreshCommitUnknownCandidateA33V1(unknownA31, errors.New("transport")); !errors.Is(err, errExactPaidInvocationOutcomeCandidateA33V1) {
		t.Fatalf("A33 accepted unclassified commit error: %v", err)
	}
	if _, err = recordExactPaidFreshCommitUnknownCandidateA33V1(
		exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionCommitUnknownA31V1,
	); !errors.Is(err, errExactPaidInvocationOutcomeCandidateA33V1) {
		t.Fatalf("A33 accepted an arbitrary sentinel without sealed A31 outcome: %v", err)
	}
	splicedUnknown := unknownA31
	splicedUnknown.JoinA32.Attempt++
	if _, err = recordExactPaidFreshCommitUnknownCandidateA33V1(splicedUnknown, unknownCommitErr); !errors.Is(err, errExactPaidInvocationOutcomeCandidateA33V1) {
		t.Fatalf("A33 accepted a cross-attempt A31/A32 splice: %v", err)
	}
	committedA31 := committedA31FixtureCandidateA33V1(t, first, freshSHA)
	if _, err = acknowledgeExactPaidFreshCommitCandidateA33V1(committedA31, joinedReplay); !errors.Is(err, errExactPaidInvocationOutcomeCandidateA33V1) {
		t.Fatalf("A33 acknowledged a replay as a fresh commit: %v", err)
	}
}

func committedA31FixtureCandidateA33V1(
	t *testing.T,
	invocation exactPaidInvocationTokenCandidateA33V1,
	receiptSHA string,
) exactPaidWholeTransactionResultCandidateA31V1 {
	t.Helper()
	starter := exactPaidWholeTransactionFakeStarterA31V1()
	starter.invocation = invocation
	starter.joinSHA256 = receiptSHA
	result, err := runExactPaidWholeTransactionRetryCandidateA31V1(t.Context(), starter)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func unknownA31FixtureCandidateA33V1(
	t *testing.T,
	invocation exactPaidInvocationTokenCandidateA33V1,
	receiptSHA string,
) (exactPaidWholeTransactionResultCandidateA31V1, error) {
	t.Helper()
	starter := exactPaidWholeTransactionFakeStarterA31V1()
	starter.invocation = invocation
	starter.joinSHA256 = receiptSHA
	starter.errors[1] = map[string]error{"commit": io.EOF}
	result, err := runExactPaidWholeTransactionRetryCandidateA31V1(t.Context(), starter)
	if !errors.Is(err, errExactPaidWholeTransactionCommitUnknownA31V1) {
		t.Fatalf("A31 did not return a commit-unknown outcome: %v", err)
	}
	return result, err
}

func TestExactPaidInvocationOutcomeCandidateA33ShapeAndNonactivationV1(t *testing.T) {
	if exactPaidInvocationOutcomeCandidateA33V1 != "A33_TEST_ONLY_A31_COMMIT_UNKNOWN_NEW_INVOCATION_A32_REPLAY_V1" {
		t.Fatal("candidate A33 identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_invocation_outcome_candidate_a33_test.go")
	for _, functionName := range []string{
		"acknowledgeExactPaidFreshCommitCandidateA33V1",
		"recordExactPaidFreshCommitUnknownCandidateA33V1",
		"resolveExactPaidUnknownByReplayCandidateA33V1",
	} {
		source := exactPaidFunctionSourceCandidateA18V1(t, path, functionName)
		for _, forbidden := range []string{
			"pgx", "QueryRow(", ".Query(", ".Exec(", ".Commit(", ".Rollback(",
			"INSERT ", "UPDATE ", "DELETE ", "for {", "go func(", "CompleteAndApply",
		} {
			if strings.Contains(source, forbidden) {
				t.Fatalf("candidate A33 acquired SQL, transaction, retry, or production authority %q", forbidden)
			}
		}
	}
	a31Path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_whole_transaction_retry_candidate_a31_test.go")
	a31Source := exactPaidFunctionSourceCandidateA18V1(t, a31Path, "runExactPaidWholeTransactionRetryCandidateA31V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(
		t, a31Source, "JoinAuthoritativeConsumptionA32V1", "ForceDeferredConstraintsV1", "CommitV1",
	)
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
			if strings.Contains(string(raw), exactPaidInvocationOutcomeCandidateA33V1) ||
				strings.Contains(string(raw), "resolveExactPaidUnknownByReplayCandidateA33V1") {
				t.Fatalf("test-only A33 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
