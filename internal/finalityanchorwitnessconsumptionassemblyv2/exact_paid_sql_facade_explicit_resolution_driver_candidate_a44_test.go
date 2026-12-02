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

const exactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1 = "A44_TEST_ONLY_A43_UNKNOWN_A39_A41_A42_EXPLICIT_ONE_REPLAY_TRANSACTION_V1"

var errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1 = errors.New("exact-paid A44 SQL facade explicit resolution driver invariant")

// exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1 binds the sealed
// prior UNKNOWN to the distinct, process-owned replay invocation and its one
// A34 exact response. The prior response remains receipt-free.
type exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1 struct {
	PriorUnknown exactPaidSQLFacadeSingleInvocationResultCandidateA43V1
	Complete     exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1
	Invocation   exactPaidSQLFacadeInvocationOutcomeCandidateA40V1
	seal         string
}

// resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1 is a separate
// caller-triggered operation after A43 returned UNKNOWN. It validates that
// sealed UNKNOWN before beginning exactly one new A39 transaction. Only an
// exact replay can resolve it; this function contains no loop or automatic
// second transaction.
func resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(
	ctx context.Context,
	starter exactPaidSQLFacadeTransactionStarterCandidateA39V1,
	handle workflow.EffectHandleV2,
	prior exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
) (exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1, error) {
	_, unknown, err := exactPaidSQLFacadePriorUnknownCandidateA44V1(prior)
	if err != nil {
		return exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1{}, err
	}
	replayed, replayErr := runExactPaidSQLFacadeTransactionCandidateA39V1(ctx, starter, handle)
	if replayErr != nil {
		return exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1{}, replayErr
	}
	resolved, err := resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1(unknown, replayed, nil)
	if err != nil {
		return exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1{}, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1
	}
	complete, err := bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1(resolved, nil)
	if err != nil {
		return exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1{}, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1
	}
	return sealExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(prior, complete, resolved)
}

func exactPaidSQLFacadePriorUnknownCandidateA44V1(
	prior exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
) (exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1, exactPaidSQLFacadeInvocationOutcomeCandidateA40V1, error) {
	complete, unknown, err := prior.snapshotCandidateA43V1()
	if err != nil {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{},
			errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1
	}
	completeStatus, completeErr := complete.statusCandidateA34V1()
	unknownStatus, _, priorInvocation, apply, _, unknownErr := unknown.snapshotCandidateA40V1()
	if completeErr != nil || unknownErr != nil || completeStatus != WorkflowUnknownV2 ||
		unknownStatus != exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1 ||
		priorInvocation != (exactPaidSQLFacadeInvocationTokenCandidateA40V1{}) ||
		!zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(apply) {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{},
			errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1
	}
	if _, err := complete.exactPaidReceiptSHA256CandidateA34V1(); !errors.Is(err, errExactPaidCompleteAndApplyReceiptBridgeCandidateA34V1) {
		return exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{}, exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{},
			errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1
	}
	return complete, unknown, nil
}

func sealExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(
	prior exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
	complete exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	resolved exactPaidSQLFacadeInvocationOutcomeCandidateA40V1,
) (exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1, error) {
	_, unknown, err := exactPaidSQLFacadePriorUnknownCandidateA44V1(prior)
	if err != nil {
		return exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1{}, err
	}
	_, oldInvocation, _, _, unknownSHA, unknownErr := unknown.snapshotCandidateA40V1()
	resolvedStatus, newInvocation, resolvedPrior, apply, resolvedSHA, resolvedErr := resolved.snapshotCandidateA40V1()
	completeStatus, completeErr := complete.statusCandidateA34V1()
	completeSHA, completeSHAErr := complete.exactPaidReceiptSHA256CandidateA34V1()
	applySHA, applySHAErr := apply.exactPaidReceiptSHA256CandidateA34V1()
	if unknownErr != nil || resolvedErr != nil || completeErr != nil || completeSHAErr != nil || applySHAErr != nil ||
		resolvedStatus != exactPaidSQLFacadeInvocationUnknownResolvedCandidateA40V1 ||
		completeStatus != WorkflowAppliedExactV2 || newInvocation == oldInvocation || resolvedPrior != oldInvocation ||
		subtle.ConstantTimeCompare([]byte(unknownSHA), []byte(resolvedSHA)) != 1 ||
		subtle.ConstantTimeCompare([]byte(completeSHA), []byte(resolvedSHA)) != 1 ||
		subtle.ConstantTimeCompare([]byte(applySHA), []byte(resolvedSHA)) != 1 {
		return exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1{}, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1
	}
	value := exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1{
		PriorUnknown: prior,
		Complete:     complete,
		Invocation:   resolved,
	}
	value.seal = exactPaidSQLFacadeExplicitResolutionSealCandidateA44V1(prior.seal, complete.seal, resolved.seal)
	return value, nil
}

func exactPaidSQLFacadeExplicitResolutionSealCandidateA44V1(priorSeal, completeSeal, resolvedSeal string) string {
	digest := sha256.Sum256([]byte("W2CPAY_V28_EXACT_PAID_SQL_FACADE_EXPLICIT_RESOLUTION_A44\x00" + priorSeal + "\x00" + completeSeal + "\x00" + resolvedSeal))
	return hex.EncodeToString(digest[:])
}

func (value exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1) snapshotCandidateA44V1() (
	exactPaidSQLFacadeSingleInvocationResultCandidateA43V1,
	exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1,
	exactPaidSQLFacadeInvocationOutcomeCandidateA40V1,
	error,
) {
	rebuilt, err := sealExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(value.PriorUnknown, value.Complete, value.Invocation)
	if err != nil || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 {
		return exactPaidSQLFacadeSingleInvocationResultCandidateA43V1{}, exactPaidCompleteAndApplyBridgeOutcomeCandidateA34V1{},
			exactPaidSQLFacadeInvocationOutcomeCandidateA40V1{}, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1
	}
	return value.PriorUnknown, value.Complete, value.Invocation, nil
}

func exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(
	t *testing.T,
) (workflow.EffectHandleV2, exactPaidSQLFacadeSingleInvocationResultCandidateA43V1) {
	t.Helper()
	handle, starter, _ := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	starter.tx.commitErr = io.EOF
	prior, err := executeExactPaidSQLFacadeSingleInvocationCandidateA43V1(t.Context(), starter, handle)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) {
		t.Fatalf("A43 unknown fixture drifted: %v", err)
	}
	return handle, prior
}

func TestExactPaidSQLFacadeExplicitResolutionDriverCandidateA44ResolvesOneExactReplayV1(t *testing.T) {
	handle, prior := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)
	_, priorInvocation, err := exactPaidSQLFacadePriorUnknownCandidateA44V1(prior)
	if err != nil {
		t.Fatal(err)
	}
	_, oldToken, _, _, priorSHA, err := priorInvocation.snapshotCandidateA40V1()
	if err != nil {
		t.Fatal(err)
	}
	starter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err := resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(t.Context(), starter, handle, prior)
	sealedPrior, complete, resolved, snapshotErr := result.snapshotCandidateA44V1()
	completeStatus, completeErr := complete.statusCandidateA34V1()
	completeSHA, completeSHAErr := complete.exactPaidReceiptSHA256CandidateA34V1()
	resolvedStatus, newToken, resolvedPrior, _, resolvedSHA, resolvedErr := resolved.snapshotCandidateA40V1()
	priorComplete, priorAfter, priorSnapshotErr := sealedPrior.snapshotCandidateA43V1()
	priorCompleteStatus, priorCompleteErr := priorComplete.statusCandidateA34V1()
	priorAfterStatus, priorAfterToken, _, priorAfterApply, priorAfterSHA, priorAfterErr := priorAfter.snapshotCandidateA40V1()
	if err != nil || snapshotErr != nil || completeErr != nil || completeSHAErr != nil || resolvedErr != nil ||
		priorSnapshotErr != nil || priorCompleteErr != nil || priorAfterErr != nil ||
		completeStatus != WorkflowAppliedExactV2 || resolvedStatus != exactPaidSQLFacadeInvocationUnknownResolvedCandidateA40V1 ||
		newToken == oldToken || resolvedPrior != oldToken || completeSHA != priorSHA || resolvedSHA != priorSHA ||
		priorCompleteStatus != WorkflowUnknownV2 || priorAfterStatus != exactPaidSQLFacadeInvocationCommitUnknownCandidateA40V1 ||
		priorAfterToken != oldToken || priorAfterSHA != priorSHA || !zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(priorAfterApply) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("explicit replay resolution drifted: complete=%s resolved=%d tokens=%x/%x/%x sha=%s/%s/%s prior=%s/%d calls=%v errs=%v/%v/%v/%v/%v/%v/%v/%v",
			completeStatus, resolvedStatus, oldToken, newToken, resolvedPrior, completeSHA, resolvedSHA, priorSHA,
			priorCompleteStatus, priorAfterStatus, starter.calls, err, snapshotErr, completeErr, completeSHAErr,
			resolvedErr, priorSnapshotErr, priorCompleteErr, priorAfterErr)
	}
}

func TestExactPaidSQLFacadeExplicitResolutionDriverCandidateA44RefusesInvalidPriorBeforeBeginV1(t *testing.T) {
	handle, freshStarter, _ := exactPaidSQLFacadeTransactionStarterFixtureCandidateA39V1(t, true)
	fresh, err := executeExactPaidSQLFacadeSingleInvocationCandidateA43V1(t.Context(), freshStarter, handle)
	if err != nil {
		t.Fatal(err)
	}
	replayStarter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err := resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(t.Context(), replayStarter, handle, fresh)
	if !errors.Is(err, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1) ||
		!zeroExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(result) || len(replayStarter.calls) != 0 {
		t.Fatalf("fresh prior entered resolution transaction: result=%+v calls=%v err=%v", result, replayStarter.calls, err)
	}

	handle, prior := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)
	prior.seal = strings.Repeat("0", 64)
	replayStarter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err = resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(t.Context(), replayStarter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1) ||
		!zeroExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(result) || len(replayStarter.calls) != 0 {
		t.Fatalf("tampered prior entered resolution transaction: result=%+v calls=%v err=%v", result, replayStarter.calls, err)
	}
}

func TestExactPaidSQLFacadeExplicitResolutionDriverCandidateA44OneShotFailuresFailClosedV1(t *testing.T) {
	handle, prior := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	starter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err := resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(cancelled, starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionInvariantCandidateA39V1) ||
		!zeroExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(result) || len(starter.calls) != 0 {
		t.Fatalf("cancelled resolution entered transaction: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	starter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	starter.tx.row.err = errors.New("transport")
	result, err = resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(t.Context(), starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionUnavailableCandidateA39V1) ||
		!zeroExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(result) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("resolution query failure escaped: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	starter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, true)
	result, err = resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(t.Context(), starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1) ||
		!zeroExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(result) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,commit" {
		t.Fatalf("fresh result resolved prior unknown: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	starter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, true)
	starter.tx.commitErr = io.EOF
	result, err = resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(t.Context(), starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeTransactionCommitUnknownCandidateA39V1) ||
		!zeroExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(result) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,commit" {
		t.Fatalf("second commit unknown retried or exposed result: result=%+v calls=%v err=%v", result, starter.calls, err)
	}
}

func TestExactPaidSQLFacadeExplicitResolutionDriverCandidateA44RejectsCrossReceiptAndTamperV1(t *testing.T) {
	handle, prior := exactPaidSQLFacadeUnknownSingleInvocationFixtureCandidateA44V1(t)
	starter := exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	fields := exactPaidReceiptFixtureV1()
	root, effectID, err := handle.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	fields.BusinessRootID, fields.EffectID = root, effectID
	fields.PaidPayloadSHA256 = strings.Repeat("8", 64)
	crossReceipt, err := NewExactPaidReceiptV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	starter.tx.row.value.ReceiptRaw, _ = crossReceipt.CanonicalCopyV1()
	result, err := resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(t.Context(), starter, handle, prior)
	if !errors.Is(err, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1) ||
		!zeroExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(result) ||
		strings.Join(starter.calls, ",") != "begin-pinned-current-primary-serializable,query-a38,rollback" {
		t.Fatalf("cross-receipt replay resolved unknown: result=%+v calls=%v err=%v", result, starter.calls, err)
	}

	starter = exactPaidSQLFacadeTransactionStarterFixtureOnlyCandidateA39V1(t, handle, false)
	result, err = resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1(t.Context(), starter, handle, prior)
	if err != nil {
		t.Fatal(err)
	}
	result.seal = strings.Repeat("0", 64)
	if _, _, _, err := result.snapshotCandidateA44V1(); !errors.Is(err, errExactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1) {
		t.Fatalf("A44 result tamper accepted: %v", err)
	}
}

func zeroExactPaidSQLFacadeExplicitResolutionResultCandidateA44V1(
	value exactPaidSQLFacadeExplicitResolutionResultCandidateA44V1,
) bool {
	return zeroExactPaidSQLFacadeSingleInvocationResultCandidateA43V1(value.PriorUnknown) &&
		zeroExactPaidCompleteAndApplyOutcomeCandidateA39V1(value.Complete) &&
		zeroExactPaidSQLFacadeInvocationOutcomeCandidateA41V1(value.Invocation) && value.seal == ""
}

func TestExactPaidSQLFacadeExplicitResolutionDriverCandidateA44OrderAndNonactivationV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sql_facade_explicit_resolution_driver_candidate_a44_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(
		t, source,
		"exactPaidSQLFacadePriorUnknownCandidateA44V1",
		"runExactPaidSQLFacadeTransactionCandidateA39V1",
		"resolveExactPaidSQLFacadeProcessInvocationCandidateA41V1",
		"bridgeExactPaidCompleteAndApplyInvocationCandidateA42V1",
	)
	for _, forbidden := range []string{
		"executeExactPaidSQLFacadeSingleInvocationCandidateA43V1", "bindExactPaidSQLFacadeProcessInvocationCandidateA41V1",
		"for {", "go func(", "time.Sleep", "CompleteAndApplyExactPaid",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("A44 explicit resolver acquired automatic invocation, retry, or alternate surface %q", forbidden)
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
			if strings.Contains(string(raw), exactPaidSQLFacadeExplicitResolutionDriverCandidateA44V1) ||
				strings.Contains(string(raw), "resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1") {
				t.Fatalf("test-only A44 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("A44 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_SQL_FACADE_EXPLICIT_RESOLUTION_DRIVER_A44_OK|1")
}
