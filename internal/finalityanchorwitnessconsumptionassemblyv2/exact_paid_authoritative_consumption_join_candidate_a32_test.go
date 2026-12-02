package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const exactPaidAuthoritativeConsumptionJoinCandidateA32V1 = "A32_TEST_ONLY_A25_A30_FRESH_REPLAY_CONFORMANCE_V1"

var errExactPaidAuthoritativeConsumptionJoinCandidateA32V1 = errors.New("exact-paid A32 authoritative consumption join invariant")

type exactPaidAuthoritativeConsumptionPathCandidateA32V1 uint8

const (
	exactPaidAuthoritativeConsumptionFreshCandidateA32V1 exactPaidAuthoritativeConsumptionPathCandidateA32V1 = iota + 1
	exactPaidAuthoritativeConsumptionReplayCandidateA32V1
)

// exactPaidAuthoritativeConsumptionObservationCandidateA32V1 has no caller
// mode or decision. Exact absence of every permanent row selects fresh; exact
// cardinality one for every permanent family selects replay. Partial or mixed
// material refuses before either validator can return authority.
type exactPaidAuthoritativeConsumptionObservationCandidateA32V1 struct {
	Anchor       exactPaidSealedAuthorityAnchorV1
	Materialized *exactPaidGenerationMaterializerCandidateA30ResultV1
	Permanent    exactPaidReplayObservationV1
	LockedTrace  exactPaidLockedFactsTraceV1
}

type exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1 struct {
	path           exactPaidAuthoritativeConsumptionPathCandidateA32V1
	receiptRaw     []byte
	receiptSHA256  string
	commitRequired bool
	writeOrder     []string
}

func (value exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1) snapshotV1() (
	exactPaidAuthoritativeConsumptionPathCandidateA32V1,
	[]byte,
	string,
	bool,
	[]string,
	error,
) {
	receipt, err := ParseCanonicalExactPaidReceiptV1(value.receiptRaw)
	if err != nil {
		return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
	}
	digest, err := receipt.SHA256V1()
	if err != nil || subtle.ConstantTimeCompare([]byte(digest), []byte(value.receiptSHA256)) != 1 {
		return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
	}
	switch value.path {
	case exactPaidAuthoritativeConsumptionFreshCandidateA32V1:
		if !value.commitRequired || len(value.writeOrder) != len(exactPaidGenerationWriteOrderV1) {
			return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
		}
		for index, step := range exactPaidGenerationWriteOrderV1 {
			if value.writeOrder[index] != step {
				return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
			}
		}
	case exactPaidAuthoritativeConsumptionReplayCandidateA32V1:
		if value.commitRequired || len(value.writeOrder) != 0 {
			return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
		}
	default:
		return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
	}
	return value.path, append([]byte(nil), value.receiptRaw...), digest, value.commitRequired,
		append([]string(nil), value.writeOrder...), nil
}

// joinExactPaidAuthoritativeConsumptionCandidateA32V1 is a pure, test-only
// fresh/replay join. Fresh rebinds the A30 materialization to the A21/A22
// sealed anchor and exact absence trace. Replay accepts only the complete
// permanent generation and returns its original receipt with zero writes.
func joinExactPaidAuthoritativeConsumptionCandidateA32V1(
	observed exactPaidAuthoritativeConsumptionObservationCandidateA32V1,
) (exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1, error) {
	permanentCounts := [...]int{
		len(observed.Permanent.Receipts), len(observed.Permanent.PaidInvoices),
		len(observed.Permanent.Allocations), len(observed.Permanent.HistorySets),
		len(observed.Permanent.OutboxSets), len(observed.Permanent.HoldCreations),
		len(observed.Permanent.Acknowledgments),
	}
	permanentAbsent := true
	permanentExact := true
	for _, count := range permanentCounts {
		permanentAbsent = permanentAbsent && count == 0
		permanentExact = permanentExact && count == 1
	}

	if observed.Materialized != nil && permanentAbsent {
		mapped, err := mapV28ExactPaidSealedEffectInvoiceV1(observed.Materialized.Business, observed.Anchor)
		if err != nil || !reflect.DeepEqual(mapped, observed.Materialized.Fields) {
			return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
		}
		plan, err := validateV28ExactPaidFreshSealedEffectInvoiceTraceV1(
			observed.LockedTrace, observed.Materialized.Business, observed.Anchor,
		)
		if err != nil || !reflect.DeepEqual(plan, observed.Materialized.Plan) {
			return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
		}
		receiptRaw, rawErr := plan.Receipt.CanonicalCopyV1()
		receiptSHA, shaErr := plan.Receipt.SHA256V1()
		if rawErr != nil || shaErr != nil {
			return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
		}
		result := exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{
			path:       exactPaidAuthoritativeConsumptionFreshCandidateA32V1,
			receiptRaw: append([]byte(nil), receiptRaw...), receiptSHA256: receiptSHA,
			commitRequired: true, writeOrder: append([]string(nil), plan.WriteOrder[:]...),
		}
		if _, _, _, _, _, err = result.snapshotV1(); err != nil {
			return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, err
		}
		return result, nil
	}

	if observed.Materialized == nil && permanentExact {
		replayed, err := validateV28ExactPaidReplayLockedFactsTraceV1(
			observed.LockedTrace, observed.Anchor, observed.Permanent,
		)
		if err != nil {
			return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
		}
		receiptRaw, receiptSHA, commitRequired, writeOrder, err := replayed.snapshotV1()
		if err != nil || commitRequired || len(writeOrder) != 0 {
			return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
		}
		result := exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{
			path:       exactPaidAuthoritativeConsumptionReplayCandidateA32V1,
			receiptRaw: append([]byte(nil), receiptRaw...), receiptSHA256: receiptSHA,
		}
		if _, _, _, _, _, err = result.snapshotV1(); err != nil {
			return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, err
		}
		return result, nil
	}

	return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
}

// validateExactPaidAuthoritativeFreshJoinCandidateA32V1 prevents a caller from
// substituting the initial A22 DTO for the final A25 reread. The locked value is
// comparator-only: complete.Authority.Anchor and the projection rebuilt from
// complete are the fresh authority passed into the pure join.
func validateExactPaidAuthoritativeFreshJoinCandidateA32V1(
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
	complete exactPaidPostLockCompleteRereadCandidateA25ResultV1,
	materialized exactPaidGenerationMaterializerCandidateA30ResultV1,
	lockedTrace exactPaidLockedFactsTraceV1,
) (exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1, error) {
	if validateExactPaidPostLockCompleteRereadCandidateA25V1(locked, complete) != nil {
		return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
	}
	projection, err := projectExactPaidPostLockSourceFromA25CandidateA23V2(complete)
	if err != nil || !reflect.DeepEqual(projection, materialized.Projection) {
		return exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1{}, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1
	}
	return joinExactPaidAuthoritativeConsumptionCandidateA32V1(
		exactPaidAuthoritativeConsumptionObservationCandidateA32V1{
			Anchor: complete.Authority.Anchor, Materialized: &materialized, LockedTrace: lockedTrace,
		},
	)
}

// validateExactPaidAuthoritativeReplayJoinCandidateA32V1 has no fresh plan,
// clock, or generated identities. A replay is authorized only by the newly
// observed exact permanent generation and its replay locked-facts trace.
func validateExactPaidAuthoritativeReplayJoinCandidateA32V1(
	anchor exactPaidSealedAuthorityAnchorV1,
	permanent exactPaidReplayObservationV1,
	lockedTrace exactPaidLockedFactsTraceV1,
) (exactPaidAuthoritativeConsumptionJoinCandidateA32ResultV1, error) {
	return joinExactPaidAuthoritativeConsumptionCandidateA32V1(
		exactPaidAuthoritativeConsumptionObservationCandidateA32V1{
			Anchor: anchor, Permanent: permanent, LockedTrace: lockedTrace,
		},
	)
}

func exactPaidAuthoritativeConsumptionFreshFixtureCandidateA32V1(
	t *testing.T,
	suffix string,
) exactPaidAuthoritativeConsumptionObservationCandidateA32V1 {
	t.Helper()
	base := exactPaidGenerationPlanFixtureV1(t)
	business := exactPaidGenerationBusinessFieldsFromPlanV1(base)
	anchor := exactPaidSealedAuthorityFixtureV1(t, suffix, business)
	fields, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := buildV28ExactPaidGenerationPlanV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	materialized := &exactPaidGenerationMaterializerCandidateA30ResultV1{
		Business: business, Fields: fields, Plan: plan,
	}
	return exactPaidAuthoritativeConsumptionObservationCandidateA32V1{
		Anchor: anchor, Materialized: materialized,
		LockedTrace: exactPaidLockedFactsTraceFixtureV1(fields),
	}
}

func TestExactPaidAuthoritativeConsumptionJoinCandidateA32FreshAndReplayV1(t *testing.T) {
	fresh := exactPaidAuthoritativeConsumptionFreshFixtureCandidateA32V1(t, "a32-fresh")
	joined, err := joinExactPaidAuthoritativeConsumptionCandidateA32V1(fresh)
	path, raw, digest, commitRequired, writes, snapshotErr := joined.snapshotV1()
	if err != nil || snapshotErr != nil || path != exactPaidAuthoritativeConsumptionFreshCandidateA32V1 ||
		len(raw) == 0 || digest == "" || !commitRequired || len(writes) != len(exactPaidGenerationWriteOrderV1) {
		t.Fatalf("fresh join drifted: path=%d raw=%d digest=%s commit=%t writes=%v err=%v snapshot=%v",
			path, len(raw), digest, commitRequired, writes, err, snapshotErr)
	}
	receipt, err := ParseCanonicalExactPaidReceiptV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	receiptFields, err := receipt.FieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	storedFields, storedErr := fresh.Anchor.Stored.FieldsV2()
	consumedSHA, consumedErr := fresh.Anchor.Consumed.SHA256V2()
	if storedErr != nil || consumedErr != nil || receiptFields.StoredConsumptionOutcomeSHA256 != storedFields.OutcomeSHA256 ||
		receiptFields.ConsumedFenceSHA256 != consumedSHA {
		t.Fatal("fresh join receipt lost A21 StoredConsumption or ConsumedFence authority")
	}

	anchor, observed, expectedRaw, expectedSHA := exactPaidReplayFixtureV1(t, "a32-replay", nil)
	replay := exactPaidAuthoritativeConsumptionObservationCandidateA32V1{
		Anchor: anchor, Permanent: observed,
		LockedTrace: exactPaidReplayLockedFactsTraceFixtureV1(t, anchor, observed),
	}
	joined, err = validateExactPaidAuthoritativeReplayJoinCandidateA32V1(
		replay.Anchor, replay.Permanent, replay.LockedTrace,
	)
	path, raw, digest, commitRequired, writes, snapshotErr = joined.snapshotV1()
	if err != nil || snapshotErr != nil || path != exactPaidAuthoritativeConsumptionReplayCandidateA32V1 ||
		commitRequired || len(writes) != 0 || !bytes.Equal(raw, expectedRaw) || digest != expectedSHA {
		t.Fatalf("replay join drifted: path=%d digest=%s commit=%t writes=%v err=%v snapshot=%v",
			path, digest, commitRequired, writes, err, snapshotErr)
	}
	raw[0] ^= 1
	_, secondRaw, secondSHA, _, _, err := joined.snapshotV1()
	if err != nil || bytes.Equal(raw, secondRaw) || secondSHA != expectedSHA {
		t.Fatal("join result did not retain an immutable receipt copy")
	}
}

func TestExactPaidAuthoritativeConsumptionJoinCandidateA32RejectsMixedPartialAndSplicedV1(t *testing.T) {
	fresh := exactPaidAuthoritativeConsumptionFreshFixtureCandidateA32V1(t, "a32-refuse-fresh")
	replayAnchor, replayObserved, _, _ := exactPaidReplayFixtureV1(t, "a32-refuse-replay", nil)
	replayTrace := exactPaidReplayLockedFactsTraceFixtureV1(t, replayAnchor, replayObserved)

	cases := map[string]exactPaidAuthoritativeConsumptionObservationCandidateA32V1{
		"empty": {},
		"mixed fresh replay": {
			Anchor: fresh.Anchor, Materialized: fresh.Materialized,
			Permanent: replayObserved, LockedTrace: fresh.LockedTrace,
		},
		"partial replay": {
			Anchor:      replayAnchor,
			Permanent:   exactPaidReplayObservationV1{Receipts: replayObserved.Receipts},
			LockedTrace: replayTrace,
		},
		"fresh with replay residue": {
			Anchor: fresh.Anchor, Materialized: fresh.Materialized,
			LockedTrace: replayTrace,
		},
		"replay with fresh absence": {
			Anchor: replayAnchor, Permanent: replayObserved,
			LockedTrace: exactPaidLockedFactsTraceFixtureV1(fresh.Materialized.Fields),
		},
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := joinExactPaidAuthoritativeConsumptionCandidateA32V1(value); !errors.Is(err, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1) {
				t.Fatalf("join accepted %s: %v", name, err)
			}
		})
	}

	splicedAnchor := fresh
	splicedAnchor.Anchor = exactPaidSealedAuthorityAnchorV1{}
	if _, err := joinExactPaidAuthoritativeConsumptionCandidateA32V1(splicedAnchor); !errors.Is(err, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1) {
		t.Fatalf("join accepted zero sealed anchor: %v", err)
	}
	splicedPlan := exactPaidAuthoritativeConsumptionFreshFixtureCandidateA32V1(t, "a32-spliced-plan")
	splicedPlan.Materialized.Plan.WriteOrder[0], splicedPlan.Materialized.Plan.WriteOrder[1] =
		splicedPlan.Materialized.Plan.WriteOrder[1], splicedPlan.Materialized.Plan.WriteOrder[0]
	if _, err := joinExactPaidAuthoritativeConsumptionCandidateA32V1(splicedPlan); !errors.Is(err, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1) {
		t.Fatalf("join accepted A30 plan splice: %v", err)
	}
}

func TestExactPaidAuthoritativeConsumptionJoinCandidateA32ShapeAndNonactivationV1(t *testing.T) {
	if exactPaidAuthoritativeConsumptionJoinCandidateA32V1 != "A32_TEST_ONLY_A25_A30_FRESH_REPLAY_CONFORMANCE_V1" {
		t.Fatal("candidate A32 identity drifted")
	}
	typeOf := reflect.TypeOf(exactPaidAuthoritativeConsumptionObservationCandidateA32V1{})
	for _, forbiddenField := range []string{"Mode", "Decision", "Branch", "SQL", "Transaction", "Callback", "Receipt"} {
		if _, exists := typeOf.FieldByName(forbiddenField); exists {
			t.Fatalf("candidate A32 accepts caller path or physical authority: %s", forbiddenField)
		}
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_authoritative_consumption_join_candidate_a32_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "joinExactPaidAuthoritativeConsumptionCandidateA32V1")
	for _, required := range []string{
		"mapV28ExactPaidSealedEffectInvoiceV1", "validateV28ExactPaidFreshSealedEffectInvoiceTraceV1",
		"validateV28ExactPaidReplayLockedFactsTraceV1", "replayed.snapshotV1",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("candidate A32 lost authoritative join anchor %q", required)
		}
	}
	freshSource := exactPaidFunctionSourceCandidateA18V1(t, path, "validateExactPaidAuthoritativeFreshJoinCandidateA32V1")
	for _, required := range []string{
		"validateExactPaidPostLockCompleteRereadCandidateA25V1", "projectExactPaidPostLockSourceFromA25CandidateA23V2",
		"complete.Authority.Anchor", "joinExactPaidAuthoritativeConsumptionCandidateA32V1",
	} {
		if !strings.Contains(freshSource, required) {
			t.Fatalf("candidate A32 fresh join lost final A25 authority %q", required)
		}
	}
	for _, forbidden := range []string{
		"pgx", "QueryRow(", ".Query(", ".Exec(", ".Commit(", "time.Now(", "go func(",
		"INSERT ", "UPDATE ", "DELETE ", "apply_or_resolve_v28_exact_paid_v1",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A32 acquired SQL, writer, retry, or production authority %q", forbidden)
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
			if strings.Contains(string(raw), exactPaidAuthoritativeConsumptionJoinCandidateA32V1) ||
				strings.Contains(string(raw), "joinExactPaidAuthoritativeConsumptionCandidateA32V1") {
				t.Fatalf("test-only A32 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
