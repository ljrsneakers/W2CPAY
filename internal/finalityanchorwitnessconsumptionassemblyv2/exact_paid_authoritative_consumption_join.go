package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/subtle"
	"errors"
	"reflect"
)

var errExactPaidAuthoritativeConsumptionJoinV1 = errors.New("exact-paid authoritative consumption join invariant")

type exactPaidAuthoritativeConsumptionPathV1 uint8

const (
	exactPaidAuthoritativeConsumptionFreshV1 exactPaidAuthoritativeConsumptionPathV1 = iota + 1
	exactPaidAuthoritativeConsumptionReplayV1
)

type exactPaidAuthoritativeConsumptionObservationV1 struct {
	anchor       exactPaidSealedAuthorityAnchorV1
	materialized *exactPaidGenerationMaterializerResultV1
	permanent    exactPaidReplayObservationV1
	lockedTrace  exactPaidLockedFactsTraceV1
}

type exactPaidAuthoritativeConsumptionJoinResultV1 struct {
	path           exactPaidAuthoritativeConsumptionPathV1
	receiptRaw     []byte
	receiptSHA256  string
	commitRequired bool
	writeOrder     []string
}

func (value exactPaidAuthoritativeConsumptionJoinResultV1) snapshotV1() (
	exactPaidAuthoritativeConsumptionPathV1,
	[]byte,
	string,
	bool,
	[]string,
	error,
) {
	receipt, err := ParseCanonicalExactPaidReceiptV1(value.receiptRaw)
	if err != nil {
		return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinV1
	}
	digest, err := receipt.SHA256V1()
	if err != nil || subtle.ConstantTimeCompare([]byte(digest), []byte(value.receiptSHA256)) != 1 {
		return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinV1
	}
	switch value.path {
	case exactPaidAuthoritativeConsumptionFreshV1:
		if !value.commitRequired || len(value.writeOrder) != len(exactPaidGenerationWriteOrderV1) {
			return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinV1
		}
		for index, step := range exactPaidGenerationWriteOrderV1 {
			if value.writeOrder[index] != step {
				return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinV1
			}
		}
	case exactPaidAuthoritativeConsumptionReplayV1:
		if value.commitRequired || len(value.writeOrder) != 0 {
			return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinV1
		}
	default:
		return 0, nil, "", false, nil, errExactPaidAuthoritativeConsumptionJoinV1
	}
	return value.path, append([]byte(nil), value.receiptRaw...), digest, value.commitRequired,
		append([]string(nil), value.writeOrder...), nil
}

func joinExactPaidAuthoritativeConsumptionV1(
	observed exactPaidAuthoritativeConsumptionObservationV1,
) (exactPaidAuthoritativeConsumptionJoinResultV1, error) {
	permanentCounts := [...]int{
		len(observed.permanent.Receipts), len(observed.permanent.PaidInvoices),
		len(observed.permanent.Allocations), len(observed.permanent.HistorySets),
		len(observed.permanent.OutboxSets), len(observed.permanent.HoldCreations),
		len(observed.permanent.Acknowledgments),
	}
	permanentAbsent := true
	permanentExact := true
	for _, count := range permanentCounts {
		permanentAbsent = permanentAbsent && count == 0
		permanentExact = permanentExact && count == 1
	}

	if observed.materialized != nil && permanentAbsent {
		mapped, err := mapV28ExactPaidSealedEffectInvoiceV1(observed.materialized.Business, observed.anchor)
		if err != nil || !reflect.DeepEqual(mapped, observed.materialized.Fields) {
			return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
		}
		plan, err := validateV28ExactPaidFreshSealedEffectInvoiceTraceV1(
			observed.lockedTrace, observed.materialized.Business, observed.anchor,
		)
		if err != nil || !reflect.DeepEqual(plan, observed.materialized.Plan) {
			return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
		}
		receiptRaw, rawErr := plan.Receipt.CanonicalCopyV1()
		receiptSHA, shaErr := plan.Receipt.SHA256V1()
		if rawErr != nil || shaErr != nil {
			return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
		}
		result := exactPaidAuthoritativeConsumptionJoinResultV1{
			path:       exactPaidAuthoritativeConsumptionFreshV1,
			receiptRaw: append([]byte(nil), receiptRaw...), receiptSHA256: receiptSHA,
			commitRequired: true, writeOrder: append([]string(nil), plan.WriteOrder[:]...),
		}
		if _, _, _, _, _, err = result.snapshotV1(); err != nil {
			return exactPaidAuthoritativeConsumptionJoinResultV1{}, err
		}
		return result, nil
	}

	if observed.materialized == nil && permanentExact {
		replayed, err := validateV28ExactPaidReplayLockedFactsTraceV1(observed.lockedTrace, observed.anchor, observed.permanent)
		if err != nil {
			return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
		}
		receiptRaw, receiptSHA, commitRequired, writeOrder, err := replayed.snapshotV1()
		if err != nil || commitRequired || len(writeOrder) != 0 {
			return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
		}
		result := exactPaidAuthoritativeConsumptionJoinResultV1{
			path:       exactPaidAuthoritativeConsumptionReplayV1,
			receiptRaw: append([]byte(nil), receiptRaw...), receiptSHA256: receiptSHA,
		}
		if _, _, _, _, _, err = result.snapshotV1(); err != nil {
			return exactPaidAuthoritativeConsumptionJoinResultV1{}, err
		}
		return result, nil
	}
	return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
}

func validateExactPaidAuthoritativeFreshJoinV1(
	complete exactPaidCompleteLockedFactsPGV1,
	materialized exactPaidGenerationMaterializerResultV1,
) (exactPaidAuthoritativeConsumptionJoinResultV1, error) {
	projection, err := projectExactPaidPostLockSourceV1(complete)
	if err != nil || !reflect.DeepEqual(projection, materialized.Projection) {
		return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
	}
	lockedTrace, err := buildExactPaidFreshLockedFactsTracePGV1(complete, materialized)
	if err != nil {
		return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
	}
	anchor, err := exactPaidSealedAuthorityAnchorFromCompleteV1(complete)
	if err != nil {
		return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
	}
	return joinExactPaidAuthoritativeConsumptionV1(exactPaidAuthoritativeConsumptionObservationV1{
		anchor: anchor, materialized: &materialized, lockedTrace: lockedTrace,
	})
}

func validateExactPaidAuthoritativeReplayJoinV1(
	complete exactPaidCompleteLockedFactsPGV1,
) (exactPaidAuthoritativeConsumptionJoinResultV1, error) {
	anchor, err := exactPaidSealedAuthorityAnchorFromCompleteV1(complete)
	if err != nil {
		return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
	}
	permanent, err := projectExactPaidPermanentObservationPGV1(complete)
	if err != nil {
		return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
	}
	lockedTrace, err := buildExactPaidReplayLockedFactsTracePGV1(complete, permanent)
	if err != nil {
		return exactPaidAuthoritativeConsumptionJoinResultV1{}, errExactPaidAuthoritativeConsumptionJoinV1
	}
	return joinExactPaidAuthoritativeConsumptionV1(exactPaidAuthoritativeConsumptionObservationV1{
		anchor: anchor, permanent: permanent, lockedTrace: lockedTrace,
	})
}
