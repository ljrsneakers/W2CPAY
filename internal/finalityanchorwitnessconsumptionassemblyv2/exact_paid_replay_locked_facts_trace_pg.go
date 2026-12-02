package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"reflect"
)

var errExactPaidReplayLockedFactsTracePGV1 = errors.New("exact-paid replay locked-facts PostgreSQL trace invariant")

// buildExactPaidReplayLockedFactsTracePGV1 derives every trace key from the
// rows loaded by A2-A25. The validated replay model is only a comparator; it
// cannot contribute a PostgreSQL identity or assert that a lock was acquired.
func buildExactPaidReplayLockedFactsTracePGV1(
	complete exactPaidCompleteLockedFactsPGV1,
	permanent exactPaidReplayObservationV1,
) (exactPaidLockedFactsTraceV1, error) {
	if !sameExactPaidLockedFactsForPostLockV1(complete.locked, complete.reread.raw) {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	projected, err := projectExactPaidPermanentObservationPGV1(complete)
	if err != nil || !reflect.DeepEqual(projected, permanent) {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	anchor, err := exactPaidSealedAuthorityAnchorFromCompleteV1(complete)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	validated, err := validateV28ExactPaidReplayMaterialV1(anchor, permanent)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}

	expected := expectedExactPaidLockedFactKeysV1(validated.fields)
	steps := make([]exactPaidLockedFactTraceStepV1, len(exactPaidLockedFactOrderV1))
	for index, specification := range exactPaidLockedFactOrderV1 {
		steps[index] = exactPaidLockedFactTraceStepV1{
			Step: specification.step, Mode: specification.mode,
			ScopeKeys: append([]string(nil), expected[index]...),
			RowKeys:   append([]string(nil), expected[index]...),
		}
	}
	raw := complete.locked
	steps[5].ScopeKeys, err = exactPaidTopologyLockedKeysPGV1(raw)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	steps[5].RowKeys = append([]string(nil), steps[5].ScopeKeys...)
	steps[6].ScopeKeys, err = exactPaidProvenanceLockedKeysPGV1(raw)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	steps[6].RowKeys = append([]string(nil), steps[6].ScopeKeys...)
	steps[7].ScopeKeys, err = exactPaidObservationLockedKeysPGV1(raw)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	steps[7].RowKeys = append([]string(nil), steps[7].ScopeKeys...)
	steps[8].ScopeKeys, err = exactPaidActivationLockedKeysPGV1(raw)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	steps[8].RowKeys = append([]string(nil), steps[8].ScopeKeys...)

	allocationKeys := make([]string, 0, len(raw.allocations))
	for _, value := range raw.allocations {
		allocationKeys = append(allocationKeys, "allocation:"+exactPaidPGUUIDTextV1(value.ID))
	}
	steps[12].RowKeys, err = exactPaidCanonicalLoadedKeysPGV1(allocationKeys)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	effectKeys := make([]string, 0, len(raw.permanentHistory)+len(raw.permanentOutbox)+len(raw.fulfillmentHolds)+len(raw.workflowReceipts)+len(raw.consumerAcks))
	for _, value := range raw.permanentHistory {
		effectKeys = append(effectKeys, "history:"+exactPaidPGUUIDTextV1(value.ID))
	}
	for _, value := range raw.permanentOutbox {
		effectKeys = append(effectKeys, "outbox:"+exactPaidPGUUIDTextV1(value.ID))
	}
	for _, value := range raw.fulfillmentHolds {
		effectKeys = append(effectKeys, "hold:"+exactPaidPGUUIDTextV1(value.ID))
	}
	for _, value := range raw.workflowReceipts {
		effectKeys = append(effectKeys, "receipt-effect:"+value.effectID)
	}
	for _, value := range raw.consumerAcks {
		effectKeys = append(effectKeys, "ack-outbox:"+value.outboxID)
	}
	steps[13].RowKeys, err = exactPaidCanonicalLoadedKeysPGV1(effectKeys)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}

	trace := exactPaidLockedFactsTraceV1{Steps: steps}
	if _, err = validateV28ExactPaidReplayLockedFactsTraceV1(trace, anchor, permanent); err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidReplayLockedFactsTracePGV1
	}
	return trace, nil
}
