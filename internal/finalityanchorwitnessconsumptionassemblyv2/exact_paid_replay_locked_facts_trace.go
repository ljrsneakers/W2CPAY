package finalityanchorwitnessconsumptionassemblyv2

// validateV28ExactPaidReplayLockedFactsTraceV1 joins the already validated
// permanent replay to the code-owned 14-family semantic lock order. It does
// not define PostgreSQL columns, scan types, NULL encoding or executable lock
// SQL. The final two families prove the exact immutable generation set; mutable
// delivery attempts and publication state are deliberately excluded.
func validateV28ExactPaidReplayLockedFactsTraceV1(
	trace exactPaidLockedFactsTraceV1,
	anchor exactPaidSealedAuthorityAnchorV1,
	observed exactPaidReplayObservationV1,
) (exactPaidReplayResultV1, error) {
	validated, err := validateV28ExactPaidReplayMaterialV1(anchor, observed)
	if err != nil {
		return exactPaidReplayResultV1{}, errExactPaidLockedFactsTraceV1
	}
	if !validateV28ExactPaidReplayTraceShapeV1(trace, validated.fields, validated.receipt) {
		return exactPaidReplayResultV1{}, errExactPaidLockedFactsTraceV1
	}
	return validated.result, nil
}

func validateV28ExactPaidReplayTraceShapeV1(
	trace exactPaidLockedFactsTraceV1,
	fields exactPaidGenerationPlanFieldsV1,
	receipt ExactPaidReceiptFieldsV1,
) bool {
	if len(trace.Steps) != len(exactPaidLockedFactOrderV1) {
		return false
	}
	for index, expected := range exactPaidLockedFactOrderV1 {
		step := trace.Steps[index]
		if step.Step != expected.step || step.Mode != expected.mode ||
			!canonicalExactPaidLockedKeysV1(step.ScopeKeys) || !canonicalExactPaidLockedKeysV1(step.RowKeys) {
			return false
		}
	}

	expectedScopes := expectedExactPaidLockedFactKeysV1(fields)
	for index, expected := range expectedScopes {
		if expected != nil && !sameExactPaidLockedKeysV1(trace.Steps[index].ScopeKeys, expected) {
			return false
		}
	}
	for _, index := range []int{0, 1, 2, 3, 4, 6, 9, 10, 11} {
		if !sameExactPaidLockedKeysV1(trace.Steps[index].ScopeKeys, trace.Steps[index].RowKeys) {
			return false
		}
	}
	for _, index := range []int{5, 7, 8} {
		if len(trace.Steps[index].ScopeKeys) == 0 ||
			!sameExactPaidLockedKeysV1(trace.Steps[index].ScopeKeys, trace.Steps[index].RowKeys) {
			return false
		}
	}

	allocation := sortedExactPaidLockedKeysV1("allocation:" + receipt.AllocationID)
	permanentEffects := sortedExactPaidLockedKeysV1(
		"ack-outbox:"+receipt.ProtectedConsumerOutboxID,
		"history:"+receipt.DetectedHistoryID,
		"history:"+receipt.ConfirmingHistoryID,
		"history:"+receipt.PaidHistoryID,
		"hold:"+receipt.FulfillmentHoldID,
		"outbox:"+receipt.DetectedOutboxID,
		"outbox:"+receipt.ConfirmingOutboxID,
		"outbox:"+receipt.PaidOutboxID,
		"receipt-effect:"+receipt.EffectID,
	)
	return sameExactPaidLockedKeysV1(trace.Steps[12].RowKeys, allocation) &&
		sameExactPaidLockedKeysV1(trace.Steps[13].RowKeys, permanentEffects)
}
