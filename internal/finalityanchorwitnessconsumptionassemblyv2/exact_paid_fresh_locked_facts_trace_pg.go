package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"reflect"
)

var errExactPaidFreshLockedFactsTracePGV1 = errors.New("exact-paid fresh locked-facts PostgreSQL trace invariant")

// buildExactPaidFreshLockedFactsTracePGV1 turns the typed rows actually loaded
// by A2-A25 into the semantic fourteen-family trace consumed by A32.  It does
// not infer a lock from a planned query: every variable-cardinality row key is
// taken from the completed same-transaction observation, while the fixed
// scopes are cross-checked against the already materialized generation.
func buildExactPaidFreshLockedFactsTracePGV1(
	complete exactPaidCompleteLockedFactsPGV1,
	materialized exactPaidGenerationMaterializerResultV1,
) (exactPaidLockedFactsTraceV1, error) {
	if !sameExactPaidLockedFactsForPostLockV1(complete.locked, complete.reread.raw) ||
		materialized.Projection.Decision != exactPaidPostLockFreshSourceEligibleV1 {
		return exactPaidLockedFactsTraceV1{}, errExactPaidFreshLockedFactsTracePGV1
	}
	projection, err := projectExactPaidPostLockSourceV1(complete)
	if err != nil || !reflect.DeepEqual(projection, materialized.Projection) {
		return exactPaidLockedFactsTraceV1{}, errExactPaidFreshLockedFactsTracePGV1
	}
	anchor, err := exactPaidSealedAuthorityAnchorFromCompleteV1(complete)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, errExactPaidFreshLockedFactsTracePGV1
	}
	mapped, err := mapV28ExactPaidSealedEffectInvoiceV1(materialized.Business, anchor)
	if err != nil || !reflect.DeepEqual(mapped, materialized.Fields) {
		return exactPaidLockedFactsTraceV1{}, errExactPaidFreshLockedFactsTracePGV1
	}

	raw := complete.locked
	if len(raw.allocations) != 0 || len(raw.deliveryAttempts) != 0 ||
		len(raw.deliveries) != 0 || len(raw.outbox) != 0 ||
		len(raw.fulfillmentHolds) != 0 || len(raw.workflowReceipts) != 0 ||
		len(raw.consumerAcks) != 0 || len(complete.reread.targetHistory) != 0 ||
		len(complete.reread.targetLogicalOutbox) != 0 {
		return exactPaidLockedFactsTraceV1{}, errExactPaidFreshLockedFactsTracePGV1
	}

	expected := expectedExactPaidLockedFactKeysV1(materialized.Fields)
	steps := make([]exactPaidLockedFactTraceStepV1, len(exactPaidLockedFactOrderV1))
	for index, specification := range exactPaidLockedFactOrderV1 {
		steps[index] = exactPaidLockedFactTraceStepV1{
			Step:      specification.step,
			Mode:      specification.mode,
			ScopeKeys: append([]string(nil), expected[index]...),
			RowKeys:   append([]string(nil), expected[index]...),
		}
	}

	steps[5].ScopeKeys, err = exactPaidTopologyLockedKeysPGV1(raw)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, err
	}
	steps[5].RowKeys = append([]string(nil), steps[5].ScopeKeys...)
	steps[6].ScopeKeys, err = exactPaidProvenanceLockedKeysPGV1(raw)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, err
	}
	steps[6].RowKeys = append([]string(nil), steps[6].ScopeKeys...)
	steps[7].ScopeKeys, err = exactPaidObservationLockedKeysPGV1(raw)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, err
	}
	steps[7].RowKeys = append([]string(nil), steps[7].ScopeKeys...)
	steps[8].ScopeKeys, err = exactPaidActivationLockedKeysPGV1(raw)
	if err != nil {
		return exactPaidLockedFactsTraceV1{}, err
	}
	steps[8].RowKeys = append([]string(nil), steps[8].ScopeKeys...)
	steps[12].RowKeys = nil
	steps[13].RowKeys = nil

	trace := exactPaidLockedFactsTraceV1{Steps: steps}
	plan, err := validateV28ExactPaidFreshLockedFactsTraceV1(trace, materialized.Fields)
	if err != nil || !reflect.DeepEqual(plan, materialized.Plan) {
		return exactPaidLockedFactsTraceV1{}, errExactPaidFreshLockedFactsTracePGV1
	}
	return trace, nil
}

func exactPaidTopologyLockedKeysPGV1(raw exactPaidLockedFactsRawV1) ([]string, error) {
	keys := make([]string, 0, len(raw.providerGroups)+len(raw.providers)+len(raw.providerEndpoints))
	for _, value := range raw.providerGroups {
		keys = append(keys, "group:"+exactPaidPGUUIDTextV1(value.id))
	}
	for _, value := range raw.providers {
		keys = append(keys, "provider:"+exactPaidPGUUIDTextV1(value.id))
	}
	for _, value := range raw.providerEndpoints {
		keys = append(keys, "endpoint:"+exactPaidPGUUIDTextV1(value.id))
	}
	return exactPaidCanonicalLoadedKeysPGV1(keys)
}

func exactPaidProvenanceLockedKeysPGV1(raw exactPaidLockedFactsRawV1) ([]string, error) {
	return exactPaidCanonicalLoadedKeysPGV1([]string{
		"provenance-transaction:" + exactPaidPGUUIDTextV1(raw.provenance.blockchainTransactionID),
		"aggregation:" + exactPaidPGUUIDTextV1(raw.aggregation.id),
		"promotion:" + exactPaidPGUUIDTextV1(raw.promotion.id),
	})
}

func exactPaidObservationLockedKeysPGV1(raw exactPaidLockedFactsRawV1) ([]string, error) {
	keys := []string{
		"observation:" + exactPaidPGUUIDTextV1(raw.observationA.id),
		"observation:" + exactPaidPGUUIDTextV1(raw.observationB.id),
	}
	for _, value := range raw.observationGroups {
		keys = append(keys, "group:"+exactPaidPGUUIDTextV1(value.id))
	}
	for _, value := range raw.manifests {
		keys = append(keys, "manifest:"+exactPaidPGUUIDTextV1(value.id))
	}
	return exactPaidCanonicalLoadedKeysPGV1(keys)
}

func exactPaidActivationLockedKeysPGV1(raw exactPaidLockedFactsRawV1) ([]string, error) {
	return exactPaidCanonicalLoadedKeysPGV1([]string{
		"activation:" + exactPaidPGUUIDTextV1(raw.activationAttestation.id),
		"request:" + exactPaidPGUUIDTextV1(raw.activationRequest.id),
	})
}

func exactPaidCanonicalLoadedKeysPGV1(keys []string) ([]string, error) {
	result := sortedExactPaidLockedKeysV1(keys...)
	if len(result) == 0 || !canonicalExactPaidLockedKeysV1(result) {
		return nil, errExactPaidFreshLockedFactsTracePGV1
	}
	return result, nil
}
