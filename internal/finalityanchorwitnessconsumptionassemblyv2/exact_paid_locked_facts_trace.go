package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"sort"
	"strings"
)

var errExactPaidLockedFactsTraceV1 = errors.New("finality authority exact-paid locked-facts trace invariant")

type exactPaidLockedFactStepV1 string
type exactPaidLockedFactModeV1 string

const (
	exactPaidLockedStepCandidateV1    exactPaidLockedFactStepV1 = "candidate-scalar-pre-read"
	exactPaidLockedStepAuthorityV1    exactPaidLockedFactStepV1 = "authoritative-consumption-and-fence"
	exactPaidLockedStepAssetV1        exactPaidLockedFactStepV1 = "chain-asset"
	exactPaidLockedStepTransactionV1  exactPaidLockedFactStepV1 = "transaction-and-finality-policy"
	exactPaidLockedStepFinalityV1     exactPaidLockedFactStepV1 = "finality-decision"
	exactPaidLockedStepProvidersV1    exactPaidLockedFactStepV1 = "provider-groups-providers-endpoints"
	exactPaidLockedStepProvenanceV1   exactPaidLockedFactStepV1 = "provenance-aggregation-promotion"
	exactPaidLockedStepObservationsV1 exactPaidLockedFactStepV1 = "observations-groups-manifests"
	exactPaidLockedStepActivationV1   exactPaidLockedFactStepV1 = "activation-attestation-and-request"
	exactPaidLockedStepCommerceV1     exactPaidLockedFactStepV1 = "wallet-compliance-store-merchant"
	exactPaidLockedStepInvoiceV1      exactPaidLockedFactStepV1 = "payment-intent-and-invoice"
	exactPaidLockedStepReservationV1  exactPaidLockedFactStepV1 = "reservation-and-suffix-policy"
	exactPaidLockedStepAllocationsV1  exactPaidLockedFactStepV1 = "existing-allocations"
	exactPaidLockedStepEffectsV1      exactPaidLockedFactStepV1 = "attempts-deliveries-outbox-hold"

	exactPaidLockedModeNoneV1   exactPaidLockedFactModeV1 = "NONE"
	exactPaidLockedModeShareV1  exactPaidLockedFactModeV1 = "FOR_SHARE"
	exactPaidLockedModeUpdateV1 exactPaidLockedFactModeV1 = "FOR_UPDATE"
	exactPaidLockedModeMixedV1  exactPaidLockedFactModeV1 = "MIXED_CODE_OWNED"
)

type exactPaidLockedFactTraceStepV1 struct {
	Step      exactPaidLockedFactStepV1
	Mode      exactPaidLockedFactModeV1
	ScopeKeys []string
	RowKeys   []string
}

type exactPaidLockedFactsTraceV1 struct {
	Steps []exactPaidLockedFactTraceStepV1
}

var exactPaidLockedFactOrderV1 = [...]struct {
	step exactPaidLockedFactStepV1
	mode exactPaidLockedFactModeV1
}{
	{exactPaidLockedStepCandidateV1, exactPaidLockedModeNoneV1},
	{exactPaidLockedStepAuthorityV1, exactPaidLockedModeUpdateV1},
	{exactPaidLockedStepAssetV1, exactPaidLockedModeShareV1},
	{exactPaidLockedStepTransactionV1, exactPaidLockedModeMixedV1},
	{exactPaidLockedStepFinalityV1, exactPaidLockedModeUpdateV1},
	{exactPaidLockedStepProvidersV1, exactPaidLockedModeShareV1},
	{exactPaidLockedStepProvenanceV1, exactPaidLockedModeShareV1},
	{exactPaidLockedStepObservationsV1, exactPaidLockedModeMixedV1},
	{exactPaidLockedStepActivationV1, exactPaidLockedModeUpdateV1},
	{exactPaidLockedStepCommerceV1, exactPaidLockedModeMixedV1},
	{exactPaidLockedStepInvoiceV1, exactPaidLockedModeUpdateV1},
	{exactPaidLockedStepReservationV1, exactPaidLockedModeMixedV1},
	{exactPaidLockedStepAllocationsV1, exactPaidLockedModeUpdateV1},
	{exactPaidLockedStepEffectsV1, exactPaidLockedModeUpdateV1},
}

// validateV28ExactPaidFreshLockedFactsTraceV1 is a pure conformance oracle.
// It validates only code-owned semantic family order, lock modes, canonical
// scopes and a fresh-path absence claim before invoking the already frozen
// grouped plan. It owns no SQL row ABI and proves no PostgreSQL lock or
// transaction was actually acquired.
func validateV28ExactPaidFreshLockedFactsTraceV1(
	trace exactPaidLockedFactsTraceV1,
	fields exactPaidGenerationPlanFieldsV1,
) (exactPaidGenerationPlanV1, error) {
	if len(trace.Steps) != len(exactPaidLockedFactOrderV1) {
		return exactPaidGenerationPlanV1{}, errExactPaidLockedFactsTraceV1
	}
	for index, expected := range exactPaidLockedFactOrderV1 {
		step := trace.Steps[index]
		if step.Step != expected.step || step.Mode != expected.mode ||
			!canonicalExactPaidLockedKeysV1(step.ScopeKeys) || !canonicalExactPaidLockedKeysV1(step.RowKeys) {
			return exactPaidGenerationPlanV1{}, errExactPaidLockedFactsTraceV1
		}
	}

	expectedKeys := expectedExactPaidLockedFactKeysV1(fields)
	for index, expected := range expectedKeys {
		if expected != nil && !sameExactPaidLockedKeysV1(trace.Steps[index].ScopeKeys, expected) {
			return exactPaidGenerationPlanV1{}, errExactPaidLockedFactsTraceV1
		}
	}
	if !sameExactPaidLockedKeysV1(trace.Steps[0].ScopeKeys, trace.Steps[0].RowKeys) ||
		!sameExactPaidLockedKeysV1(trace.Steps[1].ScopeKeys, trace.Steps[1].RowKeys) ||
		!sameExactPaidLockedKeysV1(trace.Steps[2].ScopeKeys, trace.Steps[2].RowKeys) ||
		!sameExactPaidLockedKeysV1(trace.Steps[3].ScopeKeys, trace.Steps[3].RowKeys) ||
		!sameExactPaidLockedKeysV1(trace.Steps[4].ScopeKeys, trace.Steps[4].RowKeys) ||
		len(trace.Steps[5].ScopeKeys) == 0 || !sameExactPaidLockedKeysV1(trace.Steps[5].ScopeKeys, trace.Steps[5].RowKeys) ||
		!sameExactPaidLockedKeysV1(trace.Steps[6].ScopeKeys, trace.Steps[6].RowKeys) ||
		len(trace.Steps[7].ScopeKeys) == 0 || !sameExactPaidLockedKeysV1(trace.Steps[7].ScopeKeys, trace.Steps[7].RowKeys) ||
		len(trace.Steps[8].ScopeKeys) == 0 || !sameExactPaidLockedKeysV1(trace.Steps[8].ScopeKeys, trace.Steps[8].RowKeys) ||
		!sameExactPaidLockedKeysV1(trace.Steps[9].ScopeKeys, trace.Steps[9].RowKeys) ||
		!sameExactPaidLockedKeysV1(trace.Steps[10].ScopeKeys, trace.Steps[10].RowKeys) ||
		!sameExactPaidLockedKeysV1(trace.Steps[11].ScopeKeys, trace.Steps[11].RowKeys) ||
		len(trace.Steps[12].RowKeys) != 0 || len(trace.Steps[13].RowKeys) != 0 {
		return exactPaidGenerationPlanV1{}, errExactPaidLockedFactsTraceV1
	}

	plan, err := buildV28ExactPaidGenerationPlanV1(fields)
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidLockedFactsTraceV1
	}
	return plan, nil
}

func expectedExactPaidLockedFactKeysV1(fields exactPaidGenerationPlanFieldsV1) [14][]string {
	invoice := exactPaidProjectionUUIDTextV1(fields.InvoiceBefore.ID)
	transaction := exactPaidProjectionUUIDTextV1(fields.Allocation.BlockchainTransactionID)
	asset := exactPaidProjectionUUIDTextV1(fields.InvoiceBefore.ChainAssetID)
	finality := exactPaidProjectionUUIDTextV1(fields.Allocation.FinalityDecisionID)
	discovery := exactPaidProjectionUUIDTextV1(fields.Allocation.DiscoveryBatchID.Value)
	wallet := exactPaidProjectionUUIDTextV1(fields.InvoiceBefore.WalletID)
	compliance := exactPaidProjectionUUIDTextV1(fields.Allocation.WalletComplianceCheckID)
	store := exactPaidProjectionUUIDTextV1(fields.InvoiceBefore.StoreID)
	merchant := exactPaidProjectionUUIDTextV1(fields.InvoiceBefore.MerchantID)
	intent := exactPaidProjectionUUIDTextV1(fields.InvoiceBefore.PaymentIntentID)
	reservation := exactPaidProjectionUUIDTextV1(fields.Allocation.ReservationID)
	return [14][]string{
		sortedExactPaidLockedKeysV1(
			"asset:"+asset, "compliance:"+compliance, "discovery:"+discovery,
			"finality:"+finality, "intent:"+intent, "invoice:"+invoice,
			"reservation:"+reservation, "transaction:"+transaction, "wallet:"+wallet,
		),
		sortedExactPaidLockedKeysV1(
			"business-root:"+fields.Authority.BusinessRootID,
			"effect:"+fields.Authority.EffectID,
			"intent:"+fields.Authority.IntentID,
		),
		sortedExactPaidLockedKeysV1("asset:" + asset),
		sortedExactPaidLockedKeysV1("finality-policy-for-asset:"+asset, "transaction:"+transaction),
		sortedExactPaidLockedKeysV1("finality:" + finality),
		nil,
		nil,
		nil,
		nil,
		sortedExactPaidLockedKeysV1(
			"compliance:"+compliance, "merchant:"+merchant, "store:"+store, "wallet:"+wallet,
		),
		sortedExactPaidLockedKeysV1("intent:"+intent, "invoice:"+invoice),
		sortedExactPaidLockedKeysV1("reservation:"+reservation, "suffix-policy-for-wallet:"+wallet),
		sortedExactPaidLockedKeysV1("invoice-scope:" + invoice),
		sortedExactPaidLockedKeysV1("invoice-scope:" + invoice),
	}
}

func canonicalExactPaidLockedKeysV1(keys []string) bool {
	if len(keys) > 64 || !sort.StringsAreSorted(keys) {
		return false
	}
	previous := ""
	for _, key := range keys {
		if key == "" || len(key) > 256 || key == previous || strings.TrimSpace(key) != key {
			return false
		}
		for _, character := range key {
			if character < 0x21 || character > 0x7e {
				return false
			}
		}
		previous = key
	}
	return true
}

func sameExactPaidLockedKeysV1(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func sortedExactPaidLockedKeysV1(values ...string) []string {
	result := append([]string(nil), values...)
	sort.Strings(result)
	return result
}
