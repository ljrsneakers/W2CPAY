package finalityanchorwitnessconsumptionassemblyv2

import "testing"

func TestExactPaidProductionPostLockRereadQueriesMatchFrozenA25V1(t *testing.T) {
	pairs := [][2]string{
		{exactPaidBusinessRootBindingRereadQueryV1, exactPaidBusinessRootBindingRereadQueryCandidateA25V1},
		{exactPaidOwnerSourceRereadQueryV1, exactPaidOwnerSourceRereadQueryCandidateA25V1},
		{exactPaidCarrierRereadQueryV1, exactPaidCarrierRereadQueryCandidateA25V1},
		{exactPaidAdmissionFenceRereadQueryV1, exactPaidAdmissionFenceRereadQueryCandidateA25V1},
		{exactPaidChainAssetRereadQueryV1, exactPaidChainAssetRereadQueryCandidateA25V1},
		{exactPaidTransactionRereadQueryV1, exactPaidTransactionRereadQueryCandidateA25V1},
		{exactPaidFinalityPolicyRereadQueryV1, exactPaidFinalityPolicyRereadQueryCandidateA25V1},
		{exactPaidFinalityDecisionRereadQueryV1, exactPaidFinalityDecisionRereadQueryCandidateA25V1},
		{exactPaidProviderGroupRereadQueryV1, exactPaidProviderGroupRereadQueryCandidateA25V1},
		{exactPaidProviderRereadQueryV1, exactPaidProviderRereadQueryCandidateA25V1},
		{exactPaidProviderEndpointRereadQueryV1, exactPaidProviderEndpointRereadQueryCandidateA25V1},
		{exactPaidLegacyConflictRereadQueryV1, exactPaidLegacyConflictRereadQueryCandidateA25V1},
		{exactPaidProvenanceRereadQueryV1, exactPaidProvenanceRereadQueryCandidateA25V1},
		{exactPaidAggregationRereadQueryV1, exactPaidAggregationRereadQueryCandidateA25V1},
		{exactPaidPromotionRereadQueryV1, exactPaidPromotionRereadQueryCandidateA25V1},
		{exactPaidObservationARereadQueryV1, exactPaidObservationARereadQueryCandidateA25V1},
		{exactPaidObservationBRereadQueryV1, exactPaidObservationBRereadQueryCandidateA25V1},
		{exactPaidObservationProviderGroupsRereadQueryV1, exactPaidObservationProviderGroupsRereadQueryCandidateA25V1},
		{exactPaidProviderManifestsRereadQueryV1, exactPaidProviderManifestsRereadQueryCandidateA25V1},
		{exactPaidActivationAttestationRereadQueryV1, exactPaidActivationAttestationRereadQueryCandidateA25V1},
		{exactPaidActivationRequestRereadQueryV1, exactPaidActivationRequestRereadQueryCandidateA25V1},
		{exactPaidSamePairActivationsRereadQueryV1, exactPaidSamePairActivationsRereadQueryCandidateA25V1},
		{exactPaidSamePairActivationRevocationsRereadQueryV1, exactPaidSamePairActivationRevocationsRereadQueryCandidateA25V1},
		{exactPaidLegacyMatchEvidenceRereadQueryV1, exactPaidLegacyMatchEvidenceRereadQueryCandidateA25V1},
		{exactPaidWalletRereadQueryV1, exactPaidWalletRereadQueryCandidateA25V1},
		{exactPaidWalletComplianceRereadQueryV1, exactPaidWalletComplianceRereadQueryCandidateA25V1},
		{exactPaidStoreWalletRereadQueryV1, exactPaidStoreWalletRereadQueryCandidateA25V1},
		{exactPaidStoreRereadQueryV1, exactPaidStoreRereadQueryCandidateA25V1},
		{exactPaidMerchantRereadQueryV1, exactPaidMerchantRereadQueryCandidateA25V1},
		{exactPaidPaymentIntentRereadQueryV1, exactPaidPaymentIntentRereadQueryCandidateA25V1},
		{exactPaidInvoiceRereadQueryV1, exactPaidInvoiceRereadQueryCandidateA25V1},
		{exactPaidReservationRereadQueryV1, exactPaidReservationRereadQueryCandidateA25V1},
		{exactPaidSuffixPolicyRereadQueryV1, exactPaidSuffixPolicyRereadQueryCandidateA25V1},
		{exactPaidExistingAllocationsRereadQueryV1, exactPaidExistingAllocationsRereadQueryCandidateA25V1},
		{exactPaidActiveDeliveryAttemptsRereadQueryV1, exactPaidActiveDeliveryAttemptsRereadQueryCandidateA25V1},
		{exactPaidDeliveriesRereadQueryV1, exactPaidDeliveriesRereadQueryCandidateA25V1},
		{exactPaidUnpublishedOutboxRereadQueryV1, exactPaidUnpublishedOutboxRereadQueryCandidateA25V1},
		{exactPaidFulfillmentHoldRereadQueryV1, exactPaidFulfillmentHoldRereadQueryCandidateA25V1},
		{exactPaidTargetInvoiceHistoryRereadQueryV1, exactPaidTargetInvoiceHistoryRereadQueryCandidateA25V1},
		{exactPaidTargetLogicalOutboxRereadQueryV1, exactPaidTargetLogicalOutboxRereadQueryCandidateA25V1},
	}
	if len(pairs) != 40 {
		t.Fatal("production A25 reread query inventory drifted")
	}
	for index, pair := range pairs {
		if pair[0] != pair[1] {
			t.Fatalf("production A25 reread query %d drifted from its frozen candidate", index+1)
		}
	}
}
