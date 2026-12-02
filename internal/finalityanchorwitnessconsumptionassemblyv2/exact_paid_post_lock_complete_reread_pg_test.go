package finalityanchorwitnessconsumptionassemblyv2

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactPaidPostLockCompleteRereadRejectsVersionAndPhysicalSpliceV1(t *testing.T) {
	if got, err := exactPaidTargetVersionsV1(7); err != nil || got != [3]int64{8, 9, 10} {
		t.Fatalf("target version derivation drifted: got=%v err=%v", got, err)
	}
	for _, invalid := range []int64{0, -1, 9223372036854775805} {
		if _, err := exactPaidTargetVersionsV1(invalid); err != errExactPaidPostLockCompleteRereadV1 {
			t.Fatalf("invalid target version %d did not fail closed: %v", invalid, err)
		}
	}
	var locked, reread exactPaidLockedFactsRawV1
	if !sameExactPaidLockedFactsForPostLockV1(locked, reread) {
		t.Fatal("identical locked/reread physical facts were rejected")
	}
	locked.ownerSource.effectID = strings.Repeat("a", 64)
	if sameExactPaidLockedFactsForPostLockV1(locked, reread) {
		t.Fatal("physical authority splice survived complete-A25 comparison")
	}
}

func TestExactPaidPostLockCompleteRereadSourceKeepsFrozenChainAndNoLocksV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	raw, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_complete_reread_pg.go"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	start := strings.Index(source, "func loadExactPaidPostLockCompleteRereadPGV1(")
	if start < 0 {
		t.Fatal("complete-A25 production function is missing")
	}
	end := strings.Index(source[start:], "\nfunc exactPaidTargetVersionsV1(")
	if end < 0 {
		t.Fatal("complete-A25 production function boundary is missing")
	}
	source = source[start : start+end]
	anchors := []string{
		"exactPaidBusinessRootBindingRereadQueryV1", "exactPaidOwnerSourceRereadQueryV1", "exactPaidCarrierRereadQueryV1", "exactPaidAdmissionFenceRereadQueryV1",
		"exactPaidChainAssetRereadQueryV1", "exactPaidTransactionRereadQueryV1", "exactPaidFinalityPolicyRereadQueryV1", "exactPaidFinalityDecisionRereadQueryV1",
		"exactPaidQuorumEvidenceRereadQueryV1", "exactPaidTransactionAttestationRereadQueryV1", "exactPaidProviderGroupRereadQueryV1", "exactPaidProviderRereadQueryV1", "exactPaidProviderEndpointRereadQueryV1",
		"exactPaidLegacyDiscoveryRereadQueryV1", "exactPaidProvenanceRereadQueryV1", "exactPaidAggregationRereadQueryV1", "exactPaidPromotionRereadQueryV1",
		"exactPaidObservationARereadQueryV1", "exactPaidObservationBRereadQueryV1", "exactPaidObservationProviderGroupsRereadQueryV1", "exactPaidProviderManifestsRereadQueryV1",
		"exactPaidManifestRevocationRereadQueryV1", "exactPaidActivationAttestationRereadQueryV1", "exactPaidActivationRequestRereadQueryV1", "exactPaidActivationRevocationRereadQueryV1",
		"exactPaidSamePairActivationsRereadQueryV1", "exactPaidSamePairActivationRevocationsRereadQueryV1", "exactPaidLegacyConflictRereadQueryV1",
		"exactPaidWalletRereadQueryV1", "exactPaidWalletComplianceRereadQueryV1", "exactPaidStoreWalletRereadQueryV1", "exactPaidStoreRereadQueryV1", "exactPaidMerchantRereadQueryV1",
		"exactPaidPaymentIntentRereadQueryV1", "exactPaidInvoiceRereadQueryV1", "exactPaidReservationRereadQueryV1", "exactPaidSuffixPolicyRereadQueryV1", "exactPaidLegacyMatchEvidenceRereadQueryV1",
		"exactPaidExistingAllocationsRereadQueryV1", "exactPaidActiveDeliveryAttemptsRereadQueryV1", "exactPaidDeliveriesRereadQueryV1", "exactPaidUnpublishedOutboxRereadQueryV1", "exactPaidFulfillmentHoldRereadQueryV1",
		"exactPaidTargetInvoiceHistoryRereadQueryV1", "exactPaidTargetLogicalOutboxRereadQueryV1",
	}
	previous := -1
	for _, anchor := range anchors {
		position := strings.Index(source, anchor)
		if position <= previous {
			t.Fatalf("complete-A25 production chain lost or reordered %s", anchor)
		}
		previous = position
	}
	for _, forbidden := range []string{"FOR UPDATE", "FOR SHARE", "INSERT ", "UPDATE ", "DELETE ", "Commit(", "Rollback(", "clock_timestamp", "go func("} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("complete-A25 production chain acquired forbidden mechanism %q", forbidden)
		}
	}
}
