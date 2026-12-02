package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type exactPaidLockedFactsRejectingTxV1 struct{ calls int }

func (value *exactPaidLockedFactsRejectingTxV1) queryRowV1(context.Context, string, ...any) exactPaidOwnerSourceRowScannerV1 {
	value.calls++
	return exactPaidLockedFactsRejectingRowV1{}
}
func (value *exactPaidLockedFactsRejectingTxV1) queryV1(context.Context, string, ...any) (exactPaidLockedFactsRowsV1, error) {
	value.calls++
	return nil, errExactPaidLockedFactsPGLoaderV1
}

type exactPaidLockedFactsRejectingRowV1 struct{}

func (exactPaidLockedFactsRejectingRowV1) Scan(...any) error {
	return errExactPaidLockedFactsPGLoaderV1
}

func TestExactPaidLockedFactsPGLoaderRejectsCallerDriftBeforeSQLV1(t *testing.T) {
	tx := new(exactPaidLockedFactsRejectingTxV1)
	if _, err := loadExactPaidLockedFactsPGV1(context.Background(), tx, exactPaidLockedFactsLocatorV1{}); !errorsIsExactPaidLoaderV1(err) {
		t.Fatalf("invalid private locator did not fail closed: %v", err)
	}
	if tx.calls != 0 {
		t.Fatalf("invalid private locator reached PostgreSQL %d times", tx.calls)
	}
}

func errorsIsExactPaidLoaderV1(err error) bool { return err == errExactPaidLockedFactsPGLoaderV1 }

func TestExactPaidLockedFactsPGLoaderSourceKeepsFrozenAcquisitionOrderV1(t *testing.T) {
	if !canonicalExactPaidProductionQueryOrderV1() {
		t.Fatal("production loader query inventory is duplicated or incomplete")
	}
	root := assemblyRepositoryRootV2(t)
	raw, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_locked_facts_pg_loader.go"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	start := strings.Index(source, "func loadExactPaidLockedFactsPGV1(")
	if start < 0 {
		t.Fatal("production loader function start is missing")
	}
	end := strings.Index(source[start:], "\nfunc validExactPaidLockedFactsLocatorV1(")
	if end < 0 {
		t.Fatal("production loader function boundary is missing")
	}
	source = source[start : start+end]
	anchors := []string{
		"exactPaidBusinessRootBindingQueryV1", "exactPaidOwnerSourceQueryV1", "exactPaidCarrierQueryV1", "exactPaidAdmissionFenceQueryV1",
		"exactPaidChainAssetQueryV1", "exactPaidTransactionQueryV1", "exactPaidFinalityPolicyQueryV1",
		"exactPaidFinalityDecisionQueryV1",
		"queryExactPaidProviderGroupsPGV1", "queryExactPaidProvidersPGV1", "queryExactPaidProviderEndpointsPGV1",
		"exactPaidLegacyDiscoveryRawQueryV1",
		"exactPaidProvenanceQueryV1", "exactPaidAggregationQueryV1", "exactPaidPromotionQueryV1",
		"exactPaidObservationAQueryV1", "exactPaidObservationBQueryV1",
		"queryExactPaidObservationGroupsPGV1", "queryExactPaidManifestsPGV1",
		"exactPaidActivationAttestationQueryV1", "exactPaidActivationRequestQueryV1",
		"exactPaidWalletQueryV1", "exactPaidWalletComplianceQueryV1", "exactPaidStoreWalletQueryV1",
		"exactPaidStoreQueryV1", "exactPaidMerchantQueryV1",
		"exactPaidPaymentIntentRawQueryV1", "exactPaidInvoiceRawQueryV1",
		"exactPaidReservationRawQueryV1", "exactPaidSuffixPolicyRawQueryV1",
		"queryExactPaidAllocationsPGV1",
		"exactPaidActiveDeliveryAttemptsRawQueryV1", "exactPaidDeliveriesRawQueryV1",
		"exactPaidUnpublishedOutboxRawQueryV1", "exactPaidFulfillmentHoldRawQueryV1",
		"exactPaidQuorumEvidenceRereadQueryV1", "exactPaidTransactionAttestationRereadQueryV1",
		"exactPaidManifestRevocationRereadQueryV1", "exactPaidActivationRevocationRereadQueryV1",
	}
	previous := -1
	for _, anchor := range anchors {
		position := strings.Index(source, anchor)
		if position <= previous {
			t.Fatalf("production loader lost or reordered %s", anchor)
		}
		previous = position
	}
	for _, forbidden := range []string{"go func(", "INSERT ", "UPDATE ", "DELETE ", "Commit(", "Rollback(", "time.Now(", "clock_timestamp"} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("production loader acquired forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidCompleteLockedFactsPGEntryCannotSkipPostLockRereadV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	raw, err := os.ReadFile(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_locked_facts_pg_loader.go"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	start := strings.Index(source, "func loadExactPaidCompleteLockedFactsPGV1(")
	endMarker := "\n// loadExactPaidLockedFactsPGV1"
	if start < 0 {
		t.Fatal("complete locked-facts entry is missing")
	}
	end := strings.Index(source[start:], endMarker)
	if end < 0 {
		t.Fatal("complete locked-facts entry boundary is missing")
	}
	source = source[start : start+end]
	if strings.Count(source, "loadExactPaidLockedFactsPGV1(") != 1 ||
		strings.Count(source, "loadExactPaidPostLockCompleteRereadPGV1(") != 1 ||
		strings.Index(source, "loadExactPaidLockedFactsPGV1(") >= strings.Index(source, "loadExactPaidPostLockCompleteRereadPGV1(") {
		t.Fatal("complete locked-facts entry can skip or reorder A2-A25")
	}
}
