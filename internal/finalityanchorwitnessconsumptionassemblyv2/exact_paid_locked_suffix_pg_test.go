package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"testing"
)

type exactPaidProductionScanRecorderV1 struct{ got []reflect.Type }

func (value *exactPaidProductionScanRecorderV1) Scan(destinations ...any) error {
	value.got = make([]reflect.Type, len(destinations))
	for index := range destinations {
		value.got[index] = reflect.TypeOf(destinations[index])
	}
	return nil
}

func assertExactPaidProductionScanParityV1(t *testing.T, name string, candidate, production func(exactPaidOwnerSourceRowScannerV1) error) {
	t.Helper()
	var candidateScan, productionScan exactPaidProductionScanRecorderV1
	if err := candidate(&candidateScan); err != nil {
		t.Fatalf("%s candidate scan failed: %v", name, err)
	}
	if err := production(&productionScan); err != nil {
		t.Fatalf("%s production scan failed: %v", name, err)
	}
	if !reflect.DeepEqual(candidateScan.got, productionScan.got) {
		t.Fatalf("%s production scan shape drifted from its frozen candidate", name)
	}
}

func TestExactPaidProductionLockedSuffixPGMatchesFrozenA12ThroughA15V1(t *testing.T) {
	queries := [][3]string{
		{"payment intent", exactPaidPaymentIntentRawQueryCandidateA12V1, exactPaidPaymentIntentRawQueryV1},
		{"invoice", exactPaidInvoiceRawQueryCandidateA12V1, exactPaidInvoiceRawQueryV1},
		{"reservation", exactPaidReservationRawQueryCandidateA13V1, exactPaidReservationRawQueryV1},
		{"suffix policy", exactPaidSuffixPolicyRawQueryCandidateA13V1, exactPaidSuffixPolicyRawQueryV1},
		{"allocations", exactPaidExistingAllocationsRawQueryCandidateA14V1, exactPaidExistingAllocationsRawQueryV1},
		{"delivery attempts", exactPaidActiveDeliveryAttemptsRawQueryCandidateA15V1, exactPaidActiveDeliveryAttemptsRawQueryV1},
		{"deliveries", exactPaidDeliveriesRawQueryCandidateA15V1, exactPaidDeliveriesRawQueryV1},
		{"outbox", exactPaidUnpublishedOutboxRawQueryCandidateA15V1, exactPaidUnpublishedOutboxRawQueryV1},
		{"fulfillment hold", exactPaidFulfillmentHoldRawQueryCandidateA15V1, exactPaidFulfillmentHoldRawQueryV1},
	}
	for _, item := range queries {
		if item[1] != item[2] {
			t.Fatalf("%s production query drifted from its frozen candidate", item[0])
		}
	}
	assertExactPaidProductionScanParityV1(t, "payment intent", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidPaymentIntentRawCandidateA12V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidPaymentIntentRawV1(row)
		return err
	})
	assertExactPaidProductionScanParityV1(t, "invoice", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidInvoiceRawCandidateA12V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error { _, err := scanExactPaidInvoiceRawV1(row); return err })
	assertExactPaidProductionScanParityV1(t, "reservation", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidReservationRawCandidateA13V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidReservationRawV1(row)
		return err
	})
	assertExactPaidProductionScanParityV1(t, "suffix policy", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidSuffixPolicyRawCandidateA13V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidSuffixPolicyRawV1(row)
		return err
	})
	assertExactPaidProductionScanParityV1(t, "allocation", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidAllocationRawCandidateA14V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidAllocationRawV1(row)
		return err
	})
	assertExactPaidProductionScanParityV1(t, "delivery attempt", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidDeliveryAttemptRawCandidateA15V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidDeliveryAttemptRawV1(row)
		return err
	})
	assertExactPaidProductionScanParityV1(t, "delivery", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidDeliveryRawCandidateA15V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidDeliveryRawV1(row)
		return err
	})
	assertExactPaidProductionScanParityV1(t, "outbox", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidOutboxRawCandidateA15V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error { _, err := scanExactPaidOutboxRawV1(row); return err })
	assertExactPaidProductionScanParityV1(t, "fulfillment hold", func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidFulfillmentHoldRawCandidateA15V1(row)
		return err
	}, func(row exactPaidOwnerSourceRowScannerV1) error {
		_, err := scanExactPaidFulfillmentHoldRawV1(row)
		return err
	})
}
