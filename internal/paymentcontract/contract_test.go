package paymentcontract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type vector struct {
	Name     string   `json:"name"`
	Input    Input    `json:"input"`
	Expected Decision `json:"expected"`
}

func TestContractVectors(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "webhook_fulfillment_contract.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors []vector
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 10 {
		t.Fatalf("contract matrix too small: %d", len(vectors))
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			got, err := Evaluate(v.Input)
			if err != nil {
				t.Fatal(err)
			}
			if got != v.Expected {
				t.Fatalf("got %+v want %+v", got, v.Expected)
			}
		})
	}
}

func TestInvalidAndOverpaidCannotFulfill(t *testing.T) {
	if _, err := Evaluate(Input{Status: "PAID", FundingOutcome: "EXACT", Trigger: "force", PaidDeliveryState: "DELIVERED", PaidACKState: "ACKNOWLEDGED"}); err == nil {
		t.Fatal("accepted bypass trigger")
	}
	got, err := Evaluate(Input{Status: "OVERPAID", FundingOutcome: "OVERPAID", Trigger: "STATUS_CHANGE", PaidDeliveryState: "DELIVERED", PaidACKState: "ACKNOWLEDGED"})
	if err != nil || got.PaymentSuccess || got.FulfillmentReady || !got.FulfillmentHold {
		t.Fatalf("unsafe overpaid decision: %+v %v", got, err)
	}
}
