package finalityanchorwitnessworkflowauthorityv2

import (
	"errors"
	"testing"
)

func TestResultOnlyAppliedCarriesExactReceiptV2(t *testing.T) {
	receipt, _ := NewEffectReceiptV2(receiptFixtureV2())
	applied, err := NewAppliedResultV2(receipt)
	if err != nil {
		t.Fatal(err)
	}
	status, err := applied.StatusV2()
	if err != nil || status != ResultAppliedExactV2 {
		t.Fatalf("status=%s err=%v", status, err)
	}
	stored, err := applied.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := receipt.SHA256V2()
	got, _ := stored.SHA256V2()
	if got != want {
		t.Fatal("receipt drift")
	}
	for _, terminal := range []ResultStatusV2{ResultManualConflictV2, ResultUnavailableV2, ResultUnknownCommitV2} {
		result, createErr := NewTerminalResultV2(terminal)
		if createErr != nil {
			t.Fatal(createErr)
		}
		if status, _ = result.StatusV2(); status != terminal {
			t.Fatalf("status=%s want=%s", status, terminal)
		}
		if _, receiptErr := result.ReceiptV2(); !errors.Is(receiptErr, ErrResultInvariantV2) {
			t.Fatal("terminal exposed receipt")
		}
	}
}

func TestResultRejectsInvalidStatusTamperAndZeroReceiptV2(t *testing.T) {
	if _, err := NewTerminalResultV2(ResultAppliedExactV2); !errors.Is(err, ErrResultInvariantV2) {
		t.Fatal("applied terminal constructor accepted")
	}
	if _, err := NewAppliedResultV2(EffectReceiptV2{}); !errors.Is(err, ErrResultInvariantV2) {
		t.Fatal("zero receipt accepted")
	}
	result, _ := NewTerminalResultV2(ResultUnknownCommitV2)
	result.binding.status = "RETRY"
	if _, err := result.StatusV2(); !errors.Is(err, ErrResultInvariantV2) {
		t.Fatal("status tamper accepted")
	}
}
