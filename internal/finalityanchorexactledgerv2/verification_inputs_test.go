package finalityanchorexactledgerv2

import (
	"bytes"
	"context"
	"testing"
)

func TestVerificationInputsV2ExactCopiesAndSealV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, err := NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(context.Context, StateV2, []byte, SigningContextV2) (ResultMaterialV2, error) {
			return prepareMaterialV2(t, fixture), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	record, err := outcome.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := record.VerificationInputsV2()
	if err != nil {
		t.Fatal(err)
	}

	assertExact := func(name string, accessor func() ([]byte, error), expected []byte) {
		t.Helper()
		first, accessErr := accessor()
		if accessErr != nil || !bytes.Equal(first, expected) {
			t.Fatalf("%s exact copy: equal=%t err=%v", name, bytes.Equal(first, expected), accessErr)
		}
		if len(first) != 0 {
			first[0] ^= 1
		}
		second, accessErr := accessor()
		if accessErr != nil || !bytes.Equal(second, expected) {
			t.Fatalf("%s exposed mutable backing: equal=%t err=%v", name, bytes.Equal(second, expected), accessErr)
		}
	}
	assertExact("request", inputs.CanonicalRequestCopyV2, fixture.prepareRequestRaw)
	assertExact("response", inputs.CanonicalResponseCopyV2, fixture.prepareResponseRaw)
	assertExact("receipt", inputs.SignedReceiptCopyV2, fixture.prepareReceiptRaw)
	assertExact("artifact", inputs.ArtifactCopyV2, fixture.prepareRaw)
	assertExact("checkpoint", inputs.BeforeCheckpointCopyV2, fixture.currentRaw)
	assertExact("prepare", inputs.BeforePrepareCopyV2, nil)
	prepareBeforeRaw, _ := fixture.prepareState.CanonicalCopyV2()
	preparedRaw, _ := fixture.preparedState.CanonicalCopyV2()
	assertExact("before state", inputs.BeforeStateCopyV2, prepareBeforeRaw)
	assertExact("after state", inputs.AfterStateCopyV2, preparedRaw)

	if _, err = (VerificationInputsV2{}).CanonicalRequestCopyV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("zero VerificationInputs class=%s err=%v", ClassOf(err), err)
	}
	broken := inputs
	broken.binding = &verificationInputsBindingV2{record: inputs.binding.record, seal: zeroDigestV2}
	if _, err = broken.ArtifactCopyV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("corrupted VerificationInputs class=%s err=%v", ClassOf(err), err)
	}

	store.protectedNow = fixture.finalCompletedAt
	finalOutcome, err := engine.Execute(context.Background(), fixture.call, fixture.finalRequestRaw,
		func(context.Context, StateV2, []byte, SigningContextV2) (ResultMaterialV2, error) {
			return finalizeMaterialV2(t, fixture), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	finalRecord, err := finalOutcome.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	finalInputs, err := finalRecord.VerificationInputsV2()
	if err != nil {
		t.Fatal(err)
	}
	assertExact("finalize before Prepare", finalInputs.BeforePrepareCopyV2, fixture.prepareRaw)
	assertExact("finalize artifact", finalInputs.ArtifactCopyV2, fixture.nextRaw)
	finalRaw, _ := fixture.finalState.CanonicalCopyV2()
	assertExact("finalize before state", finalInputs.BeforeStateCopyV2, preparedRaw)
	assertExact("finalize after state", finalInputs.AfterStateCopyV2, finalRaw)
}
