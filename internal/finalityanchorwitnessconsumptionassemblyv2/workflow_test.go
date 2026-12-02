package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

type workflowApplierV2 struct {
	status workflow.ResultStatusV2
	calls  int
	root   string
	effect string
}

func (applier *workflowApplierV2) ApplyOrResolve(
	_ context.Context,
	handle workflow.EffectHandleV2,
) workflow.ResultV2 {
	applier.calls++
	root, effect, err := handle.FieldsV2()
	if err != nil {
		result, _ := workflow.NewTerminalResultV2(workflow.ResultManualConflictV2)
		return result
	}
	applier.root, applier.effect = root, effect
	if applier.status != workflow.ResultAppliedExactV2 {
		result, _ := workflow.NewTerminalResultV2(applier.status)
		return result
	}
	receipt, err := workflow.NewEffectReceiptV2(workflow.EffectReceiptFieldsV2{
		Schema: workflow.EffectReceiptSchemaV2, BusinessRootID: root,
		EffectID: effect, IntentID: "intent.workflow.assembly",
		DurableIntentSHA256: workflowDigestV2("durable"), MutationRequestSHA256: workflowDigestV2("request"),
		PayloadSHA256: workflowDigestV2("payload"), RecordSHA256: workflowDigestV2("record"),
		StoredConsumptionOutcomeSHA256: workflowDigestV2("outcome"), ConsumedFenceSHA256: workflowDigestV2("fence"),
		TargetAggregateID: "journal.workflow.assembly", PreviousAggregateVersion: 7,
		PreviousAggregateStateSHA256: workflowDigestV2("before"), AppliedAggregateVersion: 8,
		AppliedAggregateStateSHA256: workflowDigestV2("after"), AppliedAt: "2026-08-20T12:00:00.000000Z",
	})
	if err != nil {
		result, _ := workflow.NewTerminalResultV2(workflow.ResultManualConflictV2)
		return result
	}
	result, _ := workflow.NewAppliedResultV2(receipt)
	return result
}

func TestWorkflowCoordinatorDerivesEffectAfterExactConsumptionV2(t *testing.T) {
	fixture := assemblyFixtureV2(t, "workflow-assembly-success", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	applier := &workflowApplierV2{status: workflow.ResultAppliedExactV2}
	coordinator, err := NewWorkflowCoordinatorV2(assemblerFixtureV2(t, fixture), applier, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	result := coordinator.CompleteAndApply(context.Background(), fixture.handle, fixture.expected)
	if status, statusErr := result.StatusV2(); statusErr != nil || status != WorkflowAppliedExactV2 {
		t.Fatalf("status=%s err=%v", status, statusErr)
	}
	storedFields, _ := fixture.admission.stored.FieldsV2()
	if applier.calls != 1 || applier.root != "root.finality.primary" || applier.effect != storedFields.EffectID {
		t.Fatalf("calls=%d root=%s effect=%s want=%s", applier.calls, applier.root, applier.effect, storedFields.EffectID)
	}
	receipt, err := result.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	receiptFields, _ := receipt.FieldsV2()
	if receiptFields.EffectID != storedFields.EffectID {
		t.Fatal("workflow receipt was not bound to derived EffectID")
	}
	if _, err = result.RecordForLocalAdmissionV2(); !errors.Is(err, ErrAssemblyInvariantV2) {
		t.Fatalf("applied outcome exposed retry Record: %v", err)
	}
}

func TestWorkflowCoordinatorStopsBeforeWorkflowOnRollbackAndMapsFailuresV2(t *testing.T) {
	rollback := assemblyFixtureV2(t, "workflow-assembly-rollback", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	rollback.admission.storedErr = finalityanchorwitnessadmissionv2.ErrConsumptionAbsentV2
	rollbackApplier := &workflowApplierV2{status: workflow.ResultAppliedExactV2}
	coordinator, _ := NewWorkflowCoordinatorV2(assemblerFixtureV2(t, rollback), rollbackApplier, "root.finality.primary")
	rolled := coordinator.CompleteAndApply(context.Background(), rollback.handle, rollback.expected)
	if status, err := rolled.StatusV2(); err != nil || status != WorkflowRolledBackResolveOnlyV2 || rollbackApplier.calls != 0 {
		t.Fatalf("status=%s err=%v calls=%d", status, err, rollbackApplier.calls)
	}
	if _, err := rolled.RecordForLocalAdmissionV2(); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		status workflow.ResultStatusV2
		want   WorkflowStatusV2
	}{
		{"conflict", workflow.ResultManualConflictV2, WorkflowConflictManualV2},
		{"unavailable", workflow.ResultUnavailableV2, WorkflowUnavailableV2},
		{"unknown", workflow.ResultUnknownCommitV2, WorkflowUnknownV2},
	}
	for _, test := range cases {
		fixture := assemblyFixtureV2(t, "workflow-assembly-"+test.name, finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
		applier := &workflowApplierV2{status: test.status}
		candidate, _ := NewWorkflowCoordinatorV2(assemblerFixtureV2(t, fixture), applier, "root.finality.primary")
		outcome := candidate.CompleteAndApply(context.Background(), fixture.handle, fixture.expected)
		if status, err := outcome.StatusV2(); err != nil || status != test.want || applier.calls != 1 {
			t.Fatalf("workflow=%s status=%s want=%s err=%v calls=%d", test.status, status, test.want, err, applier.calls)
		}
	}
}

func TestWorkflowCoordinatorConstructorCancellationAndTamperV2(t *testing.T) {
	if _, err := NewWorkflowCoordinatorV2(nil, nil, "root.finality.primary"); !errors.Is(err, ErrAssemblyInvariantV2) {
		t.Fatalf("nil constructor err=%v", err)
	}
	fixture := assemblyFixtureV2(t, "workflow-assembly-cancel", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	coordinator, err := NewWorkflowCoordinatorV2(
		assemblerFixtureV2(t, fixture), &workflowApplierV2{status: workflow.ResultAppliedExactV2}, "root.finality.primary",
	)
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	result := coordinator.CompleteAndApply(canceled, fixture.handle, fixture.expected)
	if status, statusErr := result.StatusV2(); statusErr != nil || status != WorkflowUnavailableV2 {
		t.Fatalf("status=%s err=%v", status, statusErr)
	}
	result.seal = "tampered"
	if _, err = result.StatusV2(); !errors.Is(err, ErrAssemblyInvariantV2) {
		t.Fatalf("tampered status err=%v", err)
	}
}

func workflowDigestV2(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

var _ WorkflowApplierV2 = (*workflowApplierV2)(nil)
