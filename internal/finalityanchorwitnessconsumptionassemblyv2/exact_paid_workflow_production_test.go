package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

type exactPaidProductionApplierV1 struct {
	status ExactPaidApplyStatusV1
	queue  []ExactPaidApplyStatusV1
	calls  int
	root   string
	effect string
}

func (applier *exactPaidProductionApplierV1) ApplyOrResolveExactPaid(
	_ context.Context,
	handle workflow.EffectHandleV2,
) ExactPaidApplyResultV1 {
	applier.calls++
	if len(applier.queue) != 0 {
		applier.status = applier.queue[0]
		applier.queue = applier.queue[1:]
	}
	root, effect, err := handle.FieldsV2()
	if err != nil {
		result, _ := NewExactPaidTerminalResultV1(ExactPaidManualConflictV1)
		return result
	}
	applier.root, applier.effect = root, effect
	if applier.status != ExactPaidAppliedV1 {
		result, _ := NewExactPaidTerminalResultV1(applier.status)
		return result
	}
	fields := exactPaidReceiptFixtureV1()
	fields.BusinessRootID, fields.EffectID = root, effect
	receipt, err := NewExactPaidReceiptV1(fields)
	if err != nil {
		result, _ := NewExactPaidTerminalResultV1(ExactPaidManualConflictV1)
		return result
	}
	result, _ := NewExactPaidAppliedResultV1(receipt)
	return result
}

func TestExactPaidProductionLifecycleUnknownUsesOpaqueContinuationOnlyV1(t *testing.T) {
	fixture := assemblyFixtureV2(t, "exact-paid-production-lifecycle", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	applier := &exactPaidProductionApplierV1{queue: []ExactPaidApplyStatusV1{
		ExactPaidUnknownCommitV1, ExactPaidUnknownCommitV1, ExactPaidAppliedV1,
	}}
	coordinator, err := NewExactPaidWorkflowCoordinatorV1(
		assemblerFixtureV2(t, fixture), applier, "root.finality.primary",
	)
	if err != nil {
		t.Fatal(err)
	}
	first := coordinator.StartExactPaid(t.Context(), fixture.handle, fixture.expected)
	firstOutcome, firstOutcomeErr := first.OutcomeV1()
	firstStatus, firstStatusErr := firstOutcome.StatusV1()
	firstContinuation, firstContinuationErr := first.ContinuationV1()
	_, firstGeneration, firstSnapshotErr := firstContinuation.snapshotV1()
	admissionCalls, fenceCalls := fixture.admission.outerCalls, fixture.fence.outerCalls
	if firstOutcomeErr != nil || firstStatusErr != nil || firstContinuationErr != nil || firstSnapshotErr != nil ||
		firstStatus != WorkflowUnknownV2 || firstGeneration != 1 || applier.calls != 1 {
		t.Fatalf("first unknown drifted: status=%s generation=%d calls=%d errors=%v/%v/%v/%v",
			firstStatus, firstGeneration, applier.calls, firstOutcomeErr, firstStatusErr, firstContinuationErr, firstSnapshotErr)
	}

	second := coordinator.ContinueExactPaid(t.Context(), firstContinuation)
	secondOutcome, _ := second.OutcomeV1()
	secondStatus, secondStatusErr := secondOutcome.StatusV1()
	secondContinuation, secondContinuationErr := second.ContinuationV1()
	_, secondGeneration, secondSnapshotErr := secondContinuation.snapshotV1()
	if secondStatusErr != nil || secondContinuationErr != nil || secondSnapshotErr != nil ||
		secondStatus != WorkflowUnknownV2 || secondGeneration != 2 || applier.calls != 2 ||
		fixture.admission.outerCalls != admissionCalls || fixture.fence.outerCalls != fenceCalls {
		t.Fatalf("continued unknown repeated prefix or failed rotation: status=%s generation=%d calls=%d prefix=%d/%d want=%d/%d errors=%v/%v/%v",
			secondStatus, secondGeneration, applier.calls, fixture.admission.outerCalls, fixture.fence.outerCalls,
			admissionCalls, fenceCalls, secondStatusErr, secondContinuationErr, secondSnapshotErr)
	}

	terminal := coordinator.ContinueExactPaid(t.Context(), secondContinuation)
	terminalOutcome, terminalOutcomeErr := terminal.OutcomeV1()
	terminalStatus, terminalStatusErr := terminalOutcome.StatusV1()
	if terminalOutcomeErr != nil || terminalStatusErr != nil || terminalStatus != WorkflowAppliedExactV2 || applier.calls != 3 ||
		fixture.admission.outerCalls != admissionCalls || fixture.fence.outerCalls != fenceCalls {
		t.Fatalf("replay convergence drifted: status=%s calls=%d prefix=%d/%d errors=%v/%v",
			terminalStatus, applier.calls, fixture.admission.outerCalls, fixture.fence.outerCalls, terminalOutcomeErr, terminalStatusErr)
	}
	if _, err := terminal.ContinuationV1(); !errors.Is(err, ErrAssemblyInvariantV2) {
		t.Fatalf("terminal result retained continuation: %v", err)
	}
}

func TestExactPaidProductionLifecycleRejectsZeroAndCrossRootContinuationV1(t *testing.T) {
	fixture := assemblyFixtureV2(t, "exact-paid-production-lifecycle-refusal", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	applier := &exactPaidProductionApplierV1{status: ExactPaidAppliedV1}
	coordinator, _ := NewExactPaidWorkflowCoordinatorV1(
		assemblerFixtureV2(t, fixture), applier, "root.finality.primary",
	)
	zero := coordinator.ContinueExactPaid(t.Context(), ExactPaidWorkflowContinuationV1{})
	zeroOutcome, _ := zero.OutcomeV1()
	zeroStatus, zeroErr := zeroOutcome.StatusV1()
	otherHandle, _ := workflow.NewEffectHandleV2("root.finality.other", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	cross, _ := sealExactPaidWorkflowContinuationV1(otherHandle, 1)
	crossResult := coordinator.ContinueExactPaid(t.Context(), cross)
	crossOutcome, _ := crossResult.OutcomeV1()
	crossStatus, crossErr := crossOutcome.StatusV1()
	if zeroErr != nil || crossErr != nil || zeroStatus != WorkflowConflictManualV2 || crossStatus != WorkflowConflictManualV2 || applier.calls != 0 {
		t.Fatalf("invalid continuation reached facade: zero=%s cross=%s calls=%d errors=%v/%v", zeroStatus, crossStatus, applier.calls, zeroErr, crossErr)
	}
}

func TestExactPaidProductionCoordinatorDerivesEffectAndKeepsReceiptVariantV1(t *testing.T) {
	fixture := assemblyFixtureV2(t, "exact-paid-production-success", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	applier := &exactPaidProductionApplierV1{status: ExactPaidAppliedV1}
	coordinator, err := NewExactPaidWorkflowCoordinatorV1(
		assemblerFixtureV2(t, fixture), applier, "root.finality.primary",
	)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := coordinator.StartExactPaid(t.Context(), fixture.handle, fixture.expected)
	result, lifecycleErr := lifecycle.OutcomeV1()
	status, statusErr := result.StatusV1()
	receipt, receiptErr := result.ReceiptV1()
	fields, fieldsErr := receipt.FieldsV1()
	storedFields, _ := fixture.admission.stored.FieldsV2()
	if lifecycleErr != nil || statusErr != nil || receiptErr != nil || fieldsErr != nil ||
		status != WorkflowAppliedExactV2 || applier.calls != 1 ||
		applier.root != "root.finality.primary" || applier.effect != storedFields.EffectID ||
		fields.BusinessRootID != applier.root || fields.EffectID != applier.effect {
		t.Fatalf("status=%s calls=%d root=%s effect=%s fields=%s/%s errors=%v/%v/%v",
			status, applier.calls, applier.root, applier.effect, fields.BusinessRootID, fields.EffectID,
			statusErr, receiptErr, fieldsErr)
	}
	if _, err := result.RecordForLocalAdmissionV1(); !errors.Is(err, ErrAssemblyInvariantV2) {
		t.Fatalf("applied exact-paid outcome exposed local record: %v", err)
	}
}

func TestExactPaidProductionCoordinatorMapsTerminalStatesWithoutReceiptV1(t *testing.T) {
	for _, test := range []struct {
		name  string
		apply ExactPaidApplyStatusV1
		want  WorkflowStatusV2
	}{
		{name: "conflict", apply: ExactPaidManualConflictV1, want: WorkflowConflictManualV2},
		{name: "unavailable", apply: ExactPaidUnavailableV1, want: WorkflowUnavailableV2},
		{name: "unknown", apply: ExactPaidUnknownCommitV1, want: WorkflowUnknownV2},
	} {
		fixture := assemblyFixtureV2(t, "exact-paid-production-"+test.name, finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
		applier := &exactPaidProductionApplierV1{status: test.apply}
		coordinator, err := NewExactPaidWorkflowCoordinatorV1(
			assemblerFixtureV2(t, fixture), applier, "root.finality.primary",
		)
		if err != nil {
			t.Fatal(err)
		}
		lifecycle := coordinator.StartExactPaid(t.Context(), fixture.handle, fixture.expected)
		result, lifecycleErr := lifecycle.OutcomeV1()
		status, statusErr := result.StatusV1()
		if lifecycleErr != nil || statusErr != nil || status != test.want || applier.calls != 1 {
			t.Fatalf("apply=%s status=%s want=%s calls=%d err=%v/%v", test.apply, status, test.want, applier.calls, lifecycleErr, statusErr)
		}
		if _, err := result.ReceiptV1(); !errors.Is(err, ErrAssemblyInvariantV2) {
			t.Fatalf("terminal %s exposed receipt: %v", test.apply, err)
		}
	}
}

var _ ExactPaidWorkflowApplierV1 = (*exactPaidProductionApplierV1)(nil)
