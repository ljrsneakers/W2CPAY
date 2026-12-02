package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

type WorkflowApplierV2 interface {
	ApplyOrResolve(context.Context, workflow.EffectHandleV2) workflow.ResultV2
}

type WorkflowStatusV2 string

const (
	WorkflowRolledBackResolveOnlyV2 WorkflowStatusV2 = "ROLLED_BACK_RESOLVE_ONLY"
	WorkflowAppliedExactV2          WorkflowStatusV2 = "APPLIED_EXACT"
	WorkflowConflictManualV2        WorkflowStatusV2 = "MANUAL_CONFLICT"
	WorkflowUnavailableV2           WorkflowStatusV2 = "UNAVAILABLE"
	WorkflowUnknownV2               WorkflowStatusV2 = "UNKNOWN"
)

type WorkflowCoordinatorV2 struct {
	assembler *AssemblerV2
	workflow  WorkflowApplierV2
	root      string
}

type WorkflowOutcomeV2 struct {
	status  WorkflowStatusV2
	record  finalityanchorexactledgerv2.RecordV2
	receipt workflow.EffectReceiptV2
	seal    string
}

const workflowEffectProbeV2 = "0000000000000000000000000000000000000000000000000000000000000001"

func NewWorkflowCoordinatorV2(
	assembler *AssemblerV2,
	applier WorkflowApplierV2,
	businessRootID string,
) (*WorkflowCoordinatorV2, error) {
	if assembler == nil || assembler.admission == nil || assembler.fence == nil || applier == nil {
		return nil, ErrAssemblyInvariantV2
	}
	if _, err := workflow.NewEffectHandleV2(businessRootID, workflowEffectProbeV2); err != nil {
		return nil, ErrAssemblyInvariantV2
	}
	return &WorkflowCoordinatorV2{assembler: assembler, workflow: applier, root: businessRootID}, nil
}

// CompleteAndApply first resolves and terminalizes consumption, then derives
// the Workflow effect locator only from the sealed consumed fence. Callers
// cannot supply EffectID, StoredConsumption, ConsumedFence, payload, or receipt.
// Neither authority operation is retried.
func (coordinator *WorkflowCoordinatorV2) CompleteAndApply(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	expected finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
) WorkflowOutcomeV2 {
	if coordinator == nil || coordinator.assembler == nil || coordinator.workflow == nil ||
		ctx == nil || ctx.Err() != nil {
		return newWorkflowOutcomeV2(WorkflowUnavailableV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	}
	completion := coordinator.assembler.Complete(ctx, handle, expected)
	status, err := completion.StatusV2()
	if err != nil {
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	}
	switch status {
	case CompletionRolledBackResolveOnlyV2:
		record, recordErr := completion.RecordForLocalAdmissionV2()
		if recordErr != nil {
			return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
		}
		return newWorkflowOutcomeV2(WorkflowRolledBackResolveOnlyV2, record, workflow.EffectReceiptV2{})
	case CompletionConflictManualV2:
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	case CompletionUnavailableV2:
		return newWorkflowOutcomeV2(WorkflowUnavailableV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	case CompletionUnknownV2:
		return newWorkflowOutcomeV2(WorkflowUnknownV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	case CompletionKnownNewV2, CompletionExistingExactV2:
	default:
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	}
	consumed, err := completion.ConsumedFenceV2()
	if err != nil {
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	}
	fields, err := consumed.FieldsV2()
	if err != nil {
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	}
	effectHandle, err := workflow.NewEffectHandleV2(coordinator.root, fields.EffectID)
	if err != nil {
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	}
	result := coordinator.workflow.ApplyOrResolve(ctx, effectHandle)
	workflowStatus, err := result.StatusV2()
	if err != nil {
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	}
	switch workflowStatus {
	case workflow.ResultAppliedExactV2:
		receipt, receiptErr := result.ReceiptV2()
		if receiptErr != nil {
			return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
		}
		return newWorkflowOutcomeV2(WorkflowAppliedExactV2, finalityanchorexactledgerv2.RecordV2{}, receipt)
	case workflow.ResultManualConflictV2:
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	case workflow.ResultUnavailableV2:
		return newWorkflowOutcomeV2(WorkflowUnavailableV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	case workflow.ResultUnknownCommitV2:
		return newWorkflowOutcomeV2(WorkflowUnknownV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	default:
		return newWorkflowOutcomeV2(WorkflowConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, workflow.EffectReceiptV2{})
	}
}

func newWorkflowOutcomeV2(
	status WorkflowStatusV2,
	record finalityanchorexactledgerv2.RecordV2,
	receipt workflow.EffectReceiptV2,
) WorkflowOutcomeV2 {
	material := workflowOutcomeMaterialV2(status, record, receipt)
	if material == nil {
		return WorkflowOutcomeV2{}
	}
	digest := sha256.Sum256(material)
	return WorkflowOutcomeV2{status: status, record: record, receipt: receipt, seal: hex.EncodeToString(digest[:])}
}

func workflowOutcomeMaterialV2(
	status WorkflowStatusV2,
	record finalityanchorexactledgerv2.RecordV2,
	receipt workflow.EffectReceiptV2,
) []byte {
	material := []byte("W2CPAY_WITNESS_WORKFLOW_ASSEMBLY_V2\x00" + string(status) + "\x00")
	switch status {
	case WorkflowRolledBackResolveOnlyV2:
		raw, err := record.CanonicalCopyV2()
		if err != nil {
			return nil
		}
		if _, err = receipt.CanonicalCopyV2(); err == nil {
			return nil
		}
		return append(material, raw...)
	case WorkflowAppliedExactV2:
		raw, err := receipt.CanonicalCopyV2()
		if err != nil {
			return nil
		}
		if _, err = record.CanonicalCopyV2(); err == nil {
			return nil
		}
		return append(material, raw...)
	case WorkflowConflictManualV2, WorkflowUnavailableV2, WorkflowUnknownV2:
		if _, err := record.CanonicalCopyV2(); err == nil {
			return nil
		}
		if _, err := receipt.CanonicalCopyV2(); err == nil {
			return nil
		}
		return material
	default:
		return nil
	}
}

func (value WorkflowOutcomeV2) validateV2() error {
	material := workflowOutcomeMaterialV2(value.status, value.record, value.receipt)
	if material == nil {
		return ErrAssemblyInvariantV2
	}
	digest := sha256.Sum256(material)
	if subtle.ConstantTimeCompare([]byte(value.seal), []byte(hex.EncodeToString(digest[:]))) != 1 {
		return ErrAssemblyInvariantV2
	}
	return nil
}

func (value WorkflowOutcomeV2) StatusV2() (WorkflowStatusV2, error) {
	if err := value.validateV2(); err != nil {
		return "", err
	}
	return value.status, nil
}

func (value WorkflowOutcomeV2) RecordForLocalAdmissionV2() (finalityanchorexactledgerv2.RecordV2, error) {
	if value.validateV2() != nil || value.status != WorkflowRolledBackResolveOnlyV2 {
		return finalityanchorexactledgerv2.RecordV2{}, ErrAssemblyInvariantV2
	}
	raw, _ := value.record.CanonicalCopyV2()
	return finalityanchorexactledgerv2.ParseCanonicalRecordV2(raw)
}

func (value WorkflowOutcomeV2) ReceiptV2() (workflow.EffectReceiptV2, error) {
	if value.validateV2() != nil || value.status != WorkflowAppliedExactV2 {
		return workflow.EffectReceiptV2{}, ErrAssemblyInvariantV2
	}
	raw, _ := value.receipt.CanonicalCopyV2()
	return workflow.ParseCanonicalEffectReceiptV2(raw)
}
