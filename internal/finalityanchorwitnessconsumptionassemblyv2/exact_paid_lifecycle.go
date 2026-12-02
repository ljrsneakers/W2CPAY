package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

type exactPaidWorkflowContinuationBindingV1 struct {
	handle     workflow.EffectHandleV2
	generation uint64
	seal       string
}

// ExactPaidWorkflowContinuationV1 is the only authority accepted after an
// exact-paid commit ambiguity. Its fields are deliberately opaque: callers
// cannot select an effect, business root, replay path or retry generation.
type ExactPaidWorkflowContinuationV1 struct {
	binding *exactPaidWorkflowContinuationBindingV1
}

// ExactPaidWorkflowLifecycleResultV1 contains one terminal/unknown outcome.
// A continuation exists only when the exact-paid facade commit is ambiguous.
type ExactPaidWorkflowLifecycleResultV1 struct {
	outcome      ExactPaidWorkflowOutcomeV1
	continuation ExactPaidWorkflowContinuationV1
	seal         string
}

// StartExactPaid runs admission and fence consumption exactly once. If the
// facade commit is ambiguous, the returned opaque continuation is the only
// supported authority for a later resolution attempt.
func (coordinator *ExactPaidWorkflowCoordinatorV1) StartExactPaid(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	expected finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
) ExactPaidWorkflowLifecycleResultV1 {
	if coordinator == nil || coordinator.assembler == nil || coordinator.applier == nil ||
		ctx == nil || ctx.Err() != nil {
		return terminalLifecycleResultV1(WorkflowUnavailableV2)
	}
	completion := coordinator.assembler.Complete(ctx, handle, expected)
	status, err := completion.StatusV2()
	if err != nil {
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
	switch status {
	case CompletionRolledBackResolveOnlyV2:
		record, recordErr := completion.RecordForLocalAdmissionV2()
		if recordErr != nil {
			return terminalLifecycleResultV1(WorkflowConflictManualV2)
		}
		return sealExactPaidWorkflowLifecycleResultV1(
			newExactPaidWorkflowOutcomeV1(WorkflowRolledBackResolveOnlyV2, record, ExactPaidReceiptV1{}),
			ExactPaidWorkflowContinuationV1{},
		)
	case CompletionConflictManualV2:
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	case CompletionUnavailableV2:
		return terminalLifecycleResultV1(WorkflowUnavailableV2)
	case CompletionUnknownV2:
		// Admission/fence ambiguity has no exact-paid effect authority.
		return terminalLifecycleResultV1(WorkflowUnknownV2)
	case CompletionKnownNewV2, CompletionExistingExactV2:
	default:
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
	consumed, err := completion.ConsumedFenceV2()
	if err != nil {
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
	fields, err := consumed.FieldsV2()
	if err != nil {
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
	effectHandle, err := workflow.NewEffectHandleV2(coordinator.root, fields.EffectID)
	if err != nil {
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
	return coordinator.invokeExactPaidLifecycleV1(ctx, effectHandle, 0)
}

// ContinueExactPaid performs exactly one fresh facade invocation from an
// opaque UNKNOWN_COMMIT continuation. It never repeats admission or fence
// consumption. A repeated ambiguity rotates the continuation generation.
func (coordinator *ExactPaidWorkflowCoordinatorV1) ContinueExactPaid(
	ctx context.Context,
	continuation ExactPaidWorkflowContinuationV1,
) ExactPaidWorkflowLifecycleResultV1 {
	if coordinator == nil || coordinator.applier == nil || ctx == nil || ctx.Err() != nil {
		return terminalLifecycleResultV1(WorkflowUnavailableV2)
	}
	handle, generation, err := continuation.snapshotV1()
	if err != nil {
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
	root, _, err := handle.FieldsV2()
	if err != nil || root != coordinator.root || generation == ^uint64(0) {
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
	return coordinator.invokeExactPaidLifecycleV1(ctx, handle, generation)
}

func (coordinator *ExactPaidWorkflowCoordinatorV1) invokeExactPaidLifecycleV1(
	ctx context.Context,
	handle workflow.EffectHandleV2,
	priorGeneration uint64,
) ExactPaidWorkflowLifecycleResultV1 {
	result := coordinator.applier.ApplyOrResolveExactPaid(ctx, handle)
	applyStatus, err := result.StatusV1()
	if err != nil {
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
	switch applyStatus {
	case ExactPaidAppliedV1:
		receipt, receiptErr := result.ReceiptV1()
		if receiptErr != nil {
			return terminalLifecycleResultV1(WorkflowConflictManualV2)
		}
		return sealExactPaidWorkflowLifecycleResultV1(
			newExactPaidWorkflowOutcomeV1(WorkflowAppliedExactV2, finalityanchorexactledgerv2.RecordV2{}, receipt),
			ExactPaidWorkflowContinuationV1{},
		)
	case ExactPaidManualConflictV1:
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	case ExactPaidUnavailableV1:
		return terminalLifecycleResultV1(WorkflowUnavailableV2)
	case ExactPaidUnknownCommitV1:
		if priorGeneration == ^uint64(0) {
			return terminalLifecycleResultV1(WorkflowConflictManualV2)
		}
		continuation, continuationErr := sealExactPaidWorkflowContinuationV1(handle, priorGeneration+1)
		if continuationErr != nil {
			return ExactPaidWorkflowLifecycleResultV1{}
		}
		return sealExactPaidWorkflowLifecycleResultV1(
			newExactPaidWorkflowOutcomeV1(WorkflowUnknownV2, finalityanchorexactledgerv2.RecordV2{}, ExactPaidReceiptV1{}),
			continuation,
		)
	default:
		return terminalLifecycleResultV1(WorkflowConflictManualV2)
	}
}

func terminalLifecycleResultV1(status WorkflowStatusV2) ExactPaidWorkflowLifecycleResultV1 {
	outcome := newExactPaidWorkflowOutcomeV1(status, finalityanchorexactledgerv2.RecordV2{}, ExactPaidReceiptV1{})
	return sealExactPaidWorkflowLifecycleResultV1(outcome, ExactPaidWorkflowContinuationV1{})
}

func sealExactPaidWorkflowContinuationV1(
	handle workflow.EffectHandleV2,
	generation uint64,
) (ExactPaidWorkflowContinuationV1, error) {
	root, effectID, err := handle.FieldsV2()
	if err != nil || generation == 0 {
		return ExactPaidWorkflowContinuationV1{}, ErrAssemblyInvariantV2
	}
	material := []byte("W2CPAY_V28_EXACT_PAID_WORKFLOW_CONTINUATION_V1\x00" + root + "\x00" + effectID + "\x00")
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], generation)
	material = append(material, encoded[:]...)
	digest := sha256.Sum256(material)
	return ExactPaidWorkflowContinuationV1{binding: &exactPaidWorkflowContinuationBindingV1{
		handle: handle, generation: generation, seal: hex.EncodeToString(digest[:]),
	}}, nil
}

func (value ExactPaidWorkflowContinuationV1) snapshotV1() (workflow.EffectHandleV2, uint64, error) {
	if value.binding == nil {
		return workflow.EffectHandleV2{}, 0, ErrAssemblyInvariantV2
	}
	rebuilt, err := sealExactPaidWorkflowContinuationV1(value.binding.handle, value.binding.generation)
	if err != nil || rebuilt.binding == nil || subtle.ConstantTimeCompare(
		[]byte(rebuilt.binding.seal), []byte(value.binding.seal),
	) != 1 {
		return workflow.EffectHandleV2{}, 0, ErrAssemblyInvariantV2
	}
	return value.binding.handle, value.binding.generation, nil
}

func sealExactPaidWorkflowLifecycleResultV1(
	outcome ExactPaidWorkflowOutcomeV1,
	continuation ExactPaidWorkflowContinuationV1,
) ExactPaidWorkflowLifecycleResultV1 {
	status, err := outcome.StatusV1()
	if err != nil {
		return ExactPaidWorkflowLifecycleResultV1{}
	}
	continuationSeal := ""
	if continuation.binding != nil {
		if status != WorkflowUnknownV2 {
			return ExactPaidWorkflowLifecycleResultV1{}
		}
		if _, _, err = continuation.snapshotV1(); err != nil {
			return ExactPaidWorkflowLifecycleResultV1{}
		}
		continuationSeal = continuation.binding.seal
	}
	digest := sha256.Sum256([]byte("W2CPAY_V28_EXACT_PAID_WORKFLOW_LIFECYCLE_RESULT_V1\x00" + outcome.seal + "\x00" + continuationSeal))
	return ExactPaidWorkflowLifecycleResultV1{
		outcome: outcome, continuation: continuation, seal: hex.EncodeToString(digest[:]),
	}
}

func (value ExactPaidWorkflowLifecycleResultV1) validateV1() error {
	rebuilt := sealExactPaidWorkflowLifecycleResultV1(value.outcome, value.continuation)
	if rebuilt.seal == "" || subtle.ConstantTimeCompare([]byte(rebuilt.seal), []byte(value.seal)) != 1 {
		return ErrAssemblyInvariantV2
	}
	return nil
}

func (value ExactPaidWorkflowLifecycleResultV1) OutcomeV1() (ExactPaidWorkflowOutcomeV1, error) {
	if err := value.validateV1(); err != nil {
		return ExactPaidWorkflowOutcomeV1{}, err
	}
	return value.outcome, nil
}

func (value ExactPaidWorkflowLifecycleResultV1) ContinuationV1() (ExactPaidWorkflowContinuationV1, error) {
	if value.validateV1() != nil || value.continuation.binding == nil {
		return ExactPaidWorkflowContinuationV1{}, ErrAssemblyInvariantV2
	}
	if _, _, err := value.continuation.snapshotV1(); err != nil {
		return ExactPaidWorkflowContinuationV1{}, err
	}
	return value.continuation, nil
}
