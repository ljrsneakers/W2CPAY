package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

// ExactPaidApplyStatusV1 is the closed result set returned by the sole V28
// exact-paid PostgreSQL facade. UNKNOWN means the commit outcome must be
// resolved by a later fresh invocation; it never carries receipt bytes.
type ExactPaidApplyStatusV1 string

const (
	ExactPaidAppliedV1        ExactPaidApplyStatusV1 = "APPLIED_EXACT"
	ExactPaidManualConflictV1 ExactPaidApplyStatusV1 = "MANUAL_CONFLICT"
	ExactPaidUnavailableV1    ExactPaidApplyStatusV1 = "UNAVAILABLE"
	ExactPaidUnknownCommitV1  ExactPaidApplyStatusV1 = "UNKNOWN_COMMIT"
)

type exactPaidApplyResultBindingV1 struct {
	status  ExactPaidApplyStatusV1
	receipt ExactPaidReceiptV1
	seal    string
}

// ExactPaidApplyResultV1 is sealed facade evidence. Only an acknowledged
// APPLIED_EXACT result may expose the permanent exact-paid receipt.
type ExactPaidApplyResultV1 struct {
	binding *exactPaidApplyResultBindingV1
}

func NewExactPaidAppliedResultV1(receipt ExactPaidReceiptV1) (ExactPaidApplyResultV1, error) {
	raw, err := receipt.CanonicalCopyV1()
	if err != nil {
		return ExactPaidApplyResultV1{}, ErrAssemblyInvariantV2
	}
	return sealExactPaidApplyResultV1(ExactPaidAppliedV1, receipt, raw)
}

func NewExactPaidTerminalResultV1(status ExactPaidApplyStatusV1) (ExactPaidApplyResultV1, error) {
	if status != ExactPaidManualConflictV1 && status != ExactPaidUnavailableV1 &&
		status != ExactPaidUnknownCommitV1 {
		return ExactPaidApplyResultV1{}, ErrAssemblyInvariantV2
	}
	return sealExactPaidApplyResultV1(status, ExactPaidReceiptV1{}, nil)
}

func sealExactPaidApplyResultV1(
	status ExactPaidApplyStatusV1,
	receipt ExactPaidReceiptV1,
	receiptRaw []byte,
) (ExactPaidApplyResultV1, error) {
	material := []byte("W2CPAY_V28_EXACT_PAID_APPLY_RESULT_V1\x00" + string(status) + "\x00")
	if status == ExactPaidAppliedV1 {
		parsed, err := ParseCanonicalExactPaidReceiptV1(receiptRaw)
		if err != nil {
			return ExactPaidApplyResultV1{}, ErrAssemblyInvariantV2
		}
		rebuilt, err := parsed.CanonicalCopyV1()
		if err != nil {
			return ExactPaidApplyResultV1{}, ErrAssemblyInvariantV2
		}
		material = append(material, rebuilt...)
	} else if _, err := receipt.CanonicalCopyV1(); err == nil || len(receiptRaw) != 0 {
		return ExactPaidApplyResultV1{}, ErrAssemblyInvariantV2
	}
	digest := sha256.Sum256(material)
	return ExactPaidApplyResultV1{binding: &exactPaidApplyResultBindingV1{
		status: status, receipt: receipt, seal: hex.EncodeToString(digest[:]),
	}}, nil
}

func (value ExactPaidApplyResultV1) validateV1() error {
	if value.binding == nil {
		return ErrAssemblyInvariantV2
	}
	var raw []byte
	if value.binding.status == ExactPaidAppliedV1 {
		var err error
		raw, err = value.binding.receipt.CanonicalCopyV1()
		if err != nil {
			return ErrAssemblyInvariantV2
		}
	}
	rebuilt, err := sealExactPaidApplyResultV1(value.binding.status, value.binding.receipt, raw)
	if err != nil || rebuilt.binding == nil || subtle.ConstantTimeCompare(
		[]byte(rebuilt.binding.seal), []byte(value.binding.seal),
	) != 1 {
		return ErrAssemblyInvariantV2
	}
	return nil
}

func (value ExactPaidApplyResultV1) StatusV1() (ExactPaidApplyStatusV1, error) {
	if err := value.validateV1(); err != nil {
		return "", err
	}
	return value.binding.status, nil
}

func (value ExactPaidApplyResultV1) ReceiptV1() (ExactPaidReceiptV1, error) {
	if value.validateV1() != nil || value.binding.status != ExactPaidAppliedV1 {
		return ExactPaidReceiptV1{}, ErrAssemblyInvariantV2
	}
	raw, _ := value.binding.receipt.CanonicalCopyV1()
	return ParseCanonicalExactPaidReceiptV1(raw)
}

type ExactPaidWorkflowApplierV1 interface {
	ApplyOrResolveExactPaid(context.Context, workflow.EffectHandleV2) ExactPaidApplyResultV1
}

// ExactPaidWorkflowCoordinatorV1 keeps exact-paid receipts out of the generic
// workflow receipt ABI while preserving the same sealed consumption prefix.
type ExactPaidWorkflowCoordinatorV1 struct {
	assembler *AssemblerV2
	applier   ExactPaidWorkflowApplierV1
	root      string
}

type ExactPaidWorkflowOutcomeV1 struct {
	status  WorkflowStatusV2
	record  finalityanchorexactledgerv2.RecordV2
	receipt ExactPaidReceiptV1
	seal    string
}

func NewExactPaidWorkflowCoordinatorV1(
	assembler *AssemblerV2,
	applier ExactPaidWorkflowApplierV1,
	businessRootID string,
) (*ExactPaidWorkflowCoordinatorV1, error) {
	if assembler == nil || assembler.admission == nil || assembler.fence == nil || applier == nil {
		return nil, ErrAssemblyInvariantV2
	}
	if _, err := workflow.NewEffectHandleV2(businessRootID, workflowEffectProbeV2); err != nil {
		return nil, ErrAssemblyInvariantV2
	}
	return &ExactPaidWorkflowCoordinatorV1{assembler: assembler, applier: applier, root: businessRootID}, nil
}

func newExactPaidWorkflowOutcomeV1(
	status WorkflowStatusV2,
	record finalityanchorexactledgerv2.RecordV2,
	receipt ExactPaidReceiptV1,
) ExactPaidWorkflowOutcomeV1 {
	material := exactPaidWorkflowOutcomeMaterialV1(status, record, receipt)
	if material == nil {
		return ExactPaidWorkflowOutcomeV1{}
	}
	digest := sha256.Sum256(material)
	return ExactPaidWorkflowOutcomeV1{status: status, record: record, receipt: receipt, seal: hex.EncodeToString(digest[:])}
}

func exactPaidWorkflowOutcomeMaterialV1(
	status WorkflowStatusV2,
	record finalityanchorexactledgerv2.RecordV2,
	receipt ExactPaidReceiptV1,
) []byte {
	material := []byte("W2CPAY_V28_EXACT_PAID_WORKFLOW_OUTCOME_V1\x00" + string(status) + "\x00")
	switch status {
	case WorkflowRolledBackResolveOnlyV2:
		raw, err := record.CanonicalCopyV2()
		if err != nil {
			return nil
		}
		if _, err = receipt.CanonicalCopyV1(); err == nil {
			return nil
		}
		return append(material, raw...)
	case WorkflowAppliedExactV2:
		raw, err := receipt.CanonicalCopyV1()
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
		if _, err := receipt.CanonicalCopyV1(); err == nil {
			return nil
		}
		return material
	default:
		return nil
	}
}

func (value ExactPaidWorkflowOutcomeV1) validateV1() error {
	material := exactPaidWorkflowOutcomeMaterialV1(value.status, value.record, value.receipt)
	if material == nil {
		return ErrAssemblyInvariantV2
	}
	digest := sha256.Sum256(material)
	if subtle.ConstantTimeCompare([]byte(value.seal), []byte(hex.EncodeToString(digest[:]))) != 1 {
		return ErrAssemblyInvariantV2
	}
	return nil
}

func (value ExactPaidWorkflowOutcomeV1) StatusV1() (WorkflowStatusV2, error) {
	if err := value.validateV1(); err != nil {
		return "", err
	}
	return value.status, nil
}

func (value ExactPaidWorkflowOutcomeV1) RecordForLocalAdmissionV1() (finalityanchorexactledgerv2.RecordV2, error) {
	if value.validateV1() != nil || value.status != WorkflowRolledBackResolveOnlyV2 {
		return finalityanchorexactledgerv2.RecordV2{}, ErrAssemblyInvariantV2
	}
	raw, _ := value.record.CanonicalCopyV2()
	return finalityanchorexactledgerv2.ParseCanonicalRecordV2(raw)
}

func (value ExactPaidWorkflowOutcomeV1) ReceiptV1() (ExactPaidReceiptV1, error) {
	if value.validateV1() != nil || value.status != WorkflowAppliedExactV2 {
		return ExactPaidReceiptV1{}, ErrAssemblyInvariantV2
	}
	raw, _ := value.receipt.CanonicalCopyV1()
	return ParseCanonicalExactPaidReceiptV1(raw)
}
