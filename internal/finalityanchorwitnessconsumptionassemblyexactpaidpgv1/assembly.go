// Package finalityanchorwitnessconsumptionassemblyexactpaidpgv1 composes the
// three isolated PostgreSQL capabilities used by the production V28 exact-paid
// workflow. Pool creation and lifecycle remain owned by the executable.
package finalityanchorwitnessconsumptionassemblyexactpaidpgv1

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencepgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityexactpaidpgv1"
)

type ConfigV1 struct {
	PrincipalID    string
	BusinessRootID string
}

// RuntimeV1 retains the sealed coordinator and the one Admission engine built
// from the same isolated Admission store. The delivery owner can therefore
// advance a ROLLED_BACK_RESOLVE_ONLY result without exposing the store, pool,
// Record bytes, or any component authority outside this composition package.
type RuntimeV1 struct {
	coordinator *finalityanchorwitnessconsumptionassemblyv2.ExactPaidWorkflowCoordinatorV1
	admission   *finalityanchorwitnessadmissionv2.EngineV2
}

// New creates one exact-paid coordinator from three distinct capability
// pools. It exposes no component store and cannot select the generic workflow
// authority facade.
func New(
	admissionPool *pgxpool.Pool,
	fenceConsumptionPool *pgxpool.Pool,
	exactPaidWorkflowPool *pgxpool.Pool,
	config ConfigV1,
) (*finalityanchorwitnessconsumptionassemblyv2.ExactPaidWorkflowCoordinatorV1, error) {
	runtime, err := NewRuntimeV1(
		admissionPool, fenceConsumptionPool, exactPaidWorkflowPool, config,
	)
	if err != nil {
		return nil, err
	}
	return runtime.coordinator, nil
}

// NewRuntimeV1 creates the sole production runtime from three distinct
// capability pools. It is the only constructor that retains local Admission
// authority for the delivery lifecycle.
func NewRuntimeV1(
	admissionPool *pgxpool.Pool,
	fenceConsumptionPool *pgxpool.Pool,
	exactPaidWorkflowPool *pgxpool.Pool,
	config ConfigV1,
) (*RuntimeV1, error) {
	if admissionPool == nil || fenceConsumptionPool == nil || exactPaidWorkflowPool == nil ||
		admissionPool == fenceConsumptionPool || admissionPool == exactPaidWorkflowPool ||
		fenceConsumptionPool == exactPaidWorkflowPool {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	admission, err := finalityanchorwitnessadmissionpgv2.New(
		admissionPool,
		finalityanchorwitnessadmissionpgv2.ConfigV2{
			PrincipalID: config.PrincipalID,
			Mode:        finalityanchorwitnessadmissionpgv2.ModeAdmissionV2,
		},
	)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	admissionEngine, err := finalityanchorwitnessadmissionv2.NewEngineV2(admission)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	fence, err := finalityanchorwitnessdispatchfencepgv2.NewConsumptionResolverV2(
		fenceConsumptionPool,
		config.PrincipalID,
	)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	exactPaidWorkflow, err := finalityanchorwitnessworkflowauthorityexactpaidpgv1.New(
		exactPaidWorkflowPool,
		finalityanchorwitnessworkflowauthorityexactpaidpgv1.ConfigV1{
			BusinessRootID: config.BusinessRootID,
			Mode:           finalityanchorwitnessworkflowauthorityexactpaidpgv1.ModeV28ExactPaidV1,
		},
	)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	assembler, err := finalityanchorwitnessconsumptionassemblyv2.NewAssemblerV2(admission, fence)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	coordinator, err := finalityanchorwitnessconsumptionassemblyv2.NewExactPaidWorkflowCoordinatorV1(
		assembler,
		exactPaidWorkflow,
		config.BusinessRootID,
	)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	return &RuntimeV1{coordinator: coordinator, admission: admissionEngine}, nil
}

func (runtime *RuntimeV1) StartExactPaid(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	expected finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
) finalityanchorwitnessconsumptionassemblyv2.ExactPaidWorkflowLifecycleResultV1 {
	if runtime == nil || runtime.coordinator == nil {
		return finalityanchorwitnessconsumptionassemblyv2.ExactPaidWorkflowLifecycleResultV1{}
	}
	return runtime.coordinator.StartExactPaid(ctx, handle, expected)
}

func (runtime *RuntimeV1) ContinueExactPaid(
	ctx context.Context,
	continuation finalityanchorwitnessconsumptionassemblyv2.ExactPaidWorkflowContinuationV1,
) finalityanchorwitnessconsumptionassemblyv2.ExactPaidWorkflowLifecycleResultV1 {
	if runtime == nil || runtime.coordinator == nil {
		return finalityanchorwitnessconsumptionassemblyv2.ExactPaidWorkflowLifecycleResultV1{}
	}
	return runtime.coordinator.ContinueExactPaid(ctx, continuation)
}

// AdmitExactPaid performs one local Admission attempt using only the sealed
// handle and canonical Record returned by the preceding lifecycle result.
func (runtime *RuntimeV1) AdmitExactPaid(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	record finalityanchorexactledgerv2.RecordV2,
) error {
	if runtime == nil || runtime.admission == nil {
		return finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	return runtime.admission.Admit(ctx, handle, record)
}
