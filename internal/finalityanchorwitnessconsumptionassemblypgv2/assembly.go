// Package finalityanchorwitnessconsumptionassemblypgv2 composes the three
// isolated PostgreSQL candidate pools into the sealed consumption and Workflow
// coordinator. It has no production consumer and owns no pool lifecycle.
package finalityanchorwitnessconsumptionassemblypgv2

import (
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencepgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthoritypgv2"
)

type ConfigV2 struct {
	PrincipalID    string
	BusinessRootID string
}

// New composes exactly one Admission resolver, one narrow consumption
// terminalizer, and one Workflow authority store. The pools must be distinct;
// the caller retains their lifecycle but receives no component store back.
func New(
	admissionPool *pgxpool.Pool,
	fenceConsumptionPool *pgxpool.Pool,
	workflowPool *pgxpool.Pool,
	config ConfigV2,
) (*finalityanchorwitnessconsumptionassemblyv2.WorkflowCoordinatorV2, error) {
	if admissionPool == nil || fenceConsumptionPool == nil || workflowPool == nil ||
		admissionPool == fenceConsumptionPool || admissionPool == workflowPool ||
		fenceConsumptionPool == workflowPool {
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
	fence, err := finalityanchorwitnessdispatchfencepgv2.NewConsumptionResolverV2(
		fenceConsumptionPool,
		config.PrincipalID,
	)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	workflow, err := finalityanchorwitnessworkflowauthoritypgv2.New(
		workflowPool,
		finalityanchorwitnessworkflowauthoritypgv2.ConfigV2{
			BusinessRootID: config.BusinessRootID,
			Mode:           finalityanchorwitnessworkflowauthoritypgv2.ModeWorkflowAuthorityV2,
		},
	)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	assembler, err := finalityanchorwitnessconsumptionassemblyv2.NewAssemblerV2(admission, fence)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	coordinator, err := finalityanchorwitnessconsumptionassemblyv2.NewWorkflowCoordinatorV2(
		assembler,
		workflow,
		config.BusinessRootID,
	)
	if err != nil {
		return nil, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2
	}
	return coordinator, nil
}
