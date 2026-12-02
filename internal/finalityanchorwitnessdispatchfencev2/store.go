package finalityanchorwitnessdispatchfencev2

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

func NewFencedCurrentEndpointStoreV2(
	armer *ArmEngineV2,
	delegate ArmedEndpointStoreV2,
) (*FencedCurrentEndpointStoreV2, error) {
	if armer == nil || armer.store == nil || delegate == nil || delegate.BoundArmEngineV2() != armer {
		return nil, ErrStoreInvariantV2
	}
	return &FencedCurrentEndpointStoreV2{
		armer: armer, delegate: delegate,
		preWireBudget: FencePreWireBudgetV2,
		armBudget:     FenceArmBudgetV2,
		postArmBudget: FencePostArmBudgetV2,
	}, nil
}

// WithCurrentEndpointForDispatch performs no Arm Store call unless the outer
// detached dispatch lease retains the full pre-wire budget. NEW_ARMED is
// durable before the second permit is consumed and before delegate/client code.
func (store *FencedCurrentEndpointStoreV2) WithCurrentEndpointForDispatch(
	ctx context.Context,
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	fn func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error,
) error {
	if store == nil || store.armer == nil || store.armer.store == nil || store.delegate == nil ||
		ctx == nil || ctx.Err() != nil || fn == nil {
		return ErrStoreInvariantV2
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < store.preWireBudgetV2() {
		return ErrPreWireBudgetV2
	}
	spec, err := NewFenceSpecV2(selector)
	if err != nil {
		return ErrFenceConflictV2
	}
	armCtx, cancelArm := context.WithTimeout(ctx, store.armBudgetV2())
	result := store.armer.Arm(armCtx, spec)
	cancelArm()
	if store.afterArm != nil {
		store.afterArm()
	}
	status, err := result.StatusV2()
	if err != nil {
		return finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2
	}
	switch status {
	case ArmKnownNewPermitV2:
		fence, fenceErr := result.ArmedFenceV2()
		permit, permitErr := result.DispatchPermitV2()
		if fenceErr != nil || permitErr != nil {
			return finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2
		}
		if time.Until(deadline) < store.postArmBudgetV2() {
			return finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2
		}
		var callbackCalls atomic.Uint32
		delegateErr := store.delegate.WithArmedCurrentEndpointForDispatch(
			ctx,
			fence,
			permit,
			func(endpoint finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
				callbackCalls.Add(1)
				return fn(endpoint)
			},
		)
		if callbackCalls.Load() == 0 {
			return finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2
		}
		return delegateErr
	case ArmExistingExactV2:
		return finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2
	case ArmUnknownV2:
		return finalityanchorwitnessdispatchv2.ErrStoreCommitUnknownV2
	case ArmUnavailableV2:
		return ErrPreCommitUnavailableV2
	case ArmConflictManualV2:
		return ErrFenceConflictV2
	default:
		return ErrStoreInvariantV2
	}
}

func (store *FencedCurrentEndpointStoreV2) preWireBudgetV2() time.Duration {
	if store.preWireBudget <= 0 || store.preWireBudget > FencePreWireBudgetV2 {
		return FencePreWireBudgetV2
	}
	return store.preWireBudget
}

func (store *FencedCurrentEndpointStoreV2) armBudgetV2() time.Duration {
	if store.armBudget <= 0 || store.armBudget > FenceArmBudgetV2 {
		return FenceArmBudgetV2
	}
	return store.armBudget
}

func (store *FencedCurrentEndpointStoreV2) postArmBudgetV2() time.Duration {
	if store.postArmBudget <= 0 || store.postArmBudget > FencePostArmBudgetV2 {
		return FencePostArmBudgetV2
	}
	return store.postArmBudget
}

var _ finalityanchorwitnessdispatchv2.CurrentEndpointStoreV2 = (*FencedCurrentEndpointStoreV2)(nil)
