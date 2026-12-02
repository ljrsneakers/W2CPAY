package finalityanchorwitnessdispatchfencev2

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
)

func NewArmEngineV2(store TransactionalArmStoreV2) (*ArmEngineV2, error) {
	if store == nil {
		return nil, ErrStoreInvariantV2
	}
	engine := &ArmEngineV2{store: store}
	if _, err := rand.Read(engine.processSecret[:]); err != nil {
		return nil, ErrPreCommitUnavailableV2
	}
	return engine, nil
}

// Arm performs one Store transaction. Only a genuinely NEW_ARMED row followed
// by a known successful outer commit mints an ArmedDispatchPermitV2. Exact
// existing and every ambiguous/failing result expose no permit.
func (engine *ArmEngineV2) Arm(ctx context.Context, spec FenceSpecV2) ArmResultV2 {
	if engine == nil || engine.store == nil || ctx == nil || ctx.Err() != nil {
		return newArmResultV2(ArmUnavailableV2, ArmedFenceV2{}, ArmedDispatchPermitV2{})
	}
	if _, _, err := spec.snapshotV2(); err != nil {
		return newArmResultV2(ArmConflictManualV2, ArmedFenceV2{}, ArmedDispatchPermitV2{})
	}
	var (
		disposition ArmDispositionV2
		stored      ArmedFenceV2
	)
	gate := newStoreCallbackGateV2()
	storeErr := engine.store.WithLinearizableFenceArm(ctx, spec, func(tx ArmTransactionV2) error {
		invocationErr, _ := gate.invokeV2(func() error {
			if tx == nil {
				return ErrStoreInvariantV2
			}
			authority, loadErr := tx.LoadCurrentArmAuthorityForUpdate(ctx, spec)
			if loadErr != nil {
				return loadErr
			}
			candidate, candidateErr := newArmedFenceV2(spec, authority)
			if candidateErr != nil {
				return candidateErr
			}
			slot, insertErr := tx.InsertOrLoadArmedFence(ctx, candidate)
			if insertErr != nil {
				return insertErr
			}
			slotDisposition, slotFence, slotErr := slot.snapshotV2()
			candidateRaw, candidateRawErr := candidate.CanonicalCopyV2()
			storedRaw, storedRawErr := slotFence.CanonicalCopyV2()
			if slotErr != nil || candidateRawErr != nil || storedRawErr != nil ||
				!bytes.Equal(candidateRaw, storedRaw) {
				return ErrFenceConflictV2
			}
			disposition, stored = slotDisposition, slotFence
			return nil
		})
		return invocationErr
	})
	gate.closeV2()
	if engine.afterGateClosed != nil {
		engine.afterGateClosed()
	}
	gate.waitV2()
	if errors.Is(storeErr, ErrCommitUnknownV2) {
		return newArmResultV2(ArmUnknownV2, ArmedFenceV2{}, ArmedDispatchPermitV2{})
	}
	if !gate.exactSynchronousOnceV2() {
		return newArmResultV2(ArmUnknownV2, ArmedFenceV2{}, ArmedDispatchPermitV2{})
	}
	if storeErr != nil {
		return newArmResultV2(armStatusForErrorV2(storeErr), ArmedFenceV2{}, ArmedDispatchPermitV2{})
	}
	callbackErr := gate.callbackErrorV2()
	if callbackErr != nil {
		// A nil outer Store result that swallowed a callback error is not a
		// known rollback. The callback may have staged writes which the broken
		// adapter then committed, so never mint or downgrade this to conflict.
		return newArmResultV2(ArmUnknownV2, ArmedFenceV2{}, ArmedDispatchPermitV2{})
	}
	switch disposition {
	case ArmInsertNewArmedV2:
		permit, permitErr := newArmedDispatchPermitV2(engine, stored, gate)
		if permitErr != nil {
			return newArmResultV2(ArmConflictManualV2, ArmedFenceV2{}, ArmedDispatchPermitV2{})
		}
		return newArmResultWithLifecycleV2(ArmKnownNewPermitV2, stored, permit, gate)
	case ArmInsertExistingArmedV2:
		return newArmResultWithLifecycleV2(ArmExistingExactV2, stored, ArmedDispatchPermitV2{}, gate)
	default:
		return newArmResultV2(ArmConflictManualV2, ArmedFenceV2{}, ArmedDispatchPermitV2{})
	}
}

func newArmResultWithLifecycleV2(
	status ArmStatusV2,
	fence ArmedFenceV2,
	permit ArmedDispatchPermitV2,
	lifecycle *storeCallbackGateV2,
) ArmResultV2 {
	result := newArmResultV2(status, fence, permit)
	if result.binding != nil {
		result.binding.lifecycle = lifecycle
	}
	return result
}

func armStatusForErrorV2(err error) ArmStatusV2 {
	switch {
	case errors.Is(err, ErrCommitUnknownV2):
		return ArmUnknownV2
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, ErrPreCommitUnavailableV2):
		return ArmUnavailableV2
	default:
		return ArmConflictManualV2
	}
}

func newArmResultV2(status ArmStatusV2, fence ArmedFenceV2, permit ArmedDispatchPermitV2) ArmResultV2 {
	var fenceRaw []byte
	var permitFingerprint string
	switch status {
	case ArmKnownNewPermitV2:
		var fenceErr, permitErr error
		fenceRaw, fenceErr = fence.CanonicalCopyV2()
		permitFingerprint, permitErr = permit.fingerprintV2()
		if fenceErr != nil || permitErr != nil {
			return ArmResultV2{}
		}
	case ArmExistingExactV2:
		var err error
		fenceRaw, err = fence.CanonicalCopyV2()
		if err != nil || permit.state != nil {
			return ArmResultV2{}
		}
	case ArmConflictManualV2, ArmUnavailableV2, ArmUnknownV2:
		if fence.binding != nil || permit.state != nil {
			return ArmResultV2{}
		}
	default:
		return ArmResultV2{}
	}
	binding := &armResultBindingV2{status: status, fence: fence, permit: permit}
	binding.seal = sealV2([]byte("ARM_RESULT"), []byte(status), fenceRaw, []byte(permitFingerprint))
	return ArmResultV2{binding: binding}
}

func (value ArmResultV2) validateSealV2() error {
	if value.binding == nil {
		return ErrStoreInvariantV2
	}
	var fenceRaw []byte
	var permitFingerprint string
	switch value.binding.status {
	case ArmKnownNewPermitV2:
		var fenceErr, permitErr error
		fenceRaw, fenceErr = value.binding.fence.CanonicalCopyV2()
		permitFingerprint, permitErr = value.binding.permit.fingerprintV2()
		if fenceErr != nil || permitErr != nil {
			return ErrStoreInvariantV2
		}
	case ArmExistingExactV2:
		var err error
		fenceRaw, err = value.binding.fence.CanonicalCopyV2()
		if err != nil || value.binding.permit.state != nil {
			return ErrStoreInvariantV2
		}
	case ArmConflictManualV2, ArmUnavailableV2, ArmUnknownV2:
		if value.binding.fence.binding != nil || value.binding.permit.state != nil {
			return ErrStoreInvariantV2
		}
	default:
		return ErrStoreInvariantV2
	}
	if (value.binding.status == ArmKnownNewPermitV2 || value.binding.status == ArmExistingExactV2) &&
		!value.binding.lifecycle.exactSynchronousOnceV2() {
		return ErrStoreInvariantV2
	}
	if !constantStringV2(value.binding.seal, sealV2(
		[]byte("ARM_RESULT"), []byte(value.binding.status), fenceRaw, []byte(permitFingerprint),
	)) {
		return ErrStoreInvariantV2
	}
	return nil
}

func (value ArmResultV2) StatusV2() (ArmStatusV2, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.binding.status, nil
}

func (value ArmResultV2) ArmedFenceV2() (ArmedFenceV2, error) {
	if err := value.validateSealV2(); err != nil ||
		(value.binding.status != ArmKnownNewPermitV2 && value.binding.status != ArmExistingExactV2) {
		return ArmedFenceV2{}, ErrStoreInvariantV2
	}
	raw, _ := value.binding.fence.CanonicalCopyV2()
	return ParseCanonicalArmedFenceV2(raw)
}

func (value ArmResultV2) DispatchPermitV2() (ArmedDispatchPermitV2, error) {
	if err := value.validateSealV2(); err != nil || value.binding.status != ArmKnownNewPermitV2 {
		return ArmedDispatchPermitV2{}, ErrPermitInvalidV2
	}
	return value.binding.permit, nil
}
