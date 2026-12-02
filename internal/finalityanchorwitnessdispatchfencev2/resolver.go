package finalityanchorwitnessdispatchfencev2

import (
	"bytes"
	"context"
	"errors"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
)

func NewConsumptionResolverV2(store TransactionalConsumptionStoreV2) (*ConsumptionResolverV2, error) {
	if store == nil {
		return nil, ErrStoreInvariantV2
	}
	return &ConsumptionResolverV2{store: store}, nil
}

// ResolveConsumption accepts only sealed admission outcome evidence as a
// comparator. The Store must independently load the exact authoritative join;
// caller bytes can neither create a terminal nor prove absence.
func (resolver *ConsumptionResolverV2) ResolveConsumption(
	ctx context.Context,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) ConsumptionResultV2 {
	if resolver == nil || resolver.store == nil || ctx == nil || ctx.Err() != nil {
		return newConsumptionResultV2(ConsumptionUnavailableV2, ConsumedFenceV2{})
	}
	expectation, err := newConsumptionExpectationV2(stored)
	if err != nil {
		return newConsumptionResultV2(ConsumptionConflictManualV2, ConsumedFenceV2{})
	}
	var (
		resultStatus   ConsumptionStatusV2
		resultConsumed ConsumedFenceV2
	)
	gate := newStoreCallbackGateV2()
	storeErr := resolver.store.WithLinearizableFenceConsumption(ctx, expectation, func(tx ConsumptionTransactionV2) error {
		invocationErr, _ := gate.invokeV2(func() error {
			if tx == nil {
				return ErrStoreInvariantV2
			}
			loaded, loadConsumptionErr := tx.LoadExactStoredConsumptionForUpdate(ctx, expectation)
			if loadConsumptionErr != nil {
				return loadConsumptionErr
			}
			slot, loadFenceErr := tx.LoadFenceForConsumptionForUpdate(ctx, expectation)
			if loadFenceErr != nil {
				return loadFenceErr
			}
			expectedFields, expectedErr := expectation.snapshotV2()
			loadedFields, loadedErr := loaded.FieldsV2()
			if expectedErr != nil || loadedErr != nil ||
				!expectationMatchesStoredConsumptionV2(expectedFields, loadedFields) {
				return ErrFenceConflictV2
			}
			kind, armed, existing, slotErr := slot.snapshotV2()
			if slotErr != nil {
				return slotErr
			}
			candidate, candidateErr := NewConsumedFenceV2(armed, loaded)
			if candidateErr != nil {
				return candidateErr
			}
			candidateRaw, candidateRawErr := candidate.CanonicalCopyV2()
			if candidateRawErr != nil {
				return ErrStoreInvariantV2
			}
			switch kind {
			case ConsumptionFenceArmedV2:
				persisted, consumeErr := tx.ConsumeArmedFence(ctx, armed, loaded)
				persistedRaw, persistedErr := persisted.CanonicalCopyV2()
				if consumeErr != nil {
					return consumeErr
				}
				if persistedErr != nil || !bytes.Equal(candidateRaw, persistedRaw) {
					return ErrFenceConflictV2
				}
				resultStatus, resultConsumed = ConsumptionKnownNewV2, persisted
				return nil
			case ConsumptionFenceConsumedV2:
				existingRaw, existingErr := existing.CanonicalCopyV2()
				if existingErr != nil || !bytes.Equal(candidateRaw, existingRaw) {
					return ErrFenceConflictV2
				}
				resultStatus, resultConsumed = ConsumptionExistingExactV2, existing
				return nil
			default:
				return ErrStoreInvariantV2
			}
		})
		return invocationErr
	})
	gate.closeV2()
	if resolver.afterGateClosed != nil {
		resolver.afterGateClosed()
	}
	gate.waitV2()
	if errors.Is(storeErr, ErrCommitUnknownV2) {
		return newConsumptionResultV2(ConsumptionUnknownV2, ConsumedFenceV2{})
	}
	if !gate.exactSynchronousOnceV2() {
		return newConsumptionResultV2(ConsumptionUnknownV2, ConsumedFenceV2{})
	}
	if storeErr != nil {
		return newConsumptionResultV2(consumptionStatusForErrorV2(storeErr), ConsumedFenceV2{})
	}
	callbackErr := gate.callbackErrorV2()
	if callbackErr != nil {
		// Nil from a Store that swallowed its callback error cannot prove a
		// rollback; the callback may have staged and the Store may have committed.
		return newConsumptionResultV2(ConsumptionUnknownV2, ConsumedFenceV2{})
	}
	result := newConsumptionResultV2(resultStatus, resultConsumed)
	if result.binding != nil {
		result.binding.lifecycle = gate
	}
	if resolver.afterStoreReturn != nil {
		resolver.afterStoreReturn()
	}
	if _, err = result.StatusV2(); err != nil {
		return newConsumptionResultV2(ConsumptionUnknownV2, ConsumedFenceV2{})
	}
	return result
}

func consumptionStatusForErrorV2(err error) ConsumptionStatusV2 {
	switch {
	case errors.Is(err, ErrCommitUnknownV2):
		return ConsumptionUnknownV2
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, ErrPreCommitUnavailableV2):
		return ConsumptionUnavailableV2
	default:
		return ConsumptionConflictManualV2
	}
}

func newConsumptionResultV2(status ConsumptionStatusV2, consumed ConsumedFenceV2) ConsumptionResultV2 {
	var raw []byte
	switch status {
	case ConsumptionKnownNewV2, ConsumptionExistingExactV2:
		var err error
		raw, err = consumed.CanonicalCopyV2()
		if err != nil {
			return ConsumptionResultV2{}
		}
	case ConsumptionConflictManualV2, ConsumptionUnavailableV2, ConsumptionUnknownV2:
		if consumed.binding != nil {
			return ConsumptionResultV2{}
		}
	default:
		return ConsumptionResultV2{}
	}
	binding := &consumptionResultBindingV2{status: status, consumed: consumed}
	binding.seal = sealV2([]byte("CONSUMPTION_RESULT"), []byte(status), raw)
	return ConsumptionResultV2{binding: binding}
}

func (value ConsumptionResultV2) validateSealV2() error {
	if value.binding == nil {
		return ErrStoreInvariantV2
	}
	var raw []byte
	switch value.binding.status {
	case ConsumptionKnownNewV2, ConsumptionExistingExactV2:
		var err error
		raw, err = value.binding.consumed.CanonicalCopyV2()
		if err != nil {
			return ErrStoreInvariantV2
		}
	case ConsumptionConflictManualV2, ConsumptionUnavailableV2, ConsumptionUnknownV2:
		if value.binding.consumed.binding != nil {
			return ErrStoreInvariantV2
		}
	default:
		return ErrStoreInvariantV2
	}
	if (value.binding.status == ConsumptionKnownNewV2 || value.binding.status == ConsumptionExistingExactV2) &&
		!value.binding.lifecycle.exactSynchronousOnceV2() {
		return ErrStoreInvariantV2
	}
	if !constantStringV2(value.binding.seal, sealV2(
		[]byte("CONSUMPTION_RESULT"), []byte(value.binding.status), raw,
	)) {
		return ErrStoreInvariantV2
	}
	return nil
}

func (value ConsumptionResultV2) StatusV2() (ConsumptionStatusV2, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.binding.status, nil
}

func (value ConsumptionResultV2) ConsumedFenceV2() (ConsumedFenceV2, error) {
	if err := value.validateSealV2(); err != nil ||
		(value.binding.status != ConsumptionKnownNewV2 && value.binding.status != ConsumptionExistingExactV2) {
		return ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	armed, _ := value.binding.consumed.ArmedFenceV2()
	raw, _ := value.binding.consumed.CanonicalCopyV2()
	return ParseCanonicalConsumedFenceV2(armed, raw)
}
