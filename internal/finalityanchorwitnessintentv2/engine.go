package finalityanchorwitnessintentv2

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
)

func NewCreatorV2(store TransactionalStoreV2) (*CreatorV2, error) {
	if store == nil {
		return nil, ErrStoreInvariantV2
	}
	creator := &CreatorV2{store: store}
	if _, err := rand.Read(creator.processSecret[:]); err != nil {
		return nil, ErrPreCommitUnavailableV2
	}
	return creator, nil
}

// Create invokes one Store transaction. Only a known successful commit of a
// genuinely new insert creates a process-local DispatchPermitV2. Existing exact
// rows and every ambiguous/failing result return no permit.
func (creator *CreatorV2) Create(ctx context.Context, spec IntentSpecV2) CreationResultV2 {
	if creator == nil || creator.store == nil || ctx == nil || ctx.Err() != nil {
		return newCreationResultV2(CreationUnavailableV2, DurableIntentV2{}, DispatchPermitV2{})
	}
	if _, _, err := spec.snapshotV2(); err != nil {
		return newCreationResultV2(CreationConflictManualV2, DurableIntentV2{}, DispatchPermitV2{})
	}
	var (
		disposition InsertDispositionV2
		stored      DurableIntentV2
	)
	err := creator.store.WithLinearizableIntentCreation(ctx, spec, func(tx TransactionV2) error {
		if tx == nil {
			return ErrStoreInvariantV2
		}
		authority, loadErr := tx.LoadCurrentIntentAuthorityForUpdate(ctx, spec)
		if loadErr != nil {
			return loadErr
		}
		candidate, candidateErr := newDurableIntentV2(spec, authority)
		if candidateErr != nil {
			return candidateErr
		}
		slot, insertErr := tx.InsertOrLoadResolveOnlyIntent(ctx, candidate)
		if insertErr != nil {
			return insertErr
		}
		slotDisposition, slotIntent, slotErr := slot.snapshotV2()
		candidateRaw, candidateRawErr := candidate.CanonicalCopyV2()
		storedRaw, storedRawErr := slotIntent.CanonicalCopyV2()
		if slotErr != nil || candidateRawErr != nil || storedRawErr != nil ||
			!bytes.Equal(candidateRaw, storedRaw) {
			return ErrIntentConflictV2
		}
		disposition, stored = slotDisposition, slotIntent
		return nil
	})
	if err != nil {
		return newCreationResultV2(creationStatusForErrorV2(err), DurableIntentV2{}, DispatchPermitV2{})
	}
	switch disposition {
	case InsertKnownNewV2:
		permit, permitErr := newDispatchPermitV2(creator, stored)
		if permitErr != nil {
			return newCreationResultV2(CreationConflictManualV2, DurableIntentV2{}, DispatchPermitV2{})
		}
		return newCreationResultV2(CreationKnownNewDispatchPermitV2, stored, permit)
	case InsertExistingExactV2:
		return newCreationResultV2(CreationExistingResolveOnlyV2, stored, DispatchPermitV2{})
	default:
		return newCreationResultV2(CreationConflictManualV2, DurableIntentV2{}, DispatchPermitV2{})
	}
}

func creationStatusForErrorV2(err error) CreationStatusV2 {
	switch {
	case errors.Is(err, ErrCommitUnknownV2):
		return CreationUnknownV2
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, ErrPreCommitUnavailableV2):
		return CreationUnavailableV2
	default:
		return CreationConflictManualV2
	}
}

func newCreationResultV2(
	status CreationStatusV2,
	intent DurableIntentV2,
	permit DispatchPermitV2,
) CreationResultV2 {
	var intentRaw []byte
	var permitFingerprint string
	switch status {
	case CreationKnownNewDispatchPermitV2:
		var err error
		intentRaw, err = intent.CanonicalCopyV2()
		if err != nil {
			return CreationResultV2{}
		}
		permitFingerprint, err = permit.fingerprintV2()
		if err != nil {
			return CreationResultV2{}
		}
	case CreationExistingResolveOnlyV2:
		var err error
		intentRaw, err = intent.CanonicalCopyV2()
		if err != nil || permit.state != nil {
			return CreationResultV2{}
		}
	case CreationConflictManualV2, CreationUnavailableV2, CreationUnknownV2:
		if _, err := intent.CanonicalCopyV2(); err == nil || permit.state != nil {
			return CreationResultV2{}
		}
		intent = DurableIntentV2{}
	default:
		return CreationResultV2{}
	}
	binding := &creationResultBindingV2{status: status, intent: intent, permit: permit}
	binding.seal = sealV2([]byte("CREATION_RESULT"), []byte(status), intentRaw, []byte(permitFingerprint))
	return CreationResultV2{binding: binding}
}

func (value CreationResultV2) validateSealV2() error {
	if value.binding == nil {
		return ErrStoreInvariantV2
	}
	var intentRaw []byte
	var permitFingerprint string
	switch value.binding.status {
	case CreationKnownNewDispatchPermitV2:
		var err error
		intentRaw, err = value.binding.intent.CanonicalCopyV2()
		if err != nil {
			return ErrStoreInvariantV2
		}
		permitFingerprint, err = value.binding.permit.fingerprintV2()
		if err != nil {
			return ErrStoreInvariantV2
		}
	case CreationExistingResolveOnlyV2:
		var err error
		intentRaw, err = value.binding.intent.CanonicalCopyV2()
		if err != nil || value.binding.permit.state != nil {
			return ErrStoreInvariantV2
		}
	case CreationConflictManualV2, CreationUnavailableV2, CreationUnknownV2:
		if _, err := value.binding.intent.CanonicalCopyV2(); err == nil || value.binding.permit.state != nil {
			return ErrStoreInvariantV2
		}
	default:
		return ErrStoreInvariantV2
	}
	if !constantStringV2(value.binding.seal, sealV2(
		[]byte("CREATION_RESULT"), []byte(value.binding.status), intentRaw, []byte(permitFingerprint),
	)) {
		return ErrStoreInvariantV2
	}
	return nil
}

func (value CreationResultV2) StatusV2() (CreationStatusV2, error) {
	if err := value.validateSealV2(); err != nil {
		return "", err
	}
	return value.binding.status, nil
}

func (value CreationResultV2) IntentV2() (DurableIntentV2, error) {
	if err := value.validateSealV2(); err != nil ||
		(value.binding.status != CreationKnownNewDispatchPermitV2 && value.binding.status != CreationExistingResolveOnlyV2) {
		return DurableIntentV2{}, ErrStoreInvariantV2
	}
	raw, _ := value.binding.intent.CanonicalCopyV2()
	return ParseCanonicalDurableIntentV2(raw)
}

func (value CreationResultV2) DispatchPermitV2() (DispatchPermitV2, error) {
	if err := value.validateSealV2(); err != nil || value.binding.status != CreationKnownNewDispatchPermitV2 {
		return DispatchPermitV2{}, ErrPermitInvalidV2
	}
	return value.binding.permit, nil
}
