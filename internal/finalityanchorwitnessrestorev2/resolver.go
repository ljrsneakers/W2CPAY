package finalityanchorwitnessrestorev2

import (
	"context"
	"errors"
)

type ControllerResolutionStatusV2 string

const (
	ControllerResolutionMissingV2     ControllerResolutionStatusV2 = "MISSING"
	ControllerResolutionExactV2       ControllerResolutionStatusV2 = "EXACT"
	ControllerResolutionConflictV2    ControllerResolutionStatusV2 = "CONFLICT"
	ControllerResolutionUnavailableV2 ControllerResolutionStatusV2 = "UNAVAILABLE"
)

// ControllerResolutionRowV2 is authoritative data loaded from the current
// primary. The caller supplies only the signed attestation as a comparator.
type ControllerResolutionRowV2 struct {
	Status                  ControllerResolutionStatusV2
	ControllerKeyID         string
	ControllerKeyGeneration uint64
	PublicKey               []byte
	VerifiedAtUnixMicros    uint64
	ValidThroughUnixMicros  uint64
}

type ControllerResolutionStoreV2 interface {
	ResolveControllerVerificationV2(context.Context, ControllerVerificationSelectorV2) (ControllerResolutionRowV2, error)
}

type ControllerResolverV2 struct{ store ControllerResolutionStoreV2 }

func NewControllerResolverV2(store ControllerResolutionStoreV2) (*ControllerResolverV2, error) {
	if store == nil {
		return nil, ErrControllerStoreV2
	}
	return &ControllerResolverV2{store: store}, nil
}

// ResolveV2 never signs, records, retries verification, or enables runtime.
// EXACT is returned only after rebuilding the sealed verified value from the
// stored immutable historical key and the caller's exact signed attestation.
func (r *ControllerResolverV2) ResolveV2(ctx context.Context, attestation ControllerAttestationV2) (ControllerResolutionStatusV2, VerifiedControllerAttestationV2, error) {
	if r == nil || r.store == nil || ctx == nil {
		return ControllerResolutionUnavailableV2, VerifiedControllerAttestationV2{}, ErrControllerStoreV2
	}
	selector, err := ControllerVerificationSelectorFromAttestationV2(attestation)
	if err != nil {
		return ControllerResolutionConflictV2, VerifiedControllerAttestationV2{}, ErrControllerConflictV2
	}
	row, err := r.store.ResolveControllerVerificationV2(ctx, selector)
	if err != nil {
		if errors.Is(err, ErrControllerConflictV2) || errors.Is(err, ErrControllerStoreV2) {
			return ControllerResolutionConflictV2, VerifiedControllerAttestationV2{}, err
		}
		return ControllerResolutionUnavailableV2, VerifiedControllerAttestationV2{}, ErrControllerUnavailableV2
	}
	switch row.Status {
	case ControllerResolutionMissingV2:
		return ControllerResolutionMissingV2, VerifiedControllerAttestationV2{}, nil
	case ControllerResolutionConflictV2:
		return ControllerResolutionConflictV2, VerifiedControllerAttestationV2{}, ErrControllerConflictV2
	case ControllerResolutionExactV2:
		if row.ControllerKeyGeneration == 0 || row.ControllerKeyID == "" || row.VerifiedAtUnixMicros == 0 || row.ValidThroughUnixMicros <= row.VerifiedAtUnixMicros {
			return ControllerResolutionConflictV2, VerifiedControllerAttestationV2{}, ErrControllerStoreV2
		}
		verified, verifyErr := VerifyControllerAttestationV2(attestation, row.ControllerKeyID, row.PublicKey, row.VerifiedAtUnixMicros)
		if verifyErr != nil {
			return ControllerResolutionConflictV2, VerifiedControllerAttestationV2{}, ErrControllerConflictV2
		}
		_, _, _, validThrough, snapshotErr := verified.SnapshotV2()
		if snapshotErr != nil || validThrough != row.ValidThroughUnixMicros {
			return ControllerResolutionConflictV2, VerifiedControllerAttestationV2{}, ErrControllerStoreV2
		}
		return ControllerResolutionExactV2, verified, nil
	default:
		return ControllerResolutionConflictV2, VerifiedControllerAttestationV2{}, ErrControllerStoreV2
	}
}
