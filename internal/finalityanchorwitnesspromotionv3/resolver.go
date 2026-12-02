package finalityanchorwitnesspromotionv3

import (
	"context"
	"crypto/ed25519"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

type AdvanceResolutionStatusV3 string

const (
	AdvanceResolutionMissingV3     AdvanceResolutionStatusV3 = "MISSING"
	AdvanceResolutionExactV3       AdvanceResolutionStatusV3 = "EXACT"
	AdvanceResolutionConflictV3    AdvanceResolutionStatusV3 = "CONFLICT"
	AdvanceResolutionUnavailableV3 AdvanceResolutionStatusV3 = "UNAVAILABLE"
)

type AdvanceResolutionRowV3 struct {
	Status                AdvanceResolutionStatusV3
	WitnessKeyID          string
	Ed25519PublicKey      []byte
	ReceiptRaw            []byte
	DatabaseNowUnixMicros uint64
}

type AdvanceResolutionStoreV3 interface {
	// ResolveAdvanceV3 is read-only persistence-wise. It locks the immutable
	// request, receipt, and historical key rows on the current primary. Missing
	// is an observation only and never grants permission to repeat an advance.
	ResolveAdvanceV3(context.Context, AdvanceRequestV3) (AdvanceResolutionRowV3, error)
}

type AdvanceResolverV3 struct{ store AdvanceResolutionStoreV3 }

func NewAdvanceResolverV3(store AdvanceResolutionStoreV3) (*AdvanceResolverV3, error) {
	if store == nil {
		return nil, ErrAdvanceStoreInvariantV3
	}
	return &AdvanceResolverV3{store: store}, nil
}

func (r *AdvanceResolverV3) ResolveExactV3(ctx context.Context, request AdvanceRequestV3, manifest finalityanchorwitnessrestorev2.ReconciliationManifestV2) (AdvanceResolutionStatusV3, VerifiedAdvanceV3, error) {
	if r == nil || r.store == nil || ctx == nil {
		return AdvanceResolutionUnavailableV3, VerifiedAdvanceV3{}, ErrAdvanceStoreInvariantV3
	}
	if _, err := request.FieldsV3(); err != nil {
		return AdvanceResolutionConflictV3, VerifiedAdvanceV3{}, ErrAdvanceConflictV3
	}
	row, err := r.store.ResolveAdvanceV3(ctx, request)
	if err != nil {
		return AdvanceResolutionUnavailableV3, VerifiedAdvanceV3{}, ErrAdvanceUnavailableV3
	}
	switch row.Status {
	case AdvanceResolutionMissingV3:
		return row.Status, VerifiedAdvanceV3{}, nil
	case AdvanceResolutionConflictV3:
		return row.Status, VerifiedAdvanceV3{}, ErrAdvanceConflictV3
	case AdvanceResolutionExactV3:
	default:
		return AdvanceResolutionConflictV3, VerifiedAdvanceV3{}, ErrAdvanceStoreInvariantV3
	}
	if !identifierV3.MatchString(row.WitnessKeyID) || len(row.Ed25519PublicKey) != ed25519.PublicKeySize || len(row.ReceiptRaw) < 2 || row.DatabaseNowUnixMicros == 0 {
		return AdvanceResolutionConflictV3, VerifiedAdvanceV3{}, ErrAdvanceStoreInvariantV3
	}
	receipt, parseErr := ParseCanonicalAdvanceReceiptV3(row.ReceiptRaw)
	if parseErr != nil {
		return AdvanceResolutionConflictV3, VerifiedAdvanceV3{}, ErrAdvanceConflictV3
	}
	verified, verifyErr := VerifyAdvanceReceiptV3(receipt, row.WitnessKeyID, ed25519.PublicKey(append([]byte(nil), row.Ed25519PublicKey...)), manifest, row.DatabaseNowUnixMicros)
	if verifyErr != nil {
		return AdvanceResolutionConflictV3, VerifiedAdvanceV3{}, ErrAdvanceConflictV3
	}
	return AdvanceResolutionExactV3, verified, nil
}
