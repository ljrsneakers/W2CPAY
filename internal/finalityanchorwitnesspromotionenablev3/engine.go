package finalityanchorwitnesspromotionenablev3

import (
	"context"
	"crypto/subtle"
	"errors"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

var (
	ErrEnableConflictV3       = errors.New("promotion enable conflict")
	ErrEnableUnavailableV3    = errors.New("promotion enable unavailable")
	ErrEnableCommitUnknownV3  = errors.New("promotion enable commit unknown")
	ErrEnableStoreInvariantV3 = errors.New("promotion enable store invariant")
)

type EnableExpectationV3 struct {
	DeploymentRootID           string
	PrincipalID                string
	ExternalIncarnation        uint64
	ManifestSHA256             string
	AdvanceRequestSHA256       string
	NewClusterEpoch            uint64
	NewAuthorizationGeneration uint64
}

type TransactionalEnableStoreV3 interface {
	// EnableWithExactPromotionV3 MUST, in one transaction on the current primary:
	// lock restore root RECONCILED, reload the exact immutable promotion request,
	// receipt and historical key, recheck current HA fence and principal
	// generation, then atomically transition only RECONCILED -> ENABLED and
	// activate the enumerated runtime bindings. caller values are comparators.
	// nil means known synchronous commit; no callback/retry is permitted.
	EnableWithExactPromotionV3(context.Context, EnableExpectationV3, []byte, []byte) error
}

type EnableResolutionStatusV3 string

const (
	EnableResolutionExactEnabledV3 EnableResolutionStatusV3 = "EXACT_ENABLED"
	EnableResolutionNotCommittedV3 EnableResolutionStatusV3 = "NOT_COMMITTED"
	EnableResolutionConflictV3     EnableResolutionStatusV3 = "CONFLICT"
)

type EnableResolutionStoreV3 interface {
	// ResolveEnableV3 is read-only. It reloads the authoritative restore root,
	// immutable promotion journal/key, HA fence, principal generation and all
	// enumerated runtime bindings. It never grants authority to call Enable.
	ResolveEnableV3(context.Context, EnableExpectationV3, []byte, []byte) (EnableResolutionStatusV3, error)
}

type EnablerV3 struct{ store TransactionalEnableStoreV3 }
type ResolverV3 struct{ store EnableResolutionStoreV3 }

func NewEnablerV3(store TransactionalEnableStoreV3) (*EnablerV3, error) {
	if store == nil {
		return nil, ErrEnableStoreInvariantV3
	}
	return &EnablerV3{store: store}, nil
}

func NewResolverV3(store EnableResolutionStoreV3) (*ResolverV3, error) {
	if store == nil {
		return nil, ErrEnableStoreInvariantV3
	}
	return &ResolverV3{store: store}, nil
}

func (e *EnablerV3) EnableV3(ctx context.Context, manifest finalityanchorwitnessrestorev2.ReconciliationManifestV2, verified finalityanchorwitnesspromotionv3.VerifiedAdvanceV3, receipt finalityanchorwitnesspromotionv3.AdvanceReceiptV3) error {
	if e == nil || e.store == nil || ctx == nil {
		return ErrEnableStoreInvariantV3
	}
	expectation, manifestRaw, receiptRaw, err := exactEnableInputsV3(manifest, verified, receipt)
	if err != nil {
		return err
	}
	err = e.store.EnableWithExactPromotionV3(ctx, expectation, manifestRaw, receiptRaw)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrEnableCommitUnknownV3) {
		return ErrEnableCommitUnknownV3
	}
	if errors.Is(err, ErrEnableConflictV3) {
		return ErrEnableConflictV3
	}
	if errors.Is(err, ErrEnableStoreInvariantV3) {
		return ErrEnableStoreInvariantV3
	}
	return ErrEnableUnavailableV3
}

func (r *ResolverV3) ResolveV3(ctx context.Context, manifest finalityanchorwitnessrestorev2.ReconciliationManifestV2, verified finalityanchorwitnesspromotionv3.VerifiedAdvanceV3, receipt finalityanchorwitnesspromotionv3.AdvanceReceiptV3) (EnableResolutionStatusV3, error) {
	if r == nil || r.store == nil || ctx == nil {
		return EnableResolutionConflictV3, ErrEnableStoreInvariantV3
	}
	expectation, manifestRaw, receiptRaw, err := exactEnableInputsV3(manifest, verified, receipt)
	if err != nil {
		return EnableResolutionConflictV3, err
	}
	status, err := r.store.ResolveEnableV3(ctx, expectation, manifestRaw, receiptRaw)
	if err != nil {
		if errors.Is(err, ErrEnableConflictV3) {
			return EnableResolutionConflictV3, ErrEnableConflictV3
		}
		if errors.Is(err, ErrEnableStoreInvariantV3) {
			return EnableResolutionConflictV3, ErrEnableStoreInvariantV3
		}
		return EnableResolutionConflictV3, ErrEnableUnavailableV3
	}
	switch status {
	case EnableResolutionExactEnabledV3, EnableResolutionNotCommittedV3, EnableResolutionConflictV3:
		return status, nil
	default:
		return EnableResolutionConflictV3, ErrEnableStoreInvariantV3
	}
}

func exactEnableInputsV3(manifest finalityanchorwitnessrestorev2.ReconciliationManifestV2, verified finalityanchorwitnesspromotionv3.VerifiedAdvanceV3, receipt finalityanchorwitnesspromotionv3.AdvanceReceiptV3) (EnableExpectationV3, []byte, []byte, error) {
	manifestFields, err := manifest.FieldsV2()
	if err != nil {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	manifestSHA, err := manifest.SHA256V2()
	if err != nil {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	manifestRaw, err := manifest.CanonicalCopyV2()
	if err != nil {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	request, key, _, validThrough, err := verified.SnapshotV3()
	if err != nil {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	requestFields, err := request.FieldsV3()
	if err != nil {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	requestSHA, err := request.SHA256V3()
	if err != nil {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	receiptFields, err := receipt.FieldsV3()
	receiptSHA, receiptSHAErr := receipt.SHA256V3()
	verifiedReceiptSHA, verifiedReceiptErr := verified.ReceiptSHA256V3()
	if err != nil || receiptSHAErr != nil || verifiedReceiptErr != nil || subtle.ConstantTimeCompare([]byte(receiptSHA), []byte(verifiedReceiptSHA)) != 1 || receiptFields.WitnessKeyID != key || subtle.ConstantTimeCompare([]byte(receiptFields.AdvanceRequestSHA256), []byte(requestSHA)) != 1 {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	receiptRaw, err := receipt.CanonicalCopyV3()
	if err != nil {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	if requestFields.DeploymentRootID != manifestFields.DeploymentRootID || requestFields.PrincipalID != manifestFields.PrincipalID || requestFields.ExternalIncarnation != manifestFields.ExternalIncarnation || requestFields.NewAuthorizationGeneration != manifestFields.WitnessAuthorizationGeneration || subtle.ConstantTimeCompare([]byte(requestFields.RestoreManifestSHA256), []byte(manifestSHA)) != 1 || validThrough > manifestFields.EvidenceValidThroughUnixMicros {
		return EnableExpectationV3{}, nil, nil, ErrEnableConflictV3
	}
	expectation := EnableExpectationV3{DeploymentRootID: requestFields.DeploymentRootID, PrincipalID: requestFields.PrincipalID, ExternalIncarnation: requestFields.ExternalIncarnation, ManifestSHA256: manifestSHA, AdvanceRequestSHA256: requestSHA, NewClusterEpoch: requestFields.NewClusterEpoch, NewAuthorizationGeneration: requestFields.NewAuthorizationGeneration}
	return expectation, manifestRaw, receiptRaw, nil
}
