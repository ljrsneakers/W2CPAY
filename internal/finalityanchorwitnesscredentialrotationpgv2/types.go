package finalityanchorwitnesscredentialrotationpgv2

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationv2"
)

var (
	ErrConflictV2       = errors.New("witness credential rotation conflict")
	ErrStoreInvariantV2 = errors.New("witness credential rotation store invariant")
	ErrUnavailableV2    = errors.New("witness credential rotation unavailable")
	ErrCommitUnknownV2  = errors.New("witness credential rotation commit unknown")
)

type ConfigV2 struct {
	PrincipalID string
	Provisioner CredentialProvisionerV2
}

// CredentialSelectorV2 is derived from the validated certificate and canonical
// endpoint manifest. It is a comparator for a preconfigured locator allowlist,
// never caller authority.
type CredentialSelectorV2 struct {
	CredentialLocator           string
	PrincipalID                 string
	MappingGeneration           uint64
	ClientCertificateSPKISHA256 string
}

func (CredentialSelectorV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-credential-rotation-selector>")
}

type CredentialProofLeaseV2 interface {
	SignerV2() crypto.Signer
	ReleaseV2(context.Context) error
}

// CredentialProvisionerV2 must accept only protected, preconfigured locator
// IDs and return a stable bounded signer lease. It must perform no Witness I/O.
type CredentialProvisionerV2 interface {
	AcquireCredentialProofV2(context.Context, CredentialSelectorV2) (CredentialProofLeaseV2, error)
}

type RotationFieldsV2 = finalityanchorwitnesscredentialrotationv2.RotationFieldsV2

type OutcomeV2 struct {
	PrincipalID                 string
	PolicyRevision              int64
	EndpointManifestSHA256      string
	ClientMappingGeneration     int64
	ClientCertificateSPKISHA256 string
}

type storeV2 struct {
	pool      *pgxpool.Pool
	principal string
	provider  CredentialProvisionerV2
}

// ApprovedStoreV2 is the only production-shaped rotation authority. It does
// not expose the underlying unapproved store.
type ApprovedStoreV2 struct {
	store    *storeV2
	verifier *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2
}
