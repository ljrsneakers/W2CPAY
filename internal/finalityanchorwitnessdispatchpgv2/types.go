package finalityanchorwitnessdispatchpgv2

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// CandidateSchemaV2 is an add-on to the isolated witness-intent candidate
	// schema and is intentionally absent from production migrations.
	CandidateSchemaV2 = "w2cpay_finality_anchor_witness_dispatch_pg_v2"

	// AcquisitionBudgetV2 covers BeginTx, SET LOCAL, the exact-row query,
	// public-material validation, signer-lease acquisition, and endpoint sealing
	// as one shared pre-callback slice. It leaves at least one second before the
	// bridge's 55-second callback admission threshold.
	AcquisitionBudgetV2    = 4 * time.Second
	CredentialLoadBudgetV2 = 4 * time.Second
	CompletionBudgetV2     = 5 * time.Second
)

type ModeV2 string

const ModeDispatcherV2 ModeV2 = "DISPATCHER"

// ConfigV2 contains only the PostgreSQL-login-bound principal and fixed mode.
// It cannot select an endpoint, certificate, signer, locator, or policy.
type ConfigV2 struct {
	PrincipalID string
	Mode        ModeV2
}

// LockedCredentialLocatorV2 is copied from the immutable client mapping while
// its current policy transaction is locked. It is a lookup comparator, never
// caller authority.
type LockedCredentialLocatorV2 struct {
	credentialLocator           string
	principalID                 string
	mappingGeneration           uint64
	clientCertificateSPKISHA256 string
}

func (value LockedCredentialLocatorV2) CredentialLocatorV2() string { return value.credentialLocator }
func (value LockedCredentialLocatorV2) PrincipalIDV2() string       { return value.principalID }
func (value LockedCredentialLocatorV2) MappingGenerationV2() uint64 { return value.mappingGeneration }
func (value LockedCredentialLocatorV2) ClientCertificateSPKISHA256V2() string {
	return value.clientCertificateSPKISHA256
}

func (LockedCredentialLocatorV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-credential-locator>")
}
func (LockedCredentialLocatorV2) String() string { return "<redacted-credential-locator>" }
func (LockedCredentialLocatorV2) MarshalJSON() ([]byte, error) {
	return nil, ErrNotSerializableV2
}
func (*LockedCredentialLocatorV2) UnmarshalJSON([]byte) error { return ErrNotSerializableV2 }
func (LockedCredentialLocatorV2) MarshalText() ([]byte, error) {
	return nil, ErrNotSerializableV2
}
func (*LockedCredentialLocatorV2) UnmarshalText([]byte) error { return ErrNotSerializableV2 }
func (LockedCredentialLocatorV2) MarshalBinary() ([]byte, error) {
	return nil, ErrNotSerializableV2
}
func (*LockedCredentialLocatorV2) UnmarshalBinary([]byte) error { return ErrNotSerializableV2 }

// CredentialLeaseV2 pins the exact signer handle until Release succeeds. The
// SignerV2 must return the same signer for the whole lease. Its Public and Sign
// methods must be stable and concurrency-safe; Public has no context, and the
// provider must enforce a hard bound internally for both methods and honor
// cancellation for Sign. ReleaseV2 must be bounded and idempotent.
type CredentialLeaseV2 interface {
	SignerV2() crypto.Signer
	ReleaseV2(context.Context) error
}

// CredentialProviderV2 acquires only the signer handle selected by the locked
// database mapping. Implementations MUST use a preconfigured local allowlist,
// reject path/URI interpretation of the opaque locator, be non-wire, and honor ctx. A
// non-nil lease transfers a release obligation even if its signer is invalid.
// The provider must not perform Witness requests or return endpoint policy.
type CredentialProviderV2 interface {
	AcquireSignerForLockedCredentialV2(context.Context, LockedCredentialLocatorV2) (CredentialLeaseV2, error)
}

type StoreV2 struct {
	starter     transactionStarterV2
	credentials CredentialProviderV2
	principalID string
	mode        ModeV2
}

type transactionStarterV2 interface {
	BeginTx(context.Context, pgx.TxOptions) (databaseTransactionV2, error)
}

type databaseTransactionV2 interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	Rollback(context.Context) error
}

type poolStarterV2 struct{ pool *pgxpool.Pool }

func (starter poolStarterV2) BeginTx(
	ctx context.Context,
	options pgx.TxOptions,
) (databaseTransactionV2, error) {
	return starter.pool.BeginTx(ctx, options)
}

var (
	principalIdentifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
	credentialLocatorV2   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,255}$`)
	digestV2              = regexp.MustCompile(`^[0-9a-f]{64}$`)

	ErrInvalidConfigurationV2       = errors.New("witness dispatch pg v2 invalid configuration")
	ErrCurrentEndpointUnavailableV2 = errors.New("witness dispatch pg v2 current endpoint unavailable")
	ErrCompletionUnknownV2          = errors.New("witness dispatch pg v2 transaction completion unknown")
	ErrStoreInvariantV2             = errors.New("witness dispatch pg v2 store invariant")
	ErrNotSerializableV2            = errors.New("witness dispatch pg v2 protected locator is not serializable")
)
