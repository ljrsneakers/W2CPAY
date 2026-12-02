package finalityanchorwitnessdispatchfencepgv2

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

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

const (
	CandidateSchemaV2 = "w2cpay_finality_anchor_witness_dispatch_fence_pg_v2"

	ModeFencedDispatcherV2 ModeV2 = "FENCED_DISPATCHER"
	modeFenceConsumptionV2 ModeV2 = "FENCE_CONSUMPTION"

	ArmCompletionReserveV2 = 2 * time.Second
	AcquisitionBudgetV2    = 4 * time.Second
	CredentialLoadBudgetV2 = 4 * time.Second
	CompletionBudgetV2     = 5 * time.Second
)

type ModeV2 string

// ConfigV2 binds this Store to one PostgreSQL-login-bound principal. It cannot
// select policy, endpoint material, a credential locator, or a fence.
type ConfigV2 struct {
	PrincipalID string
	Mode        ModeV2
}

// LockedCredentialLocatorV2 is populated only from the row locked by the
// armed endpoint transaction. It is a redacted comparator, not caller
// authority.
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
	_, _ = io.WriteString(state, "<redacted-fenced-credential-locator>")
}
func (LockedCredentialLocatorV2) String() string { return "<redacted-fenced-credential-locator>" }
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

// CredentialLeaseV2 pins one stable, concurrency-safe signer. SignerV2 must
// return the same signer for the lease; Public and Sign must have provider-
// enforced hard bounds. ReleaseV2 is bounded, idempotent, and concurrency-safe.
type CredentialLeaseV2 interface {
	SignerV2() crypto.Signer
	ReleaseV2(context.Context) error
}

// CredentialProviderV2 accepts only a preconfigured opaque locator allowlist.
// It must reject path/URI interpretation and must not perform Witness I/O.
type CredentialProviderV2 interface {
	AcquireSignerForLockedCredentialV2(context.Context, LockedCredentialLocatorV2) (CredentialLeaseV2, error)
}

// StoreV2 is the sole exported dispatch surface. Raw Arm and armed endpoint
// stores remain unexported so application code cannot bypass durable Arm.
type StoreV2 struct {
	fenced *finalityanchorwitnessdispatchfencev2.FencedCurrentEndpointStoreV2
}

func (store *StoreV2) WithCurrentEndpointForDispatch(
	ctx context.Context,
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	fn func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error,
) error {
	if store == nil || store.fenced == nil {
		return ErrStoreInvariantV2
	}
	return store.fenced.WithCurrentEndpointForDispatch(ctx, selector, fn)
}

type transactionStarterV2 interface {
	BeginTx(context.Context, pgx.TxOptions) (databaseTransactionV2, error)
}

type databaseTransactionV2 interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	Commit(context.Context) error
	Rollback(context.Context) error
}

type poolStarterV2 struct{ pool *pgxpool.Pool }

func (starter poolStarterV2) BeginTx(
	ctx context.Context,
	options pgx.TxOptions,
) (databaseTransactionV2, error) {
	return starter.pool.BeginTx(ctx, options)
}

type armStoreV2 struct {
	starter     transactionStarterV2
	principalID string
	mode        ModeV2
}

type armedEndpointStoreV2 struct {
	starter     transactionStarterV2
	credentials *credentialBrokerV2
	principalID string
	mode        ModeV2
	engine      *finalityanchorwitnessdispatchfencev2.ArmEngineV2
}

type consumptionStoreV2 struct {
	starter     transactionStarterV2
	principalID string
	mode        ModeV2
}

var (
	principalIdentifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
	credentialLocatorV2   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,255}$`)
	digestV2              = regexp.MustCompile(`^[0-9a-f]{64}$`)

	ErrInvalidConfigurationV2 = errors.New("witness dispatch fence pg v2 invalid configuration")
	ErrPreCommitUnavailableV2 = errors.New("witness dispatch fence pg v2 pre-commit unavailable")
	ErrCompletionUnknownV2    = errors.New("witness dispatch fence pg v2 completion unknown")
	ErrStoreInvariantV2       = errors.New("witness dispatch fence pg v2 store invariant")
	ErrNotSerializableV2      = errors.New("witness dispatch fence pg v2 protected value is not serializable")
)

var _ finalityanchorwitnessdispatchv2.CurrentEndpointStoreV2 = (*StoreV2)(nil)
var _ finalityanchorwitnessdispatchfencev2.TransactionalArmStoreV2 = (*armStoreV2)(nil)
var _ finalityanchorwitnessdispatchfencev2.ArmedEndpointStoreV2 = (*armedEndpointStoreV2)(nil)
var _ finalityanchorwitnessdispatchfencev2.TransactionalConsumptionStoreV2 = (*consumptionStoreV2)(nil)
