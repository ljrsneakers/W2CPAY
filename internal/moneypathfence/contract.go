// Package moneypathfence defines an unregistered contract candidate for a
// future database-owned common money-path fence.
//
// This package deliberately contains no PostgreSQL adapter, command
// registration, runtime grant or production constructor. It cannot make a
// payment mutation reachable by itself.
package moneypathfence

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

const (
	ContractVersion        uint32 = 2
	OwnerCommandABIVersion uint32 = 1
	MaximumRetryAttempts          = uint8(3)
	MaximumDerivedScopes          = uint32(1024)
	MaximumDerivedTargets         = uint32(4096)
	MaximumMutations              = uint32(4096)
	MaximumAuditEntries           = uint32(256)
	MaximumOutboxEntries          = uint32(1024)

	IsolationSerializable       IsolationLevel = "SERIALIZABLE"
	IsolationReadCommitted      IsolationLevel = "READ COMMITTED"
	CanonicalSearchPath                        = "pg_catalog, pg_temp"
	RequiredCurrentUser                        = "w2cpay_state_owner"
	RequiredResolverSessionUser                = "w2cpay_money_path_resolver_login"
	RequiredResolverCommand                    = "infra.resolve_money_path_command_v1"
	RequiredSynchronousCommit                  = "remote_apply"

	SQLStateSerializationFailure = "40001"
	SQLStateDeadlockDetected     = "40P01"
)

var (
	ErrInvalidConfiguration = errors.New("invalid money-path owner-command configuration")
	ErrInvalidCommand       = errors.New("invalid sealed money-path command")
	ErrInvalidDatabaseProof = errors.New("invalid money-path database proof")
	ErrRetryExhausted       = errors.New("money-path serializable retry exhausted")
	ErrCommitOutcomeUnknown = errors.New("money-path commit outcome unknown")
)

// CommandKind identifies one reviewed database writer class. A caller cannot
// select it directly: each concrete Command constructor fixes its kind.
type CommandKind string

const (
	CommandDiscoveryWindowMutation       CommandKind = "DISCOVERY_WINDOW_MUTATION"
	CommandDiscoveryObservationIngestion CommandKind = "DISCOVERY_OBSERVATION_INGESTION"
	CommandDiscoveryAggregation          CommandKind = "DISCOVERY_AGGREGATION"
	CommandDiscoveryPromotion            CommandKind = "DISCOVERY_PROMOTION"
	CommandFinalityProbeMutation         CommandKind = "FINALITY_PROBE_MUTATION"
	CommandFinalityAttestation           CommandKind = "FINALITY_ATTESTATION"
	CommandFinalityEvaluation            CommandKind = "FINALITY_EVALUATION"
	CommandFinalizedPaymentMatch         CommandKind = "FINALIZED_PAYMENT_MATCH"
	CommandReorgContainment              CommandKind = "REORG_CONTAINMENT"
	CommandPaymentReconciliation         CommandKind = "PAYMENT_RECONCILIATION"
	CommandDiscoveryRecovery             CommandKind = "DISCOVERY_RECOVERY"
	CommandManualReviewResolution        CommandKind = "MANUAL_REVIEW_RESOLUTION"
	CommandInvoiceCreation               CommandKind = "INVOICE_CREATION"
	CommandInvoiceCancellation           CommandKind = "INVOICE_CANCELLATION"
	CommandInvoiceExpiration             CommandKind = "INVOICE_EXPIRATION"
	CommandWalletConfiguration           CommandKind = "WALLET_CONFIGURATION"
	CommandChainAssetConfiguration       CommandKind = "CHAIN_ASSET_CONFIGURATION"
	CommandActivationRevocation          CommandKind = "ACTIVATION_REVOCATION"
	CommandActivationImpactContainment   CommandKind = "ACTIVATION_IMPACT_CONTAINMENT"
)

type RootKind string

const (
	RootDiscoveryWindow            RootKind = "DISCOVERY_WINDOW"
	RootDiscoveryAggregation       RootKind = "DISCOVERY_AGGREGATION"
	RootDiscoveryPromotion         RootKind = "DISCOVERY_PROMOTION"
	RootFinalityProbe              RootKind = "FINALITY_PROBE"
	RootBlockchainTransaction      RootKind = "BLOCKCHAIN_TRANSACTION"
	RootReconciliationWorkItem     RootKind = "RECONCILIATION_WORK_ITEM"
	RootDiscoveryRecoveryRequest   RootKind = "DISCOVERY_RECOVERY_REQUEST"
	RootManualReviewCase           RootKind = "MANUAL_REVIEW_CASE"
	RootPaymentIntent              RootKind = "PAYMENT_INTENT"
	RootInvoice                    RootKind = "INVOICE"
	RootWallet                     RootKind = "WALLET"
	RootChainAsset                 RootKind = "CHAIN_ASSET"
	RootActivationAttestation      RootKind = "ACTIVATION_ATTESTATION"
	RootActivationImpactAssessment RootKind = "ACTIVATION_IMPACT_ASSESSMENT"
)

type IsolationLevel string

// CommandDescriptor is a read-only copy of the single package registry. Every
// command is SERIALIZABLE until a separate database concurrency proof approves
// a weaker level. CommandID is the immutable idempotency-ledger key.
type CommandDescriptor struct {
	Kind                        CommandKind
	RootKind                    RootKind
	OwnerCommand                string
	ResolverCommand             string
	Isolation                   IsolationLevel
	ResolverIsolation           IsolationLevel
	RequiredSessionUser         string
	RequiredResolverSessionUser string
	RequiredCurrentUser         string
	CanonicalSearchPath         string
	MaximumAttempts             uint8
	RetrySQLStates              [2]string
	MinimumTargetCount          uint32
	MinimumMutationCount        uint32
	MinimumAuditCount           uint32
	MinimumOutboxCount          uint32
	RequiresIdempotencyLedger   bool
	RequiresAuthoritativeScope  bool
}

// CommandID is both the stable logical command identity and the database
// idempotency-ledger key. It must be reused for every serialization retry and
// every ambiguous-commit resolution attempt.
type CommandID struct{ value [16]byte }

func ParseCommandID(value string) (CommandID, error) {
	parsed, err := parseCanonicalUUID(value)
	if err != nil {
		return CommandID{}, ErrInvalidCommand
	}
	return CommandID{value: parsed}, nil
}

func CommandIDFromBytes(value [16]byte) (CommandID, error) {
	if !validUUIDBytes(value) {
		return CommandID{}, ErrInvalidCommand
	}
	return CommandID{value: value}, nil
}

func (id CommandID) Bytes() [16]byte { return id.value }

func (id CommandID) String() string { return formatUUID(id.value) }

func (id CommandID) valid() bool { return validUUIDBytes(id.value) }

// BusinessRootID identifies the authoritative database object from which the
// owner command derives the complete chain-asset and downstream-row closure.
// It is intentionally not a chain-asset list.
type BusinessRootID struct{ value [16]byte }

func ParseBusinessRootID(value string) (BusinessRootID, error) {
	parsed, err := parseCanonicalUUID(value)
	if err != nil {
		return BusinessRootID{}, ErrInvalidCommand
	}
	return BusinessRootID{value: parsed}, nil
}

func BusinessRootIDFromBytes(value [16]byte) (BusinessRootID, error) {
	if !validUUIDBytes(value) {
		return BusinessRootID{}, ErrInvalidCommand
	}
	return BusinessRootID{value: value}, nil
}

func (id BusinessRootID) Bytes() [16]byte { return id.value }

func (id BusinessRootID) String() string { return formatUUID(id.value) }

func (id BusinessRootID) valid() bool { return validUUIDBytes(id.value) }

// BusinessRootIdentity pins the authoritative root generation and the
// database-derived immutable intent and authority snapshots. The caller may
// present this identity, but the owner command must derive and verify every
// field from the locked root before any effect is committed.
type BusinessRootIdentity struct {
	id              BusinessRootID
	generation      uint64
	intentDigest    [sha256.Size]byte
	authorityDigest [sha256.Size]byte
}

func NewBusinessRootIdentity(
	id BusinessRootID,
	generation uint64,
	intentDigest [sha256.Size]byte,
	authorityDigest [sha256.Size]byte,
) (BusinessRootIdentity, error) {
	if !id.valid() || generation == 0 || !nonzeroDigest(intentDigest) ||
		!nonzeroDigest(authorityDigest) {
		return BusinessRootIdentity{}, ErrInvalidCommand
	}
	return BusinessRootIdentity{
		id:              id,
		generation:      generation,
		intentDigest:    intentDigest,
		authorityDigest: authorityDigest,
	}, nil
}

func (identity BusinessRootIdentity) ID() BusinessRootID { return identity.id }
func (identity BusinessRootIdentity) Generation() uint64 { return identity.generation }
func (identity BusinessRootIdentity) IntentDigest() [sha256.Size]byte {
	return identity.intentDigest
}
func (identity BusinessRootIdentity) AuthorityDigest() [sha256.Size]byte {
	return identity.authorityDigest
}
func (identity BusinessRootIdentity) valid() bool {
	return identity.id.valid() && identity.generation > 0 &&
		nonzeroDigest(identity.intentDigest) && nonzeroDigest(identity.authorityDigest)
}

type commandData struct {
	commandID CommandID
	root      BusinessRootIdentity
}

// Command is sealed by an unexported method. External packages cannot invent
// a command kind, attach a different operation to a callback or provide a
// caller-selected chain-asset set.
type Command interface {
	moneyPathCommand() commandEnvelope
}

type commandEnvelope struct {
	descriptor  CommandDescriptor
	commandID   CommandID
	root        BusinessRootIdentity
	fingerprint [sha256.Size]byte
}

// The concrete command types intentionally contain only private identifiers.
// Their constructors below are the only operation-selection API.
type DiscoveryWindowMutationCommand struct{ data commandData }
type DiscoveryObservationIngestionCommand struct{ data commandData }
type DiscoveryAggregationCommand struct{ data commandData }
type DiscoveryPromotionCommand struct{ data commandData }
type FinalityProbeMutationCommand struct{ data commandData }
type FinalityAttestationCommand struct{ data commandData }
type FinalityEvaluationCommand struct{ data commandData }
type FinalizedPaymentMatchCommand struct{ data commandData }
type ReorgContainmentCommand struct{ data commandData }
type PaymentReconciliationCommand struct{ data commandData }
type DiscoveryRecoveryCommand struct{ data commandData }
type ManualReviewResolutionCommand struct{ data commandData }
type InvoiceCreationCommand struct{ data commandData }
type InvoiceCancellationCommand struct{ data commandData }
type InvoiceExpirationCommand struct{ data commandData }
type WalletConfigurationCommand struct{ data commandData }
type ChainAssetConfigurationCommand struct{ data commandData }
type ActivationRevocationCommand struct{ data commandData }
type ActivationImpactContainmentCommand struct{ data commandData }

// CommandView is the immutable, scope-free ABI passed to Repository. The
// repository must invoke exactly the descriptor's owner command; it may not
// expose a transaction or generic SQL callback to application code.
type CommandView struct{ envelope commandEnvelope }

func (view CommandView) Descriptor() CommandDescriptor  { return view.envelope.descriptor }
func (view CommandView) CommandID() CommandID           { return view.envelope.commandID }
func (view CommandView) Root() BusinessRootIdentity     { return view.envelope.root }
func (view CommandView) RootID() BusinessRootID         { return view.envelope.root.id }
func (view CommandView) Fingerprint() [sha256.Size]byte { return view.envelope.fingerprint }

// AuthoritySnapshot is recorded by the owner command in the durable command
// ledger. SessionUser, CurrentUser and the security-sensitive GUCs are part of
// the database proof, not ambient application assertions.
type AuthoritySnapshot struct {
	BackendPID           int32
	BackendStart         time.Time
	TransactionStartedAt time.Time
	DatabaseOID          uint32
	DatabaseDeploymentID [16]byte
	SystemIdentifier     uint64
	PrimaryEpoch         uint64
	PrimaryLeaseDigest   [sha256.Size]byte
	TimelineID           uint32
	ObservedWALLSN       uint64
	TransactionID        uint64
	SessionUser          string
	CurrentUser          string
	Isolation            IsolationLevel
	SynchronousCommit    string
	ReadOnly             bool
	RowSecurity          bool
	InRecovery           bool
	SearchPath           string
}

// DurabilityWitness is post-COMMIT evidence verified by the independent
// resolver. It is not owner-command input and is never stored in the
// pre-COMMIT ledger proof. A future package-private adapter must verify the
// external fencing attestation and synchronous topology independently; these
// fields cannot turn self-reported database values into authority.
type DurabilityWitness struct {
	DatabaseDeploymentID        [16]byte
	SystemIdentifier            uint64
	PrimaryEpoch                uint64
	PrimaryLeaseDigest          [sha256.Size]byte
	TimelineID                  uint32
	TimelineAncestryDigest      [sha256.Size]byte
	CommitWALLSN                uint64
	CommitMarkerDigest          [sha256.Size]byte
	SynchronousStandbySetDigest [sha256.Size]byte
	RequiredStandbyQuorum       uint32
	ConfirmedStandbyCount       uint32
	MinimumStandbyApplyLSN      uint64
	FencingAuthorityDigest      [sha256.Size]byte
	FencingAuthorityKeyVersion  uint64
	LeaseValidFrom              time.Time
	LeaseValidUntil             time.Time
	ValidatedAt                 time.Time
	ExternalAttestationDigest   [sha256.Size]byte
}

type CommitStatus string

const CommitStatusCommitted CommitStatus = "COMMITTED"

type ResolutionMode string

const (
	ResolutionAcknowledgedCommitLedger ResolutionMode = "ACKNOWLEDGED_COMMIT_LEDGER"
	ResolutionAmbiguousCommitLedger    ResolutionMode = "AMBIGUOUS_COMMIT_LEDGER"
)

// databaseResult is the exact row returned after the repository has resolved
// the CommandID against the authoritative primary's immutable ledger. All
// ledger digests are derived by the database owner command and resolution
// digests by the post-COMMIT resolver. Arbitrary non-zero values are
// insufficient because the two proofs bind every field available in their
// respective phase. The type is
// private so an external package cannot implement Repository with fabricated
// application evidence; the future PostgreSQL adapter must be reviewed in this
// package.
type databaseResult struct {
	ContractVersion        uint32
	ABIVersion             uint32
	CommandKind            CommandKind
	CommandID              CommandID
	RootKind               RootKind
	RootID                 BusinessRootID
	RootGenerationBefore   uint64
	RootGenerationAfter    uint64
	RootIntentDigest       [sha256.Size]byte
	RootAuthorityDigest    [sha256.Size]byte
	OwnerCommand           string
	ResolverCommand        string
	CommandFingerprint     [sha256.Size]byte
	ScopeCount             uint32
	ScopeSetDigest         [sha256.Size]byte
	TargetCount            uint32
	TargetSetDigest        [sha256.Size]byte
	MutationCount          uint32
	MutationDigest         [sha256.Size]byte
	AuditCount             uint32
	AuditDigest            [sha256.Size]byte
	OutboxCount            uint32
	OutboxDigest           [sha256.Size]byte
	RetryTraceDigest       [sha256.Size]byte
	RetrySQLStates         [2]string
	ExecutedOn             AuthoritySnapshot
	ResolvedOn             AuthoritySnapshot
	Durability             DurabilityWitness
	AttemptCount           uint8
	IdempotencyLedgerBound bool
	CommitStatus           CommitStatus
	ResolutionMode         ResolutionMode
	LedgerRecordedAt       time.Time
	ResolvedAt             time.Time
	LedgerProofDigest      [sha256.Size]byte
	ResolutionProofDigest  [sha256.Size]byte
}

// Receipt is returned only after exact proof validation. It intentionally
// contains no database row IDs beyond the command's authoritative root.
type Receipt struct {
	CommandKind            CommandKind
	CommandID              CommandID
	RootKind               RootKind
	RootID                 BusinessRootID
	RootGenerationBefore   uint64
	RootGenerationAfter    uint64
	RootIntentDigest       [sha256.Size]byte
	RootAuthorityDigest    [sha256.Size]byte
	OwnerCommand           string
	ResolverCommand        string
	CommandFingerprint     [sha256.Size]byte
	ScopeCount             uint32
	ScopeSetDigest         [sha256.Size]byte
	TargetCount            uint32
	TargetSetDigest        [sha256.Size]byte
	MutationCount          uint32
	MutationDigest         [sha256.Size]byte
	AuditCount             uint32
	AuditDigest            [sha256.Size]byte
	OutboxCount            uint32
	OutboxDigest           [sha256.Size]byte
	RetryTraceDigest       [sha256.Size]byte
	ExecutedOn             AuthoritySnapshot
	ResolvedOn             AuthoritySnapshot
	Durability             DurabilityWitness
	AttemptCount           uint8
	RetrySQLStates         [2]string
	IdempotencyLedgerBound bool
	CommitStatus           CommitStatus
	ResolutionMode         ResolutionMode
	LedgerRecordedAt       time.Time
	ResolvedAt             time.Time
	LedgerProofDigest      [sha256.Size]byte
	ResolutionProofDigest  [sha256.Size]byte
}

// Repository exposes one atomic owner-command ABI. Its implementation owns
// begin, boundary checks, authoritative root-to-scope derivation, canonical
// fences, post-fence re-reads, downstream locks, DML, audit/outbox writes,
// commit and durable ledger resolution.
//
// Only SQLSTATE 40001 and 40P01 may retry the complete owner command, on a new
// SERIALIZABLE transaction, at most MaximumAttempts times and always with the
// same CommandID. This is permitted only because every registry entry requires
// an immutable idempotency ledger. A non-abort COMMIT error must be resolved by
// CommandID on the authoritative primary. UNKNOWN must return
// ErrCommitOutcomeUnknown and must never cause a blind replay.
type Repository interface {
	ExecuteOwnerCommand(context.Context, CommandView) (databaseResult, error)
}
