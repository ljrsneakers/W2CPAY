// Package lateevidencetombstone defines a capability-disabled contract
// candidate for closing an invoice settlement generation and routing evidence
// discovered after that closure to manual review.
//
// The package intentionally contains no PostgreSQL adapter, exported executor,
// runtime registration or production constructor. Its types are proof shapes,
// not authority to mutate payments.
package lateevidencetombstone

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

const (
	ContractVersion             uint32 = 1
	OwnerCommandABIVersion      uint32 = 1
	MaximumRetryAttempts               = uint8(3)
	MaximumDispositions                = uint32(256)
	MaximumDerivedScopes               = uint32(1024)
	MaximumCandidateFacts              = uint32(1_000_000)
	MaximumIndependentProviders        = uint32(64)

	IsolationSerializable     IsolationLevel = "SERIALIZABLE"
	IsolationReadCommitted    IsolationLevel = "READ COMMITTED"
	CanonicalSearchPath                      = "pg_catalog, pg_temp"
	RequiredCurrentUser                      = "w2cpay_state_owner"
	CloseSessionUser                         = "w2cpay_tombstone_executor_login"
	LateEvidenceSessionUser                  = "w2cpay_late_evidence_executor_login"
	ResolverSessionUser                      = "w2cpay_tombstone_resolver_login"
	CloseOwnerCommand                        = "payments.close_no_valid_payment_generation_v1"
	LateEvidenceOwnerCommand                 = "payments.record_tombstoned_evidence_v1"
	ResolverCommand                          = "infra.resolve_tombstone_command_v1"
	RequiredSynchronousCommit                = "remote_apply"

	OfficialTRONUSDTContract = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
	TRONMainnetChainID       = "tron-mainnet"
	USDTDecimals             = uint8(6)

	SQLStateStaleEpoch          = "40001"
	SQLStateDeadlockDetected    = "40P01"
	SQLStateBusinessInvariant   = "55000"
	MinimumIndependentProviders = uint32(2)
)

var (
	errInvalidConfiguration       = errors.New("invalid late-evidence tombstone configuration")
	errInvalidCommand             = errors.New("invalid sealed late-evidence tombstone command")
	errInvalidDatabaseProof       = errors.New("invalid late-evidence tombstone database proof")
	errCommitOutcomeUnknown       = errors.New("late-evidence tombstone commit outcome unknown")
	errLedgerAbsent               = errors.New("late-evidence tombstone command ledger absent")
	errLedgerUnknown              = errors.New("late-evidence tombstone command ledger authority unknown")
	errCurrentReadbackUnavailable = errors.New("late-evidence tombstone current-state readback unavailable")
	errBusinessInvariant          = errors.New("late-evidence tombstone business invariant rejected")
)

type IsolationLevel string

type CommandKind string

const (
	CommandCloseNoValidPayment CommandKind = "CLOSE_NO_VALID_PAYMENT"
	CommandRecordLateEvidence  CommandKind = "RECORD_LATE_EVIDENCE"
)

// InvoiceStatus is intentionally closed over the only two states that this
// candidate may report. The close command derives EXPIRED. A later relevant
// transfer may only change the current presentation to MANUAL_REVIEW.
type InvoiceStatus string

const (
	InvoiceStatusExpired      InvoiceStatus = "EXPIRED"
	InvoiceStatusManualReview InvoiceStatus = "MANUAL_REVIEW"
)

type EpochOperation string

const (
	EpochExclusiveAdvance EpochOperation = "EXCLUSIVE_ADVANCE"
	EpochSharedValidation EpochOperation = "SHARED_VALIDATION"
)

type CommitStatus string

const CommitStatusCommitted CommitStatus = "COMMITTED"

type ResolutionMode string

const (
	ResolutionAcknowledgedLedger ResolutionMode = "ACKNOWLEDGED_COMMIT_LEDGER"
	ResolutionAmbiguousLedger    ResolutionMode = "AMBIGUOUS_COMMIT_LEDGER"
)

type EvidenceClassification string

const (
	// These three values are the complete shared-ledger taxonomy for current
	// generations. This capability-disabled package never accepts them as the
	// result of RecordLateEvidence.
	ClassificationCurrentEligible  EvidenceClassification = "CURRENT_ELIGIBLE"
	ClassificationCurrentPartial   EvidenceClassification = "CURRENT_PARTIAL"
	ClassificationCurrentOverpaid  EvidenceClassification = "CURRENT_OVERPAID"
	ClassificationLateTombstoned   EvidenceClassification = "LATE_TOMBSTONED"
	ClassificationAmbiguousCutover EvidenceClassification = "AMBIGUOUS_CUTOVER"
	ClassificationUnrelated        EvidenceClassification = "UNRELATED"
)

type AmountRelation string

const (
	AmountUnderpaid AmountRelation = "UNDERPAID"
	AmountExact     AmountRelation = "EXACT"
	AmountOverpaid  AmountRelation = "OVERPAID"
)

type PaymentShape string

const (
	PaymentSingle PaymentShape = "SINGLE"
	PaymentSplit  PaymentShape = "SPLIT_OR_CUMULATIVE"
)

type CandidateAmbiguity uint32

const (
	AmbiguityNone               CandidateAmbiguity = 0
	AmbiguityAddressReuse       CandidateAmbiguity = 1 << 0
	AmbiguityAmountReuse        CandidateAmbiguity = 1 << 1
	AmbiguityWindowOverlap      CandidateAmbiguity = 1 << 2
	AmbiguityGenerationUnproven CandidateAmbiguity = 1 << 3
	AmbiguityBoundaryUnproven   CandidateAmbiguity = 1 << 4
	AmbiguityMultipleInvoices   CandidateAmbiguity = 1 << 5
)

const allAmbiguities = AmbiguityAddressReuse |
	AmbiguityAmountReuse |
	AmbiguityWindowOverlap |
	AmbiguityGenerationUnproven |
	AmbiguityBoundaryUnproven |
	AmbiguityMultipleInvoices

type CaseEffectMode string

const (
	CaseCreated  CaseEffectMode = "CREATED"
	CaseAppended CaseEffectMode = "APPENDED"
)

// Semantic UUID wrappers prevent accidental cross-use at the public command
// boundary. Their bytes are immutable and are only accepted in canonical UUID
// form.
type CommandID struct{ value [16]byte }
type BusinessRootID struct{ value [16]byte }
type InvoiceID struct{ value [16]byte }
type BlockchainTransactionID struct{ value [16]byte }
type ChainAssetID struct{ value [16]byte }
type TombstoneID struct{ value [16]byte }
type DispositionID struct{ value [16]byte }
type RecordID struct{ value [16]byte }

func ParseCommandID(value string) (CommandID, error) {
	parsed, err := parseCanonicalUUID(value)
	return CommandID{value: parsed}, commandParseError(err)
}
func ParseBusinessRootID(value string) (BusinessRootID, error) {
	parsed, err := parseCanonicalUUID(value)
	return BusinessRootID{value: parsed}, commandParseError(err)
}
func ParseInvoiceID(value string) (InvoiceID, error) {
	parsed, err := parseCanonicalUUID(value)
	return InvoiceID{value: parsed}, commandParseError(err)
}
func ParseBlockchainTransactionID(value string) (BlockchainTransactionID, error) {
	parsed, err := parseCanonicalUUID(value)
	return BlockchainTransactionID{value: parsed}, commandParseError(err)
}
func ParseChainAssetID(value string) (ChainAssetID, error) {
	parsed, err := parseCanonicalUUID(value)
	return ChainAssetID{value: parsed}, commandParseError(err)
}
func ParseTombstoneID(value string) (TombstoneID, error) {
	parsed, err := parseCanonicalUUID(value)
	return TombstoneID{value: parsed}, commandParseError(err)
}
func ParseDispositionID(value string) (DispositionID, error) {
	parsed, err := parseCanonicalUUID(value)
	return DispositionID{value: parsed}, commandParseError(err)
}
func ParseRecordID(value string) (RecordID, error) {
	parsed, err := parseCanonicalUUID(value)
	return RecordID{value: parsed}, commandParseError(err)
}

func commandParseError(err error) error {
	if err != nil {
		return errInvalidCommand
	}
	return nil
}

func (id CommandID) Bytes() [16]byte               { return id.value }
func (id BusinessRootID) Bytes() [16]byte          { return id.value }
func (id InvoiceID) Bytes() [16]byte               { return id.value }
func (id BlockchainTransactionID) Bytes() [16]byte { return id.value }
func (id ChainAssetID) Bytes() [16]byte            { return id.value }
func (id TombstoneID) Bytes() [16]byte             { return id.value }
func (id DispositionID) Bytes() [16]byte           { return id.value }
func (id RecordID) Bytes() [16]byte                { return id.value }
func (id CommandID) String() string                { return formatUUID(id.value) }
func (id BusinessRootID) String() string           { return formatUUID(id.value) }
func (id InvoiceID) String() string                { return formatUUID(id.value) }
func (id BlockchainTransactionID) String() string  { return formatUUID(id.value) }
func (id ChainAssetID) String() string             { return formatUUID(id.value) }
func (id TombstoneID) String() string              { return formatUUID(id.value) }
func (id DispositionID) String() string            { return formatUUID(id.value) }
func (id RecordID) String() string                 { return formatUUID(id.value) }
func (id CommandID) valid() bool                   { return validUUIDBytes(id.value) }
func (id BusinessRootID) valid() bool              { return validUUIDBytes(id.value) }
func (id InvoiceID) valid() bool                   { return validUUIDBytes(id.value) }
func (id BlockchainTransactionID) valid() bool     { return validUUIDBytes(id.value) }
func (id ChainAssetID) valid() bool                { return validUUIDBytes(id.value) }
func (id TombstoneID) valid() bool                 { return validUUIDBytes(id.value) }
func (id DispositionID) valid() bool               { return validUUIDBytes(id.value) }
func (id RecordID) valid() bool                    { return validUUIDBytes(id.value) }

// BusinessRootIdentity is the locked manual-review business root. The owner
// command must rederive its generation, intent and authority digests.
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
		return BusinessRootIdentity{}, errInvalidCommand
	}
	return BusinessRootIdentity{id, generation, intentDigest, authorityDigest}, nil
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

// InvoiceIdentity pins the general invoice version separately from the money
// settlement generation. It is an optimistic identity, never a caller-derived
// asset/address/evidence scope.
type InvoiceIdentity struct {
	id                   InvoiceID
	version              uint64
	settlementGeneration uint64
	intentDigest         [sha256.Size]byte
	authorityDigest      [sha256.Size]byte
}

func NewInvoiceIdentity(
	id InvoiceID,
	version uint64,
	settlementGeneration uint64,
	intentDigest [sha256.Size]byte,
	authorityDigest [sha256.Size]byte,
) (InvoiceIdentity, error) {
	if !id.valid() || version == 0 || version == ^uint64(0) || settlementGeneration == 0 ||
		!nonzeroDigest(intentDigest) || !nonzeroDigest(authorityDigest) {
		return InvoiceIdentity{}, errInvalidCommand
	}
	return InvoiceIdentity{id, version, settlementGeneration, intentDigest, authorityDigest}, nil
}

func (identity InvoiceIdentity) ID() InvoiceID   { return identity.id }
func (identity InvoiceIdentity) Version() uint64 { return identity.version }
func (identity InvoiceIdentity) SettlementGeneration() uint64 {
	return identity.settlementGeneration
}
func (identity InvoiceIdentity) IntentDigest() [sha256.Size]byte {
	return identity.intentDigest
}
func (identity InvoiceIdentity) AuthorityDigest() [sha256.Size]byte {
	return identity.authorityDigest
}
func (identity InvoiceIdentity) valid() bool {
	return identity.id.valid() && identity.version > 0 && identity.version != ^uint64(0) &&
		identity.settlementGeneration > 0 &&
		nonzeroDigest(identity.intentDigest) && nonzeroDigest(identity.authorityDigest)
}

// EvidenceRootIdentity pins the immutable blockchain-transaction root and a
// candidate-universe commitment. The public constructor does not make that
// commitment trustworthy; a future package-private database adapter must
// rederive it under locks before this capability can be activated.
type EvidenceRootIdentity struct {
	id                                BlockchainTransactionID
	generation                        uint64
	intentDigest                      [sha256.Size]byte
	authorityDigest                   [sha256.Size]byte
	candidateUniverseCount            uint32
	candidateUniverseCommitmentDigest [sha256.Size]byte
}

func NewEvidenceRootIdentity(
	id BlockchainTransactionID,
	generation uint64,
	intentDigest [sha256.Size]byte,
	authorityDigest [sha256.Size]byte,
	candidateUniverseCount uint32,
	candidateUniverseCommitmentDigest [sha256.Size]byte,
) (EvidenceRootIdentity, error) {
	if !id.valid() || generation == 0 || !nonzeroDigest(intentDigest) ||
		!nonzeroDigest(authorityDigest) || candidateUniverseCount == 0 ||
		candidateUniverseCount > MaximumDispositions ||
		!nonzeroDigest(candidateUniverseCommitmentDigest) {
		return EvidenceRootIdentity{}, errInvalidCommand
	}
	return EvidenceRootIdentity{
		id: id, generation: generation, intentDigest: intentDigest,
		authorityDigest:                   authorityDigest,
		candidateUniverseCount:            candidateUniverseCount,
		candidateUniverseCommitmentDigest: candidateUniverseCommitmentDigest,
	}, nil
}

func (identity EvidenceRootIdentity) ID() BlockchainTransactionID { return identity.id }
func (identity EvidenceRootIdentity) Generation() uint64          { return identity.generation }
func (identity EvidenceRootIdentity) IntentDigest() [sha256.Size]byte {
	return identity.intentDigest
}
func (identity EvidenceRootIdentity) AuthorityDigest() [sha256.Size]byte {
	return identity.authorityDigest
}
func (identity EvidenceRootIdentity) valid() bool {
	return identity.id.valid() && identity.generation > 0 &&
		nonzeroDigest(identity.intentDigest) && nonzeroDigest(identity.authorityDigest) &&
		identity.candidateUniverseCount > 0 &&
		identity.candidateUniverseCount <= MaximumDispositions &&
		nonzeroDigest(identity.candidateUniverseCommitmentDigest)
}

// ExactMatchTupleProof is derived after the database has locked the invoice,
// wallet reservation and chain-asset rows. MatchingUntil is the inclusive
// historical payment window; ExpiresAt is deliberately absent.
type ExactMatchTupleProof struct {
	ChainAssetID             ChainAssetID
	Network                  string
	ChainID                  string
	Asset                    string
	TokenContract            string
	TokenDecimals            uint8
	WalletID                 RecordID
	WalletVersion            uint64
	ReservationID            RecordID
	ReservationVersion       uint64
	ReservationReusableAfter time.Time
	CanonicalAddress         string
	ExpectedAtomicAmount     string
	InvoiceCreatedAt         time.Time
	MatchingUntil            time.Time
	TupleDigest              [sha256.Size]byte
}

// SafeThroughProof binds a common independently corroborated head. Digests
// are meaningful only after a future package-private adapter verifies provider
// manifests, signatures and operator/trust-root/infrastructure independence.
type SafeThroughProof struct {
	ChainAssetID                   ChainAssetID
	BlockHeight                    uint64
	BlockHash                      [sha256.Size]byte
	BlockTimestamp                 time.Time
	RequiredProviderGroups         uint32
	ConfirmedProviderGroups        uint32
	IndependentOperatorCount       uint32
	IndependentTrustRootCount      uint32
	IndependentInfrastructureCount uint32
	ProviderGroupSetDigest         [sha256.Size]byte
	ProviderIdentitySetDigest      [sha256.Size]byte
	ManifestSetDigest              [sha256.Size]byte
	ObservationSetDigest           [sha256.Size]byte
	IndependencePolicyDigest       [sha256.Size]byte
	ExternalAttestationDigest      [sha256.Size]byte
	VerifiedAt                     time.Time
	ProofDigest                    [sha256.Size]byte
}

// GlobalEpochProof proves the mandatory order: locked runtime-disposition,
// stable gate from that locked runtime generation, independent money-epoch,
// then evidence activity. StableGateGeneration is the only gate-key source and
// can never come from an old work claim or from the separate money epoch.
type GlobalEpochProof struct {
	Operation                         EpochOperation
	RuntimeDispositionID              RecordID
	LockedRuntimeGeneration           uint64
	StableGateGeneration              uint64
	MoneyEpochSingletonID             RecordID
	SingletonEpochAtLock              uint64
	MoneyEpochObservedAfterStableGate uint64
	SingletonEpochAfterGate           uint64
	CommittedEpoch                    uint64
	ActivityScopeCount                uint32
	ActivityScopeSetDigest            [sha256.Size]byte
	ActivityVersionAtPredicate        uint64
	ActivityVersionAtCommit           uint64
	ClaimTokenDigest                  [sha256.Size]byte
	RuntimeLockDigest                 [sha256.Size]byte
	StableGateLockDigest              [sha256.Size]byte
	MoneyEpochLockDigest              [sha256.Size]byte
	ActivityLockDigest                [sha256.Size]byte
	StaleLeaseSetDigest               [sha256.Size]byte
	InvalidatedStaleLeaseCount        uint32
	ClaimedAt                         time.Time
	GateAcquiredAt                    time.Time
	ActivityIncrementedAt             time.Time
	EpochAdvancedAt                   time.Time
	EpochValidatedAt                  time.Time
	ProofDigest                       [sha256.Size]byte
}

// LockedScopeProof binds database-root rederivation and the canonical lock
// sequence after the activity row. It is separate from the epoch/gate proof so
// neither proof can be reused against a different business scope.
type LockedScopeProof struct {
	Operation                     CommandKind
	LockedRootID                  RecordID
	RootGenerationAtLock          uint64
	RootGenerationAtCommit        uint64
	RootIntentDigest              [sha256.Size]byte
	RootAuthorityDigest           [sha256.Size]byte
	DatabaseDerivedRoot           bool
	CallerDeclaredScopeCount      uint32
	DerivedScopeCount             uint32
	DerivedScopeSetDigest         [sha256.Size]byte
	ActivityScopeCount            uint32
	ActivityScopeSetDigest        [sha256.Size]byte
	ActivityVersionAtPredicate    uint64
	ActivityVersionAtCommit       uint64
	ChainAssetCount               uint32
	ChainAssetSetDigest           [sha256.Size]byte
	ExactTupleCount               uint32
	ExactTupleSetDigest           [sha256.Size]byte
	BusinessRowCount              uint32
	BusinessRowSetDigest          [sha256.Size]byte
	RootRederivationDigest        [sha256.Size]byte
	CanonicalAssetLockDigest      [sha256.Size]byte
	CanonicalTupleLockDigest      [sha256.Size]byte
	CanonicalBusinessLockDigest   [sha256.Size]byte
	CanonicalSignedKeyOrderDigest [sha256.Size]byte
	CanonicalOrderVerified        bool
	UnderdeclaredScopeCount       uint32
	ScopeDriftCount               uint32
	CrossDomainCollisionCount     uint32
	CrossDomainCollisionDigest    [sha256.Size]byte
	RootLockedAt                  time.Time
	ScopeRederivedAt              time.Time
	CanonicalLocksAcquiredAt      time.Time
	ScopeRecheckedAt              time.Time
	ProofDigest                   [sha256.Size]byte
}

type businessRowKind uint8

const (
	businessRowInvoice businessRowKind = iota + 1
	businessRowTombstone
	businessRowDisposition
	businessRowFinding
	businessRowReviewResolution
	businessRowReviewCase
	businessRowHistory
	businessRowAudit
	businessRowOutbox
	businessRowWallet
	businessRowReservation
)

// businessRowProof is intentionally package-private. A future database adapter
// must build these rows from locks; no public command can provide them.
type businessRowProof struct {
	Kind          businessRowKind
	RowID         RecordID
	Generation    uint64
	SubjectDigest [sha256.Size]byte
	ProofDigest   [sha256.Size]byte
}

// AbsencePredicateProof is distinct from the exclusive-gate proof. It binds
// the complete database-derived predicate, a SERIALIZABLE snapshot and the
// activity-version CAS that turns a missed concurrent insert into 40001.
type AbsencePredicateProof struct {
	PredicateVersion                uint32
	ExactTupleDigest                [sha256.Size]byte
	LockedScopeProofDigest          [sha256.Size]byte
	CompleteScopeCount              uint32
	CompleteScopeSetDigest          [sha256.Size]byte
	CompleteCandidateCount          uint32
	CompleteCandidateSetDigest      [sha256.Size]byte
	SerializableSnapshotDigest      [sha256.Size]byte
	PhantomFenceDigest              [sha256.Size]byte
	WriterCoverageDigest            [sha256.Size]byte
	ActivityVersionAtPredicate      uint64
	ActivityVersionAtCommit         uint64
	ValidPaymentCount               uint32
	ProvisionalPaymentCount         uint32
	PartialPaymentCount             uint32
	OverpaidPaymentCount            uint32
	DetectedPaymentCount            uint32
	ConfirmingPaymentCount          uint32
	UnresolvedEconomicEvidenceCount uint32
	ConfirmedAllocationCount        uint32
	UnresolvedAllocationCount       uint32
	PendingFinalityCount            uint32
	PreEpochLeaseCount              uint32
	DatabaseClockAtCheck            time.Time
	CheckedAt                       time.Time
	ProofDigest                     [sha256.Size]byte
}

// PaidSideEffectEscapeProof rejects closure if a paid effect may have escaped.
// Only never-materialized PENDING rows may be atomically moved to DEAD while
// holding the materializer fence.
type PaidSideEffectEscapeProof struct {
	InvoiceID                     InvoiceID
	SettlementGeneration          uint64
	ExactTupleDigest              [sha256.Size]byte
	LockedScopeProofDigest        [sha256.Size]byte
	CompleteScopeCount            uint32
	CompleteScopeSetDigest        [sha256.Size]byte
	EvidenceSnapshotBindingDigest [sha256.Size]byte
	PaidEventCount                uint32
	DeliveryCount                 uint32
	DeliveryAttemptCount          uint32
	ProcessingCount               uint32
	PublishedCount                uint32
	PositiveAttemptCountRows      uint32
	MayHaveEscapedCount           uint32
	FulfillmentHoldOrReleaseCount uint32
	PendingPaidOutboxBefore       uint32
	PendingPaidOutboxMovedToDead  uint32
	PendingPaidOutboxAfter        uint32
	MaterializerLockDigest        [sha256.Size]byte
	MaterializerRecheckDigest     [sha256.Size]byte
	PaidEventSetDigest            [sha256.Size]byte
	DeliverySetDigest             [sha256.Size]byte
	AttemptSetDigest              [sha256.Size]byte
	DeadOutboxSetDigest           [sha256.Size]byte
	SnapshotDigest                [sha256.Size]byte
	ProofDigest                   [sha256.Size]byte
}

type EvidenceSnapshotProof struct {
	InvoiceID                  InvoiceID
	SettlementGeneration       uint64
	ExactTupleDigest           [sha256.Size]byte
	LockedScopeProofDigest     [sha256.Size]byte
	CompleteScopeCount         uint32
	CompleteScopeSetDigest     [sha256.Size]byte
	TransactionCount           uint32
	FinalityCount              uint32
	AllocationCount            uint32
	ReconciliationCount        uint32
	PaymentSideEffectCount     uint32
	TransactionSetDigest       [sha256.Size]byte
	FinalitySetDigest          [sha256.Size]byte
	AllocationSetDigest        [sha256.Size]byte
	ReconciliationSetDigest    [sha256.Size]byte
	PaymentSideEffectSetDigest [sha256.Size]byte
	PaidEscapeProofDigest      [sha256.Size]byte
	CombinedDigest             [sha256.Size]byte
}

type OriginalResolution struct {
	InvoiceID                  InvoiceID
	InvoiceVersionBefore       uint64
	InvoiceVersionAfter        uint64
	ClosedSettlementGeneration uint64
	PriorStatus                InvoiceStatus
	ResultStatus               InvoiceStatus
	ResolvedAt                 time.Time
	ResolutionDigest           [sha256.Size]byte
}

// LateInvoiceTransitionProof binds the exact invoice row version and status
// transition performed by one late-evidence command. It is immutable command
// result data; a later CurrentInvoiceState may advance beyond VersionAfterEffect.
type LateInvoiceTransitionProof struct {
	CommandID            CommandID
	TransactionID        BlockchainTransactionID
	DispositionID        DispositionID
	TombstoneID          TombstoneID
	InvoiceID            InvoiceID
	SettlementGeneration uint64
	VersionAtLock        uint64
	VersionAfterEffect   uint64
	PriorStatus          InvoiceStatus
	ResultStatus         InvoiceStatus
	LockedAt             time.Time
	EffectAppliedAt      time.Time
	ProofDigest          [sha256.Size]byte
}

type CurrentInvoiceState struct {
	InvoiceID            InvoiceID
	InvoiceVersion       uint64
	SettlementGeneration uint64
	Status               InvoiceStatus
	ObservedAt           time.Time
	StateDigest          [sha256.Size]byte
}

type ClosureEffectSet struct {
	BusinessRootID       BusinessRootID
	RootGenerationBefore uint64
	RootGenerationAfter  uint64
	ResolutionCommandID  CommandID
	InvoiceID            InvoiceID
	SettlementGeneration uint64
	TombstoneID          TombstoneID
	EventType            string
	ReviewResolutionID   RecordID
	HistoryID            RecordID
	AuditID              RecordID
	ExpiredOutboxID      RecordID
	HistoryCount         uint32
	AuditCount           uint32
	ExpiredOutboxCount   uint32
	EffectSetDigest      [sha256.Size]byte
}

// ImmutabilityProof is a catalog/ACL proof, not a caller assertion. Production
// activation additionally requires executable direct-DML regression tests.
type ImmutabilityProof struct {
	OwnerBoundaryDigest        [sha256.Size]byte
	InsertOnlyConstraintDigest [sha256.Size]byte
	ImmutableTriggerDigest     [sha256.Size]byte
	RestrictiveFKDigest        [sha256.Size]byte
	DirectDMLACLDigest         [sha256.Size]byte
	UpdateDenied               bool
	DeleteDenied               bool
	TruncateDenied             bool
	CascadeDeleteDenied        bool
	OwnerDirectDMLDenied       bool
	RuntimeDirectDMLDenied     bool
	ProofDigest                [sha256.Size]byte
}

type TombstoneIdentity struct {
	ID                               TombstoneID
	InvoiceID                        InvoiceID
	ClosedSettlementGeneration       uint64
	ReviewBusinessRootID             BusinessRootID
	ReviewCaseID                     RecordID
	ResolutionCommandID              CommandID
	ActorIdentityDigest              [sha256.Size]byte
	AuthorityDigest                  [sha256.Size]byte
	IdempotencyFingerprint           [sha256.Size]byte
	GlobalEpochProofDigest           [sha256.Size]byte
	LockedScopeProofDigest           [sha256.Size]byte
	ExactTupleDigest                 [sha256.Size]byte
	SafeThroughDigest                [sha256.Size]byte
	AbsenceProofDigest               [sha256.Size]byte
	EvidenceSnapshotDigest           [sha256.Size]byte
	PaidEscapeProofDigest            [sha256.Size]byte
	OriginalResolutionDigest         [sha256.Size]byte
	ClosureEffectSetDigest           [sha256.Size]byte
	CommittedMoneyEpoch              uint64
	ActivityVersion                  uint64
	DatabaseDeploymentID             [16]byte
	ClusterIncarnationID             [16]byte
	SystemIdentifier                 uint64
	ExternalPrimaryEpoch             uint64
	PrimaryLeaseDigest               [sha256.Size]byte
	ExecutionTransactionID           uint64
	ExecutionObservedWALLSN          uint64
	ExecutionAuthoritySnapshotDigest [sha256.Size]byte
	ReopenAllowed                    bool
	NextSettlementGeneration         uint64
	TupleReuseAllowed                bool
	ReplacementInvoiceCount          uint32
	CreatedAt                        time.Time
	RecordDigest                     [sha256.Size]byte
}

type ProvenanceEpochProof struct {
	OriginalProvenanceEpoch uint64
	EarliestObservedEpoch   uint64
	LatestClaimEpoch        uint64
	EffectiveEvidenceEpoch  uint64
	OriginObservationDigest [sha256.Size]byte
	ReplayLineageDigest     [sha256.Size]byte
	ProofDigest             [sha256.Size]byte
}

type EvidenceBoundaryProof struct {
	BlockHeight                       uint64
	BlockHash                         [sha256.Size]byte
	BlockTimestamp                    time.Time
	StrictlyAfterSafeThroughBlock     bool
	StrictlyAfterHistoricalTimeCutoff bool
	BoundaryDeterminate               bool
	IndependentBoundaryDigest         [sha256.Size]byte
	ProofDigest                       [sha256.Size]byte
}

type EvidenceAmountProof struct {
	ObservedAtomicAmount   string
	CumulativeAtomicAmount string
	ComponentCount         uint32
	Relation               AmountRelation
	Shape                  PaymentShape
	ComponentSetDigest     [sha256.Size]byte
	ProofDigest            [sha256.Size]byte
}

type EvidenceDisposition struct {
	ID                           DispositionID
	InvoiceID                    InvoiceID
	SettlementGeneration         uint64
	TransactionID                BlockchainTransactionID
	TombstoneID                  TombstoneID
	MatchedChainAssetID          ChainAssetID
	CanonicalToAddress           string
	TokenContract                string
	HistoricalWindowMatched      bool
	DatabaseDerivedCandidate     bool
	CandidateSelectionRuleDigest [sha256.Size]byte
	Classification               EvidenceClassification
	Ambiguity                    CandidateAmbiguity
	CandidateSetCount            uint32
	CandidateSetDigest           [sha256.Size]byte
	Amount                       EvidenceAmountProof
	Boundary                     EvidenceBoundaryProof
	Provenance                   ProvenanceEpochProof
	CreatedAt                    time.Time
	RecordDigest                 [sha256.Size]byte
}

type ManualReviewEffectSet struct {
	InvoiceID               InvoiceID
	SettlementGeneration    uint64
	TransactionID           BlockchainTransactionID
	DispositionID           DispositionID
	CandidateSetCount       uint32
	CandidateSetDigest      [sha256.Size]byte
	FindingID               RecordID
	ReviewCaseID            RecordID
	ReviewCaseVersionBefore uint64
	ReviewCaseVersion       uint64
	HistoryID               RecordID
	AuditID                 RecordID
	ManualReviewOutboxID    RecordID
	CaseMode                CaseEffectMode
	FindingCount            uint32
	CaseEffectCount         uint32
	HistoryCount            uint32
	AuditCount              uint32
	ManualReviewOutboxCount uint32
	EffectSetDigest         [sha256.Size]byte
}

// ForbiddenSettlementEffects must remain the empty, database-proved set for
// every late or ambiguous disposition, regardless of exact/partial/split/
// overpaid amount.
type ForbiddenSettlementEffects struct {
	ProvisionalAllocationCount uint32
	ConfirmedAllocationCount   uint32
	PartialOutboxCount         uint32
	OverpaidOutboxCount        uint32
	DetectedOutboxCount        uint32
	ConfirmingOutboxCount      uint32
	PaidOutboxCount            uint32
	FulfillmentEffectCount     uint32
	ForbiddenSetDigest         [sha256.Size]byte
}

type LateDispositionResult struct {
	Tombstone         TombstoneIdentity
	ExactTuple        ExactMatchTupleProof
	SafeThrough       SafeThroughProof
	Original          OriginalResolution
	InvoiceTransition LateInvoiceTransitionProof
	Current           CurrentInvoiceState
	CurrentReadback   CurrentStateReadbackProof
	Disposition       EvidenceDisposition
	ManualReview      ManualReviewEffectSet
	ForbiddenEffects  ForbiddenSettlementEffects
	Immutability      ImmutabilityProof
}

// LateCandidateSelectionProof proves the database locked and re-read the
// complete candidate predicate. CandidateSetDigest alone only hashes returned
// rows; this proof additionally binds the predicate, locked scope, activity
// versions and zero missing/underdeclared candidates.
type LateCandidateSelectionProof struct {
	PredicateVersion             uint32
	EvidenceRootID               BlockchainTransactionID
	EvidenceRootGeneration       uint64
	EvidenceRootIntentDigest     [sha256.Size]byte
	EvidenceRootAuthorityDigest  [sha256.Size]byte
	MoneyEpoch                   uint64
	ActivityScopeCount           uint32
	ActivityScopeSetDigest       [sha256.Size]byte
	ActivityVersionAtPredicate   uint64
	ActivityVersionAtCommit      uint64
	LockedScopeProofDigest       [sha256.Size]byte
	CandidateSelectionRuleDigest [sha256.Size]byte
	CompleteCandidateCount       uint32
	CompleteCandidateSetDigest   [sha256.Size]byte
	PostLockRereadDigest         [sha256.Size]byte
	UnderdeclaredCandidateCount  uint32
	MissingCandidateCount        uint32
	LimitOneApplied              bool
	ProcessingTimeSelection      bool
	PostLockRereadAt             time.Time
	ProofDigest                  [sha256.Size]byte
}

// AuthoritySnapshot and DurabilityWitness separate pre-COMMIT execution facts
// from the post-COMMIT resolver's independently checked durability facts.
type AuthoritySnapshot struct {
	BackendPID           int32
	BackendStart         time.Time
	TransactionStartedAt time.Time
	DatabaseOID          uint32
	DatabaseDeploymentID [16]byte
	ClusterIncarnationID [16]byte
	SystemIdentifier     uint64
	ExternalPrimaryEpoch uint64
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

type DurabilityWitness struct {
	DatabaseDeploymentID         [16]byte
	ClusterIncarnationID         [16]byte
	SystemIdentifier             uint64
	ExternalPrimaryEpoch         uint64
	PrimaryLeaseDigest           [sha256.Size]byte
	PrimaryLeaseOwnerDigest      [sha256.Size]byte
	TimelineID                   uint32
	TimelineAncestryDigest       [sha256.Size]byte
	CommitWALLSN                 uint64
	CommitMarkerDigest           [sha256.Size]byte
	SynchronousStandbySetDigest  [sha256.Size]byte
	RequiredStandbyQuorum        uint32
	ConfirmedStandbyCount        uint32
	MinimumStandbyApplyLSN       uint64
	FencingAuthorityDigest       [sha256.Size]byte
	FencingAuthorityKeyVersion   uint64
	LeaseValidFrom               time.Time
	LeaseValidUntil              time.Time
	ValidatedAt                  time.Time
	LeaseEnforcedAtWriteBoundary bool
	AuthoritativeWritablePrimary bool
	ExternalAttestationDigest    [sha256.Size]byte
}

type commandProof struct {
	ContractVersion                    uint32
	ABIVersion                         uint32
	Kind                               CommandKind
	CommandID                          CommandID
	CommandFingerprint                 [sha256.Size]byte
	OwnerCommand                       string
	ResolverCommand                    string
	ResultDigest                       [sha256.Size]byte
	ExecutedOn                         AuthoritySnapshot
	ResolvedOn                         AuthoritySnapshot
	Durability                         DurabilityWitness
	LedgerID                           RecordID
	ResolutionRecordID                 RecordID
	AttemptCount                       uint8
	RetrySQLStates                     [2]string
	StaleEpochRetryCount               uint8
	DeadlockRetryCount                 uint8
	StaleEpochZeroEffectDigest         [sha256.Size]byte
	StaleBlockedEffectCount            uint32
	StaleCursorAdvanceCount            uint32
	StaleFailWriteCount                uint32
	CommitStatus                       CommitStatus
	ResolutionMode                     ResolutionMode
	LedgerRecordedAt                   time.Time
	ResolvedAt                         time.Time
	LedgerProofDigest                  [sha256.Size]byte
	ResolutionRecordImmutabilityDigest [sha256.Size]byte
	ResolutionRecordDigest             [sha256.Size]byte
	ResolutionProofDigest              [sha256.Size]byte
}

// CurrentStateReadbackProof is pure audit data and is deliberately separate
// from the immutable command ledger result. It proves that Current was
// independently re-read after resolution and binds that dynamic view back to
// the exact immutable command, ledger, resolution, original result and
// tombstone. It grants no execution or repository capability.
type CurrentStateReadbackProof struct {
	CommandID                          CommandID
	CommandFingerprint                 [sha256.Size]byte
	LedgerID                           RecordID
	ResolutionRecordID                 RecordID
	ImmutableResultDigest              [sha256.Size]byte
	LedgerProofDigest                  [sha256.Size]byte
	ResolutionRecordImmutabilityDigest [sha256.Size]byte
	ResolutionRecordDigest             [sha256.Size]byte
	ResolutionProofDigest              [sha256.Size]byte
	OriginalResolutionDigest           [sha256.Size]byte
	InvoiceID                          InvoiceID
	SettlementGeneration               uint64
	TombstoneID                        TombstoneID
	TombstoneRecordDigest              [sha256.Size]byte
	CurrentStateDigest                 [sha256.Size]byte
	ObservedOn                         AuthoritySnapshot
	PrimaryLeaseOwnerDigest            [sha256.Size]byte
	FencingAuthorityDigest             [sha256.Size]byte
	FencingAuthorityKeyVersion         uint64
	LeaseValidFrom                     time.Time
	LeaseValidUntil                    time.Time
	AuthoritativeWritablePrimary       bool
	ExternalAttestationDigest          [sha256.Size]byte
	ReadbackAt                         time.Time
	LeaseAuthorityBindingDigest        [sha256.Size]byte
	ProofDigest                        [sha256.Size]byte
}

type closeDatabaseResult struct {
	CommandRoot     BusinessRootIdentity
	CommandInvoice  InvoiceIdentity
	Epoch           GlobalEpochProof
	LockedScope     LockedScopeProof
	BusinessRows    []businessRowProof
	ExactTuple      ExactMatchTupleProof
	SafeThrough     SafeThroughProof
	Absence         AbsencePredicateProof
	PaidEscape      PaidSideEffectEscapeProof
	Evidence        EvidenceSnapshotProof
	Original        OriginalResolution
	Current         CurrentInvoiceState
	CurrentReadback CurrentStateReadbackProof
	Effects         ClosureEffectSet
	Tombstone       TombstoneIdentity
	Immutability    ImmutabilityProof
	Proof           commandProof
}

type lateEvidenceDatabaseResult struct {
	EvidenceRoot       EvidenceRootIdentity
	Epoch              GlobalEpochProof
	LockedScope        LockedScopeProof
	BusinessRows       []businessRowProof
	CandidateSelection LateCandidateSelectionProof
	CandidateSetCount  uint32
	CandidateSetDigest [sha256.Size]byte
	Dispositions       []LateDispositionResult
	Proof              commandProof
}

type CloseReceipt struct {
	CommandID                          CommandID
	BusinessRoot                       BusinessRootIdentity
	Invoice                            InvoiceIdentity
	Epoch                              GlobalEpochProof
	LockedScope                        LockedScopeProof
	ExactTuple                         ExactMatchTupleProof
	SafeThrough                        SafeThroughProof
	Absence                            AbsencePredicateProof
	PaidEscape                         PaidSideEffectEscapeProof
	Evidence                           EvidenceSnapshotProof
	Original                           OriginalResolution
	Current                            CurrentInvoiceState
	CurrentReadback                    CurrentStateReadbackProof
	Effects                            ClosureEffectSet
	Tombstone                          TombstoneIdentity
	Immutability                       ImmutabilityProof
	ExecutedOn                         AuthoritySnapshot
	ResolvedOn                         AuthoritySnapshot
	Durability                         DurabilityWitness
	LedgerID                           RecordID
	ResolutionRecordID                 RecordID
	AttemptCount                       uint8
	RetrySQLStates                     [2]string
	CommitStatus                       CommitStatus
	ResolutionMode                     ResolutionMode
	LedgerRecordedAt                   time.Time
	ResolvedAt                         time.Time
	LedgerProofDigest                  [sha256.Size]byte
	ResolutionRecordImmutabilityDigest [sha256.Size]byte
	ResolutionRecordDigest             [sha256.Size]byte
	ResolutionProofDigest              [sha256.Size]byte
}

type LateEvidenceReceipt struct {
	CommandID                          CommandID
	EvidenceRoot                       EvidenceRootIdentity
	Epoch                              GlobalEpochProof
	LockedScope                        LockedScopeProof
	CandidateSelection                 LateCandidateSelectionProof
	CandidateSetCount                  uint32
	CandidateSetDigest                 [sha256.Size]byte
	Dispositions                       []LateDispositionResult
	ExecutedOn                         AuthoritySnapshot
	ResolvedOn                         AuthoritySnapshot
	Durability                         DurabilityWitness
	LedgerID                           RecordID
	ResolutionRecordID                 RecordID
	AttemptCount                       uint8
	RetrySQLStates                     [2]string
	CommitStatus                       CommitStatus
	ResolutionMode                     ResolutionMode
	LedgerRecordedAt                   time.Time
	ResolvedAt                         time.Time
	LedgerProofDigest                  [sha256.Size]byte
	ResolutionRecordImmutabilityDigest [sha256.Size]byte
	ResolutionRecordDigest             [sha256.Size]byte
	ResolutionProofDigest              [sha256.Size]byte
}

// repository exposes two fixed owner-command ABIs. It provides no arbitrary
// operation, transaction, SQL text, callback or caller-supplied scope. The
// private result types intentionally prevent external packages from fabricating
// a successful database proof; a future adapter must live in this package and
// undergo a separate review.
type repository interface {
	CloseNoValidPayment(context.Context, CloseCommandView) (closeDatabaseResult, error)
	RecordLateEvidence(context.Context, LateEvidenceCommandView) (lateEvidenceDatabaseResult, error)
}
