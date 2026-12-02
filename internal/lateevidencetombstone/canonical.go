package lateevidencetombstone

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

const (
	exactTupleDomain               = "W2CPAY_TOMBSTONE_EXACT_TUPLE_V1"
	safeThroughDomain              = "W2CPAY_TOMBSTONE_SAFE_THROUGH_V1"
	epochProofDomain               = "W2CPAY_TOMBSTONE_EPOCH_PROOF_V1"
	lockedScopeProofDomain         = "W2CPAY_TOMBSTONE_LOCKED_SCOPE_PROOF_V1"
	businessRowDomain              = "W2CPAY_TOMBSTONE_BUSINESS_ROW_V1"
	businessRowSetDomain           = "W2CPAY_TOMBSTONE_BUSINESS_ROW_SET_V1"
	rootRederivationDomain         = "W2CPAY_TOMBSTONE_ROOT_REDERIVATION_V1"
	assetLockDomain                = "W2CPAY_TOMBSTONE_ASSET_LOCKS_V1"
	tupleLockDomain                = "W2CPAY_TOMBSTONE_TUPLE_LOCKS_V1"
	businessLockDomain             = "W2CPAY_TOMBSTONE_BUSINESS_LOCKS_V1"
	signedKeyOrderDomain           = "W2CPAY_TOMBSTONE_SIGNED_KEY_ORDER_V1"
	collisionSetDomain             = "W2CPAY_TOMBSTONE_LOCK_COLLISION_SET_V1"
	lockReferenceSubjectDomain     = "W2CPAY_TOMBSTONE_LOCK_REFERENCE_SUBJECT_V1"
	chainAssetSetDomain            = "W2CPAY_TOMBSTONE_CHAIN_ASSET_SET_V1"
	exactTupleSetDomain            = "W2CPAY_TOMBSTONE_EXACT_TUPLE_SET_V1"
	absenceProofDomain             = "W2CPAY_TOMBSTONE_ABSENCE_PROOF_V1"
	paidEscapeProofDomain          = "W2CPAY_TOMBSTONE_PAID_ESCAPE_PROOF_V1"
	evidenceSnapshotDomain         = "W2CPAY_TOMBSTONE_EVIDENCE_SNAPSHOT_V1"
	evidenceSnapshotBindingDomain  = "W2CPAY_TOMBSTONE_EVIDENCE_SNAPSHOT_BINDING_V1"
	paidPaymentSideEffectSetDomain = "W2CPAY_TOMBSTONE_PAID_SIDE_EFFECT_SET_V1"
	originalResultDomain           = "W2CPAY_TOMBSTONE_ORIGINAL_RESULT_V1"
	lateInvoiceTransitionDomain    = "W2CPAY_TOMBSTONE_LATE_INVOICE_TRANSITION_V1"
	currentStateDomain             = "W2CPAY_TOMBSTONE_CURRENT_STATE_V1"
	currentStateReadbackDomain     = "W2CPAY_TOMBSTONE_CURRENT_STATE_READBACK_V1"
	readbackLeaseAuthorityDomain   = "W2CPAY_TOMBSTONE_READBACK_LEASE_AUTHORITY_V1"
	closureEffectsDomain           = "W2CPAY_TOMBSTONE_CLOSURE_EFFECTS_V1"
	immutabilityDomain             = "W2CPAY_TOMBSTONE_IMMUTABILITY_V1"
	tombstoneRecordDomain          = "W2CPAY_TOMBSTONE_RECORD_V1"
	provenanceDomain               = "W2CPAY_TOMBSTONE_PROVENANCE_V1"
	boundaryDomain                 = "W2CPAY_TOMBSTONE_BOUNDARY_V1"
	amountDomain                   = "W2CPAY_TOMBSTONE_AMOUNT_V1"
	dispositionDomain              = "W2CPAY_TOMBSTONE_DISPOSITION_V1"
	manualEffectsDomain            = "W2CPAY_TOMBSTONE_MANUAL_EFFECTS_V1"
	forbiddenEffectsDomain         = "W2CPAY_TOMBSTONE_FORBIDDEN_EFFECTS_V1"
	closeResultDomain              = "W2CPAY_TOMBSTONE_CLOSE_RESULT_V1"
	lateResultDomain               = "W2CPAY_TOMBSTONE_LATE_RESULT_V1"
	lateCandidateSetDomain         = "W2CPAY_TOMBSTONE_LATE_CANDIDATE_SET_V1"
	emptyCandidateSetDomain        = "W2CPAY_TOMBSTONE_EMPTY_CANDIDATE_SET_V1"
	candidateSelectionDomain       = "W2CPAY_TOMBSTONE_CANDIDATE_SELECTION_V1"
	candidateSelectionRuleDomain   = "W2CPAY_TOMBSTONE_CANDIDATE_RULE_V1"
	postLockCandidateRereadDomain  = "W2CPAY_TOMBSTONE_POST_LOCK_CANDIDATE_REREAD_V1"
	ledgerProofDomain              = "W2CPAY_TOMBSTONE_LEDGER_PROOF_V1"
	resolutionProofDomain          = "W2CPAY_TOMBSTONE_RESOLUTION_PROOF_V1"
	resolutionRecordDomain         = "W2CPAY_TOMBSTONE_RESOLUTION_RECORD_V1"
)

func parseCanonicalUUID(value string) ([16]byte, error) {
	var parsed [16]byte
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' || value != strings.ToLower(value) {
		return parsed, errInvalidCommand
	}
	encoded := make([]byte, 32)
	writeIndex := 0
	for index := range len(value) {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		encoded[writeIndex] = value[index]
		writeIndex++
	}
	if _, err := hex.Decode(parsed[:], encoded); err != nil ||
		!validUUIDBytes(parsed) || formatUUID(parsed) != value {
		return [16]byte{}, errInvalidCommand
	}
	return parsed, nil
}

func formatUUID(value [16]byte) string {
	var encoded [36]byte
	hex.Encode(encoded[0:8], value[0:4])
	encoded[8] = '-'
	hex.Encode(encoded[9:13], value[4:6])
	encoded[13] = '-'
	hex.Encode(encoded[14:18], value[6:8])
	encoded[18] = '-'
	hex.Encode(encoded[19:23], value[8:10])
	encoded[23] = '-'
	hex.Encode(encoded[24:36], value[10:16])
	return string(encoded[:])
}

func validUUIDBytes(value [16]byte) bool {
	var zero [16]byte
	version := value[6] >> 4
	return value != zero && version >= 1 && version <= 8 && value[8]&0xc0 == 0x80
}

func closeCommandFingerprint(view CloseCommandView) [sha256.Size]byte {
	return hashFields(closeCommandFingerprintDomain, func(hash binaryWriter) {
		writeUint32(hash, ContractVersion)
		writeString(hash, string(CommandCloseNoValidPayment))
		writeUUID(hash, view.commandID.value)
		writeBusinessRoot(hash, view.root)
		writeInvoiceIdentity(hash, view.invoice)
		writeString(hash, CloseOwnerCommand)
		writeString(hash, ResolverCommand)
	})
}

func lateEvidenceCommandFingerprint(view LateEvidenceCommandView) [sha256.Size]byte {
	return hashFields(lateCommandFingerprintDomain, func(hash binaryWriter) {
		writeUint32(hash, ContractVersion)
		writeString(hash, string(CommandRecordLateEvidence))
		writeUUID(hash, view.commandID.value)
		writeEvidenceRoot(hash, view.evidence)
		writeString(hash, LateEvidenceOwnerCommand)
		writeString(hash, ResolverCommand)
	})
}

func exactTupleDigest(value ExactMatchTupleProof) [sha256.Size]byte {
	return hashFields(exactTupleDomain, func(hash binaryWriter) {
		writeUUID(hash, value.ChainAssetID.value)
		writeString(hash, value.Network)
		writeString(hash, value.ChainID)
		writeString(hash, value.Asset)
		writeString(hash, value.TokenContract)
		writeUint8(hash, value.TokenDecimals)
		writeUUID(hash, value.WalletID.value)
		writeUint64(hash, value.WalletVersion)
		writeUUID(hash, value.ReservationID.value)
		writeUint64(hash, value.ReservationVersion)
		writeTime(hash, value.ReservationReusableAfter)
		writeString(hash, value.CanonicalAddress)
		writeString(hash, value.ExpectedAtomicAmount)
		writeTime(hash, value.InvoiceCreatedAt)
		writeTime(hash, value.MatchingUntil)
	})
}

func safeThroughDigest(value SafeThroughProof) [sha256.Size]byte {
	return hashFields(safeThroughDomain, func(hash binaryWriter) {
		writeUUID(hash, value.ChainAssetID.value)
		writeUint64(hash, value.BlockHeight)
		writeDigest(hash, value.BlockHash)
		writeTime(hash, value.BlockTimestamp)
		writeUint32(hash, value.RequiredProviderGroups)
		writeUint32(hash, value.ConfirmedProviderGroups)
		writeUint32(hash, value.IndependentOperatorCount)
		writeUint32(hash, value.IndependentTrustRootCount)
		writeUint32(hash, value.IndependentInfrastructureCount)
		writeDigest(hash, value.ProviderGroupSetDigest)
		writeDigest(hash, value.ProviderIdentitySetDigest)
		writeDigest(hash, value.ManifestSetDigest)
		writeDigest(hash, value.ObservationSetDigest)
		writeDigest(hash, value.IndependencePolicyDigest)
		writeDigest(hash, value.ExternalAttestationDigest)
		writeTime(hash, value.VerifiedAt)
	})
}

func epochProofDigest(value GlobalEpochProof) [sha256.Size]byte {
	return hashFields(epochProofDomain, func(hash binaryWriter) {
		writeString(hash, string(value.Operation))
		writeUUID(hash, value.RuntimeDispositionID.value)
		writeUint64(hash, value.LockedRuntimeGeneration)
		writeUint64(hash, value.StableGateGeneration)
		writeUUID(hash, value.MoneyEpochSingletonID.value)
		writeUint64(hash, value.SingletonEpochAtLock)
		writeUint64(hash, value.MoneyEpochObservedAfterStableGate)
		writeUint64(hash, value.SingletonEpochAfterGate)
		writeUint64(hash, value.CommittedEpoch)
		writeUint32(hash, value.ActivityScopeCount)
		writeDigest(hash, value.ActivityScopeSetDigest)
		writeUint64(hash, value.ActivityVersionAtPredicate)
		writeUint64(hash, value.ActivityVersionAtCommit)
		writeDigest(hash, value.ClaimTokenDigest)
		writeDigest(hash, value.RuntimeLockDigest)
		writeDigest(hash, value.StableGateLockDigest)
		writeDigest(hash, value.MoneyEpochLockDigest)
		writeDigest(hash, value.ActivityLockDigest)
		writeDigest(hash, value.StaleLeaseSetDigest)
		writeUint32(hash, value.InvalidatedStaleLeaseCount)
		writeTime(hash, value.ClaimedAt)
		writeTime(hash, value.GateAcquiredAt)
		writeTime(hash, value.ActivityIncrementedAt)
		writeTime(hash, value.EpochAdvancedAt)
		writeTime(hash, value.EpochValidatedAt)
	})
}

func lockedScopeProofDigest(value LockedScopeProof) [sha256.Size]byte {
	return hashFields(lockedScopeProofDomain, func(hash binaryWriter) {
		writeString(hash, string(value.Operation))
		writeUUID(hash, value.LockedRootID.value)
		writeUint64(hash, value.RootGenerationAtLock)
		writeUint64(hash, value.RootGenerationAtCommit)
		writeDigest(hash, value.RootIntentDigest)
		writeDigest(hash, value.RootAuthorityDigest)
		writeBool(hash, value.DatabaseDerivedRoot)
		writeUint32(hash, value.CallerDeclaredScopeCount)
		writeUint32(hash, value.DerivedScopeCount)
		writeDigest(hash, value.DerivedScopeSetDigest)
		writeUint32(hash, value.ActivityScopeCount)
		writeDigest(hash, value.ActivityScopeSetDigest)
		writeUint64(hash, value.ActivityVersionAtPredicate)
		writeUint64(hash, value.ActivityVersionAtCommit)
		writeUint32(hash, value.ChainAssetCount)
		writeDigest(hash, value.ChainAssetSetDigest)
		writeUint32(hash, value.ExactTupleCount)
		writeDigest(hash, value.ExactTupleSetDigest)
		writeUint32(hash, value.BusinessRowCount)
		writeDigest(hash, value.BusinessRowSetDigest)
		writeDigest(hash, value.RootRederivationDigest)
		writeDigest(hash, value.CanonicalAssetLockDigest)
		writeDigest(hash, value.CanonicalTupleLockDigest)
		writeDigest(hash, value.CanonicalBusinessLockDigest)
		writeDigest(hash, value.CanonicalSignedKeyOrderDigest)
		writeBool(hash, value.CanonicalOrderVerified)
		writeUint32(hash, value.UnderdeclaredScopeCount)
		writeUint32(hash, value.ScopeDriftCount)
		writeUint32(hash, value.CrossDomainCollisionCount)
		writeDigest(hash, value.CrossDomainCollisionDigest)
		writeTime(hash, value.RootLockedAt)
		writeTime(hash, value.ScopeRederivedAt)
		writeTime(hash, value.CanonicalLocksAcquiredAt)
		writeTime(hash, value.ScopeRecheckedAt)
	})
}

func canonicalChainAssets(values []ChainAssetID) []ChainAssetID {
	canonical := append([]ChainAssetID(nil), values...)
	sort.Slice(canonical, func(left, right int) bool {
		return bytes.Compare(canonical[left].value[:], canonical[right].value[:]) < 0
	})
	unique := canonical[:0]
	for _, value := range canonical {
		if len(unique) == 0 || unique[len(unique)-1] != value {
			unique = append(unique, value)
		}
	}
	return unique
}

func chainAssetSetDigest(values []ChainAssetID) [sha256.Size]byte {
	canonical := canonicalChainAssets(values)
	return hashFields(chainAssetSetDomain, func(hash binaryWriter) {
		writeUint32(hash, uint32(len(canonical)))
		for _, value := range canonical {
			writeUUID(hash, value.value)
		}
	})
}

func singleChainAssetSetDigest(id ChainAssetID) [sha256.Size]byte {
	return chainAssetSetDigest([]ChainAssetID{id})
}

func canonicalExactTupleLocks(
	values []ExactMatchTupleProof,
) ([]ExactMatchTupleProof, bool) {
	canonical := append([]ExactMatchTupleProof(nil), values...)
	sort.Slice(canonical, func(left, right int) bool {
		if compared := bytes.Compare(canonical[left].ReservationID.value[:],
			canonical[right].ReservationID.value[:]); compared != 0 {
			return compared < 0
		}
		leftDigest := exactTupleDigest(canonical[left])
		rightDigest := exactTupleDigest(canonical[right])
		return bytes.Compare(leftDigest[:], rightDigest[:]) < 0
	})
	unique := canonical[:0]
	for _, value := range canonical {
		if len(unique) == 0 || unique[len(unique)-1].ReservationID != value.ReservationID {
			unique = append(unique, value)
			continue
		}
		if !sameDigest(exactTupleDigest(unique[len(unique)-1]), exactTupleDigest(value)) {
			return nil, false
		}
	}
	return unique, true
}

func exactTupleSetDigest(values []ExactMatchTupleProof) [sha256.Size]byte {
	canonical, consistent := canonicalExactTupleLocks(values)
	if !consistent {
		return [sha256.Size]byte{}
	}
	return hashFields(exactTupleSetDomain, func(hash binaryWriter) {
		writeUint32(hash, uint32(len(canonical)))
		for _, value := range canonical {
			writeDigest(hash, exactTupleDigest(value))
		}
	})
}

func newBusinessRowProof(
	kind businessRowKind,
	rowID RecordID,
	generation uint64,
	subjectDigest [sha256.Size]byte,
) businessRowProof {
	value := businessRowProof{
		Kind: kind, RowID: rowID, Generation: generation, SubjectDigest: subjectDigest,
	}
	value.ProofDigest = businessRowProofDigest(value)
	return value
}

func businessRowProofDigest(value businessRowProof) [sha256.Size]byte {
	return hashFields(businessRowDomain, func(hash binaryWriter) {
		writeUint8(hash, uint8(value.Kind))
		writeUUID(hash, value.RowID.value)
		writeUint64(hash, value.Generation)
		writeDigest(hash, value.SubjectDigest)
	})
}

func canonicalBusinessRowSetDigest(values []businessRowProof) [sha256.Size]byte {
	return hashFields(businessRowSetDomain, func(hash binaryWriter) {
		writeBusinessRows(hash, values)
	})
}

func canonicalRootRederivationDigest(
	kind CommandKind,
	root RecordID,
	generation uint64,
	intentDigest [sha256.Size]byte,
	authorityDigest [sha256.Size]byte,
	assetSetDigest [sha256.Size]byte,
	tupleSetDigest [sha256.Size]byte,
	businessRowSetDigest [sha256.Size]byte,
) [sha256.Size]byte {
	return hashFields(rootRederivationDomain, func(hash binaryWriter) {
		writeString(hash, string(kind))
		writeUUID(hash, root.value)
		writeUint64(hash, generation)
		writeDigest(hash, intentDigest)
		writeDigest(hash, authorityDigest)
		writeDigest(hash, assetSetDigest)
		writeDigest(hash, tupleSetDigest)
		writeDigest(hash, businessRowSetDigest)
	})
}

func canonicalAssetLockDigest(
	kind CommandKind,
	root RecordID,
	assets []ChainAssetID,
) [sha256.Size]byte {
	canonical := canonicalChainAssets(assets)
	return hashFields(assetLockDomain, func(hash binaryWriter) {
		writeString(hash, string(kind))
		writeUUID(hash, root.value)
		writeUint32(hash, uint32(len(canonical)))
		for _, asset := range canonical {
			writeUUID(hash, asset.value)
		}
	})
}

func canonicalTupleLockDigest(
	kind CommandKind,
	root RecordID,
	tuples []ExactMatchTupleProof,
) [sha256.Size]byte {
	canonical, consistent := canonicalExactTupleLocks(tuples)
	if !consistent {
		return [sha256.Size]byte{}
	}
	return hashFields(tupleLockDomain, func(hash binaryWriter) {
		writeString(hash, string(kind))
		writeUUID(hash, root.value)
		writeUint32(hash, uint32(len(canonical)))
		for _, tuple := range canonical {
			writeUUID(hash, tuple.ReservationID.value)
			writeDigest(hash, exactTupleDigest(tuple))
		}
	})
}

func canonicalBusinessLockDigest(
	kind CommandKind,
	root RecordID,
	rows []businessRowProof,
) [sha256.Size]byte {
	postTupleRows := make([]businessRowProof, 0, len(rows))
	for _, row := range rows {
		if row.Kind != businessRowReservation {
			postTupleRows = append(postTupleRows, row)
		}
	}
	return hashFields(businessLockDomain, func(hash binaryWriter) {
		writeString(hash, string(kind))
		writeUUID(hash, root.value)
		writeBusinessRows(hash, postTupleRows)
	})
}

type lockNamespace uint8

const (
	lockNamespaceRoot lockNamespace = iota + 1
	lockNamespaceChainAsset
	lockNamespaceInvoice
	lockNamespaceTombstone
	lockNamespaceDisposition
	lockNamespaceFinding
	lockNamespaceReviewResolution
	lockNamespaceReviewCase
	lockNamespaceHistory
	lockNamespaceAudit
	lockNamespaceOutbox
	lockNamespaceWallet
	lockNamespaceReservation
)

type physicalLockIdentity struct {
	namespace lockNamespace
	rowID     [16]byte
}

type signedLockReference struct {
	identity      physicalLockIdentity
	generation    uint64
	subjectDigest [sha256.Size]byte
	signedKey     int64
}

func canonicalSignedLockEvidence(
	root RecordID,
	assets []ChainAssetID,
	tuples []ExactMatchTupleProof,
	rows []businessRowProof,
) ([]signedLockReference, bool) {
	byIdentity := make(map[physicalLockIdentity]signedLockReference,
		1+len(assets)+len(tuples)+len(rows))
	rootReference := newSignedLockReference(lockNamespaceRoot, root.value, 0,
		lockReferenceSubjectDigest(lockNamespaceRoot, root.value))
	if !addSignedLockReference(byIdentity, rootReference) {
		return nil, false
	}
	for _, asset := range canonicalChainAssets(assets) {
		reference := newSignedLockReference(lockNamespaceChainAsset, asset.value, 0,
			lockReferenceSubjectDigest(lockNamespaceChainAsset, asset.value))
		if !addSignedLockReference(byIdentity, reference) {
			return nil, false
		}
	}
	canonicalTuples, consistent := canonicalExactTupleLocks(tuples)
	if !consistent {
		return nil, false
	}
	for _, tuple := range canonicalTuples {
		reference := newSignedLockReference(lockNamespaceReservation,
			tuple.ReservationID.value, tuple.ReservationVersion,
			reservationBusinessSubjectDigest(tuple))
		if !addSignedLockReference(byIdentity, reference) {
			return nil, false
		}
	}
	for _, row := range rows {
		namespace, ok := businessRowLockNamespace(row.Kind)
		if !ok {
			return nil, false
		}
		reference := newSignedLockReference(namespace, row.RowID.value,
			row.Generation, row.SubjectDigest)
		if !addSignedLockReference(byIdentity, reference) {
			return nil, false
		}
	}
	values := make([]signedLockReference, 0, len(byIdentity))
	for _, value := range byIdentity {
		values = append(values, value)
	}
	sort.Slice(values, func(left, right int) bool {
		if values[left].signedKey != values[right].signedKey {
			return values[left].signedKey < values[right].signedKey
		}
		if values[left].identity.namespace != values[right].identity.namespace {
			return values[left].identity.namespace < values[right].identity.namespace
		}
		return bytes.Compare(values[left].identity.rowID[:],
			values[right].identity.rowID[:]) < 0
	})
	return values, true
}

func newSignedLockReference(
	namespace lockNamespace,
	rowID [16]byte,
	generation uint64,
	subjectDigest [sha256.Size]byte,
) signedLockReference {
	return signedLockReference{
		identity:   physicalLockIdentity{namespace: namespace, rowID: rowID},
		generation: generation, subjectDigest: subjectDigest,
		signedKey: canonicalSignedLockKey(rowID),
	}
}

func addSignedLockReference(
	values map[physicalLockIdentity]signedLockReference,
	value signedLockReference,
) bool {
	existing, found := values[value.identity]
	if found {
		return existing.generation == value.generation &&
			sameDigest(existing.subjectDigest, value.subjectDigest)
	}
	values[value.identity] = value
	return true
}

func businessRowLockNamespace(kind businessRowKind) (lockNamespace, bool) {
	switch kind {
	case businessRowInvoice:
		return lockNamespaceInvoice, true
	case businessRowTombstone:
		return lockNamespaceTombstone, true
	case businessRowDisposition:
		return lockNamespaceDisposition, true
	case businessRowFinding:
		return lockNamespaceFinding, true
	case businessRowReviewResolution:
		return lockNamespaceReviewResolution, true
	case businessRowReviewCase:
		return lockNamespaceReviewCase, true
	case businessRowHistory:
		return lockNamespaceHistory, true
	case businessRowAudit:
		return lockNamespaceAudit, true
	case businessRowOutbox:
		return lockNamespaceOutbox, true
	case businessRowWallet:
		return lockNamespaceWallet, true
	case businessRowReservation:
		return lockNamespaceReservation, true
	default:
		return 0, false
	}
}

func lockReferenceSubjectDigest(
	namespace lockNamespace,
	rowID [16]byte,
) [sha256.Size]byte {
	return hashFields(lockReferenceSubjectDomain, func(hash binaryWriter) {
		writeUint8(hash, uint8(namespace))
		writeUUID(hash, rowID)
	})
}

func canonicalSignedLockKey(value [16]byte) int64 {
	digest := sha256.Sum256(value[:])
	return int64(binary.BigEndian.Uint64(digest[:8]))
}

func canonicalSignedKeyOrderDigest(values []signedLockReference) [sha256.Size]byte {
	return hashFields(signedKeyOrderDomain, func(hash binaryWriter) {
		writeUint32(hash, uint32(len(values)))
		for _, value := range values {
			writeSignedLockReference(hash, value)
		}
	})
}

type signedLockCollision struct {
	left  signedLockReference
	right signedLockReference
}

func canonicalCollisionProof(
	values []signedLockReference,
) (uint32, [sha256.Size]byte) {
	collisions := make([]signedLockCollision, 0)
	for start := 0; start < len(values); {
		end := start + 1
		for end < len(values) && values[end].signedKey == values[start].signedKey {
			end++
		}
		for index := start + 1; index < end; index++ {
			collisions = append(collisions, signedLockCollision{
				left: values[start], right: values[index],
			})
		}
		start = end
	}
	digest := hashFields(collisionSetDomain, func(hash binaryWriter) {
		writeUint32(hash, uint32(len(collisions)))
		for _, value := range collisions {
			writeSignedLockReference(hash, value.left)
			writeSignedLockReference(hash, value.right)
		}
	})
	return uint32(len(collisions)), digest
}

func writeSignedLockReference(writer binaryWriter, value signedLockReference) {
	writeUint8(writer, uint8(value.identity.namespace))
	writeUUID(writer, value.identity.rowID)
	writeUint64(writer, value.generation)
	writeDigest(writer, value.subjectDigest)
	writeUint64(writer, uint64(value.signedKey))
}

func compareBusinessRows(left, right businessRowProof) int {
	if left.Kind < right.Kind {
		return -1
	}
	if left.Kind > right.Kind {
		return 1
	}
	if compared := bytes.Compare(left.RowID.value[:], right.RowID.value[:]); compared != 0 {
		return compared
	}
	if left.Generation < right.Generation {
		return -1
	}
	if left.Generation > right.Generation {
		return 1
	}
	return bytes.Compare(left.SubjectDigest[:], right.SubjectDigest[:])
}

func absenceProofDigest(value AbsencePredicateProof) [sha256.Size]byte {
	return hashFields(absenceProofDomain, func(hash binaryWriter) {
		writeUint32(hash, value.PredicateVersion)
		writeDigest(hash, value.ExactTupleDigest)
		writeDigest(hash, value.LockedScopeProofDigest)
		writeUint32(hash, value.CompleteScopeCount)
		writeDigest(hash, value.CompleteScopeSetDigest)
		writeUint32(hash, value.CompleteCandidateCount)
		writeDigest(hash, value.CompleteCandidateSetDigest)
		writeDigest(hash, value.SerializableSnapshotDigest)
		writeDigest(hash, value.PhantomFenceDigest)
		writeDigest(hash, value.WriterCoverageDigest)
		writeUint64(hash, value.ActivityVersionAtPredicate)
		writeUint64(hash, value.ActivityVersionAtCommit)
		writeUint32(hash, value.ValidPaymentCount)
		writeUint32(hash, value.ProvisionalPaymentCount)
		writeUint32(hash, value.PartialPaymentCount)
		writeUint32(hash, value.OverpaidPaymentCount)
		writeUint32(hash, value.DetectedPaymentCount)
		writeUint32(hash, value.ConfirmingPaymentCount)
		writeUint32(hash, value.UnresolvedEconomicEvidenceCount)
		writeUint32(hash, value.ConfirmedAllocationCount)
		writeUint32(hash, value.UnresolvedAllocationCount)
		writeUint32(hash, value.PendingFinalityCount)
		writeUint32(hash, value.PreEpochLeaseCount)
		writeTime(hash, value.DatabaseClockAtCheck)
		writeTime(hash, value.CheckedAt)
	})
}

func paidEscapeProofDigest(value PaidSideEffectEscapeProof) [sha256.Size]byte {
	return hashFields(paidEscapeProofDomain, func(hash binaryWriter) {
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeDigest(hash, value.ExactTupleDigest)
		writeDigest(hash, value.LockedScopeProofDigest)
		writeUint32(hash, value.CompleteScopeCount)
		writeDigest(hash, value.CompleteScopeSetDigest)
		writeDigest(hash, value.EvidenceSnapshotBindingDigest)
		writeUint32(hash, value.PaidEventCount)
		writeUint32(hash, value.DeliveryCount)
		writeUint32(hash, value.DeliveryAttemptCount)
		writeUint32(hash, value.ProcessingCount)
		writeUint32(hash, value.PublishedCount)
		writeUint32(hash, value.PositiveAttemptCountRows)
		writeUint32(hash, value.MayHaveEscapedCount)
		writeUint32(hash, value.FulfillmentHoldOrReleaseCount)
		writeUint32(hash, value.PendingPaidOutboxBefore)
		writeUint32(hash, value.PendingPaidOutboxMovedToDead)
		writeUint32(hash, value.PendingPaidOutboxAfter)
		writeDigest(hash, value.MaterializerLockDigest)
		writeDigest(hash, value.MaterializerRecheckDigest)
		writeDigest(hash, value.PaidEventSetDigest)
		writeDigest(hash, value.DeliverySetDigest)
		writeDigest(hash, value.AttemptSetDigest)
		writeDigest(hash, value.DeadOutboxSetDigest)
		writeDigest(hash, value.SnapshotDigest)
	})
}

func evidenceSnapshotDigest(value EvidenceSnapshotProof) [sha256.Size]byte {
	return hashFields(evidenceSnapshotDomain, func(hash binaryWriter) {
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeDigest(hash, value.ExactTupleDigest)
		writeDigest(hash, value.LockedScopeProofDigest)
		writeUint32(hash, value.CompleteScopeCount)
		writeDigest(hash, value.CompleteScopeSetDigest)
		writeUint32(hash, value.TransactionCount)
		writeUint32(hash, value.FinalityCount)
		writeUint32(hash, value.AllocationCount)
		writeUint32(hash, value.ReconciliationCount)
		writeUint32(hash, value.PaymentSideEffectCount)
		writeDigest(hash, value.TransactionSetDigest)
		writeDigest(hash, value.FinalitySetDigest)
		writeDigest(hash, value.AllocationSetDigest)
		writeDigest(hash, value.ReconciliationSetDigest)
		writeDigest(hash, value.PaymentSideEffectSetDigest)
		writeDigest(hash, value.PaidEscapeProofDigest)
	})
}

func evidenceSnapshotBindingDigest(value EvidenceSnapshotProof) [sha256.Size]byte {
	return hashFields(evidenceSnapshotBindingDomain, func(hash binaryWriter) {
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeDigest(hash, value.ExactTupleDigest)
		writeDigest(hash, value.LockedScopeProofDigest)
		writeUint32(hash, value.CompleteScopeCount)
		writeDigest(hash, value.CompleteScopeSetDigest)
		writeUint32(hash, value.PaymentSideEffectCount)
		writeDigest(hash, value.PaymentSideEffectSetDigest)
	})
}

func paidPaymentSideEffectCount(value PaidSideEffectEscapeProof) uint32 {
	return value.PaidEventCount + value.DeliveryCount + value.DeliveryAttemptCount +
		value.PendingPaidOutboxBefore
}

func paidPaymentSideEffectSetDigest(
	value PaidSideEffectEscapeProof,
) [sha256.Size]byte {
	return hashFields(paidPaymentSideEffectSetDomain, func(hash binaryWriter) {
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeDigest(hash, value.ExactTupleDigest)
		writeDigest(hash, value.LockedScopeProofDigest)
		writeUint32(hash, value.PaidEventCount)
		writeUint32(hash, value.DeliveryCount)
		writeUint32(hash, value.DeliveryAttemptCount)
		writeUint32(hash, value.PendingPaidOutboxBefore)
		writeUint32(hash, value.PendingPaidOutboxMovedToDead)
		writeUint32(hash, value.PendingPaidOutboxAfter)
		writeDigest(hash, value.PaidEventSetDigest)
		writeDigest(hash, value.DeliverySetDigest)
		writeDigest(hash, value.AttemptSetDigest)
		writeDigest(hash, value.DeadOutboxSetDigest)
		writeDigest(hash, value.SnapshotDigest)
	})
}

func originalResolutionDigest(value OriginalResolution) [sha256.Size]byte {
	return hashFields(originalResultDomain, func(hash binaryWriter) {
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.InvoiceVersionBefore)
		writeUint64(hash, value.InvoiceVersionAfter)
		writeUint64(hash, value.ClosedSettlementGeneration)
		writeString(hash, string(value.PriorStatus))
		writeString(hash, string(value.ResultStatus))
		writeTime(hash, value.ResolvedAt)
	})
}

func lateInvoiceTransitionProofDigest(value LateInvoiceTransitionProof) [sha256.Size]byte {
	return hashFields(lateInvoiceTransitionDomain, func(hash binaryWriter) {
		writeUUID(hash, value.CommandID.value)
		writeUUID(hash, value.TransactionID.value)
		writeUUID(hash, value.DispositionID.value)
		writeUUID(hash, value.TombstoneID.value)
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeUint64(hash, value.VersionAtLock)
		writeUint64(hash, value.VersionAfterEffect)
		writeString(hash, string(value.PriorStatus))
		writeString(hash, string(value.ResultStatus))
		writeTime(hash, value.LockedAt)
		writeTime(hash, value.EffectAppliedAt)
	})
}

func currentStateDigest(value CurrentInvoiceState) [sha256.Size]byte {
	return hashFields(currentStateDomain, func(hash binaryWriter) {
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.InvoiceVersion)
		writeUint64(hash, value.SettlementGeneration)
		writeString(hash, string(value.Status))
		writeTime(hash, value.ObservedAt)
	})
}

func currentStateReadbackProofDigest(value CurrentStateReadbackProof) [sha256.Size]byte {
	return hashFields(currentStateReadbackDomain, func(hash binaryWriter) {
		writeUUID(hash, value.CommandID.value)
		writeDigest(hash, value.CommandFingerprint)
		writeUUID(hash, value.LedgerID.value)
		writeUUID(hash, value.ResolutionRecordID.value)
		writeDigest(hash, value.ImmutableResultDigest)
		writeDigest(hash, value.LedgerProofDigest)
		writeDigest(hash, value.ResolutionRecordImmutabilityDigest)
		writeDigest(hash, value.ResolutionRecordDigest)
		writeDigest(hash, value.ResolutionProofDigest)
		writeDigest(hash, value.OriginalResolutionDigest)
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeUUID(hash, value.TombstoneID.value)
		writeDigest(hash, value.TombstoneRecordDigest)
		writeDigest(hash, value.CurrentStateDigest)
		writeAuthoritySnapshot(hash, value.ObservedOn)
		writeDigest(hash, value.PrimaryLeaseOwnerDigest)
		writeDigest(hash, value.FencingAuthorityDigest)
		writeUint64(hash, value.FencingAuthorityKeyVersion)
		writeTime(hash, value.LeaseValidFrom)
		writeTime(hash, value.LeaseValidUntil)
		writeBool(hash, value.AuthoritativeWritablePrimary)
		writeDigest(hash, value.ExternalAttestationDigest)
		writeTime(hash, value.ReadbackAt)
		writeDigest(hash, value.LeaseAuthorityBindingDigest)
	})
}

func readbackLeaseAuthorityBindingDigest(
	value CurrentStateReadbackProof,
) [sha256.Size]byte {
	return hashFields(readbackLeaseAuthorityDomain, func(hash binaryWriter) {
		writeAuthoritySnapshot(hash, value.ObservedOn)
		writeDigest(hash, value.PrimaryLeaseOwnerDigest)
		writeDigest(hash, value.FencingAuthorityDigest)
		writeUint64(hash, value.FencingAuthorityKeyVersion)
		writeTime(hash, value.LeaseValidFrom)
		writeTime(hash, value.LeaseValidUntil)
		writeBool(hash, value.AuthoritativeWritablePrimary)
		writeDigest(hash, value.ExternalAttestationDigest)
		writeTime(hash, value.ReadbackAt)
	})
}

func closureEffectDigest(value ClosureEffectSet) [sha256.Size]byte {
	return hashFields(closureEffectsDomain, func(hash binaryWriter) {
		writeUUID(hash, value.BusinessRootID.value)
		writeUint64(hash, value.RootGenerationBefore)
		writeUint64(hash, value.RootGenerationAfter)
		writeUUID(hash, value.ResolutionCommandID.value)
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeUUID(hash, value.TombstoneID.value)
		writeString(hash, value.EventType)
		writeUUID(hash, value.ReviewResolutionID.value)
		writeUUID(hash, value.HistoryID.value)
		writeUUID(hash, value.AuditID.value)
		writeUUID(hash, value.ExpiredOutboxID.value)
		writeUint32(hash, value.HistoryCount)
		writeUint32(hash, value.AuditCount)
		writeUint32(hash, value.ExpiredOutboxCount)
	})
}

func immutabilityProofDigest(value ImmutabilityProof) [sha256.Size]byte {
	return hashFields(immutabilityDomain, func(hash binaryWriter) {
		writeDigest(hash, value.OwnerBoundaryDigest)
		writeDigest(hash, value.InsertOnlyConstraintDigest)
		writeDigest(hash, value.ImmutableTriggerDigest)
		writeDigest(hash, value.RestrictiveFKDigest)
		writeDigest(hash, value.DirectDMLACLDigest)
		writeBool(hash, value.UpdateDenied)
		writeBool(hash, value.DeleteDenied)
		writeBool(hash, value.TruncateDenied)
		writeBool(hash, value.CascadeDeleteDenied)
		writeBool(hash, value.OwnerDirectDMLDenied)
		writeBool(hash, value.RuntimeDirectDMLDenied)
	})
}

func tombstoneRecordDigest(value TombstoneIdentity) [sha256.Size]byte {
	return hashFields(tombstoneRecordDomain, func(hash binaryWriter) {
		writeUUID(hash, value.ID.value)
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.ClosedSettlementGeneration)
		writeUUID(hash, value.ReviewBusinessRootID.value)
		writeUUID(hash, value.ReviewCaseID.value)
		writeUUID(hash, value.ResolutionCommandID.value)
		writeDigest(hash, value.ActorIdentityDigest)
		writeDigest(hash, value.AuthorityDigest)
		writeDigest(hash, value.IdempotencyFingerprint)
		writeDigest(hash, value.GlobalEpochProofDigest)
		writeDigest(hash, value.LockedScopeProofDigest)
		writeDigest(hash, value.ExactTupleDigest)
		writeDigest(hash, value.SafeThroughDigest)
		writeDigest(hash, value.AbsenceProofDigest)
		writeDigest(hash, value.EvidenceSnapshotDigest)
		writeDigest(hash, value.PaidEscapeProofDigest)
		writeDigest(hash, value.OriginalResolutionDigest)
		writeDigest(hash, value.ClosureEffectSetDigest)
		writeUint64(hash, value.CommittedMoneyEpoch)
		writeUint64(hash, value.ActivityVersion)
		writeUUID(hash, value.DatabaseDeploymentID)
		writeUUID(hash, value.ClusterIncarnationID)
		writeUint64(hash, value.SystemIdentifier)
		writeUint64(hash, value.ExternalPrimaryEpoch)
		writeDigest(hash, value.PrimaryLeaseDigest)
		writeUint64(hash, value.ExecutionTransactionID)
		writeUint64(hash, value.ExecutionObservedWALLSN)
		writeDigest(hash, value.ExecutionAuthoritySnapshotDigest)
		writeBool(hash, value.ReopenAllowed)
		writeUint64(hash, value.NextSettlementGeneration)
		writeBool(hash, value.TupleReuseAllowed)
		writeUint32(hash, value.ReplacementInvoiceCount)
		writeTime(hash, value.CreatedAt)
	})
}

func provenanceProofDigest(value ProvenanceEpochProof) [sha256.Size]byte {
	return hashFields(provenanceDomain, func(hash binaryWriter) {
		writeUint64(hash, value.OriginalProvenanceEpoch)
		writeUint64(hash, value.EarliestObservedEpoch)
		writeUint64(hash, value.LatestClaimEpoch)
		writeUint64(hash, value.EffectiveEvidenceEpoch)
		writeDigest(hash, value.OriginObservationDigest)
		writeDigest(hash, value.ReplayLineageDigest)
	})
}

func boundaryProofDigest(value EvidenceBoundaryProof) [sha256.Size]byte {
	return hashFields(boundaryDomain, func(hash binaryWriter) {
		writeUint64(hash, value.BlockHeight)
		writeDigest(hash, value.BlockHash)
		writeTime(hash, value.BlockTimestamp)
		writeBool(hash, value.StrictlyAfterSafeThroughBlock)
		writeBool(hash, value.StrictlyAfterHistoricalTimeCutoff)
		writeBool(hash, value.BoundaryDeterminate)
		writeDigest(hash, value.IndependentBoundaryDigest)
	})
}

func amountProofDigest(value EvidenceAmountProof) [sha256.Size]byte {
	return hashFields(amountDomain, func(hash binaryWriter) {
		writeString(hash, value.ObservedAtomicAmount)
		writeString(hash, value.CumulativeAtomicAmount)
		writeUint32(hash, value.ComponentCount)
		writeString(hash, string(value.Relation))
		writeString(hash, string(value.Shape))
		writeDigest(hash, value.ComponentSetDigest)
	})
}

func dispositionRecordDigest(value EvidenceDisposition) [sha256.Size]byte {
	return hashFields(dispositionDomain, func(hash binaryWriter) {
		writeUUID(hash, value.ID.value)
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeUUID(hash, value.TransactionID.value)
		writeUUID(hash, value.TombstoneID.value)
		writeUUID(hash, value.MatchedChainAssetID.value)
		writeString(hash, value.CanonicalToAddress)
		writeString(hash, value.TokenContract)
		writeBool(hash, value.HistoricalWindowMatched)
		writeBool(hash, value.DatabaseDerivedCandidate)
		writeDigest(hash, value.CandidateSelectionRuleDigest)
		writeString(hash, string(value.Classification))
		writeUint32(hash, uint32(value.Ambiguity))
		writeUint32(hash, value.CandidateSetCount)
		writeDigest(hash, value.CandidateSetDigest)
		writeDigest(hash, value.Amount.ProofDigest)
		writeDigest(hash, value.Boundary.ProofDigest)
		writeDigest(hash, value.Provenance.ProofDigest)
		writeTime(hash, value.CreatedAt)
	})
}

func manualReviewEffectDigest(value ManualReviewEffectSet) [sha256.Size]byte {
	return hashFields(manualEffectsDomain, func(hash binaryWriter) {
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeUUID(hash, value.TransactionID.value)
		writeUUID(hash, value.DispositionID.value)
		writeUint32(hash, value.CandidateSetCount)
		writeDigest(hash, value.CandidateSetDigest)
		writeUUID(hash, value.FindingID.value)
		writeUUID(hash, value.ReviewCaseID.value)
		writeUint64(hash, value.ReviewCaseVersionBefore)
		writeUint64(hash, value.ReviewCaseVersion)
		writeUUID(hash, value.HistoryID.value)
		writeUUID(hash, value.AuditID.value)
		writeUUID(hash, value.ManualReviewOutboxID.value)
		writeString(hash, string(value.CaseMode))
		writeUint32(hash, value.FindingCount)
		writeUint32(hash, value.CaseEffectCount)
		writeUint32(hash, value.HistoryCount)
		writeUint32(hash, value.AuditCount)
		writeUint32(hash, value.ManualReviewOutboxCount)
	})
}

func forbiddenSetDigest(value ForbiddenSettlementEffects) [sha256.Size]byte {
	return hashFields(forbiddenEffectsDomain, func(hash binaryWriter) {
		writeUint32(hash, value.ProvisionalAllocationCount)
		writeUint32(hash, value.ConfirmedAllocationCount)
		writeUint32(hash, value.PartialOutboxCount)
		writeUint32(hash, value.OverpaidOutboxCount)
		writeUint32(hash, value.DetectedOutboxCount)
		writeUint32(hash, value.ConfirmingOutboxCount)
		writeUint32(hash, value.PaidOutboxCount)
		writeUint32(hash, value.FulfillmentEffectCount)
	})
}

func closeBusinessResultDigest(result closeDatabaseResult) [sha256.Size]byte {
	return hashFields(closeResultDomain, func(hash binaryWriter) {
		writeBusinessRoot(hash, result.CommandRoot)
		writeInvoiceIdentity(hash, result.CommandInvoice)
		writeDigest(hash, result.Epoch.ProofDigest)
		writeDigest(hash, result.LockedScope.ProofDigest)
		writeBusinessRows(hash, result.BusinessRows)
		writeDigest(hash, result.ExactTuple.TupleDigest)
		writeDigest(hash, result.SafeThrough.ProofDigest)
		writeDigest(hash, result.Absence.ProofDigest)
		writeDigest(hash, result.PaidEscape.ProofDigest)
		writeDigest(hash, result.Evidence.CombinedDigest)
		writeDigest(hash, result.Original.ResolutionDigest)
		writeDigest(hash, result.Effects.EffectSetDigest)
		writeDigest(hash, result.Tombstone.RecordDigest)
		writeDigest(hash, result.Immutability.ProofDigest)
	})
}

func lateBusinessResultDigest(result lateEvidenceDatabaseResult) [sha256.Size]byte {
	return hashFields(lateResultDomain, func(hash binaryWriter) {
		writeEvidenceRoot(hash, result.EvidenceRoot)
		writeDigest(hash, result.Epoch.ProofDigest)
		writeDigest(hash, result.LockedScope.ProofDigest)
		writeBusinessRows(hash, result.BusinessRows)
		writeDigest(hash, result.CandidateSelection.ProofDigest)
		writeUint32(hash, result.CandidateSetCount)
		writeDigest(hash, result.CandidateSetDigest)
		writeUint32(hash, uint32(len(result.Dispositions)))
		for _, disposition := range result.Dispositions {
			writeDigest(hash, disposition.Tombstone.RecordDigest)
			writeDigest(hash, disposition.ExactTuple.TupleDigest)
			writeDigest(hash, disposition.SafeThrough.ProofDigest)
			writeDigest(hash, disposition.Original.ResolutionDigest)
			writeDigest(hash, disposition.InvoiceTransition.ProofDigest)
			writeDigest(hash, disposition.Disposition.RecordDigest)
			writeDigest(hash, disposition.ManualReview.EffectSetDigest)
			writeDigest(hash, disposition.ForbiddenEffects.ForbiddenSetDigest)
			writeDigest(hash, disposition.Immutability.ProofDigest)
		}
	})
}

func candidateSelectionProofDigest(value LateCandidateSelectionProof) [sha256.Size]byte {
	return hashFields(candidateSelectionDomain, func(hash binaryWriter) {
		writeUint32(hash, value.PredicateVersion)
		writeUUID(hash, value.EvidenceRootID.value)
		writeUint64(hash, value.EvidenceRootGeneration)
		writeDigest(hash, value.EvidenceRootIntentDigest)
		writeDigest(hash, value.EvidenceRootAuthorityDigest)
		writeUint64(hash, value.MoneyEpoch)
		writeUint32(hash, value.ActivityScopeCount)
		writeDigest(hash, value.ActivityScopeSetDigest)
		writeUint64(hash, value.ActivityVersionAtPredicate)
		writeUint64(hash, value.ActivityVersionAtCommit)
		writeDigest(hash, value.LockedScopeProofDigest)
		writeDigest(hash, value.CandidateSelectionRuleDigest)
		writeUint32(hash, value.CompleteCandidateCount)
		writeDigest(hash, value.CompleteCandidateSetDigest)
		writeDigest(hash, value.PostLockRereadDigest)
		writeUint32(hash, value.UnderdeclaredCandidateCount)
		writeUint32(hash, value.MissingCandidateCount)
		writeBool(hash, value.LimitOneApplied)
		writeBool(hash, value.ProcessingTimeSelection)
		writeTime(hash, value.PostLockRereadAt)
	})
}

func canonicalCandidateSelectionRuleDigest() [sha256.Size]byte {
	return hashFields(candidateSelectionRuleDomain, func(hash binaryWriter) {
		writeUint32(hash, 1)
		writeString(hash, "database-derived-historical-address-amount-window")
		writeString(hash, "canonical-invoice-generation-disposition-order")
		writeString(hash, "complete-locked-set-no-limit-no-processing-time")
	})
}

func canonicalPostLockCandidateRereadDigest(
	evidence EvidenceRootIdentity,
	scope LockedScopeProof,
	epoch GlobalEpochProof,
	candidateCount uint32,
	candidateSetDigest [sha256.Size]byte,
) [sha256.Size]byte {
	return hashFields(postLockCandidateRereadDomain, func(hash binaryWriter) {
		writeUUID(hash, evidence.id.value)
		writeUint64(hash, evidence.generation)
		writeDigest(hash, evidence.intentDigest)
		writeDigest(hash, evidence.authorityDigest)
		writeUint32(hash, evidence.candidateUniverseCount)
		writeDigest(hash, evidence.candidateUniverseCommitmentDigest)
		writeDigest(hash, scope.ProofDigest)
		writeUint64(hash, epoch.CommittedEpoch)
		writeUint32(hash, epoch.ActivityScopeCount)
		writeDigest(hash, epoch.ActivityScopeSetDigest)
		writeUint64(hash, epoch.ActivityVersionAtPredicate)
		writeUint64(hash, epoch.ActivityVersionAtCommit)
		writeDigest(hash, canonicalCandidateSelectionRuleDigest())
		writeUint32(hash, candidateCount)
		writeDigest(hash, candidateSetDigest)
	})
}

func lateCandidateSetDigest(dispositions []LateDispositionResult) [sha256.Size]byte {
	return hashFields(lateCandidateSetDomain, func(hash binaryWriter) {
		writeUint32(hash, uint32(len(dispositions)))
		for _, result := range dispositions {
			writeUUID(hash, result.Disposition.InvoiceID.value)
			writeUint64(hash, result.Disposition.SettlementGeneration)
			writeUUID(hash, result.Disposition.TransactionID.value)
			writeUUID(hash, result.Disposition.TombstoneID.value)
			writeDigest(hash, exactTupleDigest(result.ExactTuple))
			writeDigest(hash, originalResolutionDigest(result.Original))
		}
	})
}

func emptyCandidateSetDigest() [sha256.Size]byte {
	return hashFields(emptyCandidateSetDomain, func(hash binaryWriter) {
		writeUint32(hash, 0)
	})
}

func ledgerProofDigest(proof commandProof) [sha256.Size]byte {
	return hashFields(ledgerProofDomain, func(hash binaryWriter) {
		writeUint32(hash, proof.ContractVersion)
		writeUint32(hash, proof.ABIVersion)
		writeString(hash, string(proof.Kind))
		writeUUID(hash, proof.CommandID.value)
		writeDigest(hash, proof.CommandFingerprint)
		writeString(hash, proof.OwnerCommand)
		writeString(hash, proof.ResolverCommand)
		writeDigest(hash, proof.ResultDigest)
		writeAuthoritySnapshot(hash, proof.ExecutedOn)
		writeUUID(hash, proof.LedgerID.value)
		writeUint8(hash, proof.AttemptCount)
		for _, sqlState := range proof.RetrySQLStates {
			writeString(hash, sqlState)
		}
		writeUint8(hash, proof.StaleEpochRetryCount)
		writeUint8(hash, proof.DeadlockRetryCount)
		writeDigest(hash, proof.StaleEpochZeroEffectDigest)
		writeUint32(hash, proof.StaleBlockedEffectCount)
		writeUint32(hash, proof.StaleCursorAdvanceCount)
		writeUint32(hash, proof.StaleFailWriteCount)
		writeTime(hash, proof.LedgerRecordedAt)
	})
}

func resolutionProofDigest(proof commandProof) [sha256.Size]byte {
	return hashFields(resolutionProofDomain, func(hash binaryWriter) {
		writeDigest(hash, proof.LedgerProofDigest)
		writeUUID(hash, proof.ResolutionRecordID.value)
		writeDigest(hash, proof.ResolutionRecordImmutabilityDigest)
		writeDigest(hash, proof.ResolutionRecordDigest)
		writeUUID(hash, proof.CommandID.value)
		writeDigest(hash, proof.CommandFingerprint)
		writeDigest(hash, proof.ResultDigest)
		writeString(hash, proof.ResolverCommand)
		writeAuthoritySnapshot(hash, proof.ResolvedOn)
		writeDurabilityWitness(hash, proof.Durability)
		writeString(hash, string(proof.CommitStatus))
		writeString(hash, string(proof.ResolutionMode))
		writeTime(hash, proof.ResolvedAt)
	})
}

func resolutionRecordDigest(proof commandProof) [sha256.Size]byte {
	return hashFields(resolutionRecordDomain, func(hash binaryWriter) {
		writeUUID(hash, proof.ResolutionRecordID.value)
		writeUUID(hash, proof.LedgerID.value)
		writeDigest(hash, proof.LedgerProofDigest)
		writeUUID(hash, proof.CommandID.value)
		writeDigest(hash, proof.CommandFingerprint)
		writeDigest(hash, proof.ResultDigest)
		writeString(hash, proof.ResolverCommand)
		writeAuthoritySnapshot(hash, proof.ResolvedOn)
		writeDurabilityWitness(hash, proof.Durability)
		writeString(hash, string(proof.CommitStatus))
		writeString(hash, string(proof.ResolutionMode))
		writeTime(hash, proof.ResolvedAt)
		writeDigest(hash, proof.ResolutionRecordImmutabilityDigest)
	})
}

type binaryWriter interface {
	Write([]byte) (int, error)
}

func hashFields(domain string, write func(binaryWriter)) [sha256.Size]byte {
	hash := sha256.New()
	writeString(hash, domain)
	write(hash)
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func writeBusinessRoot(writer binaryWriter, value BusinessRootIdentity) {
	writeUUID(writer, value.id.value)
	writeUint64(writer, value.generation)
	writeDigest(writer, value.intentDigest)
	writeDigest(writer, value.authorityDigest)
}

func writeInvoiceIdentity(writer binaryWriter, value InvoiceIdentity) {
	writeUUID(writer, value.id.value)
	writeUint64(writer, value.version)
	writeUint64(writer, value.settlementGeneration)
	writeDigest(writer, value.intentDigest)
	writeDigest(writer, value.authorityDigest)
}

func writeEvidenceRoot(writer binaryWriter, value EvidenceRootIdentity) {
	writeUUID(writer, value.id.value)
	writeUint64(writer, value.generation)
	writeDigest(writer, value.intentDigest)
	writeDigest(writer, value.authorityDigest)
	writeUint32(writer, value.candidateUniverseCount)
	writeDigest(writer, value.candidateUniverseCommitmentDigest)
}

func writeBusinessRows(writer binaryWriter, values []businessRowProof) {
	writeUint32(writer, uint32(len(values)))
	for _, value := range values {
		writeUint8(writer, uint8(value.Kind))
		writeUUID(writer, value.RowID.value)
		writeUint64(writer, value.Generation)
		writeDigest(writer, value.SubjectDigest)
		writeDigest(writer, value.ProofDigest)
	}
}

func writeAuthoritySnapshot(writer binaryWriter, value AuthoritySnapshot) {
	writeUint32(writer, uint32(value.BackendPID))
	writeTime(writer, value.BackendStart)
	writeTime(writer, value.TransactionStartedAt)
	writeUint32(writer, value.DatabaseOID)
	writeUUID(writer, value.DatabaseDeploymentID)
	writeUUID(writer, value.ClusterIncarnationID)
	writeUint64(writer, value.SystemIdentifier)
	writeUint64(writer, value.ExternalPrimaryEpoch)
	writeDigest(writer, value.PrimaryLeaseDigest)
	writeUint32(writer, value.TimelineID)
	writeUint64(writer, value.ObservedWALLSN)
	writeUint64(writer, value.TransactionID)
	writeString(writer, value.SessionUser)
	writeString(writer, value.CurrentUser)
	writeString(writer, string(value.Isolation))
	writeString(writer, value.SynchronousCommit)
	writeBool(writer, value.ReadOnly)
	writeBool(writer, value.RowSecurity)
	writeBool(writer, value.InRecovery)
	writeString(writer, value.SearchPath)
}

func authoritySnapshotDigest(value AuthoritySnapshot) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_AUTHORITY_SNAPSHOT_V1", func(hash binaryWriter) {
		writeAuthoritySnapshot(hash, value)
	})
}

func writeDurabilityWitness(writer binaryWriter, value DurabilityWitness) {
	writeUUID(writer, value.DatabaseDeploymentID)
	writeUUID(writer, value.ClusterIncarnationID)
	writeUint64(writer, value.SystemIdentifier)
	writeUint64(writer, value.ExternalPrimaryEpoch)
	writeDigest(writer, value.PrimaryLeaseDigest)
	writeDigest(writer, value.PrimaryLeaseOwnerDigest)
	writeUint32(writer, value.TimelineID)
	writeDigest(writer, value.TimelineAncestryDigest)
	writeUint64(writer, value.CommitWALLSN)
	writeDigest(writer, value.CommitMarkerDigest)
	writeDigest(writer, value.SynchronousStandbySetDigest)
	writeUint32(writer, value.RequiredStandbyQuorum)
	writeUint32(writer, value.ConfirmedStandbyCount)
	writeUint64(writer, value.MinimumStandbyApplyLSN)
	writeDigest(writer, value.FencingAuthorityDigest)
	writeUint64(writer, value.FencingAuthorityKeyVersion)
	writeTime(writer, value.LeaseValidFrom)
	writeTime(writer, value.LeaseValidUntil)
	writeTime(writer, value.ValidatedAt)
	writeBool(writer, value.LeaseEnforcedAtWriteBoundary)
	writeBool(writer, value.AuthoritativeWritablePrimary)
	writeDigest(writer, value.ExternalAttestationDigest)
}

func writeString(writer binaryWriter, value string) { writeBytes(writer, []byte(value)) }

func writeBytes(writer binaryWriter, value []byte) {
	writeUint32(writer, uint32(len(value)))
	_, _ = writer.Write(value)
}

func writeUUID(writer binaryWriter, value [16]byte)            { writeBytes(writer, value[:]) }
func writeDigest(writer binaryWriter, value [sha256.Size]byte) { writeBytes(writer, value[:]) }

func writeUint8(writer binaryWriter, value uint8) { _, _ = writer.Write([]byte{value}) }

func writeUint32(writer binaryWriter, value uint32) {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	_, _ = writer.Write(encoded[:])
}

func writeUint64(writer binaryWriter, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = writer.Write(encoded[:])
}

func writeBool(writer binaryWriter, value bool) {
	if value {
		writeUint8(writer, 1)
		return
	}
	writeUint8(writer, 0)
}

func writeTime(writer binaryWriter, value time.Time) {
	writeUint64(writer, uint64(value.UTC().UnixMicro()))
}

func nonzeroDigest(value [sha256.Size]byte) bool {
	return value != [sha256.Size]byte{}
}

func sameDigest(left, right [sha256.Size]byte) bool {
	return subtle.ConstantTimeCompare(left[:], right[:]) == 1
}
