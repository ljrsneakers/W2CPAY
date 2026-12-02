package lateevidencetombstone

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"sort"
	"strings"
	"time"
)

func validCloseDatabaseResult(view CloseCommandView, result closeDatabaseResult) bool {
	return validCloseImmutableDatabaseResult(view, result) &&
		validCloseCurrentDatabaseResult(result)
}

func validCloseImmutableDatabaseResult(view CloseCommandView, result closeDatabaseResult) bool {
	if result.CommandRoot != view.root || result.CommandInvoice != view.invoice ||
		!validEpochProof(result.Epoch, EpochExclusiveAdvance) ||
		!validExactTuple(result.ExactTuple) ||
		!validCloseBusinessRows(result) ||
		!validCloseLockedScope(result.LockedScope, view, result.Epoch, result.ExactTuple,
			result.BusinessRows) ||
		!validSafeThrough(result.SafeThrough, result.ExactTuple) ||
		!validAbsenceProof(result.Absence, result.ExactTuple, result.Epoch, result.LockedScope) ||
		!validPaidEscapeProof(result.PaidEscape, view.invoice, result.ExactTuple,
			result.LockedScope, result.Evidence) ||
		!validEvidenceSnapshot(result.Evidence, view.invoice, result.ExactTuple,
			result.LockedScope, result.PaidEscape) || result.Evidence.AllocationCount != 0 ||
		!validOriginalResolution(result.Original, result.CommandInvoice) ||
		!validClosureEffects(result.Effects, view, result.LockedScope, result.Tombstone.ID) ||
		!validImmutabilityProof(result.Immutability) ||
		!validCloseTombstone(result, view) {
		return false
	}
	if !result.SafeThrough.VerifiedAt.Before(result.Absence.CheckedAt) &&
		!result.SafeThrough.VerifiedAt.Equal(result.Absence.CheckedAt) {
		return false
	}
	if result.Absence.CheckedAt.Before(result.Epoch.ActivityIncrementedAt) ||
		result.LockedScope.ScopeRecheckedAt.After(result.Absence.CheckedAt) ||
		result.Absence.CheckedAt.After(result.Epoch.EpochAdvancedAt) ||
		result.Original.ResolvedAt.Before(result.Epoch.EpochAdvancedAt) ||
		result.Tombstone.CreatedAt.Before(result.Original.ResolvedAt) ||
		result.Epoch.ClaimedAt.Before(result.Proof.ExecutedOn.TransactionStartedAt) ||
		result.Epoch.EpochAdvancedAt.After(result.Proof.LedgerRecordedAt) ||
		result.Tombstone.CreatedAt.After(result.Proof.LedgerRecordedAt) {
		return false
	}
	expectedResult := closeBusinessResultDigest(result)
	if !sameDigest(expectedResult, result.Proof.ResultDigest) {
		return false
	}
	return validCommandProof(
		result.Proof,
		CommandCloseNoValidPayment,
		view.commandID,
		view.fingerprint,
		CloseOwnerCommand,
	)
}

func validCloseCurrentDatabaseResult(result closeDatabaseResult) bool {
	return validCurrentState(result.Current, result.Original, false) &&
		validCurrentStateReadbackProof(
			result.CurrentReadback, result.Current, result.Original, result.Tombstone, result.Proof,
		)
}

func validLateEvidenceDatabaseResult(
	view LateEvidenceCommandView,
	result lateEvidenceDatabaseResult,
) bool {
	return validLateEvidenceImmutableDatabaseResult(view, result) &&
		validLateEvidenceCurrentDatabaseResult(result)
}

func validLateEvidenceImmutableDatabaseResult(
	view LateEvidenceCommandView,
	result lateEvidenceDatabaseResult,
) bool {
	if result.EvidenceRoot != view.evidence ||
		!validEpochProof(result.Epoch, EpochSharedValidation) ||
		!validLateBusinessRows(result) ||
		!validLateLockedScope(result.LockedScope, view, result.Epoch, result.Dispositions,
			result.BusinessRows) ||
		!validCandidateSelectionProof(result.CandidateSelection, view, result) ||
		result.Epoch.ClaimedAt.Before(result.Proof.ExecutedOn.TransactionStartedAt) ||
		result.Epoch.EpochValidatedAt.After(result.Proof.LedgerRecordedAt) ||
		result.CandidateSetCount == 0 ||
		result.CandidateSetCount > MaximumDispositions ||
		int(result.CandidateSetCount) != len(result.Dispositions) ||
		!nonzeroDigest(result.CandidateSetDigest) ||
		!sameDigest(result.CandidateSetDigest, lateCandidateSetDigest(result.Dispositions)) {
		return false
	}

	seenKeys := make(map[string]struct{}, len(result.Dispositions))
	seenDispositionIDs := make(map[[16]byte]struct{}, len(result.Dispositions))
	seenFindingIDs := make(map[[16]byte]struct{}, len(result.Dispositions))
	seenReviewCaseIDs := make(map[[16]byte]struct{}, len(result.Dispositions))
	seenHistoryIDs := make(map[[16]byte]struct{}, len(result.Dispositions))
	seenAuditIDs := make(map[[16]byte]struct{}, len(result.Dispositions))
	seenOutboxIDs := make(map[[16]byte]struct{}, len(result.Dispositions))
	for index := range result.Dispositions {
		disposition := result.Dispositions[index]
		if index > 0 && compareDispositionOrder(result.Dispositions[index-1], disposition) >= 0 {
			return false
		}
		if disposition.Disposition.CreatedAt.After(result.Proof.LedgerRecordedAt) ||
			!validLateDisposition(
				disposition,
				view.evidence,
				result.Epoch,
				result.CandidateSetCount,
				result.CandidateSetDigest,
				result.Proof,
				result.LockedScope,
			) {
			return false
		}
		key := disposition.Disposition.InvoiceID.String() + "/" +
			uint64String(disposition.Disposition.SettlementGeneration) + "/" +
			disposition.Disposition.TransactionID.String()
		if _, exists := seenKeys[key]; exists {
			return false
		}
		seenKeys[key] = struct{}{}
		if !addUniqueID(seenDispositionIDs, disposition.Disposition.ID.value) ||
			!addUniqueID(seenFindingIDs, disposition.ManualReview.FindingID.value) ||
			!addUniqueID(seenReviewCaseIDs, disposition.ManualReview.ReviewCaseID.value) ||
			!addUniqueID(seenHistoryIDs, disposition.ManualReview.HistoryID.value) ||
			!addUniqueID(seenAuditIDs, disposition.ManualReview.AuditID.value) ||
			!addUniqueID(seenOutboxIDs, disposition.ManualReview.ManualReviewOutboxID.value) {
			return false
		}
	}

	expectedResult := lateBusinessResultDigest(result)
	if !sameDigest(expectedResult, result.Proof.ResultDigest) {
		return false
	}
	return validCommandProof(
		result.Proof,
		CommandRecordLateEvidence,
		view.commandID,
		view.fingerprint,
		LateEvidenceOwnerCommand,
	)
}

func validLateEvidenceCurrentDatabaseResult(result lateEvidenceDatabaseResult) bool {
	for index := range result.Dispositions {
		disposition := result.Dispositions[index]
		if !validCurrentState(disposition.Current, disposition.Original, true) ||
			disposition.Current.InvoiceVersion <
				disposition.InvoiceTransition.VersionAfterEffect ||
			!validCurrentStateReadbackProof(
				disposition.CurrentReadback,
				disposition.Current,
				disposition.Original,
				disposition.Tombstone,
				result.Proof,
			) {
			return false
		}
	}
	return true
}

func validExactTuple(value ExactMatchTupleProof) bool {
	return value.ChainAssetID.valid() && value.Network == "TRON" &&
		value.ChainID == TRONMainnetChainID && value.Asset == "USDT" &&
		value.TokenContract == OfficialTRONUSDTContract &&
		value.TokenDecimals == USDTDecimals && value.WalletID.valid() &&
		value.WalletVersion > 0 && value.ReservationID.valid() &&
		value.ReservationVersion > 0 && validTRONAddress(value.CanonicalAddress) &&
		validAtomicAmount(value.ExpectedAtomicAmount) &&
		validDatabaseTime(value.InvoiceCreatedAt) && validDatabaseTime(value.MatchingUntil) &&
		value.MatchingUntil.After(value.InvoiceCreatedAt) &&
		validDatabaseTime(value.ReservationReusableAfter) &&
		value.ReservationReusableAfter.After(value.MatchingUntil) &&
		nonzeroDigest(value.TupleDigest) &&
		sameDigest(value.TupleDigest, exactTupleDigest(value))
}

func validSafeThrough(value SafeThroughProof, tuple ExactMatchTupleProof) bool {
	return value.ChainAssetID == tuple.ChainAssetID && value.BlockHeight > 0 &&
		nonzeroDigest(value.BlockHash) && validDatabaseTime(value.BlockTimestamp) &&
		!value.BlockTimestamp.Before(tuple.MatchingUntil) &&
		value.RequiredProviderGroups >= MinimumIndependentProviders &&
		value.RequiredProviderGroups <= MaximumIndependentProviders &&
		value.ConfirmedProviderGroups >= value.RequiredProviderGroups &&
		value.ConfirmedProviderGroups <= MaximumIndependentProviders &&
		value.IndependentOperatorCount >= value.RequiredProviderGroups &&
		value.IndependentOperatorCount <= MaximumIndependentProviders &&
		value.IndependentTrustRootCount >= value.RequiredProviderGroups &&
		value.IndependentTrustRootCount <= MaximumIndependentProviders &&
		value.IndependentInfrastructureCount >= value.RequiredProviderGroups &&
		value.IndependentInfrastructureCount <= MaximumIndependentProviders &&
		nonzeroDigest(value.ProviderGroupSetDigest) &&
		nonzeroDigest(value.ProviderIdentitySetDigest) &&
		nonzeroDigest(value.ManifestSetDigest) &&
		nonzeroDigest(value.ObservationSetDigest) &&
		nonzeroDigest(value.IndependencePolicyDigest) &&
		nonzeroDigest(value.ExternalAttestationDigest) &&
		validDatabaseTime(value.VerifiedAt) && !value.VerifiedAt.Before(value.BlockTimestamp) &&
		nonzeroDigest(value.ProofDigest) && sameDigest(value.ProofDigest, safeThroughDigest(value))
}

func validEpochProof(value GlobalEpochProof, operation EpochOperation) bool {
	if value.Operation != operation || !value.RuntimeDispositionID.valid() ||
		value.LockedRuntimeGeneration == 0 ||
		value.StableGateGeneration != value.LockedRuntimeGeneration ||
		!value.MoneyEpochSingletonID.valid() || value.SingletonEpochAtLock == 0 ||
		value.MoneyEpochObservedAfterStableGate != value.SingletonEpochAtLock ||
		value.SingletonEpochAfterGate != value.SingletonEpochAtLock ||
		value.ActivityScopeCount == 0 || value.ActivityScopeCount > MaximumDerivedScopes ||
		!nonzeroDigest(value.ActivityScopeSetDigest) ||
		value.ActivityVersionAtPredicate == 0 || value.ActivityVersionAtPredicate == ^uint64(0) ||
		value.ActivityVersionAtCommit != value.ActivityVersionAtPredicate+1 ||
		!nonzeroDigest(value.ClaimTokenDigest) || !nonzeroDigest(value.RuntimeLockDigest) ||
		!nonzeroDigest(value.StableGateLockDigest) ||
		!nonzeroDigest(value.MoneyEpochLockDigest) ||
		!nonzeroDigest(value.ActivityLockDigest) ||
		!nonzeroDigest(value.StaleLeaseSetDigest) ||
		!nonzeroDigest(value.ProofDigest) || !sameDigest(value.ProofDigest, epochProofDigest(value)) {
		return false
	}
	switch operation {
	case EpochExclusiveAdvance:
		return value.SingletonEpochAtLock != ^uint64(0) && value.EpochValidatedAt.IsZero() &&
			validOrderedTimes(value.ClaimedAt, value.GateAcquiredAt,
				value.ActivityIncrementedAt, value.EpochAdvancedAt) &&
			value.CommittedEpoch == value.SingletonEpochAtLock+1
	case EpochSharedValidation:
		return value.EpochAdvancedAt.IsZero() &&
			validOrderedTimes(value.ClaimedAt, value.GateAcquiredAt,
				value.ActivityIncrementedAt, value.EpochValidatedAt) &&
			value.CommittedEpoch == value.SingletonEpochAtLock &&
			value.InvalidatedStaleLeaseCount == 0
	default:
		return false
	}
}

func validCloseLockedScope(
	value LockedScopeProof,
	view CloseCommandView,
	epoch GlobalEpochProof,
	tuple ExactMatchTupleProof,
	rows []businessRowProof,
) bool {
	root := RecordID{value: view.root.id.value}
	assets := canonicalChainAssets([]ChainAssetID{tuple.ChainAssetID})
	tuples, tuplesConsistent := canonicalExactTupleLocks([]ExactMatchTupleProof{tuple})
	return validLockedScopeCommon(value, CommandCloseNoValidPayment, epoch) &&
		tuplesConsistent &&
		value.LockedRootID.value == view.root.id.value &&
		value.RootGenerationAtLock == view.root.generation &&
		view.root.generation != ^uint64(0) &&
		value.RootGenerationAtCommit == view.root.generation+1 &&
		sameDigest(value.RootIntentDigest, view.root.intentDigest) &&
		sameDigest(value.RootAuthorityDigest, view.root.authorityDigest) &&
		value.ChainAssetCount == uint32(len(assets)) &&
		sameDigest(value.ChainAssetSetDigest, chainAssetSetDigest(assets)) &&
		value.ExactTupleCount == uint32(len(tuples)) &&
		sameDigest(value.ExactTupleSetDigest,
			exactTupleSetDigest(tuples)) &&
		validCanonicalLockedScopeEvidence(value, CommandCloseNoValidPayment, root,
			view.root.generation, view.root.intentDigest, view.root.authorityDigest,
			assets, tuples, rows) &&
		!value.ScopeRecheckedAt.After(epoch.EpochAdvancedAt)
}

func validLateLockedScope(
	value LockedScopeProof,
	view LateEvidenceCommandView,
	epoch GlobalEpochProof,
	dispositions []LateDispositionResult,
	rows []businessRowProof,
) bool {
	if !validLockedScopeCommon(value, CommandRecordLateEvidence, epoch) ||
		value.LockedRootID.value != view.evidence.id.value ||
		value.RootGenerationAtLock != view.evidence.generation ||
		value.RootGenerationAtCommit != view.evidence.generation ||
		!sameDigest(value.RootIntentDigest, view.evidence.intentDigest) ||
		!sameDigest(value.RootAuthorityDigest, view.evidence.authorityDigest) ||
		len(dispositions) == 0 ||
		value.ScopeRecheckedAt.After(epoch.EpochValidatedAt) {
		return false
	}
	tuples := make([]ExactMatchTupleProof, len(dispositions))
	assetID := dispositions[0].ExactTuple.ChainAssetID
	for index, disposition := range dispositions {
		if disposition.ExactTuple.ChainAssetID != assetID {
			return false
		}
		tuples[index] = disposition.ExactTuple
	}
	assets := canonicalChainAssets([]ChainAssetID{assetID})
	canonicalTuples, tuplesConsistent := canonicalExactTupleLocks(tuples)
	if !tuplesConsistent || value.ChainAssetCount != uint32(len(assets)) ||
		value.ExactTupleCount != uint32(len(canonicalTuples)) {
		return false
	}
	root := RecordID{value: view.evidence.id.value}
	return sameDigest(value.ChainAssetSetDigest, chainAssetSetDigest(assets)) &&
		sameDigest(value.ExactTupleSetDigest, exactTupleSetDigest(canonicalTuples)) &&
		validCanonicalLockedScopeEvidence(value, CommandRecordLateEvidence, root,
			view.evidence.generation, view.evidence.intentDigest,
			view.evidence.authorityDigest, assets, canonicalTuples, rows)
}

func validLockedScopeCommon(
	value LockedScopeProof,
	kind CommandKind,
	epoch GlobalEpochProof,
) bool {
	return value.Operation == kind && value.LockedRootID.valid() &&
		value.RootGenerationAtLock > 0 && value.RootGenerationAtCommit > 0 &&
		nonzeroDigest(value.RootIntentDigest) && nonzeroDigest(value.RootAuthorityDigest) &&
		value.DatabaseDerivedRoot && value.CallerDeclaredScopeCount == 0 &&
		value.DerivedScopeCount == epoch.ActivityScopeCount &&
		value.DerivedScopeCount > 0 && value.DerivedScopeCount <= MaximumDerivedScopes &&
		sameDigest(value.DerivedScopeSetDigest, epoch.ActivityScopeSetDigest) &&
		value.ActivityScopeCount == epoch.ActivityScopeCount &&
		sameDigest(value.ActivityScopeSetDigest, epoch.ActivityScopeSetDigest) &&
		value.ActivityVersionAtPredicate == epoch.ActivityVersionAtPredicate &&
		value.ActivityVersionAtCommit == epoch.ActivityVersionAtCommit &&
		value.ChainAssetCount > 0 && value.ChainAssetCount <= MaximumDerivedScopes &&
		nonzeroDigest(value.ChainAssetSetDigest) && value.ExactTupleCount > 0 &&
		value.ExactTupleCount <= MaximumDispositions && nonzeroDigest(value.ExactTupleSetDigest) &&
		value.BusinessRowCount > 0 && value.BusinessRowCount <= MaximumCandidateFacts &&
		nonzeroDigest(value.BusinessRowSetDigest) && nonzeroDigest(value.RootRederivationDigest) &&
		nonzeroDigest(value.CanonicalAssetLockDigest) &&
		nonzeroDigest(value.CanonicalTupleLockDigest) &&
		nonzeroDigest(value.CanonicalBusinessLockDigest) &&
		nonzeroDigest(value.CanonicalSignedKeyOrderDigest) && value.CanonicalOrderVerified &&
		value.UnderdeclaredScopeCount == 0 && value.ScopeDriftCount == 0 &&
		value.CrossDomainCollisionCount == 0 && nonzeroDigest(value.CrossDomainCollisionDigest) &&
		validOrderedTimes(value.RootLockedAt, value.ScopeRederivedAt,
			value.CanonicalLocksAcquiredAt, value.ScopeRecheckedAt) &&
		!value.RootLockedAt.Before(epoch.ActivityIncrementedAt) &&
		nonzeroDigest(value.ProofDigest) &&
		sameDigest(value.ProofDigest, lockedScopeProofDigest(value))
}

func validCanonicalLockedScopeEvidence(
	value LockedScopeProof,
	kind CommandKind,
	root RecordID,
	generation uint64,
	intentDigest [sha256.Size]byte,
	authorityDigest [sha256.Size]byte,
	assets []ChainAssetID,
	tuples []ExactMatchTupleProof,
	rows []businessRowProof,
) bool {
	rowSetDigest := canonicalBusinessRowSetDigest(rows)
	keys, consistent := canonicalSignedLockEvidence(root, assets, tuples, rows)
	if !consistent {
		return false
	}
	collisionCount, collisionDigest := canonicalCollisionProof(keys)
	return value.BusinessRowCount == uint32(len(rows)) && len(rows) > 0 &&
		sameDigest(value.BusinessRowSetDigest, rowSetDigest) &&
		sameDigest(value.RootRederivationDigest, canonicalRootRederivationDigest(
			kind, root, generation, intentDigest, authorityDigest,
			value.ChainAssetSetDigest, value.ExactTupleSetDigest, rowSetDigest)) &&
		sameDigest(value.CanonicalAssetLockDigest,
			canonicalAssetLockDigest(kind, root, assets)) &&
		sameDigest(value.CanonicalTupleLockDigest,
			canonicalTupleLockDigest(kind, root, tuples)) &&
		sameDigest(value.CanonicalBusinessLockDigest,
			canonicalBusinessLockDigest(kind, root, rows)) &&
		sameDigest(value.CanonicalSignedKeyOrderDigest,
			canonicalSignedKeyOrderDigest(keys)) &&
		value.CrossDomainCollisionCount == collisionCount && collisionCount == 0 &&
		sameDigest(value.CrossDomainCollisionDigest, collisionDigest)
}

func validCloseBusinessRows(result closeDatabaseResult) bool {
	return validBusinessRows(result.BusinessRows, expectedCloseBusinessRows(result), nil)
}

func validLateBusinessRows(result lateEvidenceDatabaseResult) bool {
	expected, consistent := expectedLateBusinessRows(result)
	if !consistent {
		return false
	}
	createdCaseInsertIntents := make(map[[16]byte]struct{}, len(result.Dispositions))
	for _, disposition := range result.Dispositions {
		effect := disposition.ManualReview
		if effect.CaseMode == CaseCreated && effect.ReviewCaseID.valid() &&
			effect.ReviewCaseVersionBefore == 0 && effect.ReviewCaseVersion == 1 {
			createdCaseInsertIntents[effect.ReviewCaseID.value] = struct{}{}
		}
	}
	return validBusinessRows(result.BusinessRows, expected, createdCaseInsertIntents)
}

func validBusinessRows(
	actual, expected []businessRowProof,
	createdCaseInsertIntents map[[16]byte]struct{},
) bool {
	if len(actual) == 0 || len(actual) != len(expected) ||
		len(actual) > int(MaximumCandidateFacts) {
		return false
	}
	for index := range actual {
		generationValid := actual[index].Generation > 0
		if actual[index].Kind == businessRowReviewCase &&
			actual[index].Generation == 0 {
			_, generationValid = createdCaseInsertIntents[actual[index].RowID.value]
		}
		if !actual[index].RowID.valid() || !generationValid ||
			!nonzeroDigest(actual[index].SubjectDigest) ||
			!sameDigest(actual[index].ProofDigest, businessRowProofDigest(actual[index])) ||
			actual[index] != expected[index] ||
			(index > 0 && compareBusinessRows(actual[index-1], actual[index]) >= 0) {
			return false
		}
	}
	return true
}

func expectedCloseBusinessRows(result closeDatabaseResult) []businessRowProof {
	values := []businessRowProof{
		newBusinessRowProof(businessRowInvoice,
			RecordID{value: result.CommandInvoice.id.value}, result.CommandInvoice.version,
			invoiceBusinessSubjectDigest(result.CommandInvoice)),
		newBusinessRowProof(businessRowTombstone,
			RecordID{value: result.Tombstone.ID.value}, result.Tombstone.ClosedSettlementGeneration,
			tombstoneBusinessSubjectDigest(result.Tombstone)),
		newBusinessRowProof(businessRowReviewResolution, result.Effects.ReviewResolutionID,
			result.Effects.RootGenerationAfter, closureBusinessSubjectDigest(result.Effects)),
		newBusinessRowProof(businessRowHistory, result.Effects.HistoryID,
			result.Effects.RootGenerationAfter, closureBusinessSubjectDigest(result.Effects)),
		newBusinessRowProof(businessRowAudit, result.Effects.AuditID,
			result.Effects.RootGenerationAfter, closureBusinessSubjectDigest(result.Effects)),
		newBusinessRowProof(businessRowOutbox, result.Effects.ExpiredOutboxID,
			result.Effects.RootGenerationAfter, closureBusinessSubjectDigest(result.Effects)),
		newBusinessRowProof(businessRowWallet, result.ExactTuple.WalletID,
			result.ExactTuple.WalletVersion, walletBusinessSubjectDigest(result.ExactTuple)),
		newBusinessRowProof(businessRowReservation, result.ExactTuple.ReservationID,
			result.ExactTuple.ReservationVersion,
			reservationBusinessSubjectDigest(result.ExactTuple)),
	}
	return sortBusinessRows(values)
}

func expectedLateBusinessRows(
	result lateEvidenceDatabaseResult,
) ([]businessRowProof, bool) {
	values := make([]businessRowProof, 0, len(result.Dispositions)*10)
	for _, disposition := range result.Dispositions {
		subject := dispositionBusinessSubjectDigest(disposition.Disposition)
		caseSubject := reviewCaseBusinessSubjectDigest(result,
			disposition.ManualReview.ReviewCaseID)
		values = append(values,
			newBusinessRowProof(businessRowInvoice,
				RecordID{value: disposition.Original.InvoiceID.value},
				disposition.InvoiceTransition.VersionAtLock,
				lateInvoiceBusinessSubjectDigest(
					disposition.Original, disposition.InvoiceTransition,
				)),
			newBusinessRowProof(businessRowTombstone,
				RecordID{value: disposition.Tombstone.ID.value},
				disposition.Tombstone.ClosedSettlementGeneration,
				tombstoneBusinessSubjectDigest(disposition.Tombstone)),
			newBusinessRowProof(businessRowDisposition,
				RecordID{value: disposition.Disposition.ID.value},
				disposition.Disposition.SettlementGeneration, subject),
			newBusinessRowProof(businessRowFinding, disposition.ManualReview.FindingID,
				disposition.Disposition.SettlementGeneration, subject),
			newBusinessRowProof(businessRowReviewCase,
				disposition.ManualReview.ReviewCaseID,
				disposition.ManualReview.ReviewCaseVersionBefore, caseSubject),
			newBusinessRowProof(businessRowHistory, disposition.ManualReview.HistoryID,
				disposition.Disposition.SettlementGeneration, subject),
			newBusinessRowProof(businessRowAudit, disposition.ManualReview.AuditID,
				disposition.Disposition.SettlementGeneration, subject),
			newBusinessRowProof(businessRowOutbox, disposition.ManualReview.ManualReviewOutboxID,
				disposition.Disposition.SettlementGeneration, subject),
			newBusinessRowProof(businessRowWallet, disposition.ExactTuple.WalletID,
				disposition.ExactTuple.WalletVersion,
				walletBusinessSubjectDigest(disposition.ExactTuple)),
			newBusinessRowProof(businessRowReservation,
				disposition.ExactTuple.ReservationID,
				disposition.ExactTuple.ReservationVersion,
				reservationBusinessSubjectDigest(disposition.ExactTuple)),
		)
	}
	return canonicalBusinessRows(values)
}

func canonicalBusinessRows(
	values []businessRowProof,
) ([]businessRowProof, bool) {
	canonical := sortBusinessRows(append([]businessRowProof(nil), values...))
	unique := canonical[:0]
	for _, value := range canonical {
		if len(unique) == 0 || unique[len(unique)-1].Kind != value.Kind ||
			unique[len(unique)-1].RowID != value.RowID {
			unique = append(unique, value)
			continue
		}
		previous := unique[len(unique)-1]
		if previous.Generation != value.Generation ||
			!sameDigest(previous.SubjectDigest, value.SubjectDigest) {
			return nil, false
		}
	}
	return unique, true
}

func sortBusinessRows(values []businessRowProof) []businessRowProof {
	sort.Slice(values, func(left, right int) bool {
		return compareBusinessRows(values[left], values[right]) < 0
	})
	return values
}

func invoiceBusinessSubjectDigest(value InvoiceIdentity) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_INVOICE_BUSINESS_SUBJECT_V1", func(hash binaryWriter) {
		writeInvoiceIdentity(hash, value)
	})
}

func tombstoneBusinessSubjectDigest(value TombstoneIdentity) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_TOMBSTONE_BUSINESS_SUBJECT_V1", func(hash binaryWriter) {
		writeUUID(hash, value.ID.value)
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.ClosedSettlementGeneration)
		writeUUID(hash, value.ReviewBusinessRootID.value)
		writeUUID(hash, value.ReviewCaseID.value)
		writeUUID(hash, value.ResolutionCommandID.value)
		writeTime(hash, value.CreatedAt)
	})
}

func closureBusinessSubjectDigest(value ClosureEffectSet) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_CLOSURE_BUSINESS_SUBJECT_V1", func(hash binaryWriter) {
		writeUUID(hash, value.BusinessRootID.value)
		writeUint64(hash, value.RootGenerationBefore)
		writeUint64(hash, value.RootGenerationAfter)
		writeUUID(hash, value.ResolutionCommandID.value)
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeUUID(hash, value.TombstoneID.value)
		writeString(hash, value.EventType)
	})
}

func walletBusinessSubjectDigest(value ExactMatchTupleProof) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_WALLET_BUSINESS_SUBJECT_V1", func(hash binaryWriter) {
		writeUUID(hash, value.ChainAssetID.value)
		writeUUID(hash, value.WalletID.value)
		writeUint64(hash, value.WalletVersion)
		writeString(hash, value.Network)
		writeString(hash, value.ChainID)
		writeString(hash, value.Asset)
		writeString(hash, value.TokenContract)
		writeUint8(hash, value.TokenDecimals)
		writeString(hash, value.CanonicalAddress)
	})
}

func reservationBusinessSubjectDigest(value ExactMatchTupleProof) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_RESERVATION_BUSINESS_SUBJECT_V1", func(hash binaryWriter) {
		writeUUID(hash, value.ReservationID.value)
		writeUint64(hash, value.ReservationVersion)
		writeTime(hash, value.ReservationReusableAfter)
		writeUUID(hash, value.ChainAssetID.value)
		writeUUID(hash, value.WalletID.value)
		writeUint64(hash, value.WalletVersion)
		writeString(hash, value.CanonicalAddress)
		writeString(hash, value.ExpectedAtomicAmount)
		writeTime(hash, value.InvoiceCreatedAt)
		writeTime(hash, value.MatchingUntil)
	})
}

func reviewCaseBusinessSubjectDigest(
	result lateEvidenceDatabaseResult,
	caseID RecordID,
) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_REVIEW_CASE_BUSINESS_SUBJECT_V1", func(hash binaryWriter) {
		writeUUID(hash, caseID.value)
		writeUint32(hash, result.CandidateSetCount)
		writeDigest(hash, result.CandidateSetDigest)
		count := uint32(0)
		for _, disposition := range result.Dispositions {
			if disposition.ManualReview.ReviewCaseID == caseID {
				count++
			}
		}
		writeUint32(hash, count)
		for _, disposition := range result.Dispositions {
			if disposition.ManualReview.ReviewCaseID != caseID {
				continue
			}
			writeString(hash, string(disposition.ManualReview.CaseMode))
			writeUUID(hash, disposition.Disposition.ID.value)
			writeUUID(hash, disposition.Tombstone.ID.value)
			writeDigest(hash, manualReviewEffectDigest(disposition.ManualReview))
		}
	})
}

func lateInvoiceBusinessSubjectDigest(
	original OriginalResolution,
	transition LateInvoiceTransitionProof,
) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_LATE_INVOICE_BUSINESS_SUBJECT_V1", func(hash binaryWriter) {
		writeDigest(hash, originalResolutionDigest(original))
		writeDigest(hash, lateInvoiceTransitionProofDigest(transition))
	})
}

func dispositionBusinessSubjectDigest(value EvidenceDisposition) [sha256.Size]byte {
	return hashFields("W2CPAY_TOMBSTONE_DISPOSITION_BUSINESS_SUBJECT_V1", func(hash binaryWriter) {
		writeUUID(hash, value.ID.value)
		writeUUID(hash, value.InvoiceID.value)
		writeUint64(hash, value.SettlementGeneration)
		writeUUID(hash, value.TransactionID.value)
		writeUUID(hash, value.TombstoneID.value)
		writeUUID(hash, value.MatchedChainAssetID.value)
		writeString(hash, value.CanonicalToAddress)
		writeString(hash, value.TokenContract)
	})
}

func validCandidateSelectionProof(
	value LateCandidateSelectionProof,
	view LateEvidenceCommandView,
	result lateEvidenceDatabaseResult,
) bool {
	if value.PredicateVersion != 1 || value.EvidenceRootID != view.evidence.id ||
		value.EvidenceRootGeneration != view.evidence.generation ||
		!sameDigest(value.EvidenceRootIntentDigest, view.evidence.intentDigest) ||
		!sameDigest(value.EvidenceRootAuthorityDigest, view.evidence.authorityDigest) ||
		value.MoneyEpoch != result.Epoch.CommittedEpoch ||
		value.ActivityScopeCount != result.Epoch.ActivityScopeCount ||
		!sameDigest(value.ActivityScopeSetDigest, result.Epoch.ActivityScopeSetDigest) ||
		value.ActivityVersionAtPredicate != result.Epoch.ActivityVersionAtPredicate ||
		value.ActivityVersionAtCommit != result.Epoch.ActivityVersionAtCommit ||
		!sameDigest(value.LockedScopeProofDigest, result.LockedScope.ProofDigest) ||
		!sameDigest(value.CandidateSelectionRuleDigest,
			canonicalCandidateSelectionRuleDigest()) ||
		result.CandidateSetCount != view.evidence.candidateUniverseCount ||
		!sameDigest(result.CandidateSetDigest,
			view.evidence.candidateUniverseCommitmentDigest) ||
		value.CompleteCandidateCount != result.CandidateSetCount ||
		!sameDigest(value.CompleteCandidateSetDigest, result.CandidateSetDigest) ||
		!sameDigest(value.PostLockRereadDigest, canonicalPostLockCandidateRereadDigest(
			view.evidence, result.LockedScope, result.Epoch,
			result.CandidateSetCount, result.CandidateSetDigest)) ||
		value.UnderdeclaredCandidateCount != 0 ||
		value.MissingCandidateCount != 0 || value.LimitOneApplied || value.ProcessingTimeSelection ||
		!validDatabaseTime(value.PostLockRereadAt) ||
		value.PostLockRereadAt.Before(result.LockedScope.ScopeRecheckedAt) ||
		value.PostLockRereadAt.After(result.Epoch.EpochValidatedAt) ||
		!nonzeroDigest(value.ProofDigest) ||
		!sameDigest(value.ProofDigest, candidateSelectionProofDigest(value)) {
		return false
	}
	for _, disposition := range result.Dispositions {
		if !sameDigest(disposition.Disposition.CandidateSelectionRuleDigest,
			value.CandidateSelectionRuleDigest) {
			return false
		}
	}
	return true
}

func validAbsenceProof(
	value AbsencePredicateProof,
	tuple ExactMatchTupleProof,
	epoch GlobalEpochProof,
	scope LockedScopeProof,
) bool {
	return value.PredicateVersion == 1 && sameDigest(value.ExactTupleDigest, tuple.TupleDigest) &&
		sameDigest(value.LockedScopeProofDigest, scope.ProofDigest) &&
		value.CompleteScopeCount == epoch.ActivityScopeCount &&
		value.CompleteScopeCount > 0 && value.CompleteScopeCount <= MaximumDerivedScopes &&
		sameDigest(value.CompleteScopeSetDigest, epoch.ActivityScopeSetDigest) &&
		value.CompleteCandidateCount == 0 &&
		sameDigest(value.CompleteCandidateSetDigest, emptyCandidateSetDigest()) &&
		nonzeroDigest(value.SerializableSnapshotDigest) &&
		nonzeroDigest(value.PhantomFenceDigest) && nonzeroDigest(value.WriterCoverageDigest) &&
		value.ActivityVersionAtPredicate == epoch.ActivityVersionAtPredicate &&
		value.ActivityVersionAtCommit == epoch.ActivityVersionAtCommit &&
		value.ValidPaymentCount == 0 && value.ProvisionalPaymentCount == 0 &&
		value.PartialPaymentCount == 0 && value.OverpaidPaymentCount == 0 &&
		value.DetectedPaymentCount == 0 && value.ConfirmingPaymentCount == 0 &&
		value.UnresolvedEconomicEvidenceCount == 0 &&
		value.ConfirmedAllocationCount == 0 && value.UnresolvedAllocationCount == 0 &&
		value.PendingFinalityCount == 0 && value.PreEpochLeaseCount == 0 &&
		validDatabaseTime(value.DatabaseClockAtCheck) &&
		value.DatabaseClockAtCheck.After(tuple.MatchingUntil) &&
		validDatabaseTime(value.CheckedAt) &&
		!value.CheckedAt.Before(value.DatabaseClockAtCheck) &&
		nonzeroDigest(value.ProofDigest) && sameDigest(value.ProofDigest, absenceProofDigest(value))
}

func validPaidEscapeProof(
	value PaidSideEffectEscapeProof,
	invoice InvoiceIdentity,
	tuple ExactMatchTupleProof,
	scope LockedScopeProof,
	evidence EvidenceSnapshotProof,
) bool {
	return value.InvoiceID == invoice.id &&
		value.SettlementGeneration == invoice.settlementGeneration &&
		sameDigest(value.ExactTupleDigest, tuple.TupleDigest) &&
		sameDigest(value.LockedScopeProofDigest, scope.ProofDigest) &&
		value.CompleteScopeCount == scope.DerivedScopeCount &&
		sameDigest(value.CompleteScopeSetDigest, scope.DerivedScopeSetDigest) &&
		sameDigest(value.EvidenceSnapshotBindingDigest,
			evidenceSnapshotBindingDigest(evidence)) &&
		value.PaidEventCount == 0 && value.DeliveryCount == 0 &&
		value.DeliveryAttemptCount == 0 && value.ProcessingCount == 0 &&
		value.PublishedCount == 0 && value.PositiveAttemptCountRows == 0 &&
		value.MayHaveEscapedCount == 0 && value.FulfillmentHoldOrReleaseCount == 0 &&
		value.PendingPaidOutboxBefore <= MaximumCandidateFacts &&
		value.PendingPaidOutboxMovedToDead == value.PendingPaidOutboxBefore &&
		value.PendingPaidOutboxAfter == 0 &&
		nonzeroDigest(value.MaterializerLockDigest) &&
		nonzeroDigest(value.MaterializerRecheckDigest) &&
		nonzeroDigest(value.PaidEventSetDigest) && nonzeroDigest(value.DeliverySetDigest) &&
		nonzeroDigest(value.AttemptSetDigest) && nonzeroDigest(value.DeadOutboxSetDigest) &&
		nonzeroDigest(value.SnapshotDigest) && nonzeroDigest(value.ProofDigest) &&
		sameDigest(value.ProofDigest, paidEscapeProofDigest(value))
}

func validEvidenceSnapshot(
	value EvidenceSnapshotProof,
	invoice InvoiceIdentity,
	tuple ExactMatchTupleProof,
	scope LockedScopeProof,
	paid PaidSideEffectEscapeProof,
) bool {
	return value.InvoiceID == invoice.id &&
		value.SettlementGeneration == invoice.settlementGeneration &&
		sameDigest(value.ExactTupleDigest, tuple.TupleDigest) &&
		sameDigest(value.LockedScopeProofDigest, scope.ProofDigest) &&
		value.CompleteScopeCount == scope.DerivedScopeCount &&
		sameDigest(value.CompleteScopeSetDigest, scope.DerivedScopeSetDigest) &&
		value.TransactionCount <= MaximumCandidateFacts &&
		value.FinalityCount <= MaximumCandidateFacts &&
		value.AllocationCount <= MaximumCandidateFacts &&
		value.ReconciliationCount <= MaximumCandidateFacts &&
		value.PaymentSideEffectCount <= MaximumCandidateFacts &&
		value.PaymentSideEffectCount == paidPaymentSideEffectCount(paid) &&
		nonzeroDigest(value.TransactionSetDigest) && nonzeroDigest(value.FinalitySetDigest) &&
		nonzeroDigest(value.AllocationSetDigest) &&
		nonzeroDigest(value.ReconciliationSetDigest) &&
		nonzeroDigest(value.PaymentSideEffectSetDigest) &&
		sameDigest(value.PaymentSideEffectSetDigest,
			paidPaymentSideEffectSetDigest(paid)) &&
		sameDigest(value.PaidEscapeProofDigest, paid.ProofDigest) &&
		sameDigest(paid.EvidenceSnapshotBindingDigest,
			evidenceSnapshotBindingDigest(value)) &&
		nonzeroDigest(value.CombinedDigest) &&
		sameDigest(value.CombinedDigest, evidenceSnapshotDigest(value))
}

func validOriginalResolution(value OriginalResolution, invoice InvoiceIdentity) bool {
	return invoice.version != ^uint64(0) && value.InvoiceID == invoice.id &&
		value.InvoiceVersionBefore == invoice.version &&
		value.InvoiceVersionAfter == invoice.version+1 &&
		value.ClosedSettlementGeneration == invoice.settlementGeneration &&
		value.PriorStatus == InvoiceStatusManualReview &&
		value.ResultStatus == InvoiceStatusExpired && validDatabaseTime(value.ResolvedAt) &&
		nonzeroDigest(value.ResolutionDigest) &&
		sameDigest(value.ResolutionDigest, originalResolutionDigest(value))
}

func validHistoricalOriginal(value OriginalResolution) bool {
	return value.InvoiceID.valid() && value.InvoiceVersionBefore > 0 &&
		value.InvoiceVersionBefore != ^uint64(0) &&
		value.InvoiceVersionAfter == value.InvoiceVersionBefore+1 &&
		value.ClosedSettlementGeneration > 0 &&
		value.PriorStatus == InvoiceStatusManualReview &&
		value.ResultStatus == InvoiceStatusExpired && validDatabaseTime(value.ResolvedAt) &&
		nonzeroDigest(value.ResolutionDigest) &&
		sameDigest(value.ResolutionDigest, originalResolutionDigest(value))
}

func validCurrentState(
	value CurrentInvoiceState,
	original OriginalResolution,
	requireManualReview bool,
) bool {
	if value.InvoiceID != original.InvoiceID ||
		value.SettlementGeneration != original.ClosedSettlementGeneration ||
		!validDatabaseTime(value.ObservedAt) || value.ObservedAt.Before(original.ResolvedAt) ||
		!nonzeroDigest(value.StateDigest) || !sameDigest(value.StateDigest, currentStateDigest(value)) {
		return false
	}
	if requireManualReview {
		return value.Status == InvoiceStatusManualReview &&
			value.InvoiceVersion > original.InvoiceVersionAfter
	}
	switch value.Status {
	case InvoiceStatusExpired:
		return value.InvoiceVersion == original.InvoiceVersionAfter
	case InvoiceStatusManualReview:
		return value.InvoiceVersion > original.InvoiceVersionAfter
	default:
		return false
	}
}

func closeCurrentReadbackAvailable(result closeDatabaseResult) bool {
	return nonzeroDigest(result.CurrentReadback.ProofDigest)
}

func lateCurrentReadbacksAvailable(result lateEvidenceDatabaseResult) bool {
	for index := range result.Dispositions {
		if !nonzeroDigest(result.Dispositions[index].CurrentReadback.ProofDigest) {
			return false
		}
	}
	return true
}

func validCurrentStateReadbackProof(
	value CurrentStateReadbackProof,
	current CurrentInvoiceState,
	original OriginalResolution,
	tombstone TombstoneIdentity,
	proof commandProof,
) bool {
	return value.CommandID == proof.CommandID &&
		sameDigest(value.CommandFingerprint, proof.CommandFingerprint) &&
		value.LedgerID == proof.LedgerID &&
		value.ResolutionRecordID == proof.ResolutionRecordID &&
		sameDigest(value.ImmutableResultDigest, proof.ResultDigest) &&
		sameDigest(value.LedgerProofDigest, proof.LedgerProofDigest) &&
		sameDigest(value.ResolutionRecordImmutabilityDigest,
			proof.ResolutionRecordImmutabilityDigest) &&
		sameDigest(value.ResolutionRecordDigest, proof.ResolutionRecordDigest) &&
		sameDigest(value.ResolutionProofDigest, proof.ResolutionProofDigest) &&
		sameDigest(value.OriginalResolutionDigest, original.ResolutionDigest) &&
		value.InvoiceID == original.InvoiceID &&
		value.SettlementGeneration == original.ClosedSettlementGeneration &&
		value.TombstoneID == tombstone.ID &&
		sameDigest(value.TombstoneRecordDigest, tombstone.RecordDigest) &&
		sameDigest(value.CurrentStateDigest, current.StateDigest) &&
		validReadbackAuthority(value.ObservedOn) &&
		validForwardReadbackLineage(value.ObservedOn, proof.ResolvedOn) &&
		validReadbackLeaseLineage(value, proof.Durability) &&
		value.ObservedOn.TransactionID != proof.ExecutedOn.TransactionID &&
		value.ObservedOn.TransactionID != proof.ResolvedOn.TransactionID &&
		!value.ObservedOn.TransactionStartedAt.Before(proof.ResolvedAt) &&
		!current.ObservedAt.Before(value.ObservedOn.TransactionStartedAt) &&
		value.ObservedOn.ObservedWALLSN >= proof.Durability.CommitWALLSN &&
		value.ObservedOn.ObservedWALLSN >= proof.ResolvedOn.ObservedWALLSN &&
		nonzeroDigest(value.PrimaryLeaseOwnerDigest) &&
		sameDigest(value.PrimaryLeaseOwnerDigest, proof.Durability.PrimaryLeaseOwnerDigest) &&
		nonzeroDigest(value.FencingAuthorityDigest) &&
		sameDigest(value.FencingAuthorityDigest, proof.Durability.FencingAuthorityDigest) &&
		value.FencingAuthorityKeyVersion > 0 &&
		value.FencingAuthorityKeyVersion >= proof.Durability.FencingAuthorityKeyVersion &&
		validDatabaseTime(value.LeaseValidFrom) &&
		validDatabaseTime(value.LeaseValidUntil) &&
		value.LeaseValidUntil.After(value.LeaseValidFrom) &&
		validDatabaseTime(value.ReadbackAt) &&
		!value.ObservedOn.TransactionStartedAt.Before(value.LeaseValidFrom) &&
		!value.ReadbackAt.Before(value.LeaseValidFrom) &&
		value.ReadbackAt.Before(value.LeaseValidUntil) &&
		value.AuthoritativeWritablePrimary &&
		nonzeroDigest(value.ExternalAttestationDigest) &&
		!value.ReadbackAt.Before(value.ObservedOn.TransactionStartedAt) &&
		!value.ReadbackAt.Before(current.ObservedAt) &&
		nonzeroDigest(value.LeaseAuthorityBindingDigest) &&
		sameDigest(value.LeaseAuthorityBindingDigest,
			readbackLeaseAuthorityBindingDigest(value)) &&
		nonzeroDigest(value.ProofDigest) &&
		sameDigest(value.ProofDigest, currentStateReadbackProofDigest(value))
}

func validClosureEffects(
	value ClosureEffectSet,
	view CloseCommandView,
	scope LockedScopeProof,
	tombstoneID TombstoneID,
) bool {
	return value.BusinessRootID == view.root.id &&
		value.RootGenerationBefore == view.root.generation &&
		value.RootGenerationAfter == scope.RootGenerationAtCommit &&
		value.ResolutionCommandID == view.commandID && value.InvoiceID == view.invoice.id &&
		value.SettlementGeneration == view.invoice.settlementGeneration &&
		value.TombstoneID == tombstoneID && value.EventType == "payment.expired" &&
		value.ReviewResolutionID.valid() && value.HistoryID.valid() &&
		value.AuditID.valid() && value.ExpiredOutboxID.valid() &&
		value.HistoryCount == 1 && value.AuditCount == 1 &&
		value.ExpiredOutboxCount == 1 && nonzeroDigest(value.EffectSetDigest) &&
		sameDigest(value.EffectSetDigest, closureEffectDigest(value))
}

func validImmutabilityProof(value ImmutabilityProof) bool {
	return nonzeroDigest(value.OwnerBoundaryDigest) &&
		nonzeroDigest(value.InsertOnlyConstraintDigest) &&
		nonzeroDigest(value.ImmutableTriggerDigest) && nonzeroDigest(value.RestrictiveFKDigest) &&
		nonzeroDigest(value.DirectDMLACLDigest) && value.UpdateDenied && value.DeleteDenied &&
		value.TruncateDenied && value.CascadeDeleteDenied && value.OwnerDirectDMLDenied &&
		value.RuntimeDirectDMLDenied && nonzeroDigest(value.ProofDigest) &&
		sameDigest(value.ProofDigest, immutabilityProofDigest(value))
}

func validCloseTombstone(result closeDatabaseResult, view CloseCommandView) bool {
	value := result.Tombstone
	return validTombstoneRecord(value) && value.InvoiceID == view.invoice.id &&
		value.ClosedSettlementGeneration == view.invoice.settlementGeneration &&
		value.ReviewBusinessRootID == view.root.id &&
		value.ReviewCaseID.value == view.root.id.value &&
		value.ResolutionCommandID == view.commandID &&
		nonzeroDigest(value.ActorIdentityDigest) &&
		sameDigest(value.AuthorityDigest, view.root.authorityDigest) &&
		sameDigest(value.IdempotencyFingerprint, view.fingerprint) &&
		sameDigest(value.GlobalEpochProofDigest, result.Epoch.ProofDigest) &&
		sameDigest(value.LockedScopeProofDigest, result.LockedScope.ProofDigest) &&
		sameDigest(value.ExactTupleDigest, result.ExactTuple.TupleDigest) &&
		sameDigest(value.SafeThroughDigest, result.SafeThrough.ProofDigest) &&
		sameDigest(value.AbsenceProofDigest, result.Absence.ProofDigest) &&
		sameDigest(value.EvidenceSnapshotDigest, result.Evidence.CombinedDigest) &&
		sameDigest(value.PaidEscapeProofDigest, result.PaidEscape.ProofDigest) &&
		sameDigest(value.OriginalResolutionDigest, result.Original.ResolutionDigest) &&
		sameDigest(value.ClosureEffectSetDigest, result.Effects.EffectSetDigest) &&
		value.CommittedMoneyEpoch == result.Epoch.CommittedEpoch &&
		value.ActivityVersion == result.Epoch.ActivityVersionAtCommit &&
		value.DatabaseDeploymentID == result.Proof.ExecutedOn.DatabaseDeploymentID &&
		value.ClusterIncarnationID == result.Proof.ExecutedOn.ClusterIncarnationID &&
		value.SystemIdentifier == result.Proof.ExecutedOn.SystemIdentifier &&
		value.ExternalPrimaryEpoch == result.Proof.ExecutedOn.ExternalPrimaryEpoch &&
		sameDigest(value.PrimaryLeaseDigest, result.Proof.ExecutedOn.PrimaryLeaseDigest) &&
		value.ExecutionTransactionID == result.Proof.ExecutedOn.TransactionID &&
		value.ExecutionObservedWALLSN == result.Proof.ExecutedOn.ObservedWALLSN &&
		sameDigest(value.ExecutionAuthoritySnapshotDigest,
			authoritySnapshotDigest(result.Proof.ExecutedOn))
}

func validTombstoneRecord(value TombstoneIdentity) bool {
	return value.ID.valid() && value.InvoiceID.valid() &&
		value.ClosedSettlementGeneration > 0 && value.ReviewBusinessRootID.valid() &&
		value.ReviewCaseID.valid() && value.ResolutionCommandID.valid() &&
		nonzeroDigest(value.ActorIdentityDigest) && nonzeroDigest(value.AuthorityDigest) &&
		nonzeroDigest(value.IdempotencyFingerprint) &&
		nonzeroDigest(value.GlobalEpochProofDigest) &&
		nonzeroDigest(value.LockedScopeProofDigest) && nonzeroDigest(value.ExactTupleDigest) &&
		nonzeroDigest(value.SafeThroughDigest) && nonzeroDigest(value.EvidenceSnapshotDigest) &&
		nonzeroDigest(value.AbsenceProofDigest) && nonzeroDigest(value.PaidEscapeProofDigest) &&
		nonzeroDigest(value.OriginalResolutionDigest) &&
		nonzeroDigest(value.ClosureEffectSetDigest) && value.CommittedMoneyEpoch > 0 &&
		value.ActivityVersion > 0 && validUUIDBytes(value.DatabaseDeploymentID) &&
		validUUIDBytes(value.ClusterIncarnationID) && value.SystemIdentifier > 0 &&
		value.ExternalPrimaryEpoch > 0 && nonzeroDigest(value.PrimaryLeaseDigest) &&
		value.ExecutionTransactionID > 0 && value.ExecutionObservedWALLSN > 0 &&
		nonzeroDigest(value.ExecutionAuthoritySnapshotDigest) &&
		!value.ReopenAllowed && value.NextSettlementGeneration == 0 &&
		!value.TupleReuseAllowed && value.ReplacementInvoiceCount == 0 &&
		validDatabaseTime(value.CreatedAt) && nonzeroDigest(value.RecordDigest) &&
		sameDigest(value.RecordDigest, tombstoneRecordDigest(value))
}

func validLateDisposition(
	result LateDispositionResult,
	evidenceRoot EvidenceRootIdentity,
	epoch GlobalEpochProof,
	candidateSetCount uint32,
	candidateSetDigest [sha256.Size]byte,
	proof commandProof,
	lockedScope LockedScopeProof,
) bool {
	if !validTombstoneRecord(result.Tombstone) || !validExactTuple(result.ExactTuple) ||
		!validSafeThrough(result.SafeThrough, result.ExactTuple) ||
		!validHistoricalOriginal(result.Original) ||
		!validLateInvoiceTransition(
			result.InvoiceTransition, result, proof, lockedScope,
		) ||
		result.Disposition.CreatedAt.Before(result.InvoiceTransition.EffectAppliedAt) ||
		!validImmutabilityProof(result.Immutability) ||
		result.Tombstone.InvoiceID != result.Original.InvoiceID ||
		result.Tombstone.ClosedSettlementGeneration != result.Original.ClosedSettlementGeneration ||
		result.Tombstone.ReviewCaseID.value != result.Tombstone.ReviewBusinessRootID.value ||
		result.Tombstone.CreatedAt.Before(result.Original.ResolvedAt) ||
		!sameDigest(result.Tombstone.ExactTupleDigest, result.ExactTuple.TupleDigest) ||
		!sameDigest(result.Tombstone.SafeThroughDigest, result.SafeThrough.ProofDigest) ||
		!sameDigest(result.Tombstone.OriginalResolutionDigest, result.Original.ResolutionDigest) ||
		epoch.CommittedEpoch < result.Tombstone.CommittedMoneyEpoch ||
		!validEvidenceDisposition(result.Disposition, result, evidenceRoot, epoch,
			candidateSetCount, candidateSetDigest) ||
		!validManualReviewEffects(result.ManualReview, result.Disposition, result.Tombstone) ||
		!validForbiddenEffects(result.ForbiddenEffects) {
		return false
	}
	return true
}

func validLateInvoiceTransition(
	value LateInvoiceTransitionProof,
	result LateDispositionResult,
	proof commandProof,
	lockedScope LockedScopeProof,
) bool {
	original := result.Original
	if value.CommandID != proof.CommandID ||
		value.TransactionID != result.Disposition.TransactionID ||
		value.DispositionID != result.Disposition.ID ||
		value.TombstoneID != result.Tombstone.ID ||
		value.InvoiceID != original.InvoiceID ||
		value.SettlementGeneration != original.ClosedSettlementGeneration ||
		value.VersionAtLock < original.InvoiceVersionAfter ||
		value.VersionAtLock == ^uint64(0) ||
		value.VersionAfterEffect != value.VersionAtLock+1 ||
		value.ResultStatus != InvoiceStatusManualReview ||
		!validDatabaseTime(value.LockedAt) ||
		value.LockedAt.Before(original.ResolvedAt) ||
		value.LockedAt.Before(proof.ExecutedOn.TransactionStartedAt) ||
		value.LockedAt.Before(lockedScope.RootLockedAt) ||
		value.LockedAt.After(lockedScope.CanonicalLocksAcquiredAt) ||
		!validDatabaseTime(value.EffectAppliedAt) ||
		value.EffectAppliedAt.Before(value.LockedAt) ||
		value.EffectAppliedAt.Before(lockedScope.ScopeRecheckedAt) ||
		value.EffectAppliedAt.After(proof.LedgerRecordedAt) ||
		!nonzeroDigest(value.ProofDigest) ||
		!sameDigest(value.ProofDigest, lateInvoiceTransitionProofDigest(value)) {
		return false
	}
	if value.VersionAtLock == original.InvoiceVersionAfter {
		return value.PriorStatus == InvoiceStatusExpired
	}
	return value.PriorStatus == InvoiceStatusManualReview
}

func validEvidenceDisposition(
	value EvidenceDisposition,
	result LateDispositionResult,
	evidenceRoot EvidenceRootIdentity,
	epoch GlobalEpochProof,
	candidateSetCount uint32,
	candidateSetDigest [sha256.Size]byte,
) bool {
	if !value.ID.valid() || value.InvoiceID != result.Original.InvoiceID ||
		value.SettlementGeneration != result.Original.ClosedSettlementGeneration ||
		value.TransactionID != evidenceRoot.id || value.TombstoneID != result.Tombstone.ID ||
		value.MatchedChainAssetID != result.ExactTuple.ChainAssetID ||
		value.CanonicalToAddress != result.ExactTuple.CanonicalAddress ||
		value.TokenContract != result.ExactTuple.TokenContract ||
		!value.HistoricalWindowMatched || !value.DatabaseDerivedCandidate ||
		!nonzeroDigest(value.CandidateSelectionRuleDigest) ||
		value.CandidateSetCount != candidateSetCount ||
		!sameDigest(value.CandidateSetDigest, candidateSetDigest) ||
		value.Ambiguity&^allAmbiguities != 0 ||
		!validEvidenceAmount(value.Amount, result.ExactTuple.ExpectedAtomicAmount) ||
		!validEvidenceBoundary(value.Boundary, result.ExactTuple, result.SafeThrough,
			value.Classification, value.Ambiguity) ||
		!validProvenance(value.Provenance, epoch) ||
		!validDatabaseTime(value.CreatedAt) || value.CreatedAt.Before(result.Tombstone.CreatedAt) ||
		!nonzeroDigest(value.RecordDigest) ||
		!sameDigest(value.RecordDigest, dispositionRecordDigest(value)) {
		return false
	}

	switch value.Classification {
	case ClassificationLateTombstoned:
		if value.Ambiguity != AmbiguityNone {
			return false
		}
	case ClassificationAmbiguousCutover:
		if value.Ambiguity == AmbiguityNone {
			return false
		}
	default:
		return false
	}
	if candidateSetCount > 1 && value.Classification != ClassificationAmbiguousCutover {
		return false
	}

	multiCandidateAmbiguity := AmbiguityAddressReuse | AmbiguityAmountReuse |
		AmbiguityWindowOverlap | AmbiguityGenerationUnproven | AmbiguityMultipleInvoices
	if candidateSetCount > 1 && value.Ambiguity&multiCandidateAmbiguity == 0 {
		return false
	}
	if value.Ambiguity&multiCandidateAmbiguity != 0 && candidateSetCount < 2 {
		// Generation or cutover may be unprovable even with one plausible
		// invoice. Reuse/overlap/multiple-invoice ambiguity cannot.
		if value.Ambiguity&^(AmbiguityGenerationUnproven|AmbiguityBoundaryUnproven) != 0 {
			return false
		}
	}
	return true
}

func validEvidenceAmount(value EvidenceAmountProof, expected string) bool {
	if !validAtomicAmount(value.ObservedAtomicAmount) ||
		!validAtomicAmount(value.CumulativeAtomicAmount) || value.ComponentCount == 0 ||
		value.ComponentCount > MaximumCandidateFacts || !nonzeroDigest(value.ComponentSetDigest) ||
		!nonzeroDigest(value.ProofDigest) || !sameDigest(value.ProofDigest, amountProofDigest(value)) {
		return false
	}
	if value.Shape == PaymentSingle {
		if value.ComponentCount != 1 || value.CumulativeAtomicAmount != value.ObservedAtomicAmount {
			return false
		}
	} else if value.Shape == PaymentSplit {
		if value.ComponentCount < 2 || compareAtomic(value.CumulativeAtomicAmount,
			value.ObservedAtomicAmount) < 0 {
			return false
		}
	} else {
		return false
	}
	comparison := compareAtomic(value.CumulativeAtomicAmount, expected)
	return (comparison < 0 && value.Relation == AmountUnderpaid) ||
		(comparison == 0 && value.Relation == AmountExact) ||
		(comparison > 0 && value.Relation == AmountOverpaid)
}

func validEvidenceBoundary(
	value EvidenceBoundaryProof,
	tuple ExactMatchTupleProof,
	safe SafeThroughProof,
	classification EvidenceClassification,
	ambiguity CandidateAmbiguity,
) bool {
	if value.BlockHeight == 0 || !nonzeroDigest(value.BlockHash) ||
		!validDatabaseTime(value.BlockTimestamp) ||
		value.BlockTimestamp.Before(tuple.InvoiceCreatedAt) ||
		value.BlockTimestamp.After(tuple.MatchingUntil) ||
		!nonzeroDigest(value.IndependentBoundaryDigest) ||
		!nonzeroDigest(value.ProofDigest) ||
		!sameDigest(value.ProofDigest, boundaryProofDigest(value)) {
		return false
	}
	if value.StrictlyAfterSafeThroughBlock != (value.BlockHeight > safe.BlockHeight) ||
		value.StrictlyAfterHistoricalTimeCutoff != value.BlockTimestamp.After(tuple.MatchingUntil) {
		return false
	}
	if classification == ClassificationLateTombstoned {
		return value.BoundaryDeterminate && !value.StrictlyAfterSafeThroughBlock &&
			!value.StrictlyAfterHistoricalTimeCutoff
	}
	if ambiguity&AmbiguityBoundaryUnproven != 0 {
		return !value.BoundaryDeterminate
	}
	return value.BoundaryDeterminate
}

func validProvenance(value ProvenanceEpochProof, epoch GlobalEpochProof) bool {
	if value.OriginalProvenanceEpoch == 0 || value.EarliestObservedEpoch == 0 ||
		value.LatestClaimEpoch == 0 || value.EffectiveEvidenceEpoch == 0 ||
		value.LatestClaimEpoch != epoch.SingletonEpochAtLock ||
		value.OriginalProvenanceEpoch > value.LatestClaimEpoch ||
		value.EarliestObservedEpoch > value.LatestClaimEpoch ||
		value.LatestClaimEpoch < value.EffectiveEvidenceEpoch ||
		value.EffectiveEvidenceEpoch != minUint64(
			value.OriginalProvenanceEpoch,
			value.EarliestObservedEpoch,
		) || !nonzeroDigest(value.OriginObservationDigest) ||
		!nonzeroDigest(value.ReplayLineageDigest) || !nonzeroDigest(value.ProofDigest) {
		return false
	}
	return sameDigest(value.ProofDigest, provenanceProofDigest(value))
}

func validManualReviewEffects(
	value ManualReviewEffectSet,
	disposition EvidenceDisposition,
	tombstone TombstoneIdentity,
) bool {
	caseBindingValid := value.ReviewCaseID == tombstone.ReviewCaseID &&
		((value.CaseMode == CaseCreated && value.ReviewCaseVersionBefore == 0 &&
			value.ReviewCaseVersion == 1) ||
			(value.CaseMode == CaseAppended && value.ReviewCaseVersionBefore >= 1 &&
				value.ReviewCaseVersionBefore != ^uint64(0) &&
				value.ReviewCaseVersion == value.ReviewCaseVersionBefore+1))
	return caseBindingValid && value.InvoiceID == disposition.InvoiceID &&
		value.SettlementGeneration == disposition.SettlementGeneration &&
		value.TransactionID == disposition.TransactionID && value.DispositionID == disposition.ID &&
		value.CandidateSetCount == disposition.CandidateSetCount &&
		sameDigest(value.CandidateSetDigest, disposition.CandidateSetDigest) &&
		value.FindingID.valid() && value.ReviewCaseID.valid() &&
		value.HistoryID.valid() &&
		value.AuditID.valid() && value.ManualReviewOutboxID.valid() &&
		value.FindingCount == 1 && value.CaseEffectCount == 1 && value.HistoryCount == 1 &&
		value.AuditCount == 1 && value.ManualReviewOutboxCount == 1 &&
		nonzeroDigest(value.EffectSetDigest) &&
		sameDigest(value.EffectSetDigest, manualReviewEffectDigest(value))
}

func validForbiddenEffects(value ForbiddenSettlementEffects) bool {
	return value.ProvisionalAllocationCount == 0 && value.ConfirmedAllocationCount == 0 &&
		value.PartialOutboxCount == 0 && value.OverpaidOutboxCount == 0 &&
		value.DetectedOutboxCount == 0 && value.ConfirmingOutboxCount == 0 &&
		value.PaidOutboxCount == 0 && value.FulfillmentEffectCount == 0 &&
		nonzeroDigest(value.ForbiddenSetDigest) &&
		sameDigest(value.ForbiddenSetDigest, forbiddenSetDigest(value))
}

func validCommandProof(
	proof commandProof,
	kind CommandKind,
	commandID CommandID,
	fingerprint [sha256.Size]byte,
	ownerCommand string,
) bool {
	if proof.ContractVersion != ContractVersion || proof.ABIVersion != OwnerCommandABIVersion ||
		proof.Kind != kind || proof.CommandID != commandID ||
		!sameDigest(proof.CommandFingerprint, fingerprint) || proof.OwnerCommand != ownerCommand ||
		proof.ResolverCommand != ResolverCommand || !nonzeroDigest(proof.ResultDigest) ||
		!proof.LedgerID.valid() || !proof.ResolutionRecordID.valid() ||
		proof.LedgerID.value == proof.ResolutionRecordID.value || proof.AttemptCount == 0 ||
		proof.AttemptCount > MaximumRetryAttempts || !validRetryTrace(proof) ||
		!nonzeroDigest(proof.StaleEpochZeroEffectDigest) ||
		proof.StaleBlockedEffectCount != 0 || proof.StaleCursorAdvanceCount != 0 ||
		proof.StaleFailWriteCount != 0 || proof.CommitStatus != CommitStatusCommitted ||
		(proof.ResolutionMode != ResolutionAcknowledgedLedger &&
			proof.ResolutionMode != ResolutionAmbiguousLedger) ||
		!validExecutionAuthority(proof.ExecutedOn, kind) ||
		!validResolverAuthority(proof.ResolvedOn) ||
		!validDatabaseTime(proof.LedgerRecordedAt) ||
		!validDatabaseTime(proof.ResolvedAt) ||
		proof.LedgerRecordedAt.Before(proof.ExecutedOn.TransactionStartedAt) ||
		proof.ResolvedOn.TransactionStartedAt.Before(proof.LedgerRecordedAt) ||
		proof.ResolvedOn.TransactionStartedAt.After(proof.ResolvedAt) ||
		proof.ResolvedAt.Before(proof.LedgerRecordedAt) ||
		!sameDatabaseAuthority(proof.ExecutedOn, proof.ResolvedOn) ||
		(proof.ExecutedOn.BackendPID == proof.ResolvedOn.BackendPID &&
			proof.ExecutedOn.BackendStart.Equal(proof.ResolvedOn.BackendStart)) ||
		proof.ExecutedOn.TransactionID == proof.ResolvedOn.TransactionID ||
		!validDurabilityWitness(proof) || !nonzeroDigest(proof.LedgerProofDigest) ||
		!sameDigest(proof.LedgerProofDigest, ledgerProofDigest(proof)) ||
		!nonzeroDigest(proof.ResolutionRecordImmutabilityDigest) ||
		!nonzeroDigest(proof.ResolutionRecordDigest) ||
		!sameDigest(proof.ResolutionRecordDigest, resolutionRecordDigest(proof)) ||
		!nonzeroDigest(proof.ResolutionProofDigest) ||
		!sameDigest(proof.ResolutionProofDigest, resolutionProofDigest(proof)) {
		return false
	}
	return true
}

func validRetryTrace(proof commandProof) bool {
	retries := int(proof.AttemptCount - 1)
	staleCount := uint8(0)
	deadlockCount := uint8(0)
	for index, state := range proof.RetrySQLStates {
		if index >= retries {
			if state != "" {
				return false
			}
			continue
		}
		switch state {
		case SQLStateStaleEpoch:
			staleCount++
		case SQLStateDeadlockDetected:
			deadlockCount++
		default:
			// Business 55000, an unknown state, or a swallowed stale-epoch
			// outcome can never appear in a successful retry trace.
			return false
		}
	}
	return proof.StaleEpochRetryCount == staleCount &&
		proof.DeadlockRetryCount == deadlockCount
}

func validExecutionAuthority(value AuthoritySnapshot, kind CommandKind) bool {
	requiredUser := CloseSessionUser
	if kind == CommandRecordLateEvidence {
		requiredUser = LateEvidenceSessionUser
	}
	return validAuthority(value, requiredUser) && value.Isolation == IsolationSerializable &&
		!value.ReadOnly
}

func validResolverAuthority(value AuthoritySnapshot) bool {
	return validAuthority(value, ResolverSessionUser) && value.Isolation == IsolationReadCommitted &&
		!value.ReadOnly
}

func validReadbackAuthority(value AuthoritySnapshot) bool {
	return validAuthority(value, ResolverSessionUser) && value.Isolation == IsolationReadCommitted &&
		value.ReadOnly
}

func validAuthority(value AuthoritySnapshot, sessionUser string) bool {
	return value.BackendPID > 0 && validDatabaseTime(value.BackendStart) &&
		validDatabaseTime(value.TransactionStartedAt) &&
		!value.TransactionStartedAt.Before(value.BackendStart) && value.DatabaseOID > 0 &&
		validUUIDBytes(value.DatabaseDeploymentID) && validUUIDBytes(value.ClusterIncarnationID) &&
		value.DatabaseDeploymentID != value.ClusterIncarnationID && value.SystemIdentifier > 0 &&
		value.ExternalPrimaryEpoch > 0 && nonzeroDigest(value.PrimaryLeaseDigest) &&
		value.TimelineID > 0 && value.ObservedWALLSN > 0 && value.TransactionID > 0 &&
		value.SessionUser == sessionUser && value.CurrentUser == RequiredCurrentUser &&
		validDatabaseIdentifier(value.SessionUser) && validDatabaseIdentifier(value.CurrentUser) &&
		value.SynchronousCommit == RequiredSynchronousCommit && value.RowSecurity &&
		!value.InRecovery && value.SearchPath == CanonicalSearchPath
}

func sameDatabaseAuthority(left, right AuthoritySnapshot) bool {
	return left.DatabaseOID == right.DatabaseOID &&
		left.DatabaseDeploymentID == right.DatabaseDeploymentID &&
		left.ClusterIncarnationID == right.ClusterIncarnationID &&
		left.SystemIdentifier == right.SystemIdentifier &&
		left.ExternalPrimaryEpoch == right.ExternalPrimaryEpoch &&
		sameDigest(left.PrimaryLeaseDigest, right.PrimaryLeaseDigest) &&
		left.TimelineID == right.TimelineID
}

// validForwardReadbackLineage permits a renewed external primary lease and a
// forward primary epoch while rejecting database identity changes or lineage
// rollback. Timeline changes fail closed because this proof version carries no
// independently verified timeline-ancestry witness. The full observed
// snapshot, including the renewed lease digest, is committed by the readback
// proof digest.
func validForwardReadbackLineage(readback, resolved AuthoritySnapshot) bool {
	return readback.DatabaseOID == resolved.DatabaseOID &&
		readback.DatabaseDeploymentID == resolved.DatabaseDeploymentID &&
		readback.ClusterIncarnationID == resolved.ClusterIncarnationID &&
		readback.SystemIdentifier == resolved.SystemIdentifier &&
		readback.ExternalPrimaryEpoch >= resolved.ExternalPrimaryEpoch &&
		readback.TimelineID == resolved.TimelineID
}

func validReadbackLeaseLineage(
	readback CurrentStateReadbackProof,
	immutable DurabilityWitness,
) bool {
	if sameDigest(readback.ObservedOn.PrimaryLeaseDigest, immutable.PrimaryLeaseDigest) {
		return readback.ObservedOn.ExternalPrimaryEpoch == immutable.ExternalPrimaryEpoch &&
			sameDigest(readback.PrimaryLeaseOwnerDigest, immutable.PrimaryLeaseOwnerDigest) &&
			sameDigest(readback.FencingAuthorityDigest, immutable.FencingAuthorityDigest) &&
			readback.FencingAuthorityKeyVersion == immutable.FencingAuthorityKeyVersion &&
			readback.LeaseValidFrom.Equal(immutable.LeaseValidFrom) &&
			readback.LeaseValidUntil.Equal(immutable.LeaseValidUntil)
	}
	return readback.ObservedOn.ExternalPrimaryEpoch >= immutable.ExternalPrimaryEpoch &&
		sameDigest(readback.PrimaryLeaseOwnerDigest, immutable.PrimaryLeaseOwnerDigest) &&
		sameDigest(readback.FencingAuthorityDigest, immutable.FencingAuthorityDigest) &&
		readback.FencingAuthorityKeyVersion >= immutable.FencingAuthorityKeyVersion &&
		!readback.LeaseValidFrom.Before(immutable.LeaseValidFrom) &&
		readback.LeaseValidUntil.After(immutable.LeaseValidUntil)
}

func validDurabilityWitness(proof commandProof) bool {
	witness := proof.Durability
	return validUUIDBytes(witness.DatabaseDeploymentID) &&
		witness.DatabaseDeploymentID == proof.ExecutedOn.DatabaseDeploymentID &&
		witness.DatabaseDeploymentID == proof.ResolvedOn.DatabaseDeploymentID &&
		validUUIDBytes(witness.ClusterIncarnationID) &&
		witness.ClusterIncarnationID == proof.ExecutedOn.ClusterIncarnationID &&
		witness.ClusterIncarnationID == proof.ResolvedOn.ClusterIncarnationID &&
		witness.SystemIdentifier > 0 && witness.SystemIdentifier == proof.ExecutedOn.SystemIdentifier &&
		witness.SystemIdentifier == proof.ResolvedOn.SystemIdentifier &&
		witness.ExternalPrimaryEpoch > 0 &&
		witness.ExternalPrimaryEpoch == proof.ExecutedOn.ExternalPrimaryEpoch &&
		witness.ExternalPrimaryEpoch == proof.ResolvedOn.ExternalPrimaryEpoch &&
		nonzeroDigest(witness.PrimaryLeaseDigest) &&
		sameDigest(witness.PrimaryLeaseDigest, proof.ExecutedOn.PrimaryLeaseDigest) &&
		sameDigest(witness.PrimaryLeaseDigest, proof.ResolvedOn.PrimaryLeaseDigest) &&
		nonzeroDigest(witness.PrimaryLeaseOwnerDigest) && witness.TimelineID > 0 &&
		witness.TimelineID == proof.ExecutedOn.TimelineID &&
		witness.TimelineID == proof.ResolvedOn.TimelineID &&
		nonzeroDigest(witness.TimelineAncestryDigest) &&
		witness.CommitWALLSN > proof.ExecutedOn.ObservedWALLSN &&
		proof.ResolvedOn.ObservedWALLSN >= witness.CommitWALLSN &&
		nonzeroDigest(witness.CommitMarkerDigest) &&
		nonzeroDigest(witness.SynchronousStandbySetDigest) &&
		witness.RequiredStandbyQuorum > 0 &&
		witness.ConfirmedStandbyCount >= witness.RequiredStandbyQuorum &&
		witness.MinimumStandbyApplyLSN >= witness.CommitWALLSN &&
		nonzeroDigest(witness.FencingAuthorityDigest) &&
		witness.FencingAuthorityKeyVersion > 0 && validDatabaseTime(witness.LeaseValidFrom) &&
		validDatabaseTime(witness.LeaseValidUntil) &&
		!witness.LeaseValidFrom.After(proof.ExecutedOn.TransactionStartedAt) &&
		witness.LeaseValidUntil.After(proof.ResolvedAt) &&
		validDatabaseTime(witness.ValidatedAt) &&
		!witness.ValidatedAt.Before(proof.LedgerRecordedAt) &&
		!witness.ValidatedAt.Before(proof.ResolvedOn.TransactionStartedAt) &&
		!witness.ValidatedAt.After(proof.ResolvedAt) && witness.LeaseEnforcedAtWriteBoundary &&
		witness.AuthoritativeWritablePrimary && nonzeroDigest(witness.ExternalAttestationDigest)
}

func validTRONAddress(value string) bool {
	if len(value) != 34 || value[0] != 'T' {
		return false
	}
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	number := new(big.Int)
	base := big.NewInt(58)
	for _, character := range value {
		index := strings.IndexRune(alphabet, character)
		if index < 0 {
			return false
		}
		number.Mul(number, base)
		number.Add(number, big.NewInt(int64(index)))
	}
	decoded := number.Bytes()
	leadingZeroes := 0
	for leadingZeroes < len(value) && value[leadingZeroes] == '1' {
		leadingZeroes++
	}
	if leadingZeroes > 0 {
		decoded = append(make([]byte, leadingZeroes), decoded...)
	}
	if len(decoded) != 25 || decoded[0] != 0x41 {
		return false
	}
	first := sha256.Sum256(decoded[:21])
	second := sha256.Sum256(first[:])
	return bytes.Equal(decoded[21:], second[:4])
}

func validAtomicAmount(value string) bool {
	if len(value) == 0 || len(value) > 78 || value[0] == '0' {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func compareAtomic(left, right string) int {
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return strings.Compare(left, right)
}

func compareDispositionOrder(left, right LateDispositionResult) int {
	if compared := bytes.Compare(left.Disposition.InvoiceID.value[:], right.Disposition.InvoiceID.value[:]); compared != 0 {
		return compared
	}
	if left.Disposition.SettlementGeneration < right.Disposition.SettlementGeneration {
		return -1
	}
	if left.Disposition.SettlementGeneration > right.Disposition.SettlementGeneration {
		return 1
	}
	return bytes.Compare(left.Disposition.ID.value[:], right.Disposition.ID.value[:])
}

func minUint64(left, right uint64) uint64 {
	if left < right {
		return left
	}
	return right
}

func addUniqueID(seen map[[16]byte]struct{}, id [16]byte) bool {
	if _, exists := seen[id]; exists {
		return false
	}
	seen[id] = struct{}{}
	return true
}

func uint64String(value uint64) string {
	if value == 0 {
		return "0"
	}
	var encoded [20]byte
	index := len(encoded)
	for value > 0 {
		index--
		encoded[index] = byte('0' + value%10)
		value /= 10
	}
	return string(encoded[index:])
}

func validDatabaseIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 63 || value != strings.ToLower(value) {
		return false
	}
	for index, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') || character == '_' ||
			(index > 0 && character >= '0' && character <= '9') {
			continue
		}
		return false
	}
	return true
}

func validDatabaseTime(value time.Time) bool {
	return !value.IsZero() && value.Nanosecond()%1_000 == 0 && value.Location() == time.UTC
}

func validOrderedTimes(values ...time.Time) bool {
	for index, value := range values {
		if !validDatabaseTime(value) {
			return false
		}
		if index > 0 && value.Before(values[index-1]) {
			return false
		}
	}
	return true
}
