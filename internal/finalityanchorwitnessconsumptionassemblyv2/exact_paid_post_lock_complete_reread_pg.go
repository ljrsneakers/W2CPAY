package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

var errExactPaidPostLockCompleteRereadV1 = errors.New("exact-paid complete post-lock reread invariant")

type exactPaidSamePairActivationRawV1 struct {
	attestation exactPaidActivationAttestationRawV1
	request     exactPaidActivationRequestRawV1
}

func scanExactPaidSamePairActivationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidSamePairActivationRawV1, error) {
	var value exactPaidSamePairActivationRawV1
	a := &value.attestation
	r := &value.request
	err := row.Scan(
		&a.id, &a.requestID, &a.providerGroupAID, &a.providerManifestAID,
		&a.providerGroupBID, &a.providerManifestBID, &a.independenceClaimSHA256,
		&a.infrastructureEvidenceSHA256, &a.testReportSHA256, &a.securityApprovalID,
		&a.operationsApprovalID, &a.validFrom, &a.validUntil, &a.createdAt,
		&r.id, &r.providerGroupAID, &r.providerManifestAID, &r.providerGroupBID,
		&r.providerManifestBID, &r.legalEntityASHA256, &r.legalEntityBSHA256,
		&r.asnA, &r.asnB, &r.cloudAccountASHA256, &r.cloudAccountBSHA256,
		&r.cloudRegionA, &r.cloudRegionB, &r.egressIPA, &r.egressIPB,
		&r.nodeBackendASHA256, &r.nodeBackendBSHA256, &r.infrastructureEvidenceSHA256,
		&r.testReportSHA256, &r.requesterUserID, &r.requesterLoginRole,
		&r.idempotencyKeySHA256, &r.requestFingerprintSHA256, &r.status,
		&r.validFrom, &r.validUntil, &r.createdAt,
	)
	return value, err
}

type exactPaidInvoiceStatusHistoryRawV1 struct {
	ID             pgtype.UUID
	InvoiceID      pgtype.UUID
	FromStatus     pgtype.Text
	ToStatus       string
	InvoiceVersion int64
	CauseType      string
	CauseID        pgtype.UUID
	ActorType      string
	ActorUserID    pgtype.UUID
	ReasonCode     string
	Reason         pgtype.Text
	Snapshot       []byte
	CreatedAt      time.Time
}

func scanExactPaidInvoiceStatusHistoryRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidInvoiceStatusHistoryRawV1, error) {
	var value exactPaidInvoiceStatusHistoryRawV1
	err := row.Scan(
		&value.ID, &value.InvoiceID, &value.FromStatus, &value.ToStatus,
		&value.InvoiceVersion, &value.CauseType, &value.CauseID,
		&value.ActorType, &value.ActorUserID, &value.ReasonCode,
		&value.Reason, &value.Snapshot, &value.CreatedAt,
	)
	return value, err
}

type exactPaidPostLockCompleteRereadV1 struct {
	raw                 exactPaidLockedFactsRawV1
	legacyConflict      bool
	legacyMatchEvidence []byte
	samePairActivations []exactPaidSamePairActivationRawV1
	samePairRevocations []exactPaidActivationRevocationRawV1
	targetVersions      [3]int64
	targetHistory       []exactPaidInvoiceStatusHistoryRawV1
	targetLogicalOutbox []exactPaidOutboxRawV1
}

// loadExactPaidPostLockCompleteRereadPGV1 runs only after the A2-A15 lock
// sequence and A24 supplement. Every statement is a no-lock reread in the
// same transaction; the function neither branches into a fresh/replay mode
// nor creates a clock, identity, plan, or write.
func loadExactPaidPostLockCompleteRereadPGV1(
	ctx context.Context,
	tx exactPaidLockedFactsPGTransactionV1,
	locked exactPaidLockedFactsRawV1,
) (exactPaidPostLockCompleteRereadV1, error) {
	if ctx == nil || tx == nil || ctx.Err() != nil {
		return exactPaidPostLockCompleteRereadV1{}, errExactPaidPostLockCompleteRereadV1
	}
	var result exactPaidPostLockCompleteRereadV1
	var err error
	reread := &result.raw

	// Authority reread.
	reread.businessRoot, err = scanExactPaidBusinessRootBindingRawV1(tx.queryRowV1(ctx, exactPaidBusinessRootBindingRereadQueryV1))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.ownerSource, err = scanExactPaidOwnerSourceRawV1(tx.queryRowV1(ctx, exactPaidOwnerSourceRereadQueryV1, locked.ownerSource.effectID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.carrier, err = scanExactPaidCarrierRawV1(tx.queryRowV1(ctx, exactPaidCarrierRereadQueryV1, locked.carrier.effectID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.authorityFence, err = scanExactPaidAdmissionFenceRawV1(tx.queryRowV1(ctx, exactPaidAdmissionFenceRereadQueryV1, locked.authorityFence.journalEffectID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}

	// Money-head and A24 evidence reread.
	reread.asset, err = scanExactPaidChainAssetRawV1(tx.queryRowV1(ctx, exactPaidChainAssetRereadQueryV1, locked.asset.id))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.transaction, err = scanExactPaidTransactionRawV1(tx.queryRowV1(ctx, exactPaidTransactionRereadQueryV1, locked.transaction.id))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.finalityPolicy, err = scanExactPaidFinalityPolicyRawV1(tx.queryRowV1(ctx, exactPaidFinalityPolicyRereadQueryV1, reread.asset.id))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.decision, err = scanExactPaidFinalityDecisionRawV1(tx.queryRowV1(ctx, exactPaidFinalityDecisionRereadQueryV1, reread.transaction.finalityDecisionID))
	if err != nil || !reread.decision.decidedAt.Valid {
		return exactPaidPostLockCompleteRereadV1{}, errExactPaidPostLockCompleteRereadV1
	}
	if reread.quorumEvidence, err = queryExactPaidSetPGV1(ctx, tx, exactPaidQuorumEvidenceRereadQueryV1, []any{reread.decision.id}, scanExactPaidQuorumEvidenceRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.transactionEvidence, err = queryExactPaidSetPGV1(ctx, tx, exactPaidTransactionAttestationRereadQueryV1, []any{reread.transaction.id, reread.decision.decidedAt.Time}, scanExactPaidTransactionAttestationRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.providerGroups, err = queryExactPaidSetPGV1(ctx, tx, exactPaidProviderGroupRereadQueryV1, []any{reread.decision.id}, scanExactPaidProviderGroupRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.providers, err = queryExactPaidSetPGV1(ctx, tx, exactPaidProviderRereadQueryV1, []any{reread.decision.id}, scanExactPaidProviderRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.providerEndpoints, err = queryExactPaidSetPGV1(ctx, tx, exactPaidProviderEndpointRereadQueryV1, []any{reread.decision.id}, scanExactPaidProviderEndpointRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}

	// Discovery, activation and competing-activation reread.
	reread.legacyDiscovery, err = scanExactPaidLegacyDiscoveryRawV1(tx.queryRowV1(
		ctx, exactPaidLegacyDiscoveryRereadQueryV1,
		reread.transaction.id, reread.transaction.txID, reread.transaction.eventIndex,
		reread.transaction.discoveryEventFingerprintSHA256, reread.transaction.chainAssetID,
	))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.provenance, err = scanExactPaidProvenanceRawV1(tx.queryRowV1(ctx, exactPaidProvenanceRereadQueryV1, reread.transaction.id))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.aggregation, err = scanExactPaidAggregationRawV1(tx.queryRowV1(ctx, exactPaidAggregationRereadQueryV1, reread.provenance.aggregationID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.promotion, err = scanExactPaidPromotionRawV1(tx.queryRowV1(ctx, exactPaidPromotionRereadQueryV1, reread.aggregation.id))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.observationA, err = scanExactPaidObservationRawV1(tx.queryRowV1(ctx, exactPaidObservationARereadQueryV1, reread.aggregation.sourceAObservationID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.observationB, err = scanExactPaidObservationRawV1(tx.queryRowV1(ctx, exactPaidObservationBRereadQueryV1, reread.aggregation.sourceBObservationID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	groupIDs, groupOK := canonicalExactPaidUUIDPairV1(reread.observationA.providerGroupID, reread.observationB.providerGroupID)
	manifestIDs, manifestOK := canonicalExactPaidUUIDPairV1(reread.observationA.providerManifestID, reread.observationB.providerManifestID)
	if !groupOK || !manifestOK {
		return exactPaidPostLockCompleteRereadV1{}, errExactPaidPostLockCompleteRereadV1
	}
	if reread.observationGroups, err = queryExactPaidSetPGV1(ctx, tx, exactPaidObservationProviderGroupsRereadQueryV1, []any{groupIDs[0], groupIDs[1]}, scanExactPaidProviderGroupRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.manifests, err = queryExactPaidSetPGV1(ctx, tx, exactPaidProviderManifestsRereadQueryV1, []any{manifestIDs[0], manifestIDs[1]}, scanExactPaidProviderManifestRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.manifestRevocations, err = queryExactPaidSetPGV1(ctx, tx, exactPaidManifestRevocationRereadQueryV1, []any{manifestIDs[0], manifestIDs[1]}, scanExactPaidManifestRevocationRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.activationAttestation, err = scanExactPaidActivationAttestationRawV1(tx.queryRowV1(ctx, exactPaidActivationAttestationRereadQueryV1, reread.provenance.activationAttestationID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.activationRequest, err = scanExactPaidActivationRequestRawV1(tx.queryRowV1(ctx, exactPaidActivationRequestRereadQueryV1, reread.activationAttestation.requestID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.activationRevocations, err = queryExactPaidSetPGV1(ctx, tx, exactPaidActivationRevocationRereadQueryV1, []any{reread.activationAttestation.id}, scanExactPaidActivationRevocationRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	pairArguments := []any{
		reread.observationA.providerGroupID, reread.observationA.providerManifestID,
		reread.observationB.providerGroupID, reread.observationB.providerManifestID,
	}
	if result.samePairActivations, err = queryExactPaidSetPGV1(ctx, tx, exactPaidSamePairActivationsRereadQueryV1, pairArguments, scanExactPaidSamePairActivationRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if result.samePairRevocations, err = queryExactPaidSetPGV1(ctx, tx, exactPaidSamePairActivationRevocationsRereadQueryV1, pairArguments, scanExactPaidActivationRevocationRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if err = tx.queryRowV1(ctx, exactPaidLegacyConflictRereadQueryV1, reread.transaction.id, reread.decision.id, reread.legacyDiscovery.Batch.BatchID).Scan(&result.legacyConflict); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}

	// Commerce and invoice reread.
	reread.wallet, err = scanExactPaidWalletRawV1(tx.queryRowV1(ctx, exactPaidWalletRereadQueryV1, locked.wallet.ID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.compliance, err = scanExactPaidWalletComplianceRawV1(tx.queryRowV1(ctx, exactPaidWalletComplianceRereadQueryV1, reread.wallet.ID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.storeWallet, err = scanExactPaidStoreWalletRawV1(tx.queryRowV1(ctx, exactPaidStoreWalletRereadQueryV1, locked.store.ID, reread.wallet.ID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.store, err = scanExactPaidStoreRawV1(tx.queryRowV1(ctx, exactPaidStoreRereadQueryV1, locked.store.ID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.merchant, err = scanExactPaidMerchantRawV1(tx.queryRowV1(ctx, exactPaidMerchantRereadQueryV1, locked.merchant.ID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.paymentIntent, err = scanExactPaidPaymentIntentRawV1(tx.queryRowV1(ctx, exactPaidPaymentIntentRereadQueryV1, locked.paymentIntent.ID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.invoice, err = scanExactPaidInvoiceRawV1(tx.queryRowV1(ctx, exactPaidInvoiceRereadQueryV1, locked.invoice.ID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.reservation, err = scanExactPaidReservationRawV1(tx.queryRowV1(ctx, exactPaidReservationRereadQueryV1, locked.reservation.ID))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	reread.suffixPolicy, err = scanExactPaidSuffixPolicyRawV1(tx.queryRowV1(ctx, exactPaidSuffixPolicyRereadQueryV1, reread.reservation.StoreID, reread.reservation.ChainAssetID, reread.reservation.SuffixConfigVersion))
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if err = tx.queryRowV1(
		ctx, exactPaidLegacyMatchEvidenceRereadQueryV1,
		reread.transaction.id, reread.invoice.ID, reread.reservation.ID,
		reread.decision.id, reread.legacyDiscovery.Batch.BatchID, reread.compliance.ID,
	).Scan(&result.legacyMatchEvidence); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}

	// Allocation/effect reread.
	if reread.allocations, err = queryExactPaidSetPGV1(ctx, tx, exactPaidExistingAllocationsRereadQueryV1, []any{reread.invoice.ID}, scanExactPaidAllocationRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.permanentHistory, err = queryExactPaidPermanentHistoryPGV1(ctx, tx, reread.invoice.ID, reread.invoice.InvoiceVersion); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.deliveryAttempts, err = queryExactPaidSetPGV1(ctx, tx, exactPaidActiveDeliveryAttemptsRereadQueryV1, []any{reread.invoice.ID}, scanExactPaidDeliveryAttemptRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.deliveries, err = queryExactPaidSetPGV1(ctx, tx, exactPaidDeliveriesRereadQueryV1, []any{reread.invoice.ID}, scanExactPaidDeliveryRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.outbox, err = queryExactPaidSetPGV1(ctx, tx, exactPaidUnpublishedOutboxRereadQueryV1, []any{reread.invoice.ID}, scanExactPaidOutboxRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.permanentOutbox, err = queryExactPaidPermanentOutboxPGV1(ctx, tx, reread.invoice.ID, reread.invoice.InvoiceVersion); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.fulfillmentHolds, err = queryExactPaidSetPGV1(ctx, tx, exactPaidFulfillmentHoldRereadQueryV1, []any{reread.invoice.ID}, scanExactPaidFulfillmentHoldRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.workflowReceipts, err = queryExactPaidWorkflowReceiptsPGV1(ctx, tx, reread.ownerSource.effectID); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if reread.consumerAcks, err = queryExactPaidConsumerAcksPGV1(ctx, tx, reread.ownerSource.effectID); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}

	// Target-generation collision reread.
	result.targetVersions, err = exactPaidTargetVersionsV1(reread.invoice.InvoiceVersion)
	if err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	versionArguments := []any{reread.invoice.ID, result.targetVersions[0], result.targetVersions[1], result.targetVersions[2]}
	if result.targetHistory, err = queryExactPaidSetPGV1(ctx, tx, exactPaidTargetInvoiceHistoryRereadQueryV1, versionArguments, scanExactPaidInvoiceStatusHistoryRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}
	if result.targetLogicalOutbox, err = queryExactPaidSetPGV1(ctx, tx, exactPaidTargetLogicalOutboxRereadQueryV1, versionArguments, scanExactPaidOutboxRawV1); err != nil {
		return exactPaidPostLockCompleteRereadV1{}, err
	}

	if !sameExactPaidLockedFactsForPostLockV1(locked, *reread) {
		return exactPaidPostLockCompleteRereadV1{}, errExactPaidPostLockCompleteRereadV1
	}
	return result, nil
}

func exactPaidTargetVersionsV1(invoiceVersion int64) ([3]int64, error) {
	if invoiceVersion < 1 || invoiceVersion > 9223372036854775804 {
		return [3]int64{}, errExactPaidPostLockCompleteRereadV1
	}
	return [3]int64{invoiceVersion + 1, invoiceVersion + 2, invoiceVersion + 3}, nil
}

func sameExactPaidLockedFactsForPostLockV1(locked, reread exactPaidLockedFactsRawV1) bool {
	return reflect.DeepEqual(locked.businessRoot, reread.businessRoot) &&
		reflect.DeepEqual(locked.ownerSource, reread.ownerSource) &&
		reflect.DeepEqual(locked.carrier, reread.carrier) &&
		reflect.DeepEqual(locked.authorityFence, reread.authorityFence) &&
		reflect.DeepEqual(locked.asset, reread.asset) &&
		reflect.DeepEqual(locked.transaction, reread.transaction) &&
		reflect.DeepEqual(locked.finalityPolicy, reread.finalityPolicy) &&
		reflect.DeepEqual(locked.decision, reread.decision) &&
		reflect.DeepEqual(locked.providerGroups, reread.providerGroups) &&
		reflect.DeepEqual(locked.providers, reread.providers) &&
		reflect.DeepEqual(locked.providerEndpoints, reread.providerEndpoints) &&
		reflect.DeepEqual(locked.legacyDiscovery, reread.legacyDiscovery) &&
		reflect.DeepEqual(locked.provenance, reread.provenance) &&
		reflect.DeepEqual(locked.aggregation, reread.aggregation) &&
		reflect.DeepEqual(locked.promotion, reread.promotion) &&
		reflect.DeepEqual(locked.observationA, reread.observationA) &&
		reflect.DeepEqual(locked.observationB, reread.observationB) &&
		reflect.DeepEqual(locked.observationGroups, reread.observationGroups) &&
		reflect.DeepEqual(locked.manifests, reread.manifests) &&
		reflect.DeepEqual(locked.activationAttestation, reread.activationAttestation) &&
		reflect.DeepEqual(locked.activationRequest, reread.activationRequest) &&
		reflect.DeepEqual(locked.wallet, reread.wallet) &&
		reflect.DeepEqual(locked.compliance, reread.compliance) &&
		reflect.DeepEqual(locked.storeWallet, reread.storeWallet) &&
		reflect.DeepEqual(locked.store, reread.store) &&
		reflect.DeepEqual(locked.merchant, reread.merchant) &&
		reflect.DeepEqual(locked.paymentIntent, reread.paymentIntent) &&
		reflect.DeepEqual(locked.invoice, reread.invoice) &&
		reflect.DeepEqual(locked.reservation, reread.reservation) &&
		reflect.DeepEqual(locked.suffixPolicy, reread.suffixPolicy) &&
		reflect.DeepEqual(locked.allocations, reread.allocations) &&
		reflect.DeepEqual(locked.permanentHistory, reread.permanentHistory) &&
		reflect.DeepEqual(locked.permanentOutbox, reread.permanentOutbox) &&
		reflect.DeepEqual(locked.deliveryAttempts, reread.deliveryAttempts) &&
		reflect.DeepEqual(locked.deliveries, reread.deliveries) &&
		reflect.DeepEqual(locked.outbox, reread.outbox) &&
		reflect.DeepEqual(locked.fulfillmentHolds, reread.fulfillmentHolds) &&
		reflect.DeepEqual(locked.workflowReceipts, reread.workflowReceipts) &&
		reflect.DeepEqual(locked.consumerAcks, reread.consumerAcks) &&
		reflect.DeepEqual(locked.quorumEvidence, reread.quorumEvidence) &&
		reflect.DeepEqual(locked.transactionEvidence, reread.transactionEvidence) &&
		reflect.DeepEqual(locked.manifestRevocations, reread.manifestRevocations) &&
		reflect.DeepEqual(locked.activationRevocations, reread.activationRevocations)
}
