package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"encoding/hex"
	"errors"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var errExactPaidLockedFactsPGLoaderV1 = errors.New("exact-paid locked-facts PostgreSQL loader invariant")

// exactPaidLockedFactsLocatorV1 is produced only by the owner pre-read. It is
// deliberately private: callers cannot supply SQL, lock modes, row plans, or
// a transaction handle.
type exactPaidLockedFactsLocatorV1 struct {
	effectID, chainAssetID, transactionID     string
	toAddressCanonicalHex, amountAtomic       string
	walletID, complianceCheckID               string
	storeID, merchantID                       string
	paymentIntentID, invoiceID, reservationID string
}

type exactPaidLockedFactsRowsV1 interface {
	exactPaidOwnerSourceRowScannerV1
	Close()
	Err() error
	Next() bool
}

type exactPaidLockedFactsPGTransactionV1 interface {
	queryRowV1(context.Context, string, ...any) exactPaidOwnerSourceRowScannerV1
	queryV1(context.Context, string, ...any) (exactPaidLockedFactsRowsV1, error)
}

// exactPaidLockedFactsPGXTransactionV1 is the only pgx capability adapter.
// Construction remains inside the owner transaction starter.
type exactPaidLockedFactsPGXTransactionV1 struct{ tx pgx.Tx }

func (value exactPaidLockedFactsPGXTransactionV1) queryRowV1(ctx context.Context, query string, arguments ...any) exactPaidOwnerSourceRowScannerV1 {
	return value.tx.QueryRow(ctx, query, arguments...)
}

func (value exactPaidLockedFactsPGXTransactionV1) queryV1(ctx context.Context, query string, arguments ...any) (exactPaidLockedFactsRowsV1, error) {
	return value.tx.Query(ctx, query, arguments...)
}

type exactPaidLockedFactsRawV1 struct {
	businessRoot   exactPaidBusinessRootBindingRawV1
	ownerSource    exactPaidOwnerSourceRawV1
	carrier        exactPaidOwnerCarrierRowV1
	authorityFence exactPaidAdmissionFenceRawV1
	asset          exactPaidChainAssetRawV1
	transaction    exactPaidTransactionRawV1
	finalityPolicy exactPaidFinalityPolicyRawV1
	decision       exactPaidFinalityDecisionRawV1

	providerGroups    []exactPaidProviderGroupRawV1
	providers         []exactPaidProviderRawV1
	providerEndpoints []exactPaidProviderEndpointRawV1
	legacyDiscovery   exactPaidLegacyDiscoveryRawResultV1

	provenance  exactPaidProvenanceRawV1
	aggregation exactPaidAggregationRawV1
	promotion   exactPaidPromotionRawV1

	observationA      exactPaidObservationRawV1
	observationB      exactPaidObservationRawV1
	observationGroups []exactPaidProviderGroupRawV1
	manifests         []exactPaidProviderManifestRawV1

	activationAttestation exactPaidActivationAttestationRawV1
	activationRequest     exactPaidActivationRequestRawV1

	wallet        exactPaidWalletRawV1
	compliance    exactPaidWalletComplianceRawV1
	storeWallet   exactPaidStoreWalletRawV1
	store         exactPaidStoreRawV1
	merchant      exactPaidMerchantRawV1
	paymentIntent exactPaidPaymentIntentRawV1
	invoice       exactPaidInvoiceRawV1
	reservation   exactPaidReservationRawV1
	suffixPolicy  exactPaidSuffixPolicyRawV1

	allocations      []exactPaidAllocationRawV1
	permanentHistory []exactPaidInvoiceStatusHistoryRawV1
	permanentOutbox  []exactPaidOutboxRawV1
	deliveryAttempts []exactPaidDeliveryAttemptRawV1
	deliveries       []exactPaidDeliveryRawV1
	outbox           []exactPaidOutboxRawV1
	fulfillmentHolds []exactPaidFulfillmentHoldRawV1
	workflowReceipts []exactPaidWorkflowReceiptRawV1
	consumerAcks     []exactPaidConsumerAckRawV1

	quorumEvidence        []exactPaidQuorumEvidenceRawV1
	transactionEvidence   []exactPaidTransactionAttestationRawV1
	manifestRevocations   []exactPaidManifestRevocationRawV1
	activationRevocations []exactPaidActivationRevocationRawV1
}

type exactPaidCompleteLockedFactsPGV1 struct {
	locked exactPaidLockedFactsRawV1
	reread exactPaidPostLockCompleteRereadV1
}

func loadExactPaidCompleteLockedFactsPGV1(
	ctx context.Context,
	tx exactPaidLockedFactsPGTransactionV1,
	locator exactPaidLockedFactsLocatorV1,
) (exactPaidCompleteLockedFactsPGV1, error) {
	locked, err := loadExactPaidLockedFactsPGV1(ctx, tx, locator)
	if err != nil {
		return exactPaidCompleteLockedFactsPGV1{}, err
	}
	reread, err := loadExactPaidPostLockCompleteRereadPGV1(ctx, tx, locked)
	if err != nil {
		return exactPaidCompleteLockedFactsPGV1{}, err
	}
	return exactPaidCompleteLockedFactsPGV1{locked: locked, reread: reread}, nil
}

// loadExactPaidLockedFactsPGV1 acquires the sealed owner source and then the
// fourteen code-owned families in their frozen order. It makes no payment
// decision and performs no write, commit, retry, clock read, or ID generation.
func loadExactPaidLockedFactsPGV1(
	ctx context.Context,
	tx exactPaidLockedFactsPGTransactionV1,
	locator exactPaidLockedFactsLocatorV1,
) (exactPaidLockedFactsRawV1, error) {
	if ctx == nil || tx == nil || ctx.Err() != nil || !validExactPaidLockedFactsLocatorV1(locator) {
		return exactPaidLockedFactsRawV1{}, errExactPaidLockedFactsPGLoaderV1
	}
	var result exactPaidLockedFactsRawV1
	var err error

	// Sealed authority load precedes the fourteen-family money order.
	result.businessRoot, err = scanExactPaidBusinessRootBindingRawV1(tx.queryRowV1(ctx, exactPaidBusinessRootBindingQueryV1))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.ownerSource, err = scanExactPaidOwnerSourceRawV1(tx.queryRowV1(ctx, exactPaidOwnerSourceQueryV1, locator.effectID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.carrier, err = scanExactPaidCarrierRawV1(tx.queryRowV1(ctx, exactPaidCarrierQueryV1, locator.effectID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.authorityFence, err = scanExactPaidAdmissionFenceRawV1(tx.queryRowV1(ctx, exactPaidAdmissionFenceQueryV1, locator.effectID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	result.asset, err = scanExactPaidChainAssetRawV1(tx.queryRowV1(ctx, exactPaidChainAssetQueryV1, locator.chainAssetID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.transaction, err = scanExactPaidTransactionRawV1(tx.queryRowV1(ctx, exactPaidTransactionQueryV1, locator.transactionID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.finalityPolicy, err = scanExactPaidFinalityPolicyRawV1(tx.queryRowV1(ctx, exactPaidFinalityPolicyQueryV1, result.asset.id))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.decision, err = scanExactPaidFinalityDecisionRawV1(tx.queryRowV1(ctx, exactPaidFinalityDecisionQueryV1, result.transaction.finalityDecisionID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	if result.providerGroups, err = queryExactPaidProviderGroupsPGV1(ctx, tx, result.decision.id); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.providers, err = queryExactPaidProvidersPGV1(ctx, tx, result.decision.id); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.providerEndpoints, err = queryExactPaidProviderEndpointsPGV1(ctx, tx, result.decision.id); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.legacyDiscovery, err = scanExactPaidLegacyDiscoveryRawV1(tx.queryRowV1(
		ctx, exactPaidLegacyDiscoveryRawQueryV1,
		result.transaction.id, result.transaction.txID, result.transaction.eventIndex,
		result.transaction.discoveryEventFingerprintSHA256, result.asset.id,
	))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	result.provenance, err = scanExactPaidProvenanceRawV1(tx.queryRowV1(ctx, exactPaidProvenanceQueryV1, result.transaction.id))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.aggregation, err = scanExactPaidAggregationRawV1(tx.queryRowV1(ctx, exactPaidAggregationQueryV1, result.provenance.aggregationID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.promotion, err = scanExactPaidPromotionRawV1(tx.queryRowV1(ctx, exactPaidPromotionQueryV1, result.aggregation.id))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	result.observationA, err = scanExactPaidObservationRawV1(tx.queryRowV1(ctx, exactPaidObservationAQueryV1, result.aggregation.sourceAObservationID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.observationB, err = scanExactPaidObservationRawV1(tx.queryRowV1(ctx, exactPaidObservationBQueryV1, result.aggregation.sourceBObservationID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	groupIDs, ok := canonicalExactPaidUUIDPairV1(result.observationA.providerGroupID, result.observationB.providerGroupID)
	if !ok {
		return exactPaidLockedFactsRawV1{}, errExactPaidLockedFactsPGLoaderV1
	}
	result.observationGroups, err = queryExactPaidObservationGroupsPGV1(ctx, tx, groupIDs)
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	manifestIDs, ok := canonicalExactPaidUUIDPairV1(result.observationA.providerManifestID, result.observationB.providerManifestID)
	if !ok {
		return exactPaidLockedFactsRawV1{}, errExactPaidLockedFactsPGLoaderV1
	}
	result.manifests, err = queryExactPaidManifestsPGV1(ctx, tx, manifestIDs)
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	result.activationAttestation, err = scanExactPaidActivationAttestationRawV1(tx.queryRowV1(ctx, exactPaidActivationAttestationQueryV1, result.provenance.activationAttestationID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.activationRequest, err = scanExactPaidActivationRequestRawV1(tx.queryRowV1(ctx, exactPaidActivationRequestQueryV1, result.activationAttestation.requestID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	result.wallet, err = scanExactPaidWalletRawV1(tx.queryRowV1(ctx, exactPaidWalletQueryV1, locator.walletID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.compliance, err = scanExactPaidWalletComplianceRawV1(tx.queryRowV1(ctx, exactPaidWalletComplianceQueryV1, result.wallet.ID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.storeWallet, err = scanExactPaidStoreWalletRawV1(tx.queryRowV1(ctx, exactPaidStoreWalletQueryV1, locator.storeID, locator.walletID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.store, err = scanExactPaidStoreRawV1(tx.queryRowV1(ctx, exactPaidStoreQueryV1, locator.storeID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.merchant, err = scanExactPaidMerchantRawV1(tx.queryRowV1(ctx, exactPaidMerchantQueryV1, locator.merchantID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	result.paymentIntent, err = scanExactPaidPaymentIntentRawV1(tx.queryRowV1(ctx, exactPaidPaymentIntentRawQueryV1, locator.paymentIntentID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.invoice, err = scanExactPaidInvoiceRawV1(tx.queryRowV1(ctx, exactPaidInvoiceRawQueryV1, locator.invoiceID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.reservation, err = scanExactPaidReservationRawV1(tx.queryRowV1(ctx, exactPaidReservationRawQueryV1, locator.reservationID))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	result.suffixPolicy, err = scanExactPaidSuffixPolicyRawV1(tx.queryRowV1(ctx, exactPaidSuffixPolicyRawQueryV1, result.reservation.StoreID, result.reservation.ChainAssetID, result.reservation.SuffixConfigVersion))
	if err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	if result.allocations, err = queryExactPaidAllocationsPGV1(ctx, tx, result.invoice.ID); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.permanentHistory, err = queryExactPaidPermanentHistoryPGV1(ctx, tx, result.invoice.ID, result.invoice.InvoiceVersion); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.deliveryAttempts, err = queryExactPaidEffectSetPGV1(ctx, tx, exactPaidActiveDeliveryAttemptsRawQueryV1, result.invoice.ID, scanExactPaidDeliveryAttemptRawV1); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.deliveries, err = queryExactPaidEffectSetPGV1(ctx, tx, exactPaidDeliveriesRawQueryV1, result.invoice.ID, scanExactPaidDeliveryRawV1); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.outbox, err = queryExactPaidEffectSetPGV1(ctx, tx, exactPaidUnpublishedOutboxRawQueryV1, result.invoice.ID, scanExactPaidOutboxRawV1); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.permanentOutbox, err = queryExactPaidPermanentOutboxPGV1(ctx, tx, result.invoice.ID, result.invoice.InvoiceVersion); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.fulfillmentHolds, err = queryExactPaidEffectSetPGV1(ctx, tx, exactPaidFulfillmentHoldRawQueryV1, result.invoice.ID, scanExactPaidFulfillmentHoldRawV1); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.workflowReceipts, err = queryExactPaidWorkflowReceiptsPGV1(ctx, tx, result.ownerSource.effectID); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.consumerAcks, err = queryExactPaidConsumerAcksPGV1(ctx, tx, result.ownerSource.effectID); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	// A24 is a no-relock evidence reread after every A2-A15 lock is held.
	if result.quorumEvidence, err = queryExactPaidSetPGV1(ctx, tx, exactPaidQuorumEvidenceRereadQueryV1, []any{result.decision.id}, scanExactPaidQuorumEvidenceRawV1); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if !result.decision.decidedAt.Valid {
		return exactPaidLockedFactsRawV1{}, errExactPaidLockedFactsPGLoaderV1
	}
	if result.transactionEvidence, err = queryExactPaidSetPGV1(ctx, tx, exactPaidTransactionAttestationRereadQueryV1, []any{result.transaction.id, result.decision.decidedAt.Time}, scanExactPaidTransactionAttestationRawV1); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.manifestRevocations, err = queryExactPaidSetPGV1(ctx, tx, exactPaidManifestRevocationRereadQueryV1, []any{manifestIDs[0], manifestIDs[1]}, scanExactPaidManifestRevocationRawV1); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}
	if result.activationRevocations, err = queryExactPaidSetPGV1(ctx, tx, exactPaidActivationRevocationRereadQueryV1, []any{result.activationAttestation.id}, scanExactPaidActivationRevocationRawV1); err != nil {
		return exactPaidLockedFactsRawV1{}, err
	}

	if !validExactPaidLockedFactsBindingsV1(locator, result) {
		return exactPaidLockedFactsRawV1{}, errExactPaidLockedFactsPGLoaderV1
	}
	return result, nil
}

func validExactPaidLockedFactsLocatorV1(value exactPaidLockedFactsLocatorV1) bool {
	if !exactPaidDigestV1.MatchString(value.effectID) {
		return false
	}
	for _, id := range []string{value.chainAssetID, value.transactionID, value.walletID, value.complianceCheckID, value.storeID, value.merchantID, value.paymentIntentID, value.invoiceID, value.reservationID} {
		if !exactPaidUUIDV1.MatchString(id) {
			return false
		}
	}
	return validExactPaidLegacyAdvisoryTupleV1(value.chainAssetID, value.toAddressCanonicalHex, value.amountAtomic)
}

func validExactPaidLockedFactsBindingsV1(locator exactPaidLockedFactsLocatorV1, value exactPaidLockedFactsRawV1) bool {
	if validateExactPaidLegacyDiscoveryRawV1(value.asset, value.transaction, value.providerGroups, value.providers, value.providerEndpoints, value.legacyDiscovery) != nil {
		return false
	}
	return value.businessRoot.databaseRole != "" && exactPaidIdentifierV1.MatchString(value.businessRoot.businessRootID) &&
		value.businessRoot.runtimeMode == "WORKFLOW_AUTHORITY" && value.businessRoot.active &&
		value.ownerSource.effectID == locator.effectID && value.ownerSource.durableEffectID == locator.effectID &&
		value.carrier.effectID == locator.effectID && value.carrier.intentID == value.ownerSource.effectIntentID &&
		value.authorityFence.journalEffectID == locator.effectID && value.authorityFence.fenceEffectID == locator.effectID &&
		exactPaidPGUUIDTextV1(value.asset.id) == locator.chainAssetID &&
		exactPaidPGUUIDTextV1(value.transaction.id) == locator.transactionID && sameExactPaidPGUUIDV1(value.transaction.chainAssetID, value.asset.id) &&
		hex.EncodeToString(value.transaction.toAddressCanonical) == locator.toAddressCanonicalHex && exactPaidPGNumericIntegerTextV1(value.transaction.amountAtomic) == locator.amountAtomic &&
		sameExactPaidPGUUIDV1(value.finalityPolicy.chainAssetID, value.asset.id) && sameExactPaidPGUUIDV1(value.decision.id, value.transaction.finalityDecisionID) &&
		sameExactPaidPGUUIDV1(value.decision.blockchainTransactionID, value.transaction.id) &&
		len(value.providerGroups) == 2 && len(value.providers) == 2 && len(value.providerEndpoints) == 2 &&
		sameExactPaidPGUUIDV1(value.provenance.blockchainTransactionID, value.transaction.id) && sameExactPaidPGUUIDV1(value.provenance.aggregationID, value.aggregation.id) &&
		sameExactPaidPGUUIDV1(value.promotion.aggregationID, value.aggregation.id) && sameExactPaidPGUUIDV1(value.provenance.activationAttestationID, value.promotion.activationAttestationID) &&
		sameExactPaidPGUUIDV1(value.observationA.id, value.aggregation.sourceAObservationID) && sameExactPaidPGUUIDV1(value.observationB.id, value.aggregation.sourceBObservationID) &&
		len(value.observationGroups) == 2 && len(value.manifests) == 2 &&
		sameExactPaidPGUUIDV1(value.activationAttestation.id, value.provenance.activationAttestationID) && sameExactPaidPGUUIDV1(value.activationRequest.id, value.activationAttestation.requestID) &&
		exactPaidPGUUIDTextV1(value.wallet.ID) == locator.walletID && exactPaidPGUUIDTextV1(value.compliance.ID) == locator.complianceCheckID && sameExactPaidPGUUIDV1(value.compliance.WalletID, value.wallet.ID) &&
		exactPaidPGUUIDTextV1(value.store.ID) == locator.storeID && exactPaidPGUUIDTextV1(value.merchant.ID) == locator.merchantID &&
		sameExactPaidPGUUIDV1(value.storeWallet.StoreID, value.store.ID) && sameExactPaidPGUUIDV1(value.storeWallet.WalletID, value.wallet.ID) &&
		exactPaidPGUUIDTextV1(value.paymentIntent.ID) == locator.paymentIntentID && exactPaidPGUUIDTextV1(value.invoice.ID) == locator.invoiceID &&
		sameExactPaidPGUUIDV1(value.invoice.PaymentIntentID, value.paymentIntent.ID) && sameExactPaidPGUUIDV1(value.invoice.WalletID, value.wallet.ID) &&
		exactPaidPGUUIDTextV1(value.reservation.ID) == locator.reservationID && sameExactPaidPGUUIDV1(value.reservation.InvoiceID, value.invoice.ID) &&
		sameExactPaidPGUUIDV1(value.suffixPolicy.StoreID, value.reservation.StoreID) && sameExactPaidPGUUIDV1(value.suffixPolicy.ChainAssetID, value.reservation.ChainAssetID) &&
		value.suffixPolicy.ConfigVersion == value.reservation.SuffixConfigVersion
}

func exactPaidPGUUIDTextV1(value pgtype.UUID) string {
	if !value.Valid {
		return ""
	}
	b := value.Bytes
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" + hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:16])
}

func sameExactPaidPGUUIDV1(left, right pgtype.UUID) bool {
	return left.Valid && right.Valid && left.Bytes == right.Bytes
}

func exactPaidPGNumericIntegerTextV1(value pgtype.Numeric) string {
	if !value.Valid || value.Int == nil || value.NaN || value.InfinityModifier != pgtype.Finite || value.Exp != 0 {
		return ""
	}
	return value.Int.String()
}

func validExactPaidLegacyAdvisoryTupleV1(chainAssetID, toAddressCanonicalHex, amountAtomic string) bool {
	if !exactPaidUUIDV1.MatchString(chainAssetID) || len(toAddressCanonicalHex) < 2 || len(toAddressCanonicalHex) > 384 || len(toAddressCanonicalHex)%2 != 0 ||
		len(amountAtomic) == 0 || len(amountAtomic) > 78 || amountAtomic == "0" || (len(amountAtomic) > 1 && amountAtomic[0] == '0') {
		return false
	}
	decoded, err := hex.DecodeString(toAddressCanonicalHex)
	if err != nil || len(decoded) == 0 || hex.EncodeToString(decoded) != toAddressCanonicalHex {
		return false
	}
	for _, character := range amountAtomic {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func canonicalExactPaidUUIDPairV1(left, right pgtype.UUID) ([2]string, bool) {
	values := [2]string{exactPaidPGUUIDTextV1(left), exactPaidPGUUIDTextV1(right)}
	if values[0] == "" || values[1] == "" || values[0] == values[1] {
		return [2]string{}, false
	}
	if values[1] < values[0] {
		values[0], values[1] = values[1], values[0]
	}
	return values, true
}

func queryExactPaidSetPGV1[T any](ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, query string, arguments []any, scan func(exactPaidOwnerSourceRowScannerV1) (T, error)) ([]T, error) {
	rows, err := tx.queryV1(ctx, query, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []T
	for rows.Next() {
		value, scanErr := scan(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		values = append(values, value)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

func queryExactPaidProviderGroupsPGV1(ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, decisionID pgtype.UUID) ([]exactPaidProviderGroupRawV1, error) {
	return queryExactPaidSetPGV1(ctx, tx, exactPaidProviderGroupQueryV1, []any{decisionID}, scanExactPaidProviderGroupRawV1)
}
func queryExactPaidProvidersPGV1(ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, decisionID pgtype.UUID) ([]exactPaidProviderRawV1, error) {
	return queryExactPaidSetPGV1(ctx, tx, exactPaidProviderQueryV1, []any{decisionID}, scanExactPaidProviderRawV1)
}
func queryExactPaidProviderEndpointsPGV1(ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, decisionID pgtype.UUID) ([]exactPaidProviderEndpointRawV1, error) {
	return queryExactPaidSetPGV1(ctx, tx, exactPaidProviderEndpointQueryV1, []any{decisionID}, scanExactPaidProviderEndpointRawV1)
}
func queryExactPaidObservationGroupsPGV1(ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, ids [2]string) ([]exactPaidProviderGroupRawV1, error) {
	return queryExactPaidSetPGV1(ctx, tx, exactPaidObservationProviderGroupsQueryV1, []any{ids[0], ids[1]}, scanExactPaidProviderGroupRawV1)
}
func queryExactPaidManifestsPGV1(ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, ids [2]string) ([]exactPaidProviderManifestRawV1, error) {
	return queryExactPaidSetPGV1(ctx, tx, exactPaidProviderManifestsQueryV1, []any{ids[0], ids[1]}, scanExactPaidProviderManifestRawV1)
}
func queryExactPaidAllocationsPGV1(ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, invoiceID pgtype.UUID) ([]exactPaidAllocationRawV1, error) {
	return queryExactPaidSetPGV1(ctx, tx, exactPaidExistingAllocationsRawQueryV1, []any{invoiceID}, scanExactPaidAllocationRawV1)
}
func queryExactPaidEffectSetPGV1[T any](ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, query string, invoiceID pgtype.UUID, scan func(exactPaidOwnerSourceRowScannerV1) (T, error)) ([]T, error) {
	return queryExactPaidSetPGV1(ctx, tx, query, []any{invoiceID}, scan)
}

func exactPaidLockedFactsProductionQueryOrderV1() []string {
	queries := []string{
		exactPaidBusinessRootBindingQueryV1, exactPaidOwnerSourceQueryV1, exactPaidCarrierQueryV1, exactPaidAdmissionFenceQueryV1,
		exactPaidChainAssetQueryV1, exactPaidTransactionQueryV1, exactPaidFinalityPolicyQueryV1,
		exactPaidFinalityDecisionQueryV1,
		exactPaidProviderGroupQueryV1, exactPaidProviderQueryV1, exactPaidProviderEndpointQueryV1,
		exactPaidLegacyDiscoveryRawQueryV1,
		exactPaidProvenanceQueryV1, exactPaidAggregationQueryV1, exactPaidPromotionQueryV1,
		exactPaidObservationAQueryV1, exactPaidObservationBQueryV1,
		exactPaidObservationProviderGroupsQueryV1, exactPaidProviderManifestsQueryV1,
		exactPaidActivationAttestationQueryV1, exactPaidActivationRequestQueryV1,
		exactPaidWalletQueryV1, exactPaidWalletComplianceQueryV1, exactPaidStoreWalletQueryV1,
		exactPaidStoreQueryV1, exactPaidMerchantQueryV1,
		exactPaidPaymentIntentRawQueryV1, exactPaidInvoiceRawQueryV1,
		exactPaidReservationRawQueryV1, exactPaidSuffixPolicyRawQueryV1,
		exactPaidExistingAllocationsRawQueryV1,
		exactPaidActiveDeliveryAttemptsRawQueryV1, exactPaidDeliveriesRawQueryV1,
		exactPaidUnpublishedOutboxRawQueryV1, exactPaidFulfillmentHoldRawQueryV1,
		exactPaidQuorumEvidenceRereadQueryV1, exactPaidTransactionAttestationRereadQueryV1,
		exactPaidManifestRevocationRereadQueryV1, exactPaidActivationRevocationRereadQueryV1,
	}
	return append([]string(nil), queries...)
}

func canonicalExactPaidProductionQueryOrderV1() bool {
	queries := exactPaidLockedFactsProductionQueryOrderV1()
	copyOfQueries := append([]string(nil), queries...)
	sort.Strings(copyOfQueries)
	for index := 1; index < len(copyOfQueries); index++ {
		if copyOfQueries[index-1] == copyOfQueries[index] {
			return false
		}
	}
	return len(queries) == 39
}
