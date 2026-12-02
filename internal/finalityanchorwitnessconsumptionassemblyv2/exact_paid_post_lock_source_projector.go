package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

type exactPaidPostLockDecisionV1 uint8

const (
	exactPaidPostLockRefusedV1 exactPaidPostLockDecisionV1 = iota
	exactPaidPostLockContainmentRequiredV1
	exactPaidPostLockFreshSourceEligibleV1
)

var errExactPaidPostLockSourceProjectorV1 = errors.New("exact-paid post-lock source projection refused")

var exactPaidMissingOwnerSlotsV1 = [...]string{
	"owner_clock",
	"allocation_id",
	"history_detected_id", "history_confirming_id", "history_paid_id",
	"outbox_detected_id", "outbox_confirming_id", "outbox_paid_id",
	"event_detected_id", "event_confirming_id", "event_paid_id",
	"hold_id", "fulfillment_ack_id",
}

type exactPaidPostLockValidityBoundsV1 struct {
	ManifestAFrom, ManifestAUntil     time.Time
	ManifestBFrom, ManifestBUntil     time.Time
	AttestationFrom, AttestationUntil time.Time
	RequestFrom, RequestUntil         time.Time
	ComplianceFrom, ComplianceUntil   time.Time
	ReservationFrom, ReservationUntil time.Time
}

// exactPaidPostLockSourceProjectionV1 is deterministic source material only.
// A26 owns the clock, A28 owns identities, and A30 owns write materialization.
type exactPaidPostLockSourceProjectionV1 struct {
	Decision                         exactPaidPostLockDecisionV1
	BusinessRootID                   string
	EffectID                         string
	IntentID                         string
	InvoiceBefore                    schema56projection.ExactPaidInvoiceAuthoritySnapshotV1
	PaymentID                        string
	ExternalOrderID                  string
	ReservationID                    schema56projection.UUID
	BlockchainTransactionID          schema56projection.UUID
	FinalityDecisionID               schema56projection.UUID
	WalletComplianceCheckID          schema56projection.UUID
	DiscoveryBatchID                 schema56projection.UUID
	DiscoveryProvenanceTransactionID schema56projection.UUID
	DiscoveryAggregationID           schema56projection.UUID
	DiscoveryPromotionID             schema56projection.UUID
	ActivationAttestationID          schema56projection.UUID
	TxID                             string
	EventIndex                       int32
	BlockNumber                      int64
	BlockTimestamp                   time.Time
	TransactionFirstSeenAt           time.Time
	TransactionAmountAtomic          string
	CanonicalEvidenceSHA256          string
	MatchEvidenceSHA256              string
	Validity                         exactPaidPostLockValidityBoundsV1
	MissingOwnerSlots                []string
}

func exactPaidProjectionUUIDV1(value pgtype.UUID) (schema56projection.UUID, error) {
	if !value.Valid {
		return schema56projection.UUID{}, errExactPaidPostLockSourceProjectorV1
	}
	return schema56projection.UUID(value.Bytes), nil
}

func exactPaidProjectionOptionalUUIDV1(value pgtype.UUID) schema56projection.OptionalUUID {
	return schema56projection.OptionalUUID{Value: schema56projection.UUID(value.Bytes), Valid: value.Valid}
}

func exactPaidProjectionOptionalTextV1(value pgtype.Text) schema56projection.OptionalText {
	return schema56projection.OptionalText{Value: value.String, Valid: value.Valid}
}

func exactPaidProjectionOptionalTimestampV1(value pgtype.Timestamptz) schema56projection.OptionalTimestamp {
	return schema56projection.OptionalTimestamp{Value: value.Time, Valid: value.Valid}
}

func exactPaidProjectionNumericTextV1(value pgtype.Numeric) (string, error) {
	if !value.Valid || value.Int == nil || value.NaN || value.InfinityModifier != pgtype.Finite {
		return "", errExactPaidPostLockSourceProjectorV1
	}
	driverValue, err := value.Value()
	if err != nil {
		return "", errExactPaidPostLockSourceProjectorV1
	}
	text, ok := driverValue.(string)
	if !ok || text == "" {
		return "", errExactPaidPostLockSourceProjectorV1
	}
	return text, nil
}

func exactPaidProjectionFixedDecimal18V1(value pgtype.Numeric) (string, error) {
	if !value.Valid || value.Int == nil || value.Int.Sign() < 0 || value.NaN || value.InfinityModifier != pgtype.Finite {
		return "", errExactPaidPostLockSourceProjectorV1
	}
	scaled := new(big.Int).Set(value.Int)
	shift := int64(value.Exp) + 18
	if shift >= 0 {
		scaled.Mul(scaled, new(big.Int).Exp(big.NewInt(10), big.NewInt(shift), nil))
	} else {
		divisor := new(big.Int).Exp(big.NewInt(10), big.NewInt(-shift), nil)
		quotient, remainder := new(big.Int), new(big.Int)
		quotient.QuoRem(scaled, divisor, remainder)
		if remainder.Sign() != 0 {
			return "", errExactPaidPostLockSourceProjectorV1
		}
		scaled = quotient
	}
	digits := scaled.String()
	if len(digits) <= 18 {
		digits = strings.Repeat("0", 19-len(digits)) + digits
	}
	point := len(digits) - 18
	return digits[:point] + "." + digits[point:], nil
}

func exactPaidInvoiceBeforeProjectionV1(value exactPaidInvoiceRawV1) (schema56projection.ExactPaidInvoiceAuthoritySnapshotV1, error) {
	id, err := exactPaidProjectionUUIDV1(value.ID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	paymentIntentID, err := exactPaidProjectionUUIDV1(value.PaymentIntentID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	merchantID, err := exactPaidProjectionUUIDV1(value.MerchantID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	storeID, err := exactPaidProjectionUUIDV1(value.StoreID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	walletID, err := exactPaidProjectionUUIDV1(value.WalletID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	chainAssetID, err := exactPaidProjectionUUIDV1(value.ChainAssetID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	exchangeRateQuoteID, err := exactPaidProjectionUUIDV1(value.ExchangeRateQuoteID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	numericValues := [...]pgtype.Numeric{
		value.BasePaymentAmount, value.ExpectedPaymentAmount, value.ReceivedPaymentAmount,
		value.ConfirmedPaymentAmount, value.BaseAmountAtomic, value.ExpectedAmountAtomic,
		value.ReceivedAmountAtomic, value.ConfirmedAmountAtomic, value.ExchangeRate,
	}
	numerics := make([]string, len(numericValues))
	for index, numeric := range numericValues {
		numerics[index], err = exactPaidProjectionNumericTextV1(numeric)
		if err != nil {
			return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
		}
	}
	for _, index := range []int{0, 1, 2, 3, 8} {
		numerics[index], err = exactPaidProjectionFixedDecimal18V1(numericValues[index])
		if err != nil {
			return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
		}
	}
	return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{
		ID: id, InvoiceNo: value.InvoiceNo, PaymentIntentID: paymentIntentID, AttemptNo: value.AttemptNo,
		SupersedesInvoiceID: exactPaidProjectionOptionalUUIDV1(value.SupersedesInvoiceID),
		ReissueReason:       exactPaidProjectionOptionalTextV1(value.ReissueReason),
		MerchantID:          merchantID, StoreID: storeID, WalletID: walletID, ChainAssetID: chainAssetID,
		Network: value.Network, Asset: value.Asset, TokenContract: value.TokenContract, AssetDecimals: value.AssetDecimals,
		BasePaymentAmount: numerics[0], ExpectedPaymentAmount: numerics[1], ReceivedPaymentAmount: numerics[2], ConfirmedPaymentAmount: numerics[3],
		BaseAmountAtomic: numerics[4], ExpectedAmountAtomic: numerics[5], ReceivedAmountAtomic: numerics[6], ConfirmedAmountAtomic: numerics[7],
		PaymentAddress: value.PaymentAddress, PaymentAddressCanonical: bytes.Clone(value.PaymentAddressCanonical),
		ExchangeRateQuoteID: exchangeRateQuoteID, ExchangeRate: numerics[8], RateSource: value.RateSource,
		QuoteValidUntilAtCreation: value.QuoteValidUntilAtCreation, Status: value.Status, FundingOutcome: value.FundingOutcome,
		ReviewRequired: value.ReviewRequired, InvoiceVersion: value.InvoiceVersion, CreatedAt: value.CreatedAt,
		DetectedAt: exactPaidProjectionOptionalTimestampV1(value.DetectedAt), PaidAt: exactPaidProjectionOptionalTimestampV1(value.PaidAt),
		ExpiresAt: value.ExpiresAt, ExpiredAt: exactPaidProjectionOptionalTimestampV1(value.ExpiredAt),
		CancelledAt: exactPaidProjectionOptionalTimestampV1(value.CancelledAt), MatchingUntil: value.MatchingUntil,
		ReuseAfter: value.ReuseAfter, UpdatedAt: value.UpdatedAt,
	}, nil
}

func exactPaidProjectionNumericZeroV1(value pgtype.Numeric) bool {
	return value.Valid && value.Int != nil && !value.NaN && value.InfinityModifier == pgtype.Finite && value.Int.Sign() == 0
}

func exactPaidProjectionNumericEqualV1(left, right pgtype.Numeric) bool {
	leftText, leftErr := exactPaidProjectionNumericTextV1(left)
	rightText, rightErr := exactPaidProjectionNumericTextV1(right)
	if leftErr != nil || rightErr != nil {
		return false
	}
	leftNumber, leftOK := new(big.Rat).SetString(leftText)
	rightNumber, rightOK := new(big.Rat).SetString(rightText)
	return leftOK && rightOK && leftNumber.Cmp(rightNumber) == 0
}

func exactPaidTerminalPostLockSourceV1(value exactPaidLockedFactsRawV1) bool {
	invoice := value.invoice
	total, totalErr := sumExactPaidAllocationSetAfterLockV1(value.allocations)
	return totalErr != nil || invoice.Status != "PENDING" || invoice.FundingOutcome != "NONE" || invoice.ReviewRequired ||
		!exactPaidProjectionNumericZeroV1(invoice.ReceivedPaymentAmount) || !exactPaidProjectionNumericZeroV1(invoice.ConfirmedPaymentAmount) ||
		!exactPaidProjectionNumericZeroV1(invoice.ReceivedAmountAtomic) || !exactPaidProjectionNumericZeroV1(invoice.ConfirmedAmountAtomic) ||
		invoice.DetectedAt.Valid || invoice.PaidAt.Valid || invoice.ExpiredAt.Valid || invoice.CancelledAt.Valid ||
		len(value.allocations) != 0 || total.Sign() != 0 || len(value.deliveryAttempts) != 0 || len(value.deliveries) != 0 ||
		len(value.outbox) != 0 || len(value.fulfillmentHolds) != 0 ||
		len(value.workflowReceipts) != 0 || len(value.consumerAcks) != 0
}

func exactPaidHasCompetingActivationV1(input exactPaidCompleteLockedFactsPGV1) bool {
	revoked := make(map[[16]byte]bool, len(input.reread.samePairRevocations))
	for _, revocation := range input.reread.samePairRevocations {
		if revocation.AttestationID.Valid {
			revoked[revocation.AttestationID.Bytes] = true
		}
	}
	selected := input.reread.raw.activationAttestation.id
	blockTime := input.reread.raw.transaction.blockTimestamp
	for _, candidate := range input.reread.samePairActivations {
		attestation := candidate.attestation
		if !attestation.id.Valid || attestation.id.Bytes == selected.Bytes || candidate.request.status != "ATTESTED" || revoked[attestation.id.Bytes] {
			continue
		}
		if !blockTime.Before(attestation.validFrom) && !blockTime.After(attestation.validUntil) {
			return true
		}
	}
	return false
}

func exactPaidPostLockSupplementRequiresContainmentV1(input exactPaidCompleteLockedFactsPGV1) (bool, error) {
	source := input.reread.raw
	decision := source.decision
	transaction := source.transaction
	if !decision.id.Valid || !decision.decidedAt.Valid || !transaction.id.Valid {
		return false, errExactPaidPostLockSourceProjectorV1
	}
	containment := len(source.manifestRevocations) != 0 || len(source.activationRevocations) != 0 ||
		len(input.reread.samePairRevocations) != 0 || exactPaidHasCompetingActivationV1(input) ||
		len(input.reread.targetHistory) != 0 || len(input.reread.targetLogicalOutbox) != 0
	for _, value := range source.transactionEvidence {
		if !value.ID.Valid || value.CreatedAt.Before(decision.decidedAt.Time) {
			return false, errExactPaidPostLockSourceProjectorV1
		}
		switch value.ObservationResult {
		case "PRESENT":
			if !value.ReceiptSuccess.Valid || !value.ReceiptSuccess.Bool ||
				!bytes.Equal(value.EventFingerprint, decision.agreedEventFingerprintSHA256) {
				containment = true
			}
		case "NOT_FOUND":
			if value.SolidifiedHeadNumber >= transaction.blockNumber+int64(source.finalityPolicy.notFoundSolidifiedMarginBlocks) {
				containment = true
			}
		default:
			return false, errExactPaidPostLockSourceProjectorV1
		}
	}
	return containment, nil
}

// projectExactPaidPostLockSourceV1 accepts only the combined loader result, so
// no caller can project from the first lock image without completing A25.
func projectExactPaidPostLockSourceV1(input exactPaidCompleteLockedFactsPGV1) (exactPaidPostLockSourceProjectionV1, error) {
	if !sameExactPaidLockedFactsForPostLockV1(input.locked, input.reread.raw) {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}
	source := input.reread.raw
	invoice := source.invoice
	intent := source.paymentIntent
	transaction := source.transaction

	envelope, envelopeErr := parseCanonicalExactPaidProtectedEffectEnvelopeV1(source.carrier.payloadRaw)
	if envelopeErr != nil {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}
	payload, payloadErr := envelope.effectPayloadV1()
	locator, locatorErr := envelope.locatorV1()
	if payloadErr != nil || locatorErr != nil {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}
	payloadFields, payloadFieldsErr := payload.FieldsV2()
	locatorFields, locatorFieldsErr := locator.fieldsV1()
	if payloadFieldsErr != nil || locatorFieldsErr != nil || !source.businessRoot.active ||
		source.businessRoot.runtimeMode != "WORKFLOW_AUTHORITY" || source.businessRoot.businessRootID != payloadFields.BusinessRootID ||
		payloadFields.EffectID != source.ownerSource.effectID || payloadFields.EffectID != source.carrier.effectID ||
		payloadFields.IntentID != source.ownerSource.durableIntentID || payloadFields.IntentID != source.carrier.intentID ||
		locatorFields.IntentID != source.ownerSource.durableIntentID || !invoice.ID.Valid ||
		locatorFields.InvoiceID != schema56projection.UUID(invoice.ID.Bytes) || locatorFields.ExpectedInvoiceVersion != invoice.InvoiceVersion {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}

	if exactPaidTerminalPostLockSourceV1(source) || transaction.matchStatus != "UNMATCHED" {
		return exactPaidPostLockSourceProjectionV1{Decision: exactPaidPostLockContainmentRequiredV1}, nil
	}
	if source.asset.status != "ACTIVE" || source.asset.network != invoice.Network || source.asset.assetCode != invoice.Asset ||
		source.asset.contractAddress != invoice.TokenContract || source.asset.decimals != invoice.AssetDecimals ||
		transaction.transactionStatus != "SUCCESS" || transaction.confirmationStatus != "CONFIRMED" || transaction.finalityStatus != "SATISFIED" ||
		source.finalityPolicy.status != "ACTIVE" || source.decision.status != "SATISFIED" || source.decision.revokedAt.Valid ||
		source.aggregation.status != "COMMITTED" || source.promotion.status != "PROMOTED" || source.provenance.activationAttribution != "EXACT" ||
		source.activationRequest.status != "ATTESTED" || source.wallet.Status != "ACTIVE" || source.wallet.HealthStatus != "HEALTHY" ||
		source.wallet.OwnershipStatus != "VERIFIED" || source.wallet.ComplianceStatus != "CLEAR" || source.wallet.QuarantinedAt.Valid ||
		source.compliance.Result != "CLEAR" || source.compliance.ErrorCode.Valid || source.storeWallet.Status != "ACTIVE" ||
		source.store.Status != "ACTIVE" || source.merchant.Status != "ACTIVE" || source.suffixPolicy.Status != "ACTIVE" || source.reservation.ReleasedAt.Valid ||
		len(source.providerGroups) != 2 || len(source.providers) != 2 || len(source.providerEndpoints) != 2 ||
		len(source.observationGroups) != 2 || len(source.manifests) != 2 || input.reread.legacyConflict {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}
	if err := validateExactPaidLegacyDiscoveryRawV1(source.asset, transaction, source.providerGroups, source.providers, source.providerEndpoints, source.legacyDiscovery); err != nil {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}
	if !intent.ID.Valid || !intent.CurrentInvoiceID.Valid || intent.CurrentInvoiceID.Bytes != invoice.ID.Bytes || invoice.PaymentIntentID.Bytes != intent.ID.Bytes ||
		invoice.MerchantID.Bytes != intent.MerchantID.Bytes || invoice.StoreID.Bytes != intent.StoreID.Bytes ||
		invoice.MerchantID.Bytes != source.merchant.ID.Bytes || invoice.StoreID.Bytes != source.store.ID.Bytes ||
		invoice.WalletID.Bytes != source.wallet.ID.Bytes || invoice.ChainAssetID.Bytes != source.asset.id.Bytes ||
		source.wallet.ChainAssetID.Bytes != source.asset.id.Bytes || source.wallet.MerchantID.Bytes != invoice.MerchantID.Bytes ||
		source.store.MerchantID.Bytes != invoice.MerchantID.Bytes || source.storeWallet.StoreID.Bytes != invoice.StoreID.Bytes ||
		source.storeWallet.WalletID.Bytes != invoice.WalletID.Bytes || source.reservation.InvoiceID.Bytes != invoice.ID.Bytes ||
		source.reservation.StoreID.Bytes != invoice.StoreID.Bytes || source.reservation.WalletID.Bytes != invoice.WalletID.Bytes ||
		source.reservation.ChainAssetID.Bytes != invoice.ChainAssetID.Bytes || transaction.chainAssetID.Bytes != invoice.ChainAssetID.Bytes ||
		source.decision.blockchainTransactionID.Bytes != transaction.id.Bytes || source.provenance.blockchainTransactionID.Bytes != transaction.id.Bytes ||
		!bytes.Equal(transaction.toAddressCanonical, invoice.PaymentAddressCanonical) || !bytes.Equal(source.wallet.AddressCanonical, invoice.PaymentAddressCanonical) ||
		transaction.toAddress != invoice.PaymentAddress || source.wallet.Address != invoice.PaymentAddress ||
		!exactPaidProjectionNumericEqualV1(transaction.amountAtomic, invoice.ExpectedAmountAtomic) ||
		!exactPaidProjectionNumericEqualV1(source.reservation.ExpectedAmountAtomic, invoice.ExpectedAmountAtomic) ||
		!bytes.Equal(source.provenance.canonicalEvidenceSHA256, transaction.canonicalEvidenceDigestSHA256) ||
		!source.provenance.aggregationID.Valid || source.provenance.aggregationID.Bytes != source.aggregation.id.Bytes ||
		!source.promotion.id.Valid || source.promotion.aggregationID.Bytes != source.aggregation.id.Bytes ||
		!source.provenance.activationAttestationID.Valid || source.provenance.activationAttestationID.Bytes != source.activationAttestation.id.Bytes {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}
	if source.manifests[0].validUntil.IsZero() || source.manifests[1].validUntil.IsZero() ||
		source.activationAttestation.validFrom.IsZero() || !source.activationAttestation.validUntil.After(source.activationAttestation.validFrom) ||
		source.activationRequest.validFrom.IsZero() || !source.activationRequest.validUntil.After(source.activationRequest.validFrom) ||
		!source.compliance.ValidUntil.After(source.compliance.CheckedAt) || source.reservation.ExpiresAt.IsZero() {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}
	containment, err := exactPaidPostLockSupplementRequiresContainmentV1(input)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	if !containment && len(input.reread.legacyMatchEvidence) != 32 {
		return exactPaidPostLockSourceProjectionV1{}, errExactPaidPostLockSourceProjectorV1
	}

	invoiceBefore, err := exactPaidInvoiceBeforeProjectionV1(invoice)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	reservationID, err := exactPaidProjectionUUIDV1(source.reservation.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	transactionID, err := exactPaidProjectionUUIDV1(transaction.id)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	decisionID, err := exactPaidProjectionUUIDV1(source.decision.id)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	complianceID, err := exactPaidProjectionUUIDV1(source.compliance.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	discoveryBatchID, err := exactPaidProjectionUUIDV1(source.legacyDiscovery.Batch.BatchID)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	aggregationID, err := exactPaidProjectionUUIDV1(source.aggregation.id)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	promotionID, err := exactPaidProjectionUUIDV1(source.promotion.id)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	attestationID, err := exactPaidProjectionUUIDV1(source.activationAttestation.id)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	amountAtomic, err := exactPaidProjectionNumericTextV1(transaction.amountAtomic)
	if err != nil {
		return exactPaidPostLockSourceProjectionV1{}, err
	}
	result := exactPaidPostLockSourceProjectionV1{
		Decision:       exactPaidPostLockFreshSourceEligibleV1,
		BusinessRootID: source.businessRoot.businessRootID, EffectID: source.ownerSource.effectID, IntentID: source.ownerSource.durableIntentID,
		InvoiceBefore: invoiceBefore, PaymentID: intent.PaymentID, ExternalOrderID: intent.ExternalOrderID,
		ReservationID: reservationID, BlockchainTransactionID: transactionID, FinalityDecisionID: decisionID,
		WalletComplianceCheckID: complianceID, DiscoveryBatchID: discoveryBatchID,
		DiscoveryProvenanceTransactionID: transactionID, DiscoveryAggregationID: aggregationID,
		DiscoveryPromotionID: promotionID, ActivationAttestationID: attestationID,
		TxID: transaction.txID, EventIndex: transaction.eventIndex, BlockNumber: transaction.blockNumber,
		BlockTimestamp: transaction.blockTimestamp, TransactionFirstSeenAt: transaction.firstSeenAt,
		TransactionAmountAtomic: amountAtomic, CanonicalEvidenceSHA256: hex.EncodeToString(transaction.canonicalEvidenceDigestSHA256),
		MatchEvidenceSHA256: hex.EncodeToString(input.reread.legacyMatchEvidence),
		Validity: exactPaidPostLockValidityBoundsV1{
			ManifestAFrom: source.manifests[0].approvedAt, ManifestAUntil: source.manifests[0].validUntil,
			ManifestBFrom: source.manifests[1].approvedAt, ManifestBUntil: source.manifests[1].validUntil,
			AttestationFrom: source.activationAttestation.validFrom, AttestationUntil: source.activationAttestation.validUntil,
			RequestFrom: source.activationRequest.validFrom, RequestUntil: source.activationRequest.validUntil,
			ComplianceFrom: source.compliance.CheckedAt, ComplianceUntil: source.compliance.ValidUntil,
			ReservationFrom: source.reservation.ReservedAt, ReservationUntil: source.reservation.ExpiresAt,
		},
		MissingOwnerSlots: append([]string(nil), exactPaidMissingOwnerSlotsV1[:]...),
	}
	if containment {
		result.Decision = exactPaidPostLockContainmentRequiredV1
	}
	return result, nil
}
