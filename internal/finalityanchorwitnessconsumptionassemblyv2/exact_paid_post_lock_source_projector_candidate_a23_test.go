package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

const exactPaidPostLockSourceProjectorCandidateA23V1 = "A23_TEST_ONLY_A22_RAW_TO_FRESH_EXACT_SOURCE_PROJECTION_V1"

type exactPaidPostLockDecisionCandidateA23V1 uint8

const (
	exactPaidPostLockRefusedCandidateA23V1 exactPaidPostLockDecisionCandidateA23V1 = iota
	exactPaidPostLockContainmentRequiredCandidateA23V1
	exactPaidPostLockFreshExactSourceEligibleCandidateA23V1
)

var exactPaidMissingOwnerSlotsCandidateA23V1 = [...]string{
	"owner_clock",
	"allocation_id",
	"history_detected_id", "history_confirming_id", "history_paid_id",
	"outbox_detected_id", "outbox_confirming_id", "outbox_paid_id",
	"event_detected_id", "event_confirming_id", "event_paid_id",
	"hold_id", "fulfillment_ack_id",
}

type exactPaidPostLockValidityBoundsCandidateA23V1 struct {
	ManifestAFrom    time.Time
	ManifestAUntil   time.Time
	ManifestBFrom    time.Time
	ManifestBUntil   time.Time
	AttestationFrom  time.Time
	AttestationUntil time.Time
	RequestFrom      time.Time
	RequestUntil     time.Time
	ComplianceFrom   time.Time
	ComplianceUntil  time.Time
	ReservationFrom  time.Time
	ReservationUntil time.Time
}

// exactPaidPostLockSourceProjectionCandidateA23V1 contains only deterministic
// source facts. It is not a PAID row, generation plan, write authorization, or
// proof of the still-unassigned mandatory final reread.
type exactPaidPostLockSourceProjectionCandidateA23V1 struct {
	Decision                         exactPaidPostLockDecisionCandidateA23V1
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
	Validity                         exactPaidPostLockValidityBoundsCandidateA23V1
	MissingOwnerSlots                []string
}

var errExactPaidPostLockSourceProjectorCandidateA23V1 = errors.New("exact-paid A23 post-lock source projection refused")

func exactPaidUUIDProjectionCandidateA23V1(value pgtype.UUID) (schema56projection.UUID, error) {
	if !value.Valid {
		return schema56projection.UUID{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	return schema56projection.UUID(value.Bytes), nil
}

func exactPaidOptionalUUIDProjectionCandidateA23V1(value pgtype.UUID) schema56projection.OptionalUUID {
	return schema56projection.OptionalUUID{Value: schema56projection.UUID(value.Bytes), Valid: value.Valid}
}

func exactPaidOptionalTextProjectionCandidateA23V1(value pgtype.Text) schema56projection.OptionalText {
	return schema56projection.OptionalText{Value: value.String, Valid: value.Valid}
}

func exactPaidOptionalTimestampProjectionCandidateA23V1(value pgtype.Timestamptz) schema56projection.OptionalTimestamp {
	return schema56projection.OptionalTimestamp{Value: value.Time, Valid: value.Valid}
}

func exactPaidNumericTextProjectionCandidateA23V1(value pgtype.Numeric) (string, error) {
	if !value.Valid || value.Int == nil || value.NaN || value.InfinityModifier != pgtype.Finite {
		return "", errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	driverValue, err := value.Value()
	if err != nil {
		return "", errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	text, ok := driverValue.(string)
	if !ok || text == "" {
		return "", errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	return text, nil
}

func exactPaidFixedDecimal18ProjectionCandidateA23V1(value pgtype.Numeric) (string, error) {
	if !value.Valid || value.Int == nil || value.Int.Sign() < 0 || value.NaN || value.InfinityModifier != pgtype.Finite {
		return "", errExactPaidPostLockSourceProjectorCandidateA23V1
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
			return "", errExactPaidPostLockSourceProjectorCandidateA23V1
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

func exactPaidInvoiceBeforeProjectionCandidateA23V1(value exactPaidInvoiceRawCandidateA12V1) (schema56projection.ExactPaidInvoiceAuthoritySnapshotV1, error) {
	id, err := exactPaidUUIDProjectionCandidateA23V1(value.ID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	paymentIntentID, err := exactPaidUUIDProjectionCandidateA23V1(value.PaymentIntentID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	merchantID, err := exactPaidUUIDProjectionCandidateA23V1(value.MerchantID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	storeID, err := exactPaidUUIDProjectionCandidateA23V1(value.StoreID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	walletID, err := exactPaidUUIDProjectionCandidateA23V1(value.WalletID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	chainAssetID, err := exactPaidUUIDProjectionCandidateA23V1(value.ChainAssetID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	exchangeRateQuoteID, err := exactPaidUUIDProjectionCandidateA23V1(value.ExchangeRateQuoteID)
	if err != nil {
		return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
	}
	numerics := make([]string, 9)
	for index, numeric := range []pgtype.Numeric{
		value.BasePaymentAmount, value.ExpectedPaymentAmount, value.ReceivedPaymentAmount,
		value.ConfirmedPaymentAmount, value.BaseAmountAtomic, value.ExpectedAmountAtomic,
		value.ReceivedAmountAtomic, value.ConfirmedAmountAtomic, value.ExchangeRate,
	} {
		numerics[index], err = exactPaidNumericTextProjectionCandidateA23V1(numeric)
		if err != nil {
			return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
		}
	}
	for _, index := range []int{0, 1, 2, 3, 8} {
		numerics[index], err = exactPaidFixedDecimal18ProjectionCandidateA23V1([]pgtype.Numeric{
			value.BasePaymentAmount, value.ExpectedPaymentAmount, value.ReceivedPaymentAmount,
			value.ConfirmedPaymentAmount, value.BaseAmountAtomic, value.ExpectedAmountAtomic,
			value.ReceivedAmountAtomic, value.ConfirmedAmountAtomic, value.ExchangeRate,
		}[index])
		if err != nil {
			return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{}, err
		}
	}
	return schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{
		ID: id, InvoiceNo: value.InvoiceNo, PaymentIntentID: paymentIntentID, AttemptNo: value.AttemptNo,
		SupersedesInvoiceID: exactPaidOptionalUUIDProjectionCandidateA23V1(value.SupersedesInvoiceID),
		ReissueReason:       exactPaidOptionalTextProjectionCandidateA23V1(value.ReissueReason),
		MerchantID:          merchantID, StoreID: storeID, WalletID: walletID, ChainAssetID: chainAssetID,
		Network: value.Network, Asset: value.Asset, TokenContract: value.TokenContract, AssetDecimals: value.AssetDecimals,
		BasePaymentAmount: numerics[0], ExpectedPaymentAmount: numerics[1], ReceivedPaymentAmount: numerics[2], ConfirmedPaymentAmount: numerics[3],
		BaseAmountAtomic: numerics[4], ExpectedAmountAtomic: numerics[5], ReceivedAmountAtomic: numerics[6], ConfirmedAmountAtomic: numerics[7],
		PaymentAddress: value.PaymentAddress, PaymentAddressCanonical: bytes.Clone(value.PaymentAddressCanonical),
		ExchangeRateQuoteID: exchangeRateQuoteID, ExchangeRate: numerics[8], RateSource: value.RateSource,
		QuoteValidUntilAtCreation: value.QuoteValidUntilAtCreation, Status: value.Status, FundingOutcome: value.FundingOutcome,
		ReviewRequired: value.ReviewRequired, InvoiceVersion: value.InvoiceVersion, CreatedAt: value.CreatedAt,
		DetectedAt: exactPaidOptionalTimestampProjectionCandidateA23V1(value.DetectedAt), PaidAt: exactPaidOptionalTimestampProjectionCandidateA23V1(value.PaidAt),
		ExpiresAt: value.ExpiresAt, ExpiredAt: exactPaidOptionalTimestampProjectionCandidateA23V1(value.ExpiredAt),
		CancelledAt: exactPaidOptionalTimestampProjectionCandidateA23V1(value.CancelledAt), MatchingUntil: value.MatchingUntil,
		ReuseAfter: value.ReuseAfter, UpdatedAt: value.UpdatedAt,
	}, nil
}

func exactPaidTerminalSourceCandidateA23V1(invoice exactPaidInvoiceRawCandidateA12V1, a15 exactPaidA15RetainedPrefixV1) bool {
	return invoice.Status != "PENDING" || invoice.FundingOutcome != "NONE" || invoice.ReviewRequired ||
		!exactPaidNumericZeroCandidateA12V1(invoice.ReceivedPaymentAmount) || !exactPaidNumericZeroCandidateA12V1(invoice.ConfirmedPaymentAmount) ||
		!exactPaidNumericZeroCandidateA12V1(invoice.ReceivedAmountAtomic) || !exactPaidNumericZeroCandidateA12V1(invoice.ConfirmedAmountAtomic) ||
		invoice.DetectedAt.Valid || invoice.PaidAt.Valid || invoice.ExpiredAt.Valid || invoice.CancelledAt.Valid ||
		len(a15.A14.Allocations) != 0 || a15.A14.Total == nil || a15.A14.Total.Sign() != 0 ||
		len(a15.Attempts) != 0 || len(a15.Deliveries) != 0 || len(a15.Outbox) != 0 || len(a15.Holds) != 0
}

func projectExactPaidPostLockSourceCandidateA23V1(input exactPaidBusinessRootHandleCandidateA22ResultV1) (exactPaidPostLockSourceProjectionCandidateA23V1, error) {
	money := input.Prefix.Money
	a15 := money.A15
	a14 := a15.A14
	a13 := a14.A13
	a12 := a13.A12
	a11 := a12.A11
	a10 := a11.A10
	invoice := a12.Invoice
	intent := a12.Intent
	transaction := money.Transaction

	root, effect, handleErr := input.Anchor.Handle.FieldsV2()
	stored, storedErr := input.Anchor.Stored.FieldsV2()
	consumed, consumedErr := input.Anchor.Consumed.FieldsV2()
	envelope, envelopeErr := parseCanonicalExactPaidProtectedEffectEnvelopeV1(input.Prefix.Carrier.PayloadRaw)
	if handleErr != nil || storedErr != nil || consumedErr != nil || envelopeErr != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	payload, payloadErr := envelope.effectPayloadV1()
	locator, locatorErr := envelope.locatorV1()
	if payloadErr != nil || locatorErr != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	payloadFields, payloadFieldsErr := payload.FieldsV2()
	locatorFields, locatorFieldsErr := locator.fieldsV1()
	if payloadFieldsErr != nil || locatorFieldsErr != nil || input.Session == "" || input.Session != input.Binding.DatabaseRole ||
		!input.Binding.Active || input.Binding.RuntimeMode != "WORKFLOW_AUTHORITY" || root != input.Binding.BusinessRootID ||
		effect != input.Prefix.OwnerSource.EffectID || effect != stored.EffectID || effect != consumed.EffectID ||
		stored.IntentID != consumed.IntentID || payloadFields.BusinessRootID != root || payloadFields.EffectID != effect ||
		payloadFields.IntentID != stored.IntentID || locatorFields.IntentID != stored.IntentID ||
		!invoice.ID.Valid || locatorFields.InvoiceID != schema56projection.UUID(invoice.ID.Bytes) || locatorFields.ExpectedInvoiceVersion != invoice.InvoiceVersion {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}

	if exactPaidTerminalSourceCandidateA23V1(invoice, a15) || transaction.MatchStatus != "UNMATCHED" {
		return exactPaidPostLockSourceProjectionCandidateA23V1{Decision: exactPaidPostLockContainmentRequiredCandidateA23V1}, nil
	}
	if money.Asset.Status != "ACTIVE" || money.Asset.Network != invoice.Network || money.Asset.AssetCode != invoice.Asset ||
		money.Asset.ContractAddress != invoice.TokenContract || money.Asset.Decimals != invoice.AssetDecimals ||
		transaction.TransactionStatus != "SUCCESS" || transaction.ConfirmationStatus != "CONFIRMED" || transaction.FinalityStatus != "SATISFIED" ||
		money.FinalityPolicy.Status != "ACTIVE" || money.FinalityDecision.Status != "SATISFIED" || money.FinalityDecision.RevokedAt.Valid ||
		a10.Aggregation.Status != "COMMITTED" || a10.Promotion.Status != "PROMOTED" || a10.Provenance.ActivationAttribution != "EXACT" ||
		a11.Request.Status != "ATTESTED" || a11.Wallet.Status != "ACTIVE" || a11.Wallet.HealthStatus != "HEALTHY" ||
		a11.Wallet.OwnershipStatus != "VERIFIED" || a11.Wallet.ComplianceStatus != "CLEAR" || a11.Wallet.QuarantinedAt.Valid ||
		a11.Compliance.Result != "CLEAR" || a11.Compliance.ErrorCode.Valid || a11.StoreWallet.Status != "ACTIVE" ||
		a11.Store.Status != "ACTIVE" || a11.Merchant.Status != "ACTIVE" || a13.Policy.Status != "ACTIVE" || a13.Reservation.ReleasedAt.Valid ||
		len(money.ProviderGroups) != 2 || len(money.Providers) != 2 || len(money.ProviderEndpoints) != 2 ||
		len(money.ObservationGroups) != 2 || len(money.ProviderManifests) != 2 {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	if err := exactPaidValidateA19TopologyV1(money.Asset, transaction, money.FinalityPolicy, money.FinalityDecision, money.ProviderGroups, money.Providers, money.ProviderEndpoints); err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	if err := validateExactPaidLegacyDiscoveryRawCandidateA29V1(
		money.Asset, transaction, money.ProviderGroups, money.Providers, money.ProviderEndpoints, money.LegacyDiscovery,
	); err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	if err := exactPaidValidateA19ObservationSetsV1(money.Asset, a10, money.ProviderGroups, money.ObservationGroups, money.ProviderManifests); err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	if err := exactPaidValidateA10BindingsV1(a10, a11.Attestation, a11.Request); err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	if !intent.ID.Valid || !intent.CurrentInvoiceID.Valid || intent.CurrentInvoiceID.Bytes != invoice.ID.Bytes || invoice.PaymentIntentID.Bytes != intent.ID.Bytes ||
		invoice.MerchantID.Bytes != intent.MerchantID.Bytes || invoice.StoreID.Bytes != intent.StoreID.Bytes ||
		invoice.MerchantID.Bytes != a11.Merchant.ID.Bytes || invoice.StoreID.Bytes != a11.Store.ID.Bytes ||
		invoice.WalletID.Bytes != a11.Wallet.ID.Bytes || invoice.ChainAssetID.Bytes != money.Asset.ID.Bytes ||
		a11.Wallet.ChainAssetID.Bytes != money.Asset.ID.Bytes || a11.Wallet.MerchantID.Bytes != invoice.MerchantID.Bytes ||
		a11.Store.MerchantID.Bytes != invoice.MerchantID.Bytes || a11.StoreWallet.StoreID.Bytes != invoice.StoreID.Bytes ||
		a11.StoreWallet.WalletID.Bytes != invoice.WalletID.Bytes || a13.Reservation.InvoiceID.Bytes != invoice.ID.Bytes ||
		a13.Reservation.StoreID.Bytes != invoice.StoreID.Bytes || a13.Reservation.WalletID.Bytes != invoice.WalletID.Bytes ||
		a13.Reservation.ChainAssetID.Bytes != invoice.ChainAssetID.Bytes || transaction.ChainAssetID.Bytes != invoice.ChainAssetID.Bytes ||
		money.FinalityDecision.BlockchainTransactionID.Bytes != transaction.ID.Bytes || a10.Provenance.BlockchainTransactionID.Bytes != transaction.ID.Bytes ||
		!bytes.Equal(transaction.ToAddressCanonical, invoice.PaymentAddressCanonical) || !bytes.Equal(a11.Wallet.AddressCanonical, invoice.PaymentAddressCanonical) ||
		transaction.ToAddress != invoice.PaymentAddress || a11.Wallet.Address != invoice.PaymentAddress ||
		!exactPaidNumericEqualCandidateA13V1(transaction.AmountAtomic, invoice.ExpectedAmountAtomic) ||
		!exactPaidNumericEqualCandidateA13V1(a13.Reservation.ExpectedAmountAtomic, invoice.ExpectedAmountAtomic) ||
		!bytes.Equal(a10.Provenance.CanonicalEvidenceSHA256, transaction.CanonicalEvidenceDigestSHA256) ||
		!a10.Provenance.AggregationID.Valid || a10.Provenance.AggregationID.Bytes != a10.Aggregation.ID.Bytes ||
		!a10.Promotion.ID.Valid || a10.Promotion.AggregationID.Bytes != a10.Aggregation.ID.Bytes ||
		!a10.Provenance.ActivationAttestationID.Valid || a10.Provenance.ActivationAttestationID.Bytes != a11.Attestation.ID.Bytes {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	if money.ProviderManifests[0].ValidUntil.IsZero() || money.ProviderManifests[1].ValidUntil.IsZero() ||
		a11.Attestation.ValidFrom.IsZero() || !a11.Attestation.ValidUntil.After(a11.Attestation.ValidFrom) ||
		a11.Request.ValidFrom.IsZero() || !a11.Request.ValidUntil.After(a11.Request.ValidFrom) ||
		!a11.Compliance.ValidUntil.After(a11.Compliance.CheckedAt) || a13.Reservation.ExpiresAt.IsZero() {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}

	invoiceBefore, err := exactPaidInvoiceBeforeProjectionCandidateA23V1(invoice)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	reservationID, err := exactPaidUUIDProjectionCandidateA23V1(a13.Reservation.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	transactionID, err := exactPaidUUIDProjectionCandidateA23V1(transaction.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	decisionID, err := exactPaidUUIDProjectionCandidateA23V1(money.FinalityDecision.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	complianceID, err := exactPaidUUIDProjectionCandidateA23V1(a11.Compliance.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	discoveryBatchID, err := exactPaidUUIDProjectionCandidateA23V1(money.LegacyDiscovery.Batch.BatchID)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	aggregationID, err := exactPaidUUIDProjectionCandidateA23V1(a10.Aggregation.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	promotionID, err := exactPaidUUIDProjectionCandidateA23V1(a10.Promotion.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	attestationID, err := exactPaidUUIDProjectionCandidateA23V1(a11.Attestation.ID)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	amountAtomic, err := exactPaidNumericTextProjectionCandidateA23V1(transaction.AmountAtomic)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, err
	}
	return exactPaidPostLockSourceProjectionCandidateA23V1{
		Decision:       exactPaidPostLockFreshExactSourceEligibleCandidateA23V1,
		BusinessRootID: root, EffectID: effect, IntentID: stored.IntentID, InvoiceBefore: invoiceBefore,
		PaymentID: intent.PaymentID, ExternalOrderID: intent.ExternalOrderID, ReservationID: reservationID,
		BlockchainTransactionID: transactionID, FinalityDecisionID: decisionID, WalletComplianceCheckID: complianceID,
		DiscoveryBatchID:                 discoveryBatchID,
		DiscoveryProvenanceTransactionID: transactionID, DiscoveryAggregationID: aggregationID,
		DiscoveryPromotionID: promotionID, ActivationAttestationID: attestationID,
		TxID: transaction.TxID, EventIndex: transaction.EventIndex, BlockNumber: transaction.BlockNumber,
		BlockTimestamp: transaction.BlockTimestamp, TransactionFirstSeenAt: transaction.FirstSeenAt,
		TransactionAmountAtomic: amountAtomic, CanonicalEvidenceSHA256: hex.EncodeToString(transaction.CanonicalEvidenceDigestSHA256),
		Validity: exactPaidPostLockValidityBoundsCandidateA23V1{
			ManifestAFrom: money.ProviderManifests[0].ApprovedAt, ManifestAUntil: money.ProviderManifests[0].ValidUntil,
			ManifestBFrom: money.ProviderManifests[1].ApprovedAt, ManifestBUntil: money.ProviderManifests[1].ValidUntil,
			AttestationFrom: a11.Attestation.ValidFrom, AttestationUntil: a11.Attestation.ValidUntil,
			RequestFrom: a11.Request.ValidFrom, RequestUntil: a11.Request.ValidUntil,
			ComplianceFrom: a11.Compliance.CheckedAt, ComplianceUntil: a11.Compliance.ValidUntil,
			ReservationFrom: a13.Reservation.ReservedAt, ReservationUntil: a13.Reservation.ExpiresAt,
		},
		MissingOwnerSlots: append([]string(nil), exactPaidMissingOwnerSlotsCandidateA23V1[:]...),
	}, nil
}

func TestExactPaidPostLockSourceProjectorCandidateA23ShapeV1(t *testing.T) {
	if exactPaidPostLockSourceProjectorCandidateA23V1 != "A23_TEST_ONLY_A22_RAW_TO_FRESH_EXACT_SOURCE_PROJECTION_V1" {
		t.Fatal("candidate A23 identity drifted")
	}
	if len(exactPaidMissingOwnerSlotsCandidateA23V1) != 13 {
		t.Fatalf("candidate A23 owner inventory has %d slots, want 13", len(exactPaidMissingOwnerSlotsCandidateA23V1))
	}
	seen := map[string]bool{}
	for _, slot := range exactPaidMissingOwnerSlotsCandidateA23V1 {
		if slot == "" || seen[slot] {
			t.Fatalf("candidate A23 owner slot inventory is empty or duplicated: %q", slot)
		}
		seen[slot] = true
	}
	if exactPaidPostLockRefusedCandidateA23V1 != 0 || exactPaidPostLockContainmentRequiredCandidateA23V1 == exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 {
		t.Fatal("candidate A23 decision inventory drifted")
	}
}

func TestExactPaidFixedDecimal18ProjectionCandidateA23V1(t *testing.T) {
	for _, test := range []struct {
		value pgtype.Numeric
		want  string
	}{
		{pgtype.Numeric{Int: big.NewInt(0), Exp: 0, Valid: true}, "0.000000000000000000"},
		{pgtype.Numeric{Int: big.NewInt(1000001), Exp: -6, Valid: true}, "1.000001000000000000"},
		{pgtype.Numeric{Int: big.NewInt(1), Exp: -18, Valid: true}, "0.000000000000000001"},
	} {
		got, err := exactPaidFixedDecimal18ProjectionCandidateA23V1(test.value)
		if err != nil || got != test.want {
			t.Fatalf("fixed decimal18 projection drifted: got=%q want=%q err=%v", got, test.want, err)
		}
	}
	if _, err := exactPaidFixedDecimal18ProjectionCandidateA23V1(pgtype.Numeric{Int: big.NewInt(1), Exp: -19, Valid: true}); !errors.Is(err, errExactPaidPostLockSourceProjectorCandidateA23V1) {
		t.Fatal("fixed decimal18 projection accepted precision below one atto-unit")
	}
}

func TestExactPaidPostLockSourceProjectorCandidateA23PureBoundaryV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_source_projector_candidate_a23_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "projectExactPaidPostLockSourceCandidateA23V1")
	for _, forbidden := range []string{
		"QueryRow(", ".Query(", ".Exec(", "clock_timestamp", "statement_timestamp", "time.Now(", "gen_random_uuid",
		"buildV28ExactPaidGenerationPlanV1", "mapV28ExactPaidSealedEffectInvoiceV1", "INSERT ", "UPDATE ", "DELETE ", ".Commit(", "go func(",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A23 projector contains forbidden mechanism %q", forbidden)
		}
	}
	for _, required := range []string{
		"input.Anchor.Handle.FieldsV2()", "input.Anchor.Stored.FieldsV2()", "input.Anchor.Consumed.FieldsV2()",
		"parseCanonicalExactPaidProtectedEffectEnvelopeV1", "exactPaidInvoiceBeforeProjectionCandidateA23V1",
		"exactPaidMissingOwnerSlotsCandidateA23V1",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("candidate A23 projector lost source-only anchor %q", required)
		}
	}
}

func TestExactPaidPostLockSourceProjectorCandidateA23PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock source projector A23 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA21V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	locked, err := acquireExactPaidBusinessRootHandleCandidateA22V1(t, ctx, transaction, keys, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	projection, err := projectExactPaidPostLockSourceCandidateA23V1(locked)
	if err != nil {
		t.Fatal(err)
	}
	if projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 ||
		projection.BusinessRootID != locked.Binding.BusinessRootID || projection.EffectID != locked.Prefix.OwnerSource.EffectID ||
		projection.InvoiceBefore.Status != "PENDING" || projection.InvoiceBefore.FundingOutcome != "NONE" ||
		projection.TransactionAmountAtomic != projection.InvoiceBefore.ExpectedAmountAtomic ||
		len(projection.CanonicalEvidenceSHA256) != sha256.Size*2 || len(projection.MissingOwnerSlots) != 13 {
		t.Fatalf("candidate A23 lost its source-only projection: %+v", projection)
	}

	splices := []struct {
		name   string
		mutate func(*exactPaidBusinessRootHandleCandidateA22ResultV1)
	}{
		{"binding root", func(value *exactPaidBusinessRootHandleCandidateA22ResultV1) {
			value.Binding.BusinessRootID = "root.other"
		}},
		{"invoice amount", func(value *exactPaidBusinessRootHandleCandidateA22ResultV1) {
			value.Prefix.Money.A15.A14.A13.A12.Invoice.ExpectedAmountAtomic.Int = big.NewInt(1)
		}},
		{"decision revoked", func(value *exactPaidBusinessRootHandleCandidateA22ResultV1) {
			value.Prefix.Money.FinalityDecision.RevokedAt.Valid = true
		}},
		{"activation", func(value *exactPaidBusinessRootHandleCandidateA22ResultV1) {
			value.Prefix.Money.A15.A14.A13.A12.A11.Request.Status = "PENDING"
		}},
		{"compliance", func(value *exactPaidBusinessRootHandleCandidateA22ResultV1) {
			value.Prefix.Money.A15.A14.A13.A12.A11.Compliance.Result = "BLOCKED"
		}},
		{"reservation release", func(value *exactPaidBusinessRootHandleCandidateA22ResultV1) {
			value.Prefix.Money.A15.A14.A13.Reservation.ReleasedAt.Valid = true
		}},
	}
	for _, splice := range splices {
		value := locked
		splice.mutate(&value)
		if _, spliceErr := projectExactPaidPostLockSourceCandidateA23V1(value); !errors.Is(spliceErr, errExactPaidPostLockSourceProjectorCandidateA23V1) {
			t.Fatalf("candidate A23 accepted %s splice: %v", splice.name, spliceErr)
		}
	}
	terminal := locked
	terminal.Prefix.Money.A15.A14.A13.A12.Invoice.Status = "EXPIRED"
	contained, err := projectExactPaidPostLockSourceCandidateA23V1(terminal)
	if err != nil || contained.Decision != exactPaidPostLockContainmentRequiredCandidateA23V1 {
		t.Fatalf("candidate A23 did not contain terminal Invoice: decision=%d err=%v", contained.Decision, err)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_PG16_OK|1")
}

func TestExactPaidPostLockSourceProjectorCandidateA23RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("test-only A23 source projector changed a production approval")
	}
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{exactPaidPostLockSourceProjectorCandidateA23V1, "W2CPAY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A23 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
