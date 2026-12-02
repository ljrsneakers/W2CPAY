package finalityanchorwitnessconsumptionassemblyv2

import (
	"encoding/hex"
	"errors"
	"reflect"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

var errExactPaidGenerationMaterializerV1 = errors.New("exact-paid generation materializer invariant")

type exactPaidGenerationMaterializerResultV1 struct {
	Projection exactPaidPostLockSourceProjectionV1
	Business   exactPaidGenerationBusinessFieldsV1
	Fields     exactPaidGenerationPlanFieldsV1
	Plan       exactPaidGenerationPlanV1
}

func exactPaidProjectionDigestV1(value string) (schema56projection.Digest, error) {
	var digest schema56projection.Digest
	if len(value) != hex.EncodedLen(len(digest)) {
		return digest, errExactPaidGenerationMaterializerV1
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != len(digest) {
		return digest, errExactPaidGenerationMaterializerV1
	}
	copy(digest[:], decoded)
	if digest == (schema56projection.Digest{}) {
		return schema56projection.Digest{}, errExactPaidGenerationMaterializerV1
	}
	return digest, nil
}

func exactPaidGenerationBusinessWithClockV1(
	projection exactPaidPostLockSourceProjectionV1,
	ownerTime time.Time,
	bundle exactPaidOwnerIdentityBundleV1,
	matchEvidence schema56projection.Digest,
) (exactPaidGenerationBusinessFieldsV1, error) {
	if projection.Decision != exactPaidPostLockFreshSourceEligibleV1 || !projection.DiscoveryBatchID.Valid() ||
		projection.TransactionAmountAtomic == "" || projection.TransactionAmountAtomic != projection.InvoiceBefore.ExpectedAmountAtomic ||
		ownerTime.IsZero() || ownerTime.Location() != time.UTC || ownerTime.Nanosecond()%1000 != 0 ||
		projection.BlockTimestamp.IsZero() || projection.TransactionFirstSeenAt.IsZero() ||
		projection.BlockTimestamp.After(projection.TransactionFirstSeenAt) || projection.TransactionFirstSeenAt.After(ownerTime) {
		return exactPaidGenerationBusinessFieldsV1{}, errExactPaidGenerationMaterializerV1
	}
	before := projection.InvoiceBefore
	paid := before
	paid.PaymentAddressCanonical = append([]byte(nil), before.PaymentAddressCanonical...)
	paid.ReceivedPaymentAmount = paid.ExpectedPaymentAmount
	paid.ConfirmedPaymentAmount = paid.ExpectedPaymentAmount
	paid.ReceivedAmountAtomic = paid.ExpectedAmountAtomic
	paid.ConfirmedAmountAtomic = paid.ExpectedAmountAtomic
	paid.Status = "PAID"
	paid.FundingOutcome = "EXACT"
	paid.InvoiceVersion = before.InvoiceVersion + 3
	paid.DetectedAt = schema56projection.OptionalTimestamp{Value: ownerTime, Valid: true}
	paid.PaidAt = schema56projection.OptionalTimestamp{Value: ownerTime, Valid: true}
	paid.UpdatedAt = ownerTime

	allocation := schema56projection.Allocation{
		ID: bundle.AllocationID, InvoiceID: before.ID, BlockchainTransactionID: projection.BlockchainTransactionID,
		Network: before.Network, TxID: projection.TxID, EventIndex: projection.EventIndex,
		AllocatedAmountAtomic: projection.TransactionAmountAtomic, TransactionAmountAtomic: projection.TransactionAmountAtomic,
		MatchMethod: "EXACT_AMOUNT", Status: "CONFIRMED", MatchContractVersion: 1,
		ReservationID:      projection.ReservationID,
		DiscoveryBatchID:   schema56projection.OptionalUUID{Value: projection.DiscoveryBatchID, Valid: true},
		FinalityDecisionID: projection.FinalityDecisionID, WalletComplianceCheckID: projection.WalletComplianceCheckID,
		MatchEvidenceSHA256: schema56projection.OptionalDigest{Value: matchEvidence, Valid: true},
		ConfirmedAt:         ownerTime, CreatedAt: ownerTime,
	}
	history := schema56projection.ExactPaidHistorySetFieldsV1{
		DetectedHistoryID: bundle.DetectedHistoryID, ConfirmingHistoryID: bundle.ConfirmingHistoryID,
		PaidHistoryID: bundle.PaidHistoryID, InvoiceID: before.ID,
		PredecessorStatus: before.Status, PreviousInvoiceVersion: before.InvoiceVersion,
		AllocationID: bundle.AllocationID, BlockchainTransactionID: projection.BlockchainTransactionID,
		FinalityDecisionID: projection.FinalityDecisionID, DiscoveryBatchID: projection.DiscoveryBatchID,
		WalletComplianceCheckID: projection.WalletComplianceCheckID,
		AmountAtomic:            projection.TransactionAmountAtomic, TxID: projection.TxID, EventIndex: projection.EventIndex,
		BlockNumber: projection.BlockNumber, BlockTimestamp: projection.BlockTimestamp,
		TransactionFirstSeenAt: projection.TransactionFirstSeenAt, InvoiceExpiresAt: before.ExpiresAt, OwnerTime: ownerTime,
	}
	outbox := schema56projection.ExactPaidOutboxSetFieldsV1{
		DetectedOutboxID: bundle.DetectedOutboxID, ConfirmingOutboxID: bundle.ConfirmingOutboxID,
		PaidOutboxID: bundle.PaidOutboxID, DetectedEventID: bundle.DetectedEventID,
		ConfirmingEventID: bundle.ConfirmingEventID, PaidEventID: bundle.PaidEventID,
		InvoiceID: before.ID, PaymentID: projection.PaymentID, InvoiceNo: before.InvoiceNo,
		OrderID: projection.ExternalOrderID, PreviousInvoiceVersion: before.InvoiceVersion,
		Network: before.Network, Asset: before.Asset, TokenContract: before.TokenContract,
		Address: before.PaymentAddress, ExpectedAmountAtomic: before.ExpectedAmountAtomic,
		TxID: projection.TxID, EventIndex: projection.EventIndex, BlockNumber: projection.BlockNumber,
		BlockTimestamp: projection.BlockTimestamp, OwnerTime: ownerTime,
	}
	hold := schema56projection.ExactPaidHoldCreationFieldsV1{
		HoldID: bundle.HoldID, AckID: bundle.FulfillmentAckID, InvoiceID: before.ID,
		MerchantID: before.MerchantID, StoreID: before.StoreID, PaidInvoiceVersion: paid.InvoiceVersion, OwnerTime: ownerTime,
	}
	business := exactPaidGenerationBusinessFieldsV1{
		InvoiceBefore: before, InvoicePaid: paid, Allocation: allocation, History: history, Outbox: outbox, Hold: hold,
	}
	probe := exactPaidGenerationPlanFieldsV1{
		Authority: exactPaidGenerationAuthorityV1{
			PaymentIntentID: before.PaymentIntentID, ReservationID: projection.ReservationID,
			PaymentID: projection.PaymentID, OrderID: projection.ExternalOrderID,
		},
		InvoiceBefore: before, InvoicePaid: paid, Allocation: allocation, History: history, Outbox: outbox, Hold: hold,
	}
	if !sameExactPaidGenerationFactsV1(probe) {
		return exactPaidGenerationBusinessFieldsV1{}, errExactPaidGenerationMaterializerV1
	}
	return business, nil
}

// materializeExactPaidGenerationV1 is pure: it performs no query, clock read,
// identity generation, write, retry, commit, or rollback.
func materializeExactPaidGenerationV1(
	complete exactPaidCompleteLockedFactsPGV1,
	generated exactPaidOwnerIdentityGeneratorResultV1,
) (exactPaidGenerationMaterializerResultV1, error) {
	if validateExactPaidOwnerIdentityGeneratorV1(generated) != nil || !generated.IdentitiesAcquired {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	projection, err := projectExactPaidPostLockSourceV1(complete)
	if err != nil || !reflect.DeepEqual(projection, generated.Clocked.Projection) {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	matchEvidence, err := exactPaidProjectionDigestV1(projection.MatchEvidenceSHA256)
	if err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	business, err := exactPaidGenerationBusinessWithClockV1(projection, generated.Clocked.OwnerClock, generated.Bundle, matchEvidence)
	if err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	anchor, err := exactPaidSealedAuthorityAnchorFromCompleteV1(complete)
	if err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	fields, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor)
	if err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	if _, err = schema56projection.EncodeV28ExactPaidInvoicePairV1(fields.InvoiceBefore, fields.InvoicePaid); err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	if _, err = schema56projection.EncodeLegacyV28ExactPaidAllocationV1(fields.Allocation); err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	if _, err = schema56projection.EncodeV28ExactPaidHistorySetV1(fields.History); err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	if _, err = schema56projection.EncodeV28ExactPaidOutboxSetV1(fields.Outbox); err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	if _, err = schema56projection.EncodeV28ExactPaidHoldCreationV1(fields.Hold); err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	plan, err := buildV28ExactPaidGenerationPlanV1(fields)
	if err != nil {
		return exactPaidGenerationMaterializerResultV1{}, errExactPaidGenerationMaterializerV1
	}
	return exactPaidGenerationMaterializerResultV1{Projection: projection, Business: business, Fields: fields, Plan: plan}, nil
}
