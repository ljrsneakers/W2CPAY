package schema56projection

import (
	"bytes"
	"math/big"
	"time"
	"unicode/utf8"
)

const (
	exactPaidInvoiceBeforeDomainV1 = "W2CPAY_V28_EXACT_PAID_INVOICE_BEFORE_V1\x00"
	exactPaidInvoicePaidDomainV1   = "W2CPAY_V28_EXACT_PAID_INVOICE_PAID_V1\x00"
	exactPaidInvoiceMaximumVersion = int64(9_007_199_254_740_991)
)

// ExactPaidInvoiceAuthoritySnapshotV1 is the payment-authority projection of
// one locked Schema55 Invoice. Checkout secrets, client IP and arbitrary
// merchant metadata are deliberately outside this semantic projection; the
// future SQL owner must still protect the complete physical row with its
// reviewed lock-and-CAS contract.
type ExactPaidInvoiceAuthoritySnapshotV1 struct {
	ID                        UUID
	InvoiceNo                 string
	PaymentIntentID           UUID
	AttemptNo                 int32
	SupersedesInvoiceID       OptionalUUID
	ReissueReason             OptionalText
	MerchantID                UUID
	StoreID                   UUID
	WalletID                  UUID
	ChainAssetID              UUID
	Network                   string
	Asset                     string
	TokenContract             string
	AssetDecimals             int16
	BasePaymentAmount         string
	ExpectedPaymentAmount     string
	ReceivedPaymentAmount     string
	ConfirmedPaymentAmount    string
	BaseAmountAtomic          string
	ExpectedAmountAtomic      string
	ReceivedAmountAtomic      string
	ConfirmedAmountAtomic     string
	PaymentAddress            string
	PaymentAddressCanonical   []byte
	ExchangeRateQuoteID       UUID
	ExchangeRate              string
	RateSource                string
	QuoteValidUntilAtCreation time.Time
	Status                    string
	FundingOutcome            string
	ReviewRequired            bool
	InvoiceVersion            int64
	CreatedAt                 time.Time
	DetectedAt                OptionalTimestamp
	PaidAt                    OptionalTimestamp
	ExpiresAt                 time.Time
	ExpiredAt                 OptionalTimestamp
	CancelledAt               OptionalTimestamp
	MatchingUntil             time.Time
	ReuseAfter                time.Time
	UpdatedAt                 time.Time
}

type ExactPaidInvoicePairEncodingV1 struct {
	Before RowEncoding
	Paid   RowEncoding
}

// EncodeV28ExactPaidInvoicePairV1 validates and encodes the locked predecessor
// and final PAID authority snapshots together. Encoding a final snapshot
// without its exact predecessor is intentionally unsupported.
func EncodeV28ExactPaidInvoicePairV1(
	before ExactPaidInvoiceAuthoritySnapshotV1,
	paid ExactPaidInvoiceAuthoritySnapshotV1,
) (ExactPaidInvoicePairEncodingV1, error) {
	if !validExactPaidInvoiceCommon(before) || !validExactPaidInvoiceCommon(paid) ||
		!sameExactPaidInvoiceIdentity(before, paid) ||
		(before.Status != "PENDING" && before.Status != "EXPIRED") ||
		before.FundingOutcome != "NONE" || before.ReviewRequired ||
		before.ReceivedPaymentAmount != exactPaidZeroDecimal18 ||
		before.ConfirmedPaymentAmount != exactPaidZeroDecimal18 ||
		before.ReceivedAmountAtomic != "0" || before.ConfirmedAmountAtomic != "0" ||
		before.DetectedAt.Valid || before.PaidAt.Valid ||
		paid.Status != "PAID" || paid.FundingOutcome != "EXACT" || paid.ReviewRequired ||
		paid.ReceivedPaymentAmount != paid.ExpectedPaymentAmount ||
		paid.ConfirmedPaymentAmount != paid.ExpectedPaymentAmount ||
		paid.ReceivedAmountAtomic != paid.ExpectedAmountAtomic ||
		paid.ConfirmedAmountAtomic != paid.ExpectedAmountAtomic ||
		!paid.DetectedAt.Valid || !paid.PaidAt.Valid ||
		!paid.DetectedAt.Value.Equal(paid.PaidAt.Value) ||
		!paid.PaidAt.Value.Equal(paid.UpdatedAt) ||
		paid.InvoiceVersion != before.InvoiceVersion+3 ||
		paid.PaidAt.Value.Before(paid.CreatedAt) {
		return ExactPaidInvoicePairEncodingV1{}, ErrInvalidProjection
	}
	return ExactPaidInvoicePairEncodingV1{
		Before: encodeExactPaidInvoiceSnapshot(before, exactPaidInvoiceBeforeDomainV1),
		Paid:   encodeExactPaidInvoiceSnapshot(paid, exactPaidInvoicePaidDomainV1),
	}, nil
}

const exactPaidZeroDecimal18 = "0.000000000000000000"

func validExactPaidInvoiceCommon(value ExactPaidInvoiceAuthoritySnapshotV1) bool {
	address, addressOK := decodePublicTRONAddress(value.PaymentAddress)
	_, baseAtomicOK := parseExactPaidNonnegativeAtomic(value.BaseAmountAtomic, false)
	_, expectedAtomicOK := parseExactPaidNonnegativeAtomic(value.ExpectedAmountAtomic, false)
	receivedAtomic, receivedAtomicOK := parseExactPaidNonnegativeAtomic(value.ReceivedAmountAtomic, true)
	confirmedAtomic, confirmedAtomicOK := parseExactPaidNonnegativeAtomic(value.ConfirmedAmountAtomic, true)
	return value.ID.Valid() && validPrefixedULID(value.InvoiceNo, "inv_") &&
		value.PaymentIntentID.Valid() && value.AttemptNo >= 1 &&
		validExactPaidReissue(value) && value.MerchantID.Valid() && value.StoreID.Valid() &&
		value.WalletID.Valid() && value.ChainAssetID.Valid() &&
		value.Network == "TRON" && value.Asset == "USDT" &&
		value.TokenContract == publicTransactionTokenContract && value.AssetDecimals == 6 &&
		validFixedDecimal18(value.BasePaymentAmount, false) &&
		validFixedDecimal18(value.ExpectedPaymentAmount, false) &&
		validFixedDecimal18(value.ReceivedPaymentAmount, true) &&
		validFixedDecimal18(value.ConfirmedPaymentAmount, true) &&
		baseAtomicOK && expectedAtomicOK && receivedAtomicOK && confirmedAtomicOK &&
		confirmedAtomic.Cmp(receivedAtomic) <= 0 &&
		addressOK && bytes.Equal(value.PaymentAddressCanonical, address[:]) &&
		value.ExchangeRateQuoteID.Valid() && validFixedDecimal18(value.ExchangeRate, false) &&
		validExactPaidText(value.RateSource, 1, 80) && validTimestamp(value.QuoteValidUntilAtCreation) &&
		!value.QuoteValidUntilAtCreation.Before(value.CreatedAt) &&
		value.InvoiceVersion >= 1 && value.InvoiceVersion <= exactPaidInvoiceMaximumVersion &&
		validTimestamp(value.CreatedAt) && canonicalOptionalTimestamp(value.DetectedAt) &&
		canonicalOptionalTimestamp(value.PaidAt) && validTimestamp(value.ExpiresAt) &&
		canonicalOptionalTimestamp(value.ExpiredAt) && canonicalOptionalTimestamp(value.CancelledAt) &&
		validTimestamp(value.MatchingUntil) && validTimestamp(value.ReuseAfter) &&
		validTimestamp(value.UpdatedAt) && value.ExpiresAt.After(value.CreatedAt) &&
		!value.MatchingUntil.Before(value.ExpiresAt) && !value.ReuseAfter.Before(value.MatchingUntil) &&
		!value.UpdatedAt.Before(value.CreatedAt)
}

func validExactPaidReissue(value ExactPaidInvoiceAuthoritySnapshotV1) bool {
	if !canonicalOptionalUUID(value.SupersedesInvoiceID) ||
		!canonicalOptionalTextBounded(value.ReissueReason, 1000) {
		return false
	}
	if value.AttemptNo == 1 {
		return !value.SupersedesInvoiceID.Valid && !value.ReissueReason.Valid
	}
	return value.SupersedesInvoiceID.Valid && value.ReissueReason.Valid &&
		utf8.RuneCountInString(value.ReissueReason.Value) >= 8
}

func sameExactPaidInvoiceIdentity(left, right ExactPaidInvoiceAuthoritySnapshotV1) bool {
	return left.ID == right.ID && left.InvoiceNo == right.InvoiceNo &&
		left.PaymentIntentID == right.PaymentIntentID && left.AttemptNo == right.AttemptNo &&
		left.SupersedesInvoiceID == right.SupersedesInvoiceID && left.ReissueReason == right.ReissueReason &&
		left.MerchantID == right.MerchantID && left.StoreID == right.StoreID &&
		left.WalletID == right.WalletID && left.ChainAssetID == right.ChainAssetID &&
		left.Network == right.Network && left.Asset == right.Asset &&
		left.TokenContract == right.TokenContract && left.AssetDecimals == right.AssetDecimals &&
		left.BasePaymentAmount == right.BasePaymentAmount &&
		left.ExpectedPaymentAmount == right.ExpectedPaymentAmount &&
		left.BaseAmountAtomic == right.BaseAmountAtomic &&
		left.ExpectedAmountAtomic == right.ExpectedAmountAtomic &&
		left.PaymentAddress == right.PaymentAddress &&
		bytes.Equal(left.PaymentAddressCanonical, right.PaymentAddressCanonical) &&
		left.ExchangeRateQuoteID == right.ExchangeRateQuoteID && left.ExchangeRate == right.ExchangeRate &&
		left.RateSource == right.RateSource && left.QuoteValidUntilAtCreation.Equal(right.QuoteValidUntilAtCreation) &&
		left.CreatedAt.Equal(right.CreatedAt) && left.ExpiresAt.Equal(right.ExpiresAt) &&
		sameExactPaidOptionalTimestamp(left.ExpiredAt, right.ExpiredAt) &&
		sameExactPaidOptionalTimestamp(left.CancelledAt, right.CancelledAt) &&
		left.MatchingUntil.Equal(right.MatchingUntil) &&
		left.ReuseAfter.Equal(right.ReuseAfter)
}

func sameExactPaidOptionalTimestamp(left, right OptionalTimestamp) bool {
	return left.Valid == right.Valid && (!left.Valid || left.Value.Equal(right.Value))
}

func encodeExactPaidInvoiceSnapshot(value ExactPaidInvoiceAuthoritySnapshotV1, domain string) RowEncoding {
	var preimage bytes.Buffer
	writeField(&preimage, []byte(domain))
	writeField(&preimage, value.ID[:])
	writeField(&preimage, []byte(value.InvoiceNo))
	writeField(&preimage, value.PaymentIntentID[:])
	writeInt32Field(&preimage, value.AttemptNo)
	writeOptionalUUID(&preimage, value.SupersedesInvoiceID)
	writeOptionalText(&preimage, value.ReissueReason)
	writeField(&preimage, value.MerchantID[:])
	writeField(&preimage, value.StoreID[:])
	writeField(&preimage, value.WalletID[:])
	writeField(&preimage, value.ChainAssetID[:])
	writeField(&preimage, []byte(value.Network))
	writeField(&preimage, []byte(value.Asset))
	writeField(&preimage, []byte(value.TokenContract))
	writeInt16Field(&preimage, value.AssetDecimals)
	writeField(&preimage, []byte(value.BasePaymentAmount))
	writeField(&preimage, []byte(value.ExpectedPaymentAmount))
	writeField(&preimage, []byte(value.ReceivedPaymentAmount))
	writeField(&preimage, []byte(value.ConfirmedPaymentAmount))
	writeField(&preimage, []byte(value.BaseAmountAtomic))
	writeField(&preimage, []byte(value.ExpectedAmountAtomic))
	writeField(&preimage, []byte(value.ReceivedAmountAtomic))
	writeField(&preimage, []byte(value.ConfirmedAmountAtomic))
	writeField(&preimage, []byte(value.PaymentAddress))
	writeField(&preimage, value.PaymentAddressCanonical)
	writeField(&preimage, value.ExchangeRateQuoteID[:])
	writeField(&preimage, []byte(value.ExchangeRate))
	writeField(&preimage, []byte(value.RateSource))
	writeInt64Field(&preimage, value.QuoteValidUntilAtCreation.UnixMicro())
	writeField(&preimage, []byte(value.Status))
	writeField(&preimage, []byte(value.FundingOutcome))
	writeExactPaidBool(&preimage, value.ReviewRequired)
	writeInt64Field(&preimage, value.InvoiceVersion)
	writeInt64Field(&preimage, value.CreatedAt.UnixMicro())
	writeOptionalTimestamp(&preimage, value.DetectedAt)
	writeOptionalTimestamp(&preimage, value.PaidAt)
	writeInt64Field(&preimage, value.ExpiresAt.UnixMicro())
	writeOptionalTimestamp(&preimage, value.ExpiredAt)
	writeOptionalTimestamp(&preimage, value.CancelledAt)
	writeInt64Field(&preimage, value.MatchingUntil.UnixMicro())
	writeInt64Field(&preimage, value.ReuseAfter.UnixMicro())
	writeInt64Field(&preimage, value.UpdatedAt.UnixMicro())
	return finishRow(&preimage)
}

func writeExactPaidBool(destination *bytes.Buffer, value bool) {
	encoded := byte(0)
	if value {
		encoded = 1
	}
	writeField(destination, []byte{encoded})
}

func validFixedDecimal18(value string, allowZero bool) bool {
	point := len(value) - 19
	if point < 1 || value[point] != '.' || len(value) > 39 {
		return false
	}
	if point > 1 && value[0] == '0' {
		return false
	}
	for index := range value {
		if index == point {
			continue
		}
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	zero := value == exactPaidZeroDecimal18
	return allowZero || !zero
}

func parseExactPaidNonnegativeAtomic(value string, allowZero bool) (*big.Int, bool) {
	if value == "0" {
		return new(big.Int), allowZero
	}
	parsed, ok := parseAtomicAmount(value)
	return parsed, ok
}

func validExactPaidText(value string, minimum, maximum int) bool {
	return utf8.ValidString(value) && !bytes.ContainsRune([]byte(value), '\x00') &&
		utf8.RuneCountInString(value) >= minimum && utf8.RuneCountInString(value) <= maximum
}
