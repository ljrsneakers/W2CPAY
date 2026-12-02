package paymentintentpg

import (
	"crypto/sha256"
	"database/sql"
	"math"
	"strings"

	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

type nullableProjection struct {
	paymentIntentID sql.NullString
	invoiceID       sql.NullString
	paymentID       sql.NullString
	invoiceNo       sql.NullString
	attemptNo       sql.NullInt64
	invoiceStatus   sql.NullString
	invoiceVersion  sql.NullInt64
	externalOrderID sql.NullString
	pricingCurrency sql.NullString
	pricingAmount   sql.NullString
	network         sql.NullString
	asset           sql.NullString
	tokenContract   sql.NullString
	paymentAddress  sql.NullString
	baseAmount      sql.NullString
	expectedAmount  sql.NullString
	receivedAmount  sql.NullString
	confirmedAmount sql.NullString
	exchangeRate    sql.NullString
	rateSource      sql.NullString
	quoteExpiresAt  sql.NullTime
	quoteLockedAt   sql.NullTime
	expiresAt       sql.NullTime
	checkoutHash    []byte
	checkoutCipher  []byte
	checkoutNonce   []byte
	checkoutVersion sql.NullInt64
	paymentCreated  sql.NullTime
	invoiceCreated  sql.NullTime
	chainID         sql.NullString
	tokenStandard   sql.NullString
}

func (projection *nullableProjection) scanDestinations() []any {
	return []any{
		&projection.paymentIntentID,
		&projection.invoiceID,
		&projection.paymentID,
		&projection.invoiceNo,
		&projection.attemptNo,
		&projection.invoiceStatus,
		&projection.invoiceVersion,
		&projection.externalOrderID,
		&projection.pricingCurrency,
		&projection.pricingAmount,
		&projection.network,
		&projection.asset,
		&projection.tokenContract,
		&projection.paymentAddress,
		&projection.baseAmount,
		&projection.expectedAmount,
		&projection.receivedAmount,
		&projection.confirmedAmount,
		&projection.exchangeRate,
		&projection.rateSource,
		&projection.quoteExpiresAt,
		&projection.quoteLockedAt,
		&projection.expiresAt,
		&projection.checkoutHash,
		&projection.checkoutCipher,
		&projection.checkoutNonce,
		&projection.checkoutVersion,
		&projection.paymentCreated,
		&projection.invoiceCreated,
		&projection.chainID,
		&projection.tokenStandard,
	}
}

func (projection *nullableProjection) empty() bool {
	return projection != nil &&
		!projection.paymentIntentID.Valid &&
		!projection.invoiceID.Valid &&
		!projection.paymentID.Valid &&
		!projection.invoiceNo.Valid &&
		!projection.attemptNo.Valid &&
		!projection.invoiceStatus.Valid &&
		!projection.invoiceVersion.Valid &&
		!projection.externalOrderID.Valid &&
		!projection.pricingCurrency.Valid &&
		!projection.pricingAmount.Valid &&
		!projection.network.Valid &&
		!projection.asset.Valid &&
		!projection.tokenContract.Valid &&
		!projection.paymentAddress.Valid &&
		!projection.baseAmount.Valid &&
		!projection.expectedAmount.Valid &&
		!projection.receivedAmount.Valid &&
		!projection.confirmedAmount.Valid &&
		!projection.exchangeRate.Valid &&
		!projection.rateSource.Valid &&
		!projection.quoteExpiresAt.Valid &&
		!projection.quoteLockedAt.Valid &&
		!projection.expiresAt.Valid &&
		projection.checkoutHash == nil &&
		projection.checkoutCipher == nil &&
		projection.checkoutNonce == nil &&
		!projection.checkoutVersion.Valid &&
		!projection.paymentCreated.Valid &&
		!projection.invoiceCreated.Valid &&
		!projection.chainID.Valid &&
		!projection.tokenStandard.Valid
}

func (projection *nullableProjection) result(
	disposition string,
) (paymentintent.RepositoryResult, error) {
	if projection == nil ||
		!projection.paymentIntentID.Valid ||
		!projection.invoiceID.Valid ||
		!projection.paymentID.Valid ||
		!projection.invoiceNo.Valid ||
		!projection.attemptNo.Valid ||
		projection.attemptNo.Int64 < 1 ||
		projection.attemptNo.Int64 > math.MaxInt ||
		!projection.invoiceStatus.Valid ||
		!projection.invoiceVersion.Valid ||
		!projection.externalOrderID.Valid ||
		!projection.pricingCurrency.Valid ||
		!projection.pricingAmount.Valid ||
		!projection.network.Valid ||
		!projection.asset.Valid ||
		!projection.tokenContract.Valid ||
		!projection.paymentAddress.Valid ||
		!projection.baseAmount.Valid ||
		!projection.expectedAmount.Valid ||
		!projection.receivedAmount.Valid ||
		!projection.confirmedAmount.Valid ||
		!projection.exchangeRate.Valid ||
		!projection.rateSource.Valid ||
		!projection.quoteExpiresAt.Valid ||
		!projection.quoteLockedAt.Valid ||
		!projection.expiresAt.Valid ||
		len(projection.checkoutHash) != sha256.Size ||
		len(projection.checkoutCipher) == 0 ||
		len(projection.checkoutNonce) != 12 ||
		!projection.checkoutVersion.Valid ||
		projection.checkoutVersion.Int64 < 1 ||
		projection.checkoutVersion.Int64 > math.MaxInt ||
		!projection.paymentCreated.Valid ||
		!projection.invoiceCreated.Valid ||
		!projection.chainID.Valid ||
		projection.chainID.String != "mainnet" ||
		!projection.tokenStandard.Valid {
		return paymentintent.RepositoryResult{},
			paymentintent.ErrInvalidRepositoryResult
	}

	var hash [sha256.Size]byte
	copy(hash[:], projection.checkoutHash)
	pricingAmount, pricingOK := canonicalDecimal(
		projection.pricingAmount.String,
		false,
	)
	baseAmount, baseOK := canonicalDecimal(
		projection.baseAmount.String,
		false,
	)
	expectedAmount, expectedOK := canonicalDecimal(
		projection.expectedAmount.String,
		false,
	)
	receivedAmount, receivedOK := canonicalDecimal(
		projection.receivedAmount.String,
		true,
	)
	confirmedAmount, confirmedOK := canonicalDecimal(
		projection.confirmedAmount.String,
		true,
	)
	exchangeRate, rateOK := canonicalDecimal(
		projection.exchangeRate.String,
		false,
	)
	if !pricingOK ||
		!baseOK ||
		!expectedOK ||
		!receivedOK ||
		!confirmedOK ||
		!rateOK {
		return paymentintent.RepositoryResult{},
			paymentintent.ErrInvalidRepositoryResult
	}
	return paymentintent.RepositoryResult{
		Disposition:     disposition,
		PaymentID:       projection.paymentID.String,
		InvoiceNo:       projection.invoiceNo.String,
		AttemptNo:       int(projection.attemptNo.Int64),
		ExternalOrderID: projection.externalOrderID.String,
		Status:          projection.invoiceStatus.String,
		InvoiceVersion:  projection.invoiceVersion.Int64,
		PricingCurrency: projection.pricingCurrency.String,
		PricingAmount:   pricingAmount,
		Network:         projection.network.String,
		TokenStandard:   projection.tokenStandard.String,
		Asset:           projection.asset.String,
		TokenContract:   projection.tokenContract.String,
		PaymentAddress:  projection.paymentAddress.String,
		BaseAmount:      baseAmount,
		ExpectedAmount:  expectedAmount,
		ReceivedAmount:  receivedAmount,
		ConfirmedAmount: confirmedAmount,
		Rate:            exchangeRate,
		RateDirection:   paymentintent.RateDirection,
		RateSource:      projection.rateSource.String,
		QuoteExpiresAt:  projection.quoteExpiresAt.Time,
		QuoteLockedAt:   projection.quoteLockedAt.Time,
		AmountLocked:    true,
		CreatedAt:       projection.paymentCreated.Time,
		ExpiresAt:       projection.expiresAt.Time,
		CheckoutToken: paymentintent.CheckoutTokenEnvelope{
			Hash:       hash,
			Ciphertext: append([]byte(nil), projection.checkoutCipher...),
			Nonce:      append([]byte(nil), projection.checkoutNonce...),
			KeyVersion: int(projection.checkoutVersion.Int64),
		},
	}, nil
}

func canonicalDecimal(value string, allowZero bool) (string, bool) {
	if value == "" || value[0] == '-' || value[0] == '+' {
		return "", false
	}
	dot := -1
	for index, character := range []byte(value) {
		switch {
		case character == '.':
			if dot >= 0 {
				return "", false
			}
			dot = index
		case character < '0' || character > '9':
			return "", false
		}
	}
	integer := value
	fraction := ""
	if dot >= 0 {
		integer = value[:dot]
		fraction = value[dot+1:]
		if integer == "" || fraction == "" {
			return "", false
		}
	}
	integer = strings.TrimLeft(integer, "0")
	if integer == "" {
		integer = "0"
	}
	fraction = strings.TrimRight(fraction, "0")
	canonical := integer
	if fraction != "" {
		canonical += "." + fraction
	}
	if (!allowZero && canonical == "0") ||
		len(integer) > 20 ||
		len(fraction) > 18 {
		return "", false
	}
	return canonical, true
}

func (projection *nullableProjection) wipe() {
	if projection == nil {
		return
	}
	wipe(projection.checkoutHash)
	wipe(projection.checkoutCipher)
	wipe(projection.checkoutNonce)
	projection.checkoutHash = nil
	projection.checkoutCipher = nil
	projection.checkoutNonce = nil
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
