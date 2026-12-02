// Package paymentintentquote loads trusted, policy-checked Payment Intent
// quote candidates through a narrow PostgreSQL SECURITY DEFINER function.
package paymentintentquote

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
	"github.com/w2cpay/w2c-crypto-pay/pkg/secureid"
)

const quoteCandidateSQL = `
	SELECT
		result.result_status,
		result.result_rate_pair_id::text,
		result.result_pair_config_version,
		result.result_rate::text,
		result.result_source_name,
		result.result_source_rates::text,
		result.result_source_observed_at,
		result.result_source_valid_until,
		result.result_quote_expires_at,
		result.result_platform_markup_bps,
		result.result_merchant_markup_bps,
		result.result_store_markup_bps,
		result.result_rounding_mode,
		result.result_calculated_payment_amount::text
	FROM pricing.prepare_payment_intent_quote_candidate_v1(
		$1::uuid,
		$2::uuid,
		$3::bigint,
		$4::bigint,
		$5::varchar,
		$6::numeric,
		$7::varchar,
		$8::varchar
	) AS result
`

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type IdentifierIssuer interface {
	UUIDv7() (string, error)
	PublicID(string) (string, error)
}

type Options struct {
	Identifiers IdentifierIssuer
}

type Provider struct {
	queryer     Queryer
	identifiers IdentifierIssuer
}

func New(
	queryer Queryer,
	options Options,
) (*Provider, error) {
	if isNil(queryer) {
		return nil, paymentintent.ErrInvalidConfiguration
	}
	if options.Identifiers == nil {
		options.Identifiers = secureid.New()
	}
	if isNil(options.Identifiers) {
		return nil, paymentintent.ErrInvalidConfiguration
	}
	return &Provider{
		queryer:     queryer,
		identifiers: options.Identifiers,
	}, nil
}

func (provider *Provider) Quote(
	ctx context.Context,
	request paymentintent.QuoteRequest,
) (paymentintent.QuoteCandidate, error) {
	if provider == nil ||
		isNil(provider.queryer) ||
		isNil(provider.identifiers) ||
		ctx == nil ||
		ctx.Err() != nil ||
		!validRequest(request) {
		return paymentintent.QuoteCandidate{},
			paymentintent.ErrQuoteUnavailable
	}

	var result nullableQuote
	err := provider.queryer.QueryRow(
		ctx,
		quoteCandidateSQL,
		request.MerchantID,
		request.StoreID,
		request.MerchantVersion,
		request.StoreVersion,
		request.PricingCurrency,
		request.PricingAmount,
		request.PaymentNetwork,
		request.PaymentAsset,
	).Scan(
		&result.status,
		&result.ratePairID,
		&result.pairConfigVersion,
		&result.rate,
		&result.sourceName,
		&result.sourceRates,
		&result.sourceObservedAt,
		&result.sourceValidUntil,
		&result.quoteExpiresAt,
		&result.platformMarkupBPS,
		&result.merchantMarkupBPS,
		&result.storeMarkupBPS,
		&result.roundingMode,
		&result.calculatedPaymentAmount,
	)
	if err != nil {
		return paymentintent.QuoteCandidate{},
			fmt.Errorf(
				"%w: quote database operation failed",
				paymentintent.ErrQuoteUnavailable,
			)
	}

	if result.status != "OK" {
		if !result.empty() {
			return paymentintent.QuoteCandidate{},
				paymentintent.ErrQuoteUnavailable
		}
		return paymentintent.QuoteCandidate{},
			mapStatus(result.status)
	}
	candidate, err := result.candidate()
	if err != nil {
		return paymentintent.QuoteCandidate{}, err
	}
	candidate.QuoteID, err = provider.identifiers.UUIDv7()
	if err != nil {
		return paymentintent.QuoteCandidate{},
			paymentintent.ErrQuoteUnavailable
	}
	candidate.QuoteNo, err = provider.identifiers.PublicID("q_")
	if err != nil {
		return paymentintent.QuoteCandidate{},
			paymentintent.ErrQuoteUnavailable
	}
	if !validUUIDv7(candidate.QuoteID) ||
		!validPublicID(candidate.QuoteNo, "q_") {
		return paymentintent.QuoteCandidate{},
			paymentintent.ErrQuoteUnavailable
	}
	return candidate, nil
}

type nullableQuote struct {
	status                  string
	ratePairID              sql.NullString
	pairConfigVersion       sql.NullInt64
	rate                    sql.NullString
	sourceName              sql.NullString
	sourceRates             sql.NullString
	sourceObservedAt        sql.NullTime
	sourceValidUntil        sql.NullTime
	quoteExpiresAt          sql.NullTime
	platformMarkupBPS       sql.NullInt64
	merchantMarkupBPS       sql.NullInt64
	storeMarkupBPS          sql.NullInt64
	roundingMode            sql.NullString
	calculatedPaymentAmount sql.NullString
}

func (result nullableQuote) empty() bool {
	return !result.ratePairID.Valid &&
		!result.pairConfigVersion.Valid &&
		!result.rate.Valid &&
		!result.sourceName.Valid &&
		!result.sourceRates.Valid &&
		!result.sourceObservedAt.Valid &&
		!result.sourceValidUntil.Valid &&
		!result.quoteExpiresAt.Valid &&
		!result.platformMarkupBPS.Valid &&
		!result.merchantMarkupBPS.Valid &&
		!result.storeMarkupBPS.Valid &&
		!result.roundingMode.Valid &&
		!result.calculatedPaymentAmount.Valid
}

func (result nullableQuote) candidate() (
	paymentintent.QuoteCandidate,
	error,
) {
	if !result.ratePairID.Valid ||
		!result.pairConfigVersion.Valid ||
		result.pairConfigVersion.Int64 < 1 ||
		result.pairConfigVersion.Int64 > int64(^uint(0)>>1) ||
		!result.rate.Valid ||
		!result.sourceName.Valid ||
		!result.sourceRates.Valid ||
		!result.sourceObservedAt.Valid ||
		result.sourceObservedAt.Time.IsZero() ||
		!result.sourceValidUntil.Valid ||
		!result.sourceValidUntil.Time.After(
			result.sourceObservedAt.Time,
		) ||
		!result.quoteExpiresAt.Valid ||
		!result.quoteExpiresAt.Time.After(time.Now()) ||
		result.quoteExpiresAt.Time.After(
			result.sourceValidUntil.Time,
		) ||
		!result.platformMarkupBPS.Valid ||
		!validBPS(result.platformMarkupBPS.Int64) ||
		!result.merchantMarkupBPS.Valid ||
		!validBPS(result.merchantMarkupBPS.Int64) ||
		!result.storeMarkupBPS.Valid ||
		!validBPS(result.storeMarkupBPS.Int64) ||
		!result.roundingMode.Valid ||
		!validRoundingMode(result.roundingMode.String) ||
		!result.calculatedPaymentAmount.Valid {
		return paymentintent.QuoteCandidate{},
			paymentintent.ErrQuoteUnavailable
	}
	rate, ok := canonicalDecimal(result.rate.String)
	if !ok {
		return paymentintent.QuoteCandidate{},
			paymentintent.ErrQuoteUnavailable
	}
	calculated, ok := canonicalDecimal(
		result.calculatedPaymentAmount.String,
	)
	if !ok {
		return paymentintent.QuoteCandidate{},
			paymentintent.ErrQuoteUnavailable
	}
	sourceRates, ok := canonicalJSONArray(result.sourceRates.String)
	if !ok {
		return paymentintent.QuoteCandidate{},
			paymentintent.ErrQuoteUnavailable
	}
	return paymentintent.QuoteCandidate{
		RatePairID:              result.ratePairID.String,
		PairConfigVersion:       int(result.pairConfigVersion.Int64),
		Rate:                    rate,
		SourceName:              result.sourceName.String,
		SourceRates:             sourceRates,
		SourceObservedAt:        result.sourceObservedAt.Time,
		SourceValidUntil:        result.sourceValidUntil.Time,
		ExpiresAt:               result.quoteExpiresAt.Time,
		PlatformMarkupBPS:       int(result.platformMarkupBPS.Int64),
		MerchantMarkupBPS:       int(result.merchantMarkupBPS.Int64),
		StoreMarkupBPS:          int(result.storeMarkupBPS.Int64),
		RoundingMode:            result.roundingMode.String,
		CalculatedPaymentAmount: calculated,
	}, nil
}

func mapStatus(status string) error {
	switch status {
	case "INELIGIBLE":
		return paymentintent.ErrStoreIneligible
	case "PRICING_CURRENCY_UNSUPPORTED":
		return paymentintent.ErrPricingCurrencyUnsupported
	case "PAYMENT_METHOD_UNSUPPORTED":
		return paymentintent.ErrPaymentMethodUnsupported
	case "QUOTE_UNAVAILABLE":
		return paymentintent.ErrQuoteUnavailable
	default:
		return paymentintent.ErrQuoteUnavailable
	}
}

func validRequest(request paymentintent.QuoteRequest) bool {
	return request.MerchantID != "" &&
		request.StoreID != "" &&
		request.MerchantVersion >= 1 &&
		request.StoreVersion >= 1 &&
		validCode(request.PricingCurrency, 2, 20) &&
		request.PricingAmount != "" &&
		validCode(request.PaymentNetwork, 2, 20) &&
		validCode(request.PaymentAsset, 1, 20)
}

func validCode(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum {
		return false
	}
	for _, character := range []byte(value) {
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func validBPS(value int64) bool {
	return value >= 0 && value <= 10000
}

func validRoundingMode(value string) bool {
	return value == "CEILING" ||
		value == "HALF_UP" ||
		value == "HALF_EVEN"
}

func validUUIDv7(value string) bool {
	if len(value) != 36 ||
		value[8] != '-' ||
		value[13] != '-' ||
		value[18] != '-' ||
		value[23] != '-' ||
		value[14] != '7' ||
		!strings.ContainsRune("89ab", rune(value[19])) {
		return false
	}
	for index := range value {
		if index == 8 || index == 13 ||
			index == 18 || index == 23 {
			continue
		}
		character := value[index]
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validPublicID(value string, prefix string) bool {
	if len(value) != len(prefix)+26 ||
		!strings.HasPrefix(value, prefix) {
		return false
	}
	for _, character := range value[len(prefix):] {
		if !strings.ContainsRune(
			"0123456789ABCDEFGHJKMNPQRSTVWXYZ",
			character,
		) {
			return false
		}
	}
	return true
}

func canonicalDecimal(value string) (string, bool) {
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
	if canonical == "0" ||
		len(integer) > 20 ||
		len(fraction) > 18 {
		return "", false
	}
	return canonical, true
}

func canonicalJSONArray(value string) ([]byte, bool) {
	decoder := json.NewDecoder(bytes.NewBufferString(value))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, false
	}
	if _, ok := decoded.([]any); !ok {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	encoded, err := json.Marshal(decoded)
	if err != nil || len(encoded) > 16384 {
		return nil, false
	}
	return encoded, true
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

var _ paymentintent.QuoteProvider = (*Provider)(nil)
