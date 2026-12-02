// Package paymentintentpg adapts the Payment Intent domain repository to the
// narrow PostgreSQL SECURITY DEFINER functions. It performs no direct table
// reads or writes.
package paymentintentpg

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
	"github.com/w2cpay/w2c-crypto-pay/pkg/secureid"
)

const DefaultClaimLease = 30 * time.Second

const claimSQL = `
	SELECT
		result.result_status,
		result.result_lease_owner::text,
		result.result_lease_generation,
		result.result_locked_until,
		result.result_payment_intent_id::text,
		result.result_invoice_id::text,
		result.result_payment_id,
		result.result_invoice_no,
		result.result_attempt_no,
		result.result_invoice_status,
		result.result_invoice_version,
		result.result_external_order_id,
		result.result_pricing_currency_code,
		result.result_pricing_amount::text,
		result.result_network,
		result.result_asset,
		result.result_token_contract,
		result.result_payment_address,
		result.result_base_payment_amount::text,
		result.result_expected_payment_amount::text,
		result.result_received_payment_amount::text,
		result.result_confirmed_payment_amount::text,
		result.result_exchange_rate::text,
		result.result_rate_source,
		result.result_quote_expires_at,
		result.result_quote_locked_at,
		result.result_expires_at,
		result.result_checkout_token_hash,
		result.result_checkout_token_ciphertext,
		result.result_checkout_token_nonce,
		result.result_checkout_token_key_version,
		result.result_payment_created_at,
		result.result_invoice_created_at,
		result.result_chain_id,
		result.result_token_standard
	FROM payments.claim_payment_intent_v1(
		$1::uuid,
		$2::uuid,
		$3::uuid,
		$4::bigint,
		$5::bigint,
		$6::bigint,
		$7::varchar,
		$8::bytea,
		$9::character(64),
		$10::uuid,
		$11::integer
	) AS result
`

const completeSQL = `
	SELECT
		result.result_status,
		result.result_replayed,
		result.result_payment_intent_id::text,
		result.result_invoice_id::text,
		result.result_payment_id,
		result.result_invoice_no,
		result.result_attempt_no,
		result.result_invoice_status,
		result.result_invoice_version,
		result.result_external_order_id,
		result.result_pricing_currency_code,
		result.result_pricing_amount::text,
		result.result_network,
		result.result_asset,
		result.result_token_contract,
		result.result_payment_address,
		result.result_base_payment_amount::text,
		result.result_expected_payment_amount::text,
		result.result_received_payment_amount::text,
		result.result_confirmed_payment_amount::text,
		result.result_exchange_rate::text,
		result.result_rate_source,
		result.result_quote_expires_at,
		result.result_quote_locked_at,
		result.result_expires_at,
		result.result_checkout_token_hash,
		result.result_checkout_token_ciphertext,
		result.result_checkout_token_nonce,
		result.result_checkout_token_key_version,
		result.result_payment_created_at,
		result.result_invoice_created_at,
		result.result_chain_id,
		result.result_token_standard
	FROM payments.create_payment_intent_v1(
		$1::uuid,
		$2::uuid,
		$3::uuid,
		$4::bigint,
		$5::bigint,
		$6::bigint,
		$7::varchar,
		$8::bytea,
		$9::character(64),
		$10::uuid,
		$11::bigint,
		$12::uuid,
		$13::varchar,
		$14::uuid,
		$15::varchar,
		$16::uuid,
		$17::varchar,
		$18::varchar,
		$19::numeric,
		$20::varchar,
		$21::varchar,
		$22::varchar,
		$23::varchar,
		$24::text,
		$25::integer,
		$26::jsonb,
		$27::inet,
		$28::uuid,
		$29::integer,
		$30::numeric,
		$31::varchar,
		$32::jsonb,
		$33::timestamptz,
		$34::timestamptz,
		$35::timestamptz,
		$36::integer,
		$37::integer,
		$38::integer,
		$39::varchar,
		$40::numeric,
		$41::bytea,
		$42::bytea,
		$43::bytea,
		$44::integer
	) AS result
`

const markRetryableSQL = `
	SELECT payments.mark_payment_intent_retryable_v1(
		$1::uuid,
		$2::bytea,
		$3::character(64),
		$4::uuid,
		$5::bigint,
		$6::varchar
	)
`

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type IdentifierIssuer interface {
	UUIDv7() (string, error)
	PublicID(string) (string, error)
}

type Options struct {
	ClaimLease  time.Duration
	Identifiers IdentifierIssuer
}

type Repository struct {
	queryer     Queryer
	claimLease  time.Duration
	identifiers IdentifierIssuer
}

func New(
	queryer Queryer,
	options Options,
) (*Repository, error) {
	if isNil(queryer) {
		return nil, paymentintent.ErrInvalidConfiguration
	}
	if options.ClaimLease == 0 {
		options.ClaimLease = DefaultClaimLease
	}
	if options.Identifiers == nil {
		options.Identifiers = secureid.New()
	}
	if options.ClaimLease < 5*time.Second ||
		options.ClaimLease > 120*time.Second ||
		options.ClaimLease%time.Second != 0 ||
		isNil(options.Identifiers) {
		return nil, paymentintent.ErrInvalidConfiguration
	}
	return &Repository{
		queryer:     queryer,
		claimLease:  options.ClaimLease,
		identifiers: options.Identifiers,
	}, nil
}

func (repository *Repository) Claim(
	ctx context.Context,
	command paymentintent.ClaimCommand,
) (paymentintent.ClaimResult, error) {
	if !repository.usable(ctx) || !validClaimCommand(command) {
		return paymentintent.ClaimResult{},
			paymentintent.ErrInvalidRepositoryResult
	}
	owner, err := repository.identifiers.UUIDv7()
	if err != nil || !validUUIDv7(owner) {
		return paymentintent.ClaimResult{}, paymentintent.ErrUnavailable
	}

	var (
		status      string
		leaseOwner  sql.NullString
		generation  sql.NullInt64
		lockedUntil sql.NullTime
		projection  nullableProjection
		fingerprint = hex.EncodeToString(command.RequestFingerprint[:])
	)
	destinations := []any{
		&status,
		&leaseOwner,
		&generation,
		&lockedUntil,
	}
	destinations = append(destinations, projection.scanDestinations()...)
	err = repository.queryer.QueryRow(
		ctx,
		claimSQL,
		command.APIKeyID,
		command.MerchantID,
		command.StoreID,
		command.APIKeyVersion,
		command.MerchantVersion,
		command.StoreVersion,
		command.ExternalOrderID,
		command.IdempotencyKeyHash[:],
		fingerprint,
		owner,
		int(repository.claimLease/time.Second),
	).Scan(destinations...)
	if err != nil {
		projection.wipe()
		return paymentintent.ClaimResult{}, databaseFailure("claim", err)
	}
	defer projection.wipe()

	switch status {
	case paymentintent.DispositionClaimed:
		if !leaseOwner.Valid ||
			leaseOwner.String != owner ||
			!generation.Valid ||
			generation.Int64 < 1 ||
			!lockedUntil.Valid ||
			lockedUntil.Time.IsZero() ||
			!projection.empty() {
			return paymentintent.ClaimResult{},
				paymentintent.ErrInvalidRepositoryResult
		}
		return paymentintent.ClaimResult{
			Disposition: paymentintent.DispositionClaimed,
			Fence: paymentintent.ClaimFence{
				StoreID:            command.StoreID,
				RouteScope:         paymentintent.CreateRouteScope,
				IdempotencyKeyHash: command.IdempotencyKeyHash,
				RequestFingerprint: command.RequestFingerprint,
				Owner:              owner,
				Generation:         generation.Int64,
			},
		}, nil
	case paymentintent.DispositionReplayed:
		if leaseOwner.Valid ||
			generation.Valid ||
			lockedUntil.Valid {
			return paymentintent.ClaimResult{},
				paymentintent.ErrInvalidRepositoryResult
		}
		result, resultErr := projection.result(
			paymentintent.DispositionReplayed,
		)
		if resultErr != nil {
			return paymentintent.ClaimResult{}, resultErr
		}
		return paymentintent.ClaimResult{
			Disposition: paymentintent.DispositionReplayed,
			Replay:      result,
		}, nil
	case "IN_PROGRESS":
		if leaseOwner.Valid ||
			generation.Valid ||
			!lockedUntil.Valid ||
			!projection.empty() {
			return paymentintent.ClaimResult{},
				paymentintent.ErrInvalidRepositoryResult
		}
		return paymentintent.ClaimResult{},
			paymentintent.ErrRequestInProgress
	default:
		if leaseOwner.Valid ||
			generation.Valid ||
			lockedUntil.Valid ||
			!projection.empty() {
			return paymentintent.ClaimResult{},
				paymentintent.ErrInvalidRepositoryResult
		}
		return paymentintent.ClaimResult{}, mapBusinessStatus(status)
	}
}

func (repository *Repository) Complete(
	ctx context.Context,
	fence paymentintent.ClaimFence,
	command paymentintent.CreateCommand,
) (paymentintent.RepositoryResult, error) {
	if !repository.usable(ctx) ||
		!validCompleteCommand(fence, command) {
		return paymentintent.RepositoryResult{},
			paymentintent.ErrInvalidRepositoryResult
	}

	paymentIntentID, paymentID, invoiceID, invoiceNo, err :=
		repository.creationIdentifiers()
	if err != nil {
		return paymentintent.RepositoryResult{}, paymentintent.ErrUnavailable
	}

	var (
		status     string
		replayed   bool
		projection nullableProjection
	)
	destinations := []any{&status, &replayed}
	destinations = append(destinations, projection.scanDestinations()...)
	err = repository.queryer.QueryRow(
		ctx,
		completeSQL,
		command.APIKeyID,
		command.MerchantID,
		command.StoreID,
		command.APIKeyVersion,
		command.MerchantVersion,
		command.StoreVersion,
		command.ExternalOrderID,
		command.IdempotencyKeyHash[:],
		hex.EncodeToString(command.RequestFingerprint[:]),
		fence.Owner,
		fence.Generation,
		paymentIntentID,
		paymentID,
		invoiceID,
		invoiceNo,
		command.Quote.QuoteID,
		command.Quote.QuoteNo,
		command.PricingCurrency,
		command.PricingAmount,
		command.PaymentNetwork,
		command.PaymentAsset,
		nullableText(command.Description),
		nullableText(command.WebhookEndpointID),
		nullableText(command.ReturnURL),
		command.ExpiresInSeconds,
		string(command.Metadata),
		command.ClientIP.Unmap().String(),
		command.Quote.RatePairID,
		command.Quote.PairConfigVersion,
		command.Quote.Rate,
		command.Quote.SourceName,
		string(command.Quote.SourceRates),
		command.Quote.SourceObservedAt,
		command.Quote.SourceValidUntil,
		command.Quote.ExpiresAt,
		command.Quote.PlatformMarkupBPS,
		command.Quote.MerchantMarkupBPS,
		command.Quote.StoreMarkupBPS,
		command.Quote.RoundingMode,
		command.Quote.CalculatedPaymentAmount,
		command.CheckoutToken.Hash[:],
		command.CheckoutToken.Ciphertext,
		command.CheckoutToken.Nonce,
		command.CheckoutToken.KeyVersion,
	).Scan(destinations...)
	if err != nil {
		projection.wipe()
		return paymentintent.RepositoryResult{},
			databaseFailure("complete", err)
	}
	defer projection.wipe()

	switch status {
	case paymentintent.DispositionCreated:
		if replayed {
			return paymentintent.RepositoryResult{},
				paymentintent.ErrInvalidRepositoryResult
		}
		return projection.result(paymentintent.DispositionCreated)
	case paymentintent.DispositionReplayed:
		if !replayed {
			return paymentintent.RepositoryResult{},
				paymentintent.ErrInvalidRepositoryResult
		}
		return projection.result(paymentintent.DispositionReplayed)
	default:
		if replayed || !projection.empty() {
			return paymentintent.RepositoryResult{},
				paymentintent.ErrInvalidRepositoryResult
		}
		return paymentintent.RepositoryResult{}, mapBusinessStatus(status)
	}
}

func (repository *Repository) MarkRetryable(
	ctx context.Context,
	fence paymentintent.ClaimFence,
	code string,
) error {
	if !repository.usable(ctx) ||
		!validFence(fence) ||
		!validErrorCode(code) {
		return paymentintent.ErrInvalidRepositoryResult
	}
	var status string
	err := repository.queryer.QueryRow(
		ctx,
		markRetryableSQL,
		fence.StoreID,
		fence.IdempotencyKeyHash[:],
		hex.EncodeToString(fence.RequestFingerprint[:]),
		fence.Owner,
		fence.Generation,
		code,
	).Scan(&status)
	if err != nil {
		return databaseFailure("mark retryable", err)
	}
	switch status {
	case "RETRYABLE":
		return nil
	case "LOST_LEASE":
		return paymentintent.ErrRequestInProgress
	case "INELIGIBLE":
		return paymentintent.ErrStoreIneligible
	default:
		return paymentintent.ErrInvalidRepositoryResult
	}
}

func (repository *Repository) creationIdentifiers() (
	string,
	string,
	string,
	string,
	error,
) {
	paymentIntentID, err := repository.identifiers.UUIDv7()
	if err != nil {
		return "", "", "", "", err
	}
	paymentID, err := repository.identifiers.PublicID("pi_")
	if err != nil {
		return "", "", "", "", err
	}
	invoiceID, err := repository.identifiers.UUIDv7()
	if err != nil {
		return "", "", "", "", err
	}
	invoiceNo, err := repository.identifiers.PublicID("inv_")
	if err != nil {
		return "", "", "", "", err
	}
	if !validUUIDv7(paymentIntentID) ||
		!validPublicID(paymentID, "pi_") ||
		!validUUIDv7(invoiceID) ||
		!validPublicID(invoiceNo, "inv_") {
		return "", "", "", "", paymentintent.ErrUnavailable
	}
	return paymentIntentID, paymentID, invoiceID, invoiceNo, nil
}

func (repository *Repository) usable(ctx context.Context) bool {
	return repository != nil &&
		!isNil(repository.queryer) &&
		!isNil(repository.identifiers) &&
		repository.claimLease >= 5*time.Second &&
		ctx != nil &&
		ctx.Err() == nil
}

func mapBusinessStatus(status string) error {
	switch status {
	case "INELIGIBLE":
		return paymentintent.ErrStoreIneligible
	case "IDEMPOTENCY_CONFLICT":
		return paymentintent.ErrIdempotencyConflict
	case "EXTERNAL_ORDER_CONFLICT":
		return paymentintent.ErrExternalOrderConflict
	case "LOST_LEASE":
		return paymentintent.ErrRequestInProgress
	case "PRICING_CURRENCY_UNSUPPORTED":
		return paymentintent.ErrPricingCurrencyUnsupported
	case "PAYMENT_METHOD_UNSUPPORTED":
		return paymentintent.ErrPaymentMethodUnsupported
	case "QUOTE_INVALID":
		return paymentintent.ErrQuoteUnavailable
	case "CAPACITY_UNAVAILABLE":
		return paymentintent.ErrCapacityUnavailable
	case "RETURN_URL_NOT_ALLOWED":
		return paymentintent.ErrReturnURLNotAllowed
	case "WEBHOOK_ENDPOINT_NOT_ALLOWED":
		return paymentintent.ErrWebhookEndpointNotAllowed
	default:
		return paymentintent.ErrInvalidRepositoryResult
	}
}

func databaseFailure(operation string, err error) error {
	if err == nil {
		return paymentintent.ErrInvalidRepositoryResult
	}
	return fmt.Errorf(
		"%w: %s database operation failed",
		paymentintent.ErrUnavailable,
		operation,
	)
}

func nullableText(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func validClaimCommand(command paymentintent.ClaimCommand) bool {
	return command.APIKeyID != "" &&
		command.MerchantID != "" &&
		command.StoreID != "" &&
		command.APIKeyVersion >= 1 &&
		command.MerchantVersion >= 1 &&
		command.StoreVersion >= 1 &&
		command.ExternalOrderID != "" &&
		command.IdempotencyKeyHash != [sha256.Size]byte{} &&
		command.RequestFingerprint != [sha256.Size]byte{}
}

func validCompleteCommand(
	fence paymentintent.ClaimFence,
	command paymentintent.CreateCommand,
) bool {
	clientIP := command.ClientIP.Unmap()
	return validFence(fence) &&
		validClaimCommand(paymentintent.ClaimCommand{
			APIKeyID:           command.APIKeyID,
			MerchantID:         command.MerchantID,
			StoreID:            command.StoreID,
			APIKeyVersion:      command.APIKeyVersion,
			MerchantVersion:    command.MerchantVersion,
			StoreVersion:       command.StoreVersion,
			IdempotencyKeyHash: command.IdempotencyKeyHash,
			RequestFingerprint: command.RequestFingerprint,
			ExternalOrderID:    command.ExternalOrderID,
		}) &&
		fence.StoreID == command.StoreID &&
		fence.IdempotencyKeyHash == command.IdempotencyKeyHash &&
		fence.RequestFingerprint == command.RequestFingerprint &&
		command.PricingCurrency != "" &&
		command.PricingAmount != "" &&
		command.PaymentNetwork != "" &&
		command.PaymentAsset != "" &&
		len(command.Metadata) > 0 &&
		clientIP.IsValid() &&
		!clientIP.IsUnspecified() &&
		clientIP.Zone() == "" &&
		command.CheckoutToken.Hash != [sha256.Size]byte{} &&
		len(command.CheckoutToken.Ciphertext) > 0 &&
		len(command.CheckoutToken.Nonce) == 12 &&
		command.CheckoutToken.KeyVersion >= 1 &&
		command.Quote.QuoteID != "" &&
		command.Quote.QuoteNo != "" &&
		command.Quote.RatePairID != "" &&
		command.Quote.PairConfigVersion >= 1 &&
		command.Quote.Rate != "" &&
		command.Quote.SourceName != "" &&
		len(command.Quote.SourceRates) > 0 &&
		!command.Quote.SourceObservedAt.IsZero() &&
		!command.Quote.SourceValidUntil.IsZero() &&
		!command.Quote.ExpiresAt.IsZero() &&
		command.Quote.CalculatedPaymentAmount != ""
}

func validFence(fence paymentintent.ClaimFence) bool {
	return fence.StoreID != "" &&
		fence.RouteScope == paymentintent.CreateRouteScope &&
		fence.IdempotencyKeyHash != [sha256.Size]byte{} &&
		fence.RequestFingerprint != [sha256.Size]byte{} &&
		fence.Owner != "" &&
		fence.Generation >= 1
}

func validErrorCode(code string) bool {
	if len(code) < 3 || len(code) > 64 ||
		code[0] < 'A' || code[0] > 'Z' {
		return false
	}
	for _, character := range []byte(code) {
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') &&
			character != '_' {
			return false
		}
	}
	return true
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

var _ paymentintent.Repository = (*Repository)(nil)
