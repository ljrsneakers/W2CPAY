package finalityanchorwitnessconsumptionassemblyv2

import (
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// candidate pre-read. Neither query decides payment eligibility.
const exactPaidPaymentIntentRawQueryV1 = `SELECT
  intent_state.id,
  intent_state.payment_id,
  intent_state.merchant_id,
  intent_state.store_id,
  intent_state.external_order_id,
  intent_state.pricing_currency_id,
  intent_state.pricing_currency_code,
  intent_state.pricing_amount,
  intent_state.description,
  intent_state.return_url,
  intent_state.metadata,
  intent_state.current_invoice_id,
  intent_state.invoice_attempt_count,
  intent_state.request_fingerprint,
  intent_state.created_at,
  intent_state.updated_at,
  intent_state.webhook_endpoint_id
FROM payments.payment_intents AS intent_state
WHERE intent_state.id = $1
ORDER BY intent_state.id
FOR UPDATE OF intent_state`

const exactPaidInvoiceRawQueryV1 = `SELECT
  invoice_state.id,
  invoice_state.invoice_no,
  invoice_state.payment_intent_id,
  invoice_state.attempt_no,
  invoice_state.supersedes_invoice_id,
  invoice_state.reissue_reason,
  invoice_state.merchant_id,
  invoice_state.store_id,
  invoice_state.wallet_id,
  invoice_state.chain_asset_id,
  invoice_state.network,
  invoice_state.asset,
  invoice_state.token_contract,
  invoice_state.asset_decimals,
  invoice_state.base_payment_amount,
  invoice_state.expected_payment_amount,
  invoice_state.received_payment_amount,
  invoice_state.confirmed_payment_amount,
  invoice_state.base_amount_atomic,
  invoice_state.expected_amount_atomic,
  invoice_state.received_amount_atomic,
  invoice_state.confirmed_amount_atomic,
  invoice_state.payment_address,
  invoice_state.payment_address_canonical,
  invoice_state.exchange_rate_quote_id,
  invoice_state.exchange_rate,
  invoice_state.rate_source,
  invoice_state.quote_valid_until_at_creation,
  invoice_state.status,
  invoice_state.funding_outcome,
  invoice_state.review_required,
  invoice_state.invoice_version,
  invoice_state.checkout_token_hash,
  invoice_state.checkout_token_ciphertext,
  invoice_state.checkout_token_nonce,
  invoice_state.checkout_token_key_version,
  invoice_state.client_ip,
  invoice_state.metadata_snapshot,
  invoice_state.created_at,
  invoice_state.detected_at,
  invoice_state.paid_at,
  invoice_state.expires_at,
  invoice_state.expired_at,
  invoice_state.cancelled_at,
  invoice_state.matching_until,
  invoice_state.reuse_after,
  invoice_state.updated_at
FROM payments.invoices AS invoice_state
WHERE invoice_state.id = $1
ORDER BY invoice_state.id
FOR UPDATE OF invoice_state`

type exactPaidPaymentIntentRawV1 struct {
	ID                  pgtype.UUID
	PaymentID           string
	MerchantID          pgtype.UUID
	StoreID             pgtype.UUID
	ExternalOrderID     string
	PricingCurrencyID   pgtype.UUID
	PricingCurrencyCode string
	PricingAmount       pgtype.Numeric
	Description         pgtype.Text
	ReturnURL           pgtype.Text
	Metadata            []byte
	CurrentInvoiceID    pgtype.UUID
	InvoiceAttemptCount int32
	RequestFingerprint  string
	CreatedAt           time.Time
	UpdatedAt           time.Time
	WebhookEndpointID   pgtype.UUID
}

type exactPaidInvoiceRawV1 struct {
	ID                        pgtype.UUID
	InvoiceNo                 string
	PaymentIntentID           pgtype.UUID
	AttemptNo                 int32
	SupersedesInvoiceID       pgtype.UUID
	ReissueReason             pgtype.Text
	MerchantID                pgtype.UUID
	StoreID                   pgtype.UUID
	WalletID                  pgtype.UUID
	ChainAssetID              pgtype.UUID
	Network                   string
	Asset                     string
	TokenContract             string
	AssetDecimals             int16
	BasePaymentAmount         pgtype.Numeric
	ExpectedPaymentAmount     pgtype.Numeric
	ReceivedPaymentAmount     pgtype.Numeric
	ConfirmedPaymentAmount    pgtype.Numeric
	BaseAmountAtomic          pgtype.Numeric
	ExpectedAmountAtomic      pgtype.Numeric
	ReceivedAmountAtomic      pgtype.Numeric
	ConfirmedAmountAtomic     pgtype.Numeric
	PaymentAddress            string
	PaymentAddressCanonical   []byte
	ExchangeRateQuoteID       pgtype.UUID
	ExchangeRate              pgtype.Numeric
	RateSource                string
	QuoteValidUntilAtCreation time.Time
	Status                    string
	FundingOutcome            string
	ReviewRequired            bool
	InvoiceVersion            int64
	CheckoutTokenHash         []byte
	CheckoutTokenCiphertext   []byte
	CheckoutTokenNonce        []byte
	CheckoutTokenKeyVersion   int32
	ClientIP                  *netip.Addr
	MetadataSnapshot          []byte
	CreatedAt                 time.Time
	DetectedAt                pgtype.Timestamptz
	PaidAt                    pgtype.Timestamptz
	ExpiresAt                 time.Time
	ExpiredAt                 pgtype.Timestamptz
	CancelledAt               pgtype.Timestamptz
	MatchingUntil             time.Time
	ReuseAfter                time.Time
	UpdatedAt                 time.Time
}

func scanExactPaidPaymentIntentRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidPaymentIntentRawV1, error) {
	var value exactPaidPaymentIntentRawV1
	err := row.Scan(
		&value.ID, &value.PaymentID, &value.MerchantID, &value.StoreID,
		&value.ExternalOrderID, &value.PricingCurrencyID, &value.PricingCurrencyCode,
		&value.PricingAmount, &value.Description, &value.ReturnURL, &value.Metadata,
		&value.CurrentInvoiceID, &value.InvoiceAttemptCount, &value.RequestFingerprint,
		&value.CreatedAt, &value.UpdatedAt, &value.WebhookEndpointID,
	)
	return value, err
}

func scanExactPaidInvoiceRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidInvoiceRawV1, error) {
	var value exactPaidInvoiceRawV1
	err := row.Scan(
		&value.ID, &value.InvoiceNo, &value.PaymentIntentID, &value.AttemptNo,
		&value.SupersedesInvoiceID, &value.ReissueReason, &value.MerchantID,
		&value.StoreID, &value.WalletID, &value.ChainAssetID, &value.Network,
		&value.Asset, &value.TokenContract, &value.AssetDecimals,
		&value.BasePaymentAmount, &value.ExpectedPaymentAmount,
		&value.ReceivedPaymentAmount, &value.ConfirmedPaymentAmount,
		&value.BaseAmountAtomic, &value.ExpectedAmountAtomic,
		&value.ReceivedAmountAtomic, &value.ConfirmedAmountAtomic,
		&value.PaymentAddress, &value.PaymentAddressCanonical,
		&value.ExchangeRateQuoteID, &value.ExchangeRate, &value.RateSource,
		&value.QuoteValidUntilAtCreation, &value.Status, &value.FundingOutcome,
		&value.ReviewRequired, &value.InvoiceVersion, &value.CheckoutTokenHash,
		&value.CheckoutTokenCiphertext, &value.CheckoutTokenNonce,
		&value.CheckoutTokenKeyVersion, &value.ClientIP, &value.MetadataSnapshot,
		&value.CreatedAt, &value.DetectedAt, &value.PaidAt, &value.ExpiresAt,
		&value.ExpiredAt, &value.CancelledAt, &value.MatchingUntil,
		&value.ReuseAfter, &value.UpdatedAt,
	)
	return value, err
}
