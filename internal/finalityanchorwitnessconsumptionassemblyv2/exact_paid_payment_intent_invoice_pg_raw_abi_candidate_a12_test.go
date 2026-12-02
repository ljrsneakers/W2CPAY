package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Candidate A12 is a new test-only proposal for the already ordered
// payment-intent-and-invoice family. Both UUIDs come from the protected
// candidate pre-read. Neither query decides payment eligibility.
const exactPaidPaymentIntentRawQueryCandidateA12V1 = `SELECT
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

const exactPaidInvoiceRawQueryCandidateA12V1 = `SELECT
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

type exactPaidPaymentIntentRawCandidateA12V1 struct {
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

type exactPaidInvoiceRawCandidateA12V1 struct {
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

type exactPaidRawScannerCandidateA12V1 interface{ Scan(...any) error }

func scanExactPaidPaymentIntentRawCandidateA12V1(row exactPaidRawScannerCandidateA12V1) (exactPaidPaymentIntentRawCandidateA12V1, error) {
	var value exactPaidPaymentIntentRawCandidateA12V1
	err := row.Scan(
		&value.ID, &value.PaymentID, &value.MerchantID, &value.StoreID,
		&value.ExternalOrderID, &value.PricingCurrencyID, &value.PricingCurrencyCode,
		&value.PricingAmount, &value.Description, &value.ReturnURL, &value.Metadata,
		&value.CurrentInvoiceID, &value.InvoiceAttemptCount, &value.RequestFingerprint,
		&value.CreatedAt, &value.UpdatedAt, &value.WebhookEndpointID,
	)
	return value, err
}

func scanExactPaidInvoiceRawCandidateA12V1(row exactPaidRawScannerCandidateA12V1) (exactPaidInvoiceRawCandidateA12V1, error) {
	var value exactPaidInvoiceRawCandidateA12V1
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

type exactPaidRawScanShapeCandidateA12V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA12V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A12 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A12 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidPaymentIntentInvoicePGRawABICandidateA12ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	numericPointer := reflect.TypeOf((*pgtype.Numeric)(nil))
	textPointer := reflect.TypeOf((*pgtype.Text)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	int16Pointer := reflect.TypeOf((*int16)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	boolPointer := reflect.TypeOf((*bool)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	timestamptzPointer := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	nullableAddrPointer := reflect.TypeOf((**netip.Addr)(nil))
	intentWant := []reflect.Type{
		uuidPointer, stringPointer, uuidPointer, uuidPointer, stringPointer,
		uuidPointer, stringPointer, numericPointer, textPointer, textPointer,
		bytesPointer, uuidPointer, int32Pointer, stringPointer, timePointer,
		timePointer, uuidPointer,
	}
	invoiceWant := []reflect.Type{
		uuidPointer, stringPointer, uuidPointer, int32Pointer, uuidPointer,
		textPointer, uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		stringPointer, stringPointer, stringPointer, int16Pointer,
		numericPointer, numericPointer, numericPointer, numericPointer,
		numericPointer, numericPointer, numericPointer, numericPointer,
		stringPointer, bytesPointer, uuidPointer, numericPointer, stringPointer,
		timePointer, stringPointer, stringPointer, boolPointer, int64Pointer,
		bytesPointer, bytesPointer, bytesPointer, int32Pointer,
		nullableAddrPointer, bytesPointer, timePointer, timestamptzPointer,
		timestamptzPointer, timePointer, timestamptzPointer, timestamptzPointer,
		timePointer, timePointer, timePointer,
	}
	if len(intentWant) != 17 || len(invoiceWant) != 47 {
		t.Fatal("candidate A12 physical type inventory lost its 17/47 shape")
	}
	if _, err := scanExactPaidPaymentIntentRawCandidateA12V1(exactPaidRawScanShapeCandidateA12V1{want: intentWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidInvoiceRawCandidateA12V1(exactPaidRawScanShapeCandidateA12V1{want: invoiceWant}); err != nil {
		t.Fatal(err)
	}
	queries := []struct {
		family, query, from, where, orderLock, wantDigest string
	}{
		{"PAYMENT_INTENT", exactPaidPaymentIntentRawQueryCandidateA12V1, "FROM payments.payment_intents AS intent_state", "WHERE intent_state.id = $1", "ORDER BY intent_state.id\nFOR UPDATE OF intent_state", "61289496617feb78908ab91171eb5428467a6393dc16a2402d98d0ddd493a647"},
		{"INVOICE", exactPaidInvoiceRawQueryCandidateA12V1, "FROM payments.invoices AS invoice_state", "WHERE invoice_state.id = $1", "ORDER BY invoice_state.id\nFOR UPDATE OF invoice_state", "6208ae7fbe47ec17f89905998b0c95cb2eb00651c07b34bc26225dc111d5dd0b"},
	}
	for _, item := range queries {
		lower := strings.ToLower(item.query)
		for _, forbidden := range []string{
			"select *", "::text", "row_to_json", "json_build", " join ", " any(",
			"unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp",
			" status =", "invoice_version =", "current_invoice_id =", "merchant_id =",
			"store_id =", "wallet_id =", "amount =", " with ",
		} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A12 %s query contains forbidden mechanism %q", item.family, forbidden)
			}
		}
		for _, required := range []string{item.from, item.where, item.orderLock} {
			if !strings.Contains(item.query, required) {
				t.Fatalf("candidate A12 %s query lost %q", item.family, required)
			}
		}
		if strings.Count(item.query, "$1") != 1 || strings.Contains(item.query, "$2") {
			t.Fatalf("candidate A12 %s query parameter shape drifted", item.family)
		}
		if got := exactPaidRawQueryDigestCandidateA12V1(item.family, item.query); got != item.wantDigest {
			t.Fatalf("candidate A12 %s query digest drifted: got %s want %s", item.family, got, item.wantDigest)
		}
	}
}

func exactPaidRawQueryDigestCandidateA12V1(family, query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A12_" + family + "_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

type exactPaidCandidateKeysA12V1 struct {
	A11             exactPaidCandidateKeysA11V1
	PaymentIntentID string
}

func exactPaidPreReadCandidateKeysA12V1(t *testing.T, ctx context.Context, connection *pgx.Conn) exactPaidCandidateKeysA12V1 {
	t.Helper()
	value := exactPaidCandidateKeysA12V1{A11: exactPaidPreReadCandidateKeysA11V1(t, ctx, connection)}
	if err := connection.QueryRow(ctx, `SELECT payment_intent_id::text FROM payments.invoices WHERE id=$1`, value.A11.InvoiceID).Scan(&value.PaymentIntentID); err != nil {
		t.Fatalf("candidate A12 PaymentIntent scalar pre-read failed: %v", err)
	}
	return value
}

var errExactPaidA12BindingV1 = errors.New("exact-paid A12 PaymentIntent/Invoice binding is incomplete or spliced")

func exactPaidValidateA12BindingsV1(keys exactPaidCandidateKeysA12V1, prefix exactPaidA11RetainedPrefixV1, intent exactPaidPaymentIntentRawCandidateA12V1, invoice exactPaidInvoiceRawCandidateA12V1) error {
	if exactPaidUUIDTextCandidateA8V1(intent.ID) != keys.PaymentIntentID ||
		exactPaidUUIDTextCandidateA8V1(invoice.ID) != keys.A11.InvoiceID ||
		!intent.CurrentInvoiceID.Valid || intent.CurrentInvoiceID.Bytes != invoice.ID.Bytes ||
		!invoice.PaymentIntentID.Valid || invoice.PaymentIntentID.Bytes != intent.ID.Bytes ||
		!intent.MerchantID.Valid || intent.MerchantID.Bytes != prefix.Merchant.ID.Bytes ||
		!intent.StoreID.Valid || intent.StoreID.Bytes != prefix.Store.ID.Bytes ||
		!invoice.MerchantID.Valid || invoice.MerchantID.Bytes != prefix.Merchant.ID.Bytes ||
		!invoice.StoreID.Valid || invoice.StoreID.Bytes != prefix.Store.ID.Bytes ||
		!invoice.WalletID.Valid || invoice.WalletID.Bytes != prefix.Wallet.ID.Bytes ||
		!invoice.ChainAssetID.Valid || invoice.ChainAssetID.Bytes != prefix.Wallet.ChainAssetID.Bytes ||
		!intent.PricingCurrencyID.Valid || intent.PricingCurrencyID.Bytes != prefix.Store.DefaultPricingCurrencyID.Bytes ||
		intent.PricingCurrencyID.Bytes != prefix.Merchant.DefaultPricingCurrencyID.Bytes {
		return errExactPaidA12BindingV1
	}
	return nil
}

type exactPaidA12RetainedPrefixV1 struct {
	A11     exactPaidA11RetainedPrefixV1
	Intent  exactPaidPaymentIntentRawCandidateA12V1
	Invoice exactPaidInvoiceRawCandidateA12V1
}

func exactPaidAcquireA12RetainedPrefixV1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA12V1) exactPaidA12RetainedPrefixV1 {
	t.Helper()
	prefix := exactPaidAcquireA11RetainedPrefixV1(t, ctx, transaction, keys.A11)
	intent, err := scanExactPaidPaymentIntentRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidPaymentIntentRawQueryCandidateA12V1, keys.PaymentIntentID))
	if err != nil {
		t.Fatal(err)
	}
	invoice, err := scanExactPaidInvoiceRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidInvoiceRawQueryCandidateA12V1, keys.A11.InvoiceID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA12BindingsV1(keys, prefix, intent, invoice); err != nil {
		t.Fatal(err)
	}
	return exactPaidA12RetainedPrefixV1{A11: prefix, Intent: intent, Invoice: invoice}
}

func exactPaidAssertA12ForUpdateBlockedV1(t *testing.T, ctx context.Context, dsn, relation, id string) {
	t.Helper()
	if relation != "payments.payment_intents" && relation != "payments.invoices" {
		t.Fatalf("candidate A12 lock proof relation is not allow-listed: %s", relation)
	}
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	transaction, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	if _, err = transaction.Exec(ctx, `SET LOCAL lock_timeout = '250ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = transaction.Exec(ctx, "SELECT 1 FROM "+relation+" WHERE id=$1 FOR UPDATE", id)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A12 expected %s FOR UPDATE lock timeout, got %v", relation, err)
	}
}

func exactPaidNumericZeroCandidateA12V1(value pgtype.Numeric) bool {
	return value.Valid && value.Int != nil && value.Int.Sign() == 0
}

func exactPaidNumericPositiveCandidateA12V1(value pgtype.Numeric) bool {
	return value.Valid && value.Int != nil && value.Int.Sign() > 0
}

func TestExactPaidPaymentIntentInvoicePGRawABICandidateA12PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_PAYMENT_INTENT_INVOICE_RAW_ABI_A12_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 PaymentIntent/Invoice candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA12V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = transaction.Rollback(context.Background())
		}
	}()
	var recovery bool
	var isolation string
	if err = transaction.QueryRow(ctx, `SELECT pg_is_in_recovery(), current_setting('transaction_isolation')`).Scan(&recovery, &isolation); err != nil {
		t.Fatal(err)
	}
	if recovery || isolation != "serializable" {
		t.Fatalf("candidate A12 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA8CatalogV1(t, transaction, "payments.payment_intents", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"payment_id", "character varying(40)", "NOT_NULL"}, {"merchant_id", "uuid", "NOT_NULL"}, {"store_id", "uuid", "NOT_NULL"},
		{"external_order_id", "character varying(128)", "NOT_NULL"}, {"pricing_currency_id", "uuid", "NOT_NULL"}, {"pricing_currency_code", "character varying(20)", "NOT_NULL"}, {"pricing_amount", "numeric(38,18)", "NOT_NULL"},
		{"description", "character varying(500)", "NULLABLE"}, {"return_url", "text", "NULLABLE"}, {"metadata", "jsonb", "NOT_NULL"}, {"current_invoice_id", "uuid", "NULLABLE"},
		{"invoice_attempt_count", "integer", "NOT_NULL"}, {"request_fingerprint", "character(64)", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"},
		{"webhook_endpoint_id", "uuid", "NULLABLE"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "payments.invoices", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"invoice_no", "character varying(40)", "NOT_NULL"}, {"payment_intent_id", "uuid", "NOT_NULL"}, {"attempt_no", "integer", "NOT_NULL"},
		{"supersedes_invoice_id", "uuid", "NULLABLE"}, {"reissue_reason", "text", "NULLABLE"}, {"merchant_id", "uuid", "NOT_NULL"}, {"store_id", "uuid", "NOT_NULL"},
		{"wallet_id", "uuid", "NOT_NULL"}, {"chain_asset_id", "uuid", "NOT_NULL"}, {"network", "character varying(20)", "NOT_NULL"}, {"asset", "character varying(20)", "NOT_NULL"},
		{"token_contract", "character varying(96)", "NOT_NULL"}, {"asset_decimals", "smallint", "NOT_NULL"}, {"base_payment_amount", "numeric(38,18)", "NOT_NULL"}, {"expected_payment_amount", "numeric(38,18)", "NOT_NULL"},
		{"received_payment_amount", "numeric(38,18)", "NOT_NULL"}, {"confirmed_payment_amount", "numeric(38,18)", "NOT_NULL"}, {"base_amount_atomic", "numeric(78,0)", "NOT_NULL"}, {"expected_amount_atomic", "numeric(78,0)", "NOT_NULL"},
		{"received_amount_atomic", "numeric(78,0)", "NOT_NULL"}, {"confirmed_amount_atomic", "numeric(78,0)", "NOT_NULL"}, {"payment_address", "character varying(96)", "NOT_NULL"}, {"payment_address_canonical", "bytea", "NOT_NULL"},
		{"exchange_rate_quote_id", "uuid", "NOT_NULL"}, {"exchange_rate", "numeric(38,18)", "NOT_NULL"}, {"rate_source", "character varying(80)", "NOT_NULL"}, {"quote_valid_until_at_creation", "timestamp with time zone", "NOT_NULL"},
		{"status", "character varying(24)", "NOT_NULL"}, {"funding_outcome", "character varying(16)", "NOT_NULL"}, {"review_required", "boolean", "NOT_NULL"}, {"invoice_version", "bigint", "NOT_NULL"},
		{"checkout_token_hash", "bytea", "NOT_NULL"}, {"checkout_token_ciphertext", "bytea", "NOT_NULL"}, {"checkout_token_nonce", "bytea", "NOT_NULL"}, {"checkout_token_key_version", "integer", "NOT_NULL"},
		{"client_ip", "inet", "NULLABLE"}, {"metadata_snapshot", "jsonb", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"detected_at", "timestamp with time zone", "NULLABLE"},
		{"paid_at", "timestamp with time zone", "NULLABLE"}, {"expires_at", "timestamp with time zone", "NOT_NULL"}, {"expired_at", "timestamp with time zone", "NULLABLE"}, {"cancelled_at", "timestamp with time zone", "NULLABLE"},
		{"matching_until", "timestamp with time zone", "NOT_NULL"}, {"reuse_after", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"},
	})

	prefix := exactPaidAcquireA11RetainedPrefixV1(t, ctx, transaction, keys.A11)
	intent, err := scanExactPaidPaymentIntentRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidPaymentIntentRawQueryCandidateA12V1, keys.PaymentIntentID))
	if err != nil {
		t.Fatal(err)
	}
	invoice, err := scanExactPaidInvoiceRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidInvoiceRawQueryCandidateA12V1, keys.A11.InvoiceID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA12BindingsV1(keys, prefix, intent, invoice); err != nil {
		t.Fatal(err)
	}
	if intent.PaymentID != "pi_01K07100000000000000000000" || intent.ExternalOrderID != "ORDER-SQL071" ||
		intent.PricingCurrencyCode != "USDT" || !exactPaidNumericPositiveCandidateA12V1(intent.PricingAmount) ||
		!intent.Description.Valid || intent.Description.String != "SQL071 authoritative order" || intent.ReturnURL.Valid ||
		string(intent.Metadata) != "{}" || intent.InvoiceAttemptCount != 1 || intent.RequestFingerprint != strings.Repeat("7", 64) ||
		intent.CreatedAt.IsZero() || intent.UpdatedAt.IsZero() || intent.WebhookEndpointID.Valid {
		t.Fatalf("candidate A12 PaymentIntent lost a physical cell: %+v", intent)
	}
	if invoice.InvoiceNo != "inv_01K07100000000000000000000" || invoice.AttemptNo != 1 ||
		invoice.SupersedesInvoiceID.Valid || invoice.ReissueReason.Valid || invoice.Network != "TRON" || invoice.Asset != "USDT" ||
		invoice.TokenContract != "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" || invoice.AssetDecimals != 6 ||
		!exactPaidNumericPositiveCandidateA12V1(invoice.BasePaymentAmount) || !exactPaidNumericPositiveCandidateA12V1(invoice.ExpectedPaymentAmount) ||
		!exactPaidNumericZeroCandidateA12V1(invoice.ReceivedPaymentAmount) || !exactPaidNumericZeroCandidateA12V1(invoice.ConfirmedPaymentAmount) ||
		!exactPaidNumericPositiveCandidateA12V1(invoice.BaseAmountAtomic) || !exactPaidNumericPositiveCandidateA12V1(invoice.ExpectedAmountAtomic) ||
		!exactPaidNumericZeroCandidateA12V1(invoice.ReceivedAmountAtomic) || !exactPaidNumericZeroCandidateA12V1(invoice.ConfirmedAmountAtomic) ||
		invoice.PaymentAddress != prefix.Wallet.Address || !invoice.ExchangeRateQuoteID.Valid || !exactPaidNumericPositiveCandidateA12V1(invoice.ExchangeRate) ||
		invoice.RateSource == "" || invoice.QuoteValidUntilAtCreation.IsZero() || invoice.Status != "PENDING" || invoice.FundingOutcome != "NONE" ||
		invoice.ReviewRequired || invoice.InvoiceVersion != 1 || len(invoice.CheckoutTokenHash) != sha256.Size || len(invoice.CheckoutTokenCiphertext) != sha256.Size ||
		len(invoice.CheckoutTokenNonce) != 12 || invoice.CheckoutTokenKeyVersion != 1 || invoice.ClientIP == nil || invoice.ClientIP.String() != "203.0.113.71" ||
		string(invoice.MetadataSnapshot) != "{}" || invoice.CreatedAt.IsZero() || invoice.DetectedAt.Valid || invoice.PaidAt.Valid ||
		invoice.ExpiresAt.IsZero() || invoice.ExpiredAt.Valid || invoice.CancelledAt.Valid || invoice.MatchingUntil.IsZero() || invoice.ReuseAfter.IsZero() || invoice.UpdatedAt.IsZero() {
		t.Fatalf("candidate A12 Invoice lost a physical cell: %+v", invoice)
	}
	if !reflect.DeepEqual(invoice.PaymentAddressCanonical, prefix.Wallet.AddressCanonical) {
		t.Fatal("candidate A12 Invoice address bytes do not bind the locked Wallet")
	}

	missingID := "f8120000-0000-7000-8000-0000000000ff"
	if _, err = scanExactPaidPaymentIntentRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidPaymentIntentRawQueryCandidateA12V1, missingID)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A12 missing PaymentIntent did not fail closed: %v", err)
	}
	if _, err = scanExactPaidInvoiceRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidInvoiceRawQueryCandidateA12V1, missingID)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A12 missing Invoice did not fail closed: %v", err)
	}
	splicedInvoice := invoice
	splicedInvoice.PaymentIntentID = pgtype.UUID{Bytes: exactPaidUUIDBytesCandidateA4V1(t, missingID), Valid: true}
	if !errors.Is(exactPaidValidateA12BindingsV1(keys, prefix, intent, splicedInvoice), errExactPaidA12BindingV1) {
		t.Fatal("candidate A12 accepted a cross-Intent Invoice splice")
	}
	splicedIntent := intent
	splicedIntent.CurrentInvoiceID = pgtype.UUID{Bytes: exactPaidUUIDBytesCandidateA4V1(t, missingID), Valid: true}
	if !errors.Is(exactPaidValidateA12BindingsV1(keys, prefix, splicedIntent, invoice), errExactPaidA12BindingV1) {
		t.Fatal("candidate A12 accepted a stale current-Invoice splice")
	}

	exactPaidAssertA12ForUpdateBlockedV1(t, ctx, dsn, "payments.payment_intents", keys.PaymentIntentID)
	exactPaidAssertA12ForUpdateBlockedV1(t, ctx, dsn, "payments.invoices", keys.A11.InvoiceID)

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var intents, invoices, allocations int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM payments.payment_intents WHERE id=$1),
  (SELECT count(*) FROM payments.invoices WHERE id=$2),
  (SELECT count(*) FROM payments.payment_allocations)`, keys.PaymentIntentID, keys.A11.InvoiceID).Scan(&intents, &invoices, &allocations); err != nil {
		t.Fatal(err)
	}
	if intents != 1 || invoices != 1 || allocations != 0 {
		t.Fatalf("candidate A12 changed its legal read-only fixture: intents=%d invoices=%d allocations=%d", intents, invoices, allocations)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_PAYMENT_INTENT_INVOICE_RAW_ABI_A12_PG16_OK|1")
}

func TestExactPaidPaymentIntentInvoicePGRawABICandidateA12RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A12 raw ABI candidate changed a production approval")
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
			for _, forbidden := range []string{
				"exactPaidPaymentIntentRawQueryCandidateA12V1",
				"exactPaidInvoiceRawQueryCandidateA12V1",
				"W2CPAY_EXACT_PAID_PAYMENT_INTENT_INVOICE_RAW_ABI_A12_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A12 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
