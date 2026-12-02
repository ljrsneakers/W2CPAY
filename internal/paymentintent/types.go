// Package paymentintent implements the Store-facing Payment Intent creation
// boundary. Pricing currencies and on-chain settlement assets are deliberately
// represented as separate concepts.
package paymentintent

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"time"
)

const (
	CreatePath             = "/api/v1/payment-intents"
	CreatePermission       = "payment_intent.create"
	OfficialTRC20USDT      = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
	DefaultMaxBodyBytes    = int64(16 << 10)
	DefaultRequestTimeout  = 10 * time.Second
	RateDirection          = "pricing_units_per_payment_unit"
	DispositionCreated     = "CREATED"
	DispositionClaimed     = "CLAIMED"
	DispositionReplayed    = "REPLAYED"
	InitialInvoiceStatus   = "PENDING"
	InitialInvoiceAttempt  = 1
	InitialInvoiceVersion  = int64(1)
	InitialReceivedAmount  = "0"
	InitialConfirmedAmount = "0"
	CreateRouteScope       = "POST:/api/v1/payment-intents"
)

var (
	ErrInvalidConfiguration       = errors.New("invalid Payment Intent configuration")
	ErrInvalidRequest             = errors.New("invalid Payment Intent request")
	ErrInvalidCommand             = errors.New("invalid Payment Intent command")
	ErrInvalidRepositoryResult    = errors.New("invalid Payment Intent repository result")
	ErrUnavailable                = errors.New("Payment Intent service unavailable")
	ErrIdempotencyConflict        = errors.New("Payment Intent idempotency conflict")
	ErrExternalOrderConflict      = errors.New("Payment Intent external order conflict")
	ErrRequestInProgress          = errors.New("Payment Intent request is in progress")
	ErrStoreIneligible            = errors.New("Store is not eligible to create Payment Intents")
	ErrPricingCurrencyUnsupported = errors.New(
		"Payment Intent pricing currency is unsupported",
	)
	ErrPaymentMethodUnsupported = errors.New(
		"Payment Intent payment method is unsupported",
	)
	ErrQuoteUnavailable    = errors.New("Payment Intent quote is unavailable")
	ErrCapacityUnavailable = errors.New(
		"Payment Intent receiving capacity is unavailable",
	)
	ErrReturnURLNotAllowed = errors.New(
		"Payment Intent return URL is not allowed for the Store",
	)
	ErrWebhookEndpointNotAllowed = errors.New(
		"Payment Intent webhook endpoint is not allowed for the Store",
	)
)

// CreateCommand contains only authenticated tenant scope plus normalized
// business data. It never contains an API Secret, raw Idempotency-Key, raw
// signature, internal checkout token, or database identifier exposed by a
// caller.
type CreateCommand struct {
	APIKeyID        string
	MerchantID      string
	StoreID         string
	APIKeyVersion   int64
	MerchantVersion int64
	StoreVersion    int64

	IdempotencyKeyHash [sha256.Size]byte
	RequestFingerprint [sha256.Size]byte

	ExternalOrderID   string
	PricingCurrency   string
	PricingAmount     string
	PaymentNetwork    string
	PaymentAsset      string
	Description       string
	WebhookEndpointID string
	ReturnURL         string
	ExpiresInSeconds  int
	Metadata          []byte
	ClientIP          netip.Addr
	CheckoutToken     CheckoutTokenEnvelope
	Quote             QuoteCandidate
}

type ClaimCommand struct {
	APIKeyID        string
	MerchantID      string
	StoreID         string
	APIKeyVersion   int64
	MerchantVersion int64
	StoreVersion    int64

	IdempotencyKeyHash [sha256.Size]byte
	RequestFingerprint [sha256.Size]byte
	ExternalOrderID    string
}

type ClaimFence struct {
	StoreID            string
	RouteScope         string
	IdempotencyKeyHash [sha256.Size]byte
	RequestFingerprint [sha256.Size]byte
	Owner              string
	Generation         int64
}

type ClaimResult struct {
	Disposition string
	Fence       ClaimFence
	Replay      RepositoryResult
}

type QuoteRequest struct {
	MerchantID      string
	StoreID         string
	MerchantVersion int64
	StoreVersion    int64
	PricingCurrency string
	PricingAmount   string
	PaymentNetwork  string
	PaymentAsset    string
}

// QuoteCandidate is produced only by a trusted QuoteProvider. HTTP request
// payloads never populate these fields.
type QuoteCandidate struct {
	QuoteID                 string
	QuoteNo                 string
	RatePairID              string
	PairConfigVersion       int
	Rate                    string
	SourceName              string
	SourceRates             []byte
	SourceObservedAt        time.Time
	SourceValidUntil        time.Time
	ExpiresAt               time.Time
	PlatformMarkupBPS       int
	MerchantMarkupBPS       int
	StoreMarkupBPS          int
	RoundingMode            string
	CalculatedPaymentAmount string
}

type QuoteProvider interface {
	Quote(context.Context, QuoteRequest) (QuoteCandidate, error)
}

type CheckoutTokenBinding struct {
	MerchantID string
	StoreID    string
}

type CheckoutTokenEnvelope struct {
	Hash       [sha256.Size]byte
	Ciphertext []byte
	Nonce      []byte
	KeyVersion int
}

type IssuedCheckoutToken struct {
	Carrier  []byte
	Envelope CheckoutTokenEnvelope
}

// CheckoutTokenIssuer is implemented by the dedicated checkout-token
// cryptographic boundary. Plaintext carriers exist only long enough to build
// the response URL; repositories receive only the encrypted envelope.
type CheckoutTokenIssuer interface {
	Issue(
		context.Context,
		CheckoutTokenBinding,
	) (IssuedCheckoutToken, error)
	Recover(
		context.Context,
		CheckoutTokenBinding,
		CheckoutTokenEnvelope,
	) ([]byte, error)
}

type CheckoutURLBuilder interface {
	BuildCheckoutURL([]byte) (string, error)
}

// RepositoryResult is the immutable projection returned by the atomic
// repository operation. Implementations must replay the originally committed
// projection and checkout envelope; they must not mint a new token during an
// idempotent replay.
type RepositoryResult struct {
	Disposition string

	PaymentID       string
	InvoiceNo       string
	AttemptNo       int
	ExternalOrderID string
	Status          string
	InvoiceVersion  int64

	PricingCurrency string
	PricingAmount   string

	Network         string
	TokenStandard   string
	Asset           string
	TokenContract   string
	PaymentAddress  string
	BaseAmount      string
	ExpectedAmount  string
	ReceivedAmount  string
	ConfirmedAmount string

	Rate           string
	RateDirection  string
	RateSource     string
	QuoteExpiresAt time.Time
	QuoteLockedAt  time.Time
	AmountLocked   bool

	CreatedAt     time.Time
	ExpiresAt     time.Time
	CheckoutToken CheckoutTokenEnvelope
}

// Repository owns the transaction that claims/completes idempotency, verifies
// the authenticated Merchant/Store/API-Key versions, validates that any
// webhook endpoint belongs to the Store, compares ReturnURL with the Store's
// preconfigured allowlist, consumes a trusted quote, assigns a wallet and
// amount suffix, and creates the PaymentIntent/Invoice.
//
// A repository must not accept a merchant-supplied exchange rate. Its
// implementation is expected to call payments.create_payment_intent_v1 once
// that database boundary is installed.
type Repository interface {
	// Claim is a short transaction executed before any quote-provider call or
	// token issuance. A completed replay returns its historical immutable
	// projection immediately. A newly claimed lease returns an owner/generation
	// fence that every later mutation must compare.
	Claim(context.Context, ClaimCommand) (ClaimResult, error)
	// Complete performs the core creation transaction and atomically changes
	// the fenced idempotency record to COMPLETED. A concurrent transaction for
	// the same Store/external order may win first; in that case Complete
	// returns the winner's immutable REPLAYED projection and checkout envelope.
	Complete(
		context.Context,
		ClaimFence,
		CreateCommand,
	) (RepositoryResult, error)
	// MarkRetryable releases a still-owned claim after quote, token, or core
	// transaction failure. Implementations must use owner+generation fencing.
	MarkRetryable(context.Context, ClaimFence, string) error
}

type CreateInput struct {
	APIKeyID        string
	MerchantID      string
	StoreID         string
	APIKeyVersion   int64
	MerchantVersion int64
	StoreVersion    int64

	IdempotencyKeyHash [sha256.Size]byte

	ExternalOrderID   string
	PricingCurrency   string
	PricingAmount     string
	PaymentNetwork    string
	PaymentAsset      string
	Description       string
	WebhookEndpointID string
	ReturnURL         string
	ExpiresInSeconds  int
	Metadata          []byte
	ClientIP          netip.Addr
}

// CreatedPaymentIntent is the service result consumed by the HTTP presenter.
type CreatedPaymentIntent struct {
	Data        CreateResponseData
	Disposition string
}

type PricingResponse struct {
	Currency string `json:"currency"`
	Amount   string `json:"amount"`
}

type PaymentResponse struct {
	Network         string `json:"network"`
	Standard        string `json:"standard"`
	Asset           string `json:"asset"`
	Contract        string `json:"contract"`
	Address         string `json:"address"`
	BaseAmount      string `json:"base_amount"`
	ExpectedAmount  string `json:"expected_amount"`
	ReceivedAmount  string `json:"received_amount"`
	ConfirmedAmount string `json:"confirmed_amount"`
}

type QuoteResponse struct {
	Rate          string    `json:"rate"`
	RateDirection string    `json:"rate_direction"`
	Source        string    `json:"source"`
	ExpiresAt     time.Time `json:"expires_at"`
	LockedAt      time.Time `json:"locked_at"`
	AmountLocked  bool      `json:"amount_locked"`
}

type CreateResponseData struct {
	PaymentID      string          `json:"payment_id"`
	InvoiceNo      string          `json:"invoice_no"`
	AttemptNo      int             `json:"attempt_no"`
	OrderID        string          `json:"order_id"`
	Status         string          `json:"status"`
	InvoiceVersion int64           `json:"invoice_version"`
	Pricing        PricingResponse `json:"pricing"`
	Payment        PaymentResponse `json:"payment"`
	Quote          QuoteResponse   `json:"quote"`
	ExpiresAt      time.Time       `json:"expires_at"`
	CheckoutURL    string          `json:"checkout_url"`
}
