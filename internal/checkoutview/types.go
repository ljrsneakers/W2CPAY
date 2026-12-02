package checkoutview

import (
	"context"
	"errors"
	"time"
)

const PathPrefix = "/api/public/v1/checkout/"

var (
	ErrInvalidConfiguration = errors.New("invalid checkout view configuration")
	ErrNotFound             = errors.New("checkout not found")
	ErrUnavailable          = errors.New("checkout unavailable")
)

type Transaction struct {
	TxID   string `json:"txid"`
	Amount string `json:"amount"`
}

// View deliberately contains no internal identifiers, client metadata, or
// fulfillment decision. PAID is a chain payment fact only.
type View struct {
	InvoiceNo            string        `json:"invoice_no"`
	OrderID              string        `json:"order_id"`
	Status               string        `json:"status"`
	PaymentSuccess       bool          `json:"payment_success"`
	FulfillmentConfirmed bool          `json:"fulfillment_confirmed"`
	FundingOutcome       string        `json:"funding_outcome"`
	RequiresReview       bool          `json:"requires_review"`
	Network              string        `json:"network"`
	NetworkLabel         string        `json:"network_label"`
	Asset                string        `json:"asset"`
	Address              string        `json:"address"`
	ExpectedAmount       string        `json:"expected_amount"`
	ReceivedAmount       string        `json:"received_amount"`
	PricingAmount        string        `json:"pricing_amount"`
	PricingCurrency      string        `json:"pricing_currency"`
	ExpiresAt            time.Time     `json:"expires_at"`
	PaidAt               *time.Time    `json:"paid_at"`
	Merchant             Brand         `json:"merchant"`
	Store                StoreBrand    `json:"store"`
	ReturnURL            *string       `json:"return_url"`
	Transactions         []Transaction `json:"transactions"`
}

type Brand struct {
	Name string `json:"name"`
}
type StoreBrand struct {
	Name    string  `json:"name"`
	LogoURL *string `json:"logo_url"`
}

type Repository interface {
	FindByTokenHash(context.Context, [32]byte) (View, error)
}

type RateLimiter interface {
	Allow(context.Context, string, [32]byte) (bool, time.Duration, error)
}
