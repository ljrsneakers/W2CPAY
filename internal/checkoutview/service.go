package checkoutview

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"reflect"
)

const tokenPrefix = "w2c_ck_"
const tokenLength = len(tokenPrefix) + 43

type Service struct{ repository Repository }

func NewService(repository Repository) (*Service, error) {
	if repository == nil || (reflect.ValueOf(repository).Kind() == reflect.Ptr && reflect.ValueOf(repository).IsNil()) {
		return nil, ErrInvalidConfiguration
	}
	return &Service{repository: repository}, nil
}

func (s *Service) Get(ctx context.Context, token string) (View, [32]byte, error) {
	var zero [32]byte
	if s == nil || s.repository == nil || ctx == nil || ctx.Err() != nil {
		return View{}, zero, ErrNotFound
	}
	hash, ok := TokenHash(token)
	if !ok {
		return View{}, zero, ErrNotFound
	}
	view, err := s.repository.FindByTokenHash(ctx, hash)
	if err != nil {
		return View{}, hash, err
	}
	if !validView(view) {
		return View{}, hash, ErrUnavailable
	}
	view.PaymentSuccess = subtle.ConstantTimeCompare([]byte(view.Status), []byte("PAID")) == 1
	view.FulfillmentConfirmed = false
	view.RequiresReview = view.Status == "OVERPAID" ||
		view.Status == "MANUAL_REVIEW" ||
		view.FundingOutcome == "OVERPAID"
	if view.Transactions == nil {
		view.Transactions = []Transaction{}
	}
	return view, hash, nil
}

// TokenHash validates the canonical bearer carrier before hashing it. It is
// exported so the HTTP boundary can rate-limit syntactically valid random
// probes before any database lookup.
func TokenHash(token string) ([32]byte, bool) {
	if !validToken(token) {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(token)), true
}

func validToken(token string) bool {
	if len(token) != tokenLength || token[:len(tokenPrefix)] != tokenPrefix {
		return false
	}
	b := make([]byte, 32)
	n, err := base64.RawURLEncoding.Decode(b, []byte(token[len(tokenPrefix):]))
	return err == nil && n == 32
}

func validView(v View) bool {
	if v.InvoiceNo == "" || v.OrderID == "" || v.Network != "TRON" || v.Asset != "USDT" || v.Address == "" || v.ExpectedAmount == "" || v.ReceivedAmount == "" || v.PricingAmount == "" || v.PricingCurrency == "" || v.ExpiresAt.IsZero() || v.Merchant.Name == "" || v.Store.Name == "" {
		return false
	}
	switch v.FundingOutcome {
	case "NONE", "PARTIAL", "EXACT", "OVERPAID":
	default:
		return false
	}
	switch v.Status {
	case "PENDING", "DETECTED", "PARTIAL", "CONFIRMING", "PAID", "OVERPAID", "EXPIRED", "CANCELLED", "MANUAL_REVIEW", "REFUNDED":
		return true
	}
	return false
}
