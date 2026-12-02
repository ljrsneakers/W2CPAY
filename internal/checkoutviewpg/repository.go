// Package checkoutviewpg provides the narrow public-checkout read projection.
package checkoutviewpg

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkoutview"
)

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type Repository struct{ queryer Queryer }

func New(queryer Queryer) (*Repository, error) {
	if queryer == nil || (reflect.ValueOf(queryer).Kind() == reflect.Ptr && reflect.ValueOf(queryer).IsNil()) {
		return nil, checkoutview.ErrInvalidConfiguration
	}
	return &Repository{queryer: queryer}, nil
}

// checkoutViewSQL reads the entire public-checkout projection through one
// SECURITY DEFINER function (migration 000059). The app pool (w2cpay_api) holds
// only EXECUTE; the internal invoice id never leaves the database, and the
// transaction list arrives pre-aggregated as jsonb (COALESCE'd to '[]' server
// side, so it is never SQL NULL). Amounts and txids keep their ::text casts
// inside the function, so the wire output is byte-for-byte what the prior raw
// table SQL produced.
const checkoutViewSQL = `SELECT invoice_no,external_order_id,status,network,asset,payment_address,
expected_payment_amount,received_payment_amount,funding_outcome,pricing_amount,pricing_currency_code,
expires_at,paid_at,merchant_name,store_name,store_logo_url,return_url,transactions
FROM payments.checkout_view_by_token_hash_v1($1::bytea)`

func (r *Repository) FindByTokenHash(ctx context.Context, hash [32]byte) (checkoutview.View, error) {
	if r == nil || r.queryer == nil || ctx == nil || ctx.Err() != nil {
		return checkoutview.View{}, checkoutview.ErrUnavailable
	}
	var v checkoutview.View
	var txJSON []byte
	err := r.queryer.QueryRow(ctx, checkoutViewSQL, hash[:]).Scan(&v.InvoiceNo, &v.OrderID, &v.Status, &v.Network, &v.Asset, &v.Address, &v.ExpectedAmount, &v.ReceivedAmount, &v.FundingOutcome, &v.PricingAmount, &v.PricingCurrency, &v.ExpiresAt, &v.PaidAt, &v.Merchant.Name, &v.Store.Name, &v.Store.LogoURL, &v.ReturnURL, &txJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return checkoutview.View{}, checkoutview.ErrNotFound
	}
	if err != nil {
		return checkoutview.View{}, checkoutview.ErrUnavailable
	}
	v.NetworkLabel = "TRON (TRC20)"
	v.Store.LogoURL = safeHTTPS(v.Store.LogoURL)
	v.ReturnURL = safeHTTPS(v.ReturnURL)
	v.Transactions = make([]checkoutview.Transaction, 0)
	if len(txJSON) > 0 {
		if err := json.Unmarshal(txJSON, &v.Transactions); err != nil {
			return checkoutview.View{}, checkoutview.ErrUnavailable
		}
		if v.Transactions == nil {
			v.Transactions = make([]checkoutview.Transaction, 0)
		}
	}
	return v, nil
}

func safeHTTPS(value *string) *string {
	if value == nil || len(*value) > 2048 || strings.TrimSpace(*value) != *value {
		return nil
	}
	u, err := url.Parse(*value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil
	}
	copy := u.String()
	return &copy
}
