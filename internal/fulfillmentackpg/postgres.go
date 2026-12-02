// Package fulfillmentackpg is a narrow adapter over the fulfillment
// SECURITY DEFINER API. It intentionally has no direct table access.
package fulfillmentackpg

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmentack"
)

const acknowledgeSQL = `
SELECT r.disposition, r.ack_no, r.invoice_no,
       r.delivery_id, r.event_id, r.invoice_version,
       r.status, r.processing_result, r.acknowledged_at
FROM fulfillment.acknowledge_v1(
 $1::uuid,$2::uuid,$3::uuid,$4::bigint,$5::bigint,$6::bigint,
 $7::bytea,$8::bytea,$9::varchar,$10::varchar,$11::varchar,$12::bigint,
 $13::varchar,$14::varchar,$15::inet
) AS r`

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}
type Repository struct{ db Queryer }

func New(db Queryer) (*Repository, error) {
	if db == nil {
		return nil, fulfillmentack.ErrInvalidConfiguration
	}
	return &Repository{db: db}, nil
}

func (r *Repository) Acknowledge(ctx context.Context, c fulfillmentack.Command) (result fulfillmentack.Result, err error) {
	err = r.db.QueryRow(ctx, acknowledgeSQL, c.APIKeyID, c.MerchantID, c.StoreID, c.APIKeyVersion, c.MerchantVersion, c.StoreVersion, c.IdempotencyKeyHash[:], c.RequestFingerprint[:], c.InvoiceNo, c.DeliveryID, c.EventID, c.InvoiceVersion, c.ProcessingResult, c.MerchantOrderStatus, c.ClientIP.String()).Scan(&result.Disposition, &result.AckNo, &result.InvoiceNo, &result.DeliveryID, &result.EventID, &result.InvoiceVersion, &result.Status, &result.ProcessingResult, &result.AcknowledgedAt)
	if err == nil {
		return result, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fulfillmentack.Result{}, fulfillmentack.ErrNotFound
	}
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) {
		switch pgError.Code {
		case "W2E01", "55000":
			return fulfillmentack.Result{}, fulfillmentack.ErrConflict
		case "42501":
			// Collapse tenant and resource eligibility failures so a caller
			// cannot enumerate another Store's invoices or deliveries.
			return fulfillmentack.Result{}, fulfillmentack.ErrNotFound
		}
	}
	return fulfillmentack.Result{}, fulfillmentack.ErrUnavailable
}
