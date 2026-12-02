package finalityanchorwitnessconsumptionassemblyv2

import (
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidActiveDeliveryAttemptsRawQueryV1 = `SELECT
  attempt_state.id,
  attempt_state.delivery_id,
  attempt_state.attempt_no,
  attempt_state.lease_generation,
  attempt_state.lease_owner,
  attempt_state.request_timestamp,
  attempt_state.protocol_signature_version,
  attempt_state.secret_version,
  attempt_state.started_at,
  attempt_state.lease_expires_at,
  attempt_state.completed_at,
  attempt_state.duration_ms,
  attempt_state.outcome,
  attempt_state.resolved_ip,
  attempt_state.remote_ip,
  attempt_state.response_status,
  attempt_state.response_body_digest,
  attempt_state.response_body_truncated,
  attempt_state.error_code,
  attempt_state.next_retry_at
FROM webhook.delivery_attempts AS attempt_state
JOIN webhook.deliveries AS delivery_scope
  ON delivery_scope.id = attempt_state.delivery_id
JOIN webhook.events AS event_scope
  ON event_scope.id = delivery_scope.webhook_event_id
WHERE event_scope.invoice_id = $1
  AND event_scope.event_type = 'payment.paid'
  AND attempt_state.outcome = 'IN_PROGRESS'
ORDER BY attempt_state.id
FOR UPDATE OF attempt_state`

const exactPaidDeliveriesRawQueryV1 = `SELECT
  delivery_state.id,
  delivery_state.delivery_id,
  delivery_state.webhook_event_id,
  delivery_state.endpoint_id,
  delivery_state.endpoint_config_version,
  delivery_state.secret_version,
  delivery_state.callback_url_snapshot,
  delivery_state.status,
  delivery_state.attempt_count,
  delivery_state.next_attempt_at,
  delivery_state.lease_owner,
  delivery_state.lease_generation,
  delivery_state.locked_until,
  delivery_state.last_error_code,
  delivery_state.last_http_status,
  delivery_state.delivered_at,
  delivery_state.created_at,
  delivery_state.updated_at
FROM webhook.deliveries AS delivery_state
JOIN webhook.events AS event_scope
  ON event_scope.id = delivery_state.webhook_event_id
WHERE event_scope.invoice_id = $1
  AND event_scope.event_type = 'payment.paid'
ORDER BY delivery_state.id
FOR UPDATE OF delivery_state`

const exactPaidUnpublishedOutboxRawQueryV1 = `SELECT
  outbox_state.id,
  outbox_state.event_id,
  outbox_state.aggregate_type,
  outbox_state.aggregate_id,
  outbox_state.aggregate_version,
  outbox_state.event_type,
  outbox_state.payload,
  outbox_state.state,
  outbox_state.attempt_count,
  outbox_state.available_at,
  outbox_state.locked_by,
  outbox_state.locked_until,
  outbox_state.last_error_code,
  outbox_state.published_at,
  outbox_state.created_at
FROM infra.outbox_events AS outbox_state
WHERE outbox_state.aggregate_type = 'INVOICE'
  AND outbox_state.aggregate_id = $1
  AND outbox_state.event_type = 'payment.paid'
  AND outbox_state.state <> 'PUBLISHED'
ORDER BY outbox_state.id
FOR UPDATE OF outbox_state`

const exactPaidFulfillmentHoldRawQueryV1 = `SELECT
  hold_state.id,
  hold_state.ack_id,
  hold_state.invoice_id,
  hold_state.merchant_id,
  hold_state.store_id,
  hold_state.webhook_event_id,
  hold_state.webhook_delivery_id,
  hold_state.event_id,
  hold_state.delivery_id,
  hold_state.invoice_version,
  hold_state.state,
  hold_state.ack_deadline,
  hold_state.acknowledged_at,
  hold_state.manual_review_at,
  hold_state.acknowledged_by_api_key_id,
  hold_state.processing_result,
  hold_state.merchant_order_status,
  hold_state.idempotency_key_hash,
  hold_state.request_fingerprint,
  hold_state.version,
  hold_state.created_at,
  hold_state.updated_at
FROM fulfillment.holds AS hold_state
WHERE hold_state.invoice_id = $1
ORDER BY hold_state.id
FOR UPDATE OF hold_state`

type exactPaidDeliveryAttemptRawV1 struct {
	ID                       pgtype.UUID
	DeliveryID               pgtype.UUID
	AttemptNo                int32
	LeaseGeneration          int64
	LeaseOwner               pgtype.UUID
	RequestTimestamp         int64
	ProtocolSignatureVersion string
	SecretVersion            int32
	StartedAt                time.Time
	LeaseExpiresAt           time.Time
	CompletedAt              pgtype.Timestamptz
	DurationMS               pgtype.Int8
	Outcome                  string
	ResolvedIP               *net.IPNet
	RemoteIP                 *net.IPNet
	ResponseStatus           pgtype.Int4
	ResponseBodyDigest       []byte
	ResponseBodyTruncated    pgtype.Text
	ErrorCode                pgtype.Text
	NextRetryAt              pgtype.Timestamptz
}

type exactPaidDeliveryRawV1 struct {
	ID                    pgtype.UUID
	DeliveryID            string
	WebhookEventID        pgtype.UUID
	EndpointID            pgtype.UUID
	EndpointConfigVersion int64
	SecretVersion         int32
	CallbackURLSnapshot   string
	Status                string
	AttemptCount          int32
	NextAttemptAt         time.Time
	LeaseOwner            pgtype.UUID
	LeaseGeneration       int64
	LockedUntil           pgtype.Timestamptz
	LastErrorCode         pgtype.Text
	LastHTTPStatus        pgtype.Int4
	DeliveredAt           pgtype.Timestamptz
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

type exactPaidOutboxRawV1 struct {
	ID               pgtype.UUID
	EventID          string
	AggregateType    string
	AggregateID      pgtype.UUID
	AggregateVersion int64
	EventType        string
	Payload          []byte
	State            string
	AttemptCount     int32
	AvailableAt      time.Time
	LockedBy         pgtype.UUID
	LockedUntil      pgtype.Timestamptz
	LastErrorCode    pgtype.Text
	PublishedAt      pgtype.Timestamptz
	CreatedAt        time.Time
}

type exactPaidFulfillmentHoldRawV1 struct {
	ID                     pgtype.UUID
	AckID                  string
	InvoiceID              pgtype.UUID
	MerchantID             pgtype.UUID
	StoreID                pgtype.UUID
	WebhookEventID         pgtype.UUID
	WebhookDeliveryID      pgtype.UUID
	EventID                pgtype.Text
	DeliveryID             pgtype.Text
	InvoiceVersion         int64
	State                  string
	AckDeadline            time.Time
	AcknowledgedAt         pgtype.Timestamptz
	ManualReviewAt         pgtype.Timestamptz
	AcknowledgedByAPIKeyID pgtype.UUID
	ProcessingResult       pgtype.Text
	MerchantOrderStatus    pgtype.Text
	IdempotencyKeyHash     []byte
	RequestFingerprint     []byte
	Version                int64
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

func scanExactPaidDeliveryAttemptRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidDeliveryAttemptRawV1, error) {
	var value exactPaidDeliveryAttemptRawV1
	err := row.Scan(
		&value.ID, &value.DeliveryID, &value.AttemptNo, &value.LeaseGeneration,
		&value.LeaseOwner, &value.RequestTimestamp, &value.ProtocolSignatureVersion,
		&value.SecretVersion, &value.StartedAt, &value.LeaseExpiresAt,
		&value.CompletedAt, &value.DurationMS, &value.Outcome, &value.ResolvedIP,
		&value.RemoteIP, &value.ResponseStatus, &value.ResponseBodyDigest,
		&value.ResponseBodyTruncated, &value.ErrorCode, &value.NextRetryAt,
	)
	return value, err
}

func scanExactPaidDeliveryRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidDeliveryRawV1, error) {
	var value exactPaidDeliveryRawV1
	err := row.Scan(
		&value.ID, &value.DeliveryID, &value.WebhookEventID, &value.EndpointID,
		&value.EndpointConfigVersion, &value.SecretVersion,
		&value.CallbackURLSnapshot, &value.Status, &value.AttemptCount,
		&value.NextAttemptAt, &value.LeaseOwner, &value.LeaseGeneration,
		&value.LockedUntil, &value.LastErrorCode, &value.LastHTTPStatus,
		&value.DeliveredAt, &value.CreatedAt, &value.UpdatedAt,
	)
	return value, err
}

func scanExactPaidOutboxRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidOutboxRawV1, error) {
	var value exactPaidOutboxRawV1
	err := row.Scan(
		&value.ID, &value.EventID, &value.AggregateType, &value.AggregateID,
		&value.AggregateVersion, &value.EventType, &value.Payload, &value.State,
		&value.AttemptCount, &value.AvailableAt, &value.LockedBy,
		&value.LockedUntil, &value.LastErrorCode, &value.PublishedAt,
		&value.CreatedAt,
	)
	return value, err
}

func scanExactPaidFulfillmentHoldRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidFulfillmentHoldRawV1, error) {
	var value exactPaidFulfillmentHoldRawV1
	err := row.Scan(
		&value.ID, &value.AckID, &value.InvoiceID, &value.MerchantID,
		&value.StoreID, &value.WebhookEventID, &value.WebhookDeliveryID,
		&value.EventID, &value.DeliveryID, &value.InvoiceVersion, &value.State,
		&value.AckDeadline, &value.AcknowledgedAt, &value.ManualReviewAt,
		&value.AcknowledgedByAPIKeyID, &value.ProcessingResult,
		&value.MerchantOrderStatus, &value.IdempotencyKeyHash,
		&value.RequestFingerprint, &value.Version, &value.CreatedAt,
		&value.UpdatedAt,
	)
	return value, err
}

func scanExactPaidEffectSetRawV1[T any](rows pgx.Rows, scan func(exactPaidOwnerSourceRowScannerV1) (T, error)) ([]T, error) {
	defer rows.Close()
	var values []T
	for rows.Next() {
		value, err := scan(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return values, nil
}
