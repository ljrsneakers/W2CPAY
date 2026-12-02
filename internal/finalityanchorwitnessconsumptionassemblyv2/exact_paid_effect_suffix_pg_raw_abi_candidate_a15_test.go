package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Candidate A15 is a new test-only proposal for the already ordered M45
// mutable-effect suffix. The Invoice UUID comes only from the retained A14
// prefix. webhook.events is an immutable scope bridge and is not locked.
const exactPaidActiveDeliveryAttemptsRawQueryCandidateA15V1 = `SELECT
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

const exactPaidDeliveriesRawQueryCandidateA15V1 = `SELECT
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

const exactPaidUnpublishedOutboxRawQueryCandidateA15V1 = `SELECT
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

const exactPaidFulfillmentHoldRawQueryCandidateA15V1 = `SELECT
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

type exactPaidDeliveryAttemptRawCandidateA15V1 struct {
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

type exactPaidDeliveryRawCandidateA15V1 struct {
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

type exactPaidOutboxRawCandidateA15V1 struct {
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

type exactPaidFulfillmentHoldRawCandidateA15V1 struct {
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

type exactPaidRawScannerCandidateA15V1 interface{ Scan(...any) error }

func scanExactPaidDeliveryAttemptRawCandidateA15V1(row exactPaidRawScannerCandidateA15V1) (exactPaidDeliveryAttemptRawCandidateA15V1, error) {
	var value exactPaidDeliveryAttemptRawCandidateA15V1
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

func scanExactPaidDeliveryRawCandidateA15V1(row exactPaidRawScannerCandidateA15V1) (exactPaidDeliveryRawCandidateA15V1, error) {
	var value exactPaidDeliveryRawCandidateA15V1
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

func scanExactPaidOutboxRawCandidateA15V1(row exactPaidRawScannerCandidateA15V1) (exactPaidOutboxRawCandidateA15V1, error) {
	var value exactPaidOutboxRawCandidateA15V1
	err := row.Scan(
		&value.ID, &value.EventID, &value.AggregateType, &value.AggregateID,
		&value.AggregateVersion, &value.EventType, &value.Payload, &value.State,
		&value.AttemptCount, &value.AvailableAt, &value.LockedBy,
		&value.LockedUntil, &value.LastErrorCode, &value.PublishedAt,
		&value.CreatedAt,
	)
	return value, err
}

func scanExactPaidFulfillmentHoldRawCandidateA15V1(row exactPaidRawScannerCandidateA15V1) (exactPaidFulfillmentHoldRawCandidateA15V1, error) {
	var value exactPaidFulfillmentHoldRawCandidateA15V1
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

func scanExactPaidA15SetV1[T any](rows pgx.Rows, scan func(exactPaidRawScannerCandidateA15V1) (T, error)) ([]T, error) {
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

type exactPaidRawScanShapeCandidateA15V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA15V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A15 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A15 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidEffectSuffixPGRawABICandidateA15ShapeV1(t *testing.T) {
	uuid := reflect.TypeOf((*pgtype.UUID)(nil))
	int32Type := reflect.TypeOf((*int32)(nil))
	int64Type := reflect.TypeOf((*int64)(nil))
	stringType := reflect.TypeOf((*string)(nil))
	timeType := reflect.TypeOf((*time.Time)(nil))
	timestamptz := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	int8Type := reflect.TypeOf((*pgtype.Int8)(nil))
	int4Type := reflect.TypeOf((*pgtype.Int4)(nil))
	inetType := reflect.TypeOf((**net.IPNet)(nil))
	bytesType := reflect.TypeOf((*[]byte)(nil))
	textType := reflect.TypeOf((*pgtype.Text)(nil))
	shapes := []struct {
		name string
		want []reflect.Type
		scan func(exactPaidRawScannerCandidateA15V1) error
	}{
		{"ATTEMPTS", []reflect.Type{uuid, uuid, int32Type, int64Type, uuid, int64Type, stringType, int32Type, timeType, timeType, timestamptz, int8Type, stringType, inetType, inetType, int4Type, bytesType, textType, textType, timestamptz}, func(row exactPaidRawScannerCandidateA15V1) error {
			_, err := scanExactPaidDeliveryAttemptRawCandidateA15V1(row)
			return err
		}},
		{"DELIVERIES", []reflect.Type{uuid, stringType, uuid, uuid, int64Type, int32Type, stringType, stringType, int32Type, timeType, uuid, int64Type, timestamptz, textType, int4Type, timestamptz, timeType, timeType}, func(row exactPaidRawScannerCandidateA15V1) error {
			_, err := scanExactPaidDeliveryRawCandidateA15V1(row)
			return err
		}},
		{"OUTBOX", []reflect.Type{uuid, stringType, stringType, uuid, int64Type, stringType, bytesType, stringType, int32Type, timeType, uuid, timestamptz, textType, timestamptz, timeType}, func(row exactPaidRawScannerCandidateA15V1) error {
			_, err := scanExactPaidOutboxRawCandidateA15V1(row)
			return err
		}},
		{"HOLD", []reflect.Type{uuid, stringType, uuid, uuid, uuid, uuid, uuid, textType, textType, int64Type, stringType, timeType, timestamptz, timestamptz, uuid, textType, textType, bytesType, bytesType, int64Type, timeType, timeType}, func(row exactPaidRawScannerCandidateA15V1) error {
			_, err := scanExactPaidFulfillmentHoldRawCandidateA15V1(row)
			return err
		}},
	}
	for _, shape := range shapes {
		if err := shape.scan(exactPaidRawScanShapeCandidateA15V1{want: shape.want}); err != nil {
			t.Fatalf("candidate A15 %s shape: %v", shape.name, err)
		}
	}
	queries := []struct {
		name, query, required, digest string
	}{
		{"ATTEMPTS", exactPaidActiveDeliveryAttemptsRawQueryCandidateA15V1, "AND attempt_state.outcome = 'IN_PROGRESS'\nORDER BY attempt_state.id\nFOR UPDATE OF attempt_state", "92ca4a2c29e1a46a0cc62588c8d16a04832df37b7bec1fa06def7fb101a54bc5"},
		{"DELIVERIES", exactPaidDeliveriesRawQueryCandidateA15V1, "AND event_scope.event_type = 'payment.paid'\nORDER BY delivery_state.id\nFOR UPDATE OF delivery_state", "37ebe3581919ceda43cddf4bbbcc926558e58db8d9ab1114334dc936d4287cfd"},
		{"OUTBOX", exactPaidUnpublishedOutboxRawQueryCandidateA15V1, "AND outbox_state.state <> 'PUBLISHED'\nORDER BY outbox_state.id\nFOR UPDATE OF outbox_state", "0b3af5383aba6de37a7b53f23813785abc9d517c996618df29a57ff5bb017dcd"},
		{"HOLD", exactPaidFulfillmentHoldRawQueryCandidateA15V1, "WHERE hold_state.invoice_id = $1\nORDER BY hold_state.id\nFOR UPDATE OF hold_state", "e0ebee2cb61c7d88915ac3dabe41846267f6b125f78a1e41897426c8d10cbd85"},
	}
	for _, item := range queries {
		lower := strings.ToLower(item.query)
		for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", " any(", "unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp", "skip locked", "nowait", "limit ", " with ", " sum("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A15 %s query contains forbidden mechanism %q", item.name, forbidden)
			}
		}
		if strings.Count(item.query, "$1") != 1 || strings.Contains(item.query, "$2") || !strings.Contains(item.query, item.required) {
			t.Fatalf("candidate A15 %s query shape drifted", item.name)
		}
		if got := exactPaidRawQueryDigestCandidateA15V1(item.name, item.query); got != item.digest {
			t.Fatalf("candidate A15 %s query digest drifted: got %s", item.name, got)
		}
	}
}

func exactPaidRawQueryDigestCandidateA15V1(family, query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A15_" + family + "_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

type exactPaidA15RetainedPrefixV1 struct {
	A14        exactPaidA14RetainedPrefixV1
	Attempts   []exactPaidDeliveryAttemptRawCandidateA15V1
	Deliveries []exactPaidDeliveryRawCandidateA15V1
	Outbox     []exactPaidOutboxRawCandidateA15V1
	Holds      []exactPaidFulfillmentHoldRawCandidateA15V1
}

func exactPaidAcquireA15RetainedPrefixV1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA13V1) exactPaidA15RetainedPrefixV1 {
	t.Helper()
	prefix := exactPaidAcquireA14RetainedPrefixV1(t, ctx, transaction, keys)
	invoiceID := prefix.A13.A12.Invoice.ID
	attemptRows, err := transaction.Query(ctx, exactPaidActiveDeliveryAttemptsRawQueryCandidateA15V1, invoiceID)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := scanExactPaidA15SetV1(attemptRows, scanExactPaidDeliveryAttemptRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	deliveryRows, err := transaction.Query(ctx, exactPaidDeliveriesRawQueryCandidateA15V1, invoiceID)
	if err != nil {
		t.Fatal(err)
	}
	deliveries, err := scanExactPaidA15SetV1(deliveryRows, scanExactPaidDeliveryRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	outboxRows, err := transaction.Query(ctx, exactPaidUnpublishedOutboxRawQueryCandidateA15V1, invoiceID)
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := scanExactPaidA15SetV1(outboxRows, scanExactPaidOutboxRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	holdRows, err := transaction.Query(ctx, exactPaidFulfillmentHoldRawQueryCandidateA15V1, invoiceID)
	if err != nil {
		t.Fatal(err)
	}
	holds, err := scanExactPaidA15SetV1(holdRows, scanExactPaidFulfillmentHoldRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	return exactPaidA15RetainedPrefixV1{
		A14: prefix, Attempts: attempts, Deliveries: deliveries,
		Outbox: outbox, Holds: holds,
	}
}

func TestExactPaidEffectSuffixPGRawABICandidateA15PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_EFFECT_SUFFIX_RAW_ABI_A15_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 effect-suffix candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA13V1(t, ctx, connection)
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
		t.Fatalf("candidate A15 is not current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA8CatalogV1(t, transaction, "webhook.delivery_attempts", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"delivery_id", "uuid", "NOT_NULL"}, {"attempt_no", "integer", "NOT_NULL"}, {"lease_generation", "bigint", "NOT_NULL"}, {"lease_owner", "uuid", "NOT_NULL"}, {"request_timestamp", "bigint", "NOT_NULL"}, {"protocol_signature_version", "character varying(16)", "NOT_NULL"}, {"secret_version", "integer", "NOT_NULL"}, {"started_at", "timestamp with time zone", "NOT_NULL"}, {"lease_expires_at", "timestamp with time zone", "NOT_NULL"}, {"completed_at", "timestamp with time zone", "NULLABLE"}, {"duration_ms", "bigint", "NULLABLE"}, {"outcome", "character varying(24)", "NOT_NULL"}, {"resolved_ip", "inet", "NULLABLE"}, {"remote_ip", "inet", "NULLABLE"}, {"response_status", "integer", "NULLABLE"}, {"response_body_digest", "bytea", "NULLABLE"}, {"response_body_truncated", "text", "NULLABLE"}, {"error_code", "character varying(64)", "NULLABLE"}, {"next_retry_at", "timestamp with time zone", "NULLABLE"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "webhook.deliveries", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"delivery_id", "character varying(40)", "NOT_NULL"}, {"webhook_event_id", "uuid", "NOT_NULL"}, {"endpoint_id", "uuid", "NOT_NULL"}, {"endpoint_config_version", "bigint", "NOT_NULL"}, {"secret_version", "integer", "NOT_NULL"}, {"callback_url_snapshot", "text", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"}, {"attempt_count", "integer", "NOT_NULL"}, {"next_attempt_at", "timestamp with time zone", "NOT_NULL"}, {"lease_owner", "uuid", "NULLABLE"}, {"lease_generation", "bigint", "NOT_NULL"}, {"locked_until", "timestamp with time zone", "NULLABLE"}, {"last_error_code", "character varying(64)", "NULLABLE"}, {"last_http_status", "integer", "NULLABLE"}, {"delivered_at", "timestamp with time zone", "NULLABLE"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "infra.outbox_events", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"event_id", "character varying(40)", "NOT_NULL"}, {"aggregate_type", "character varying(32)", "NOT_NULL"}, {"aggregate_id", "uuid", "NOT_NULL"}, {"aggregate_version", "bigint", "NOT_NULL"}, {"event_type", "character varying(96)", "NOT_NULL"}, {"payload", "jsonb", "NOT_NULL"}, {"state", "character varying(20)", "NOT_NULL"}, {"attempt_count", "integer", "NOT_NULL"}, {"available_at", "timestamp with time zone", "NOT_NULL"}, {"locked_by", "uuid", "NULLABLE"}, {"locked_until", "timestamp with time zone", "NULLABLE"}, {"last_error_code", "character varying(64)", "NULLABLE"}, {"published_at", "timestamp with time zone", "NULLABLE"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "fulfillment.holds", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"ack_id", "character varying(70)", "NOT_NULL"}, {"invoice_id", "uuid", "NOT_NULL"}, {"merchant_id", "uuid", "NOT_NULL"}, {"store_id", "uuid", "NOT_NULL"}, {"webhook_event_id", "uuid", "NULLABLE"}, {"webhook_delivery_id", "uuid", "NULLABLE"}, {"event_id", "character varying(40)", "NULLABLE"}, {"delivery_id", "character varying(40)", "NULLABLE"}, {"invoice_version", "bigint", "NOT_NULL"}, {"state", "character varying(24)", "NOT_NULL"}, {"ack_deadline", "timestamp with time zone", "NOT_NULL"}, {"acknowledged_at", "timestamp with time zone", "NULLABLE"}, {"manual_review_at", "timestamp with time zone", "NULLABLE"}, {"acknowledged_by_api_key_id", "uuid", "NULLABLE"}, {"processing_result", "character varying(24)", "NULLABLE"}, {"merchant_order_status", "character varying(64)", "NULLABLE"}, {"idempotency_key_hash", "bytea", "NULLABLE"}, {"request_fingerprint", "bytea", "NULLABLE"}, {"version", "bigint", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"},
	})

	prefix := exactPaidAcquireA14RetainedPrefixV1(t, ctx, transaction, keys)
	if len(prefix.Allocations) != 0 || prefix.Total.Sign() != 0 {
		t.Fatal("candidate A15 did not retain the SQL071 A14 empty Allocation set")
	}
	invoiceID := prefix.A13.A12.Invoice.ID
	attemptRows, err := transaction.Query(ctx, exactPaidActiveDeliveryAttemptsRawQueryCandidateA15V1, invoiceID)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := scanExactPaidA15SetV1(attemptRows, scanExactPaidDeliveryAttemptRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	deliveryRows, err := transaction.Query(ctx, exactPaidDeliveriesRawQueryCandidateA15V1, invoiceID)
	if err != nil {
		t.Fatal(err)
	}
	deliveries, err := scanExactPaidA15SetV1(deliveryRows, scanExactPaidDeliveryRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	outboxRows, err := transaction.Query(ctx, exactPaidUnpublishedOutboxRawQueryCandidateA15V1, invoiceID)
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := scanExactPaidA15SetV1(outboxRows, scanExactPaidOutboxRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	holdRows, err := transaction.Query(ctx, exactPaidFulfillmentHoldRawQueryCandidateA15V1, invoiceID)
	if err != nil {
		t.Fatal(err)
	}
	holds, err := scanExactPaidA15SetV1(holdRows, scanExactPaidFulfillmentHoldRawCandidateA15V1)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 0 || len(deliveries) != 0 || len(outbox) != 0 || len(holds) != 0 {
		t.Fatalf("candidate A15 SQL071 effect suffix is not empty: attempts=%d deliveries=%d outbox=%d holds=%d", len(attempts), len(deliveries), len(outbox), len(holds))
	}

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var attemptCount, deliveryCount, paidOutboxCount, holdCount int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM webhook.delivery_attempts),
  (SELECT count(*) FROM webhook.deliveries),
  (SELECT count(*) FROM infra.outbox_events WHERE aggregate_id=$1 AND event_type='payment.paid'),
  (SELECT count(*) FROM fulfillment.holds WHERE invoice_id=$1)`, invoiceID).Scan(&attemptCount, &deliveryCount, &paidOutboxCount, &holdCount); err != nil {
		t.Fatal(err)
	}
	if attemptCount != 0 || deliveryCount != 0 || paidOutboxCount != 0 || holdCount != 0 {
		t.Fatalf("candidate A15 changed its legal fixture: attempts=%d deliveries=%d paid_outbox=%d holds=%d", attemptCount, deliveryCount, paidOutboxCount, holdCount)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_EFFECT_SUFFIX_RAW_ABI_A15_PG16_OK|1")
}

func TestExactPaidEffectSuffixPGRawABICandidateA15RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A15 raw ABI candidate changed a production approval")
	}
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") || (!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{"exactPaidActiveDeliveryAttemptsRawQueryCandidateA15V1", "exactPaidDeliveriesRawQueryCandidateA15V1", "exactPaidUnpublishedOutboxRawQueryCandidateA15V1", "exactPaidFulfillmentHoldRawQueryCandidateA15V1", "W2CPAY_EXACT_PAID_EFFECT_SUFFIX_RAW_ABI_A15_ADMIN_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A15 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
