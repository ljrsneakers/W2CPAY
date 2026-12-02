package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"time"
)

const (
	schema56PostgresAdminPlaneFulfillmentHoldACKAuditVersion = "schema55-fulfillment-hold-ack-audit-v1"
	schema56PostgresAdminPlaneFulfillmentHoldACKAuditDomain  = "w2cpay/schema56/admin-plane/schema55/fulfillment-hold-ack-audit/v1"
	schema56PostgresAdminPlaneFulfillmentHoldACKRawWidth     = 9
)

var errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit = errors.New(
	"schema56 PostgreSQL admin-plane fulfillment Hold/ACK audit refused",
)

var (
	schema56PostgresAdminPlaneFulfillmentACKIDPattern      = regexp.MustCompile(`^fack_[0-9a-f]{64}$`)
	schema56PostgresAdminPlaneFulfillmentDeliveryIDPattern = regexp.MustCompile(`^whd_[0-9a-f]{32}$`)
)

type schema56PostgresAdminPlaneFulfillmentHoldACKAuditTransaction interface {
	loadFulfillmentHoldACKRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

func schema56PostgresAdminPlaneFulfillmentHoldACKAuditSQL() string {
	return `
WITH candidate AS (
	SELECT hold.invoice_id
	FROM fulfillment.holds AS hold
	UNION
	SELECT invoice.id
	FROM payments.invoices AS invoice
	WHERE invoice.paid_at IS NOT NULL
	  AND invoice.status IN ('PAID','MANUAL_REVIEW')
	UNION
	SELECT outbox.aggregate_id
	FROM infra.outbox_events AS outbox
	WHERE outbox.aggregate_type = 'INVOICE'
	  AND outbox.event_type = 'payment.paid'
)
SELECT
	COALESCE(candidate.invoice_id::text,'<NULL>'),
	COALESCE(hold.id::text,'<NULL>'),
	COALESCE(hold.ack_id::text,'<NULL>'),
	COALESCE(hold.state::text,'<NULL>'),
	COALESCE(webhook_event.event_id::text,'<EMPTY>'),
	COALESCE(delivery.delivery_id::text,'<EMPTY>'),
	COALESCE(
		pg_catalog.to_char(hold.ack_deadline AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
		'<NULL>'
	),
	COALESCE(
		pg_catalog.to_char(hold.manual_review_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
		'<EMPTY>'
	),
	CASE
		WHEN invoice.id IS NOT NULL
		 AND hold.id IS NOT NULL
		 AND paid_outbox.id IS NOT NULL
		 AND invoice.paid_at IS NOT NULL
		 AND invoice.status IN ('PAID','MANUAL_REVIEW')
		 AND hold.invoice_id = invoice.id
		 AND hold.merchant_id = invoice.merchant_id
		 AND hold.store_id = invoice.store_id
		 AND hold.invoice_version = paid_outbox.aggregate_version
		 AND hold.invoice_version <= invoice.invoice_version
		 AND paid_outbox.aggregate_type = 'INVOICE'
		 AND paid_outbox.aggregate_id = invoice.id
		 AND paid_outbox.event_type = 'payment.paid'
		 AND hold.ack_deadline > hold.created_at
		 AND hold.updated_at >= hold.created_at
		 AND (hold.acknowledged_at IS NULL OR (
			hold.acknowledged_at >= hold.created_at
			AND hold.acknowledged_at < hold.ack_deadline
			AND hold.acknowledged_at <= hold.updated_at
		 ))
		 AND (hold.manual_review_at IS NULL OR (
			hold.manual_review_at >= hold.created_at
			AND hold.manual_review_at <= hold.updated_at
		 ))
		 AND (
			(webhook_event.id IS NULL
			 AND delivery.id IS NULL
			 AND hold.webhook_event_id IS NULL
			 AND hold.webhook_delivery_id IS NULL
			 AND hold.event_id IS NULL
			 AND hold.delivery_id IS NULL)
			OR
			(webhook_event.id IS NOT NULL
			 AND delivery.id IS NULL
			 AND webhook_event.source_outbox_event_id = paid_outbox.id
			 AND webhook_event.merchant_id = invoice.merchant_id
			 AND webhook_event.store_id = invoice.store_id
			 AND webhook_event.invoice_id = invoice.id
			 AND webhook_event.invoice_version = hold.invoice_version
			 AND webhook_event.event_type = 'payment.paid'
			 AND hold.webhook_event_id IS NULL
			 AND hold.webhook_delivery_id IS NULL
			 AND hold.event_id IS NULL
			 AND hold.delivery_id IS NULL)
			OR
			(webhook_event.id IS NOT NULL
			 AND delivery.id IS NOT NULL
			 AND webhook_event.source_outbox_event_id = paid_outbox.id
			 AND webhook_event.merchant_id = invoice.merchant_id
			 AND webhook_event.store_id = invoice.store_id
			 AND webhook_event.invoice_id = invoice.id
			 AND webhook_event.invoice_version = hold.invoice_version
			 AND webhook_event.event_type = 'payment.paid'
			 AND delivery.webhook_event_id = webhook_event.id
			 AND hold.webhook_event_id = webhook_event.id
			 AND hold.webhook_delivery_id = delivery.id
			 AND hold.event_id = webhook_event.event_id
			 AND hold.delivery_id = delivery.delivery_id)
		 )
		 AND (
			(hold.state = 'HOLD_PENDING'
			 AND hold.acknowledged_at IS NULL
			 AND hold.manual_review_at IS NULL
			 AND hold.acknowledged_by_api_key_id IS NULL
			 AND hold.processing_result IS NULL
			 AND hold.merchant_order_status IS NULL
			 AND hold.idempotency_key_hash IS NULL
			 AND hold.request_fingerprint IS NULL
			 AND acknowledged_audit.id IS NULL
			 AND rejected_audit.id IS NULL
			 AND rejected_outbox.id IS NULL)
			OR
			(hold.state = 'ACKNOWLEDGED'
			 AND hold.version >= 2
			 AND hold.acknowledged_at IS NOT NULL
			 AND hold.manual_review_at IS NULL
			 AND hold.acknowledged_by_api_key_id IS NOT NULL
			 AND hold.processing_result IN ('ACCEPTED','DUPLICATE')
			 AND hold.merchant_order_status IS NOT NULL
			 AND pg_catalog.octet_length(hold.idempotency_key_hash) = 32
			 AND pg_catalog.octet_length(hold.request_fingerprint) = 32
			 AND hold.webhook_delivery_id IS NOT NULL
			 AND delivery.status IN ('PROCESSING','DELIVERED')
			 AND acknowledged_audit.id IS NOT NULL
			 AND acknowledged_audit.merchant_id = hold.merchant_id
			 AND acknowledged_audit.store_id = hold.store_id
			 AND acknowledged_audit.old_data = pg_catalog.jsonb_build_object('state','HOLD_PENDING')
			 AND acknowledged_audit.new_data = pg_catalog.jsonb_build_object(
				'state',hold.state,'ack_id',hold.ack_id,
				'api_key_id',hold.acknowledged_by_api_key_id,
				'processing_result',hold.processing_result,
				'merchant_order_status',hold.merchant_order_status,
				'event_id',hold.event_id,'delivery_id',hold.delivery_id)
			 AND acknowledged_audit.reason IS NULL
			 AND acknowledged_audit.ip_address IS NOT NULL
			 AND acknowledged_audit.created_at = hold.acknowledged_at
			 AND rejected_audit.id IS NULL
			 AND rejected_outbox.id IS NULL)
			OR
			(hold.state = 'MANUAL_REVIEW'
			 AND hold.version >= 2
			 AND hold.manual_review_at IS NOT NULL
			 AND (
				(hold.acknowledged_at IS NULL
				 AND hold.acknowledged_by_api_key_id IS NULL
				 AND hold.processing_result IS NULL
				 AND hold.merchant_order_status IS NULL
				 AND hold.idempotency_key_hash IS NULL
				 AND hold.request_fingerprint IS NULL
				 AND acknowledged_audit.id IS NULL
				 AND rejected_audit.id IS NULL
				 AND rejected_outbox.id IS NULL)
				OR
				(hold.acknowledged_at IS NOT NULL
				 AND hold.manual_review_at = hold.acknowledged_at
				 AND hold.acknowledged_by_api_key_id IS NOT NULL
				 AND hold.processing_result = 'REJECTED'
				 AND hold.merchant_order_status IS NOT NULL
				 AND pg_catalog.octet_length(hold.idempotency_key_hash) = 32
				 AND pg_catalog.octet_length(hold.request_fingerprint) = 32
				 AND hold.webhook_delivery_id IS NOT NULL
				 AND delivery.status IN ('PROCESSING','DELIVERED')
				 AND acknowledged_audit.id IS NOT NULL
				 AND acknowledged_audit.merchant_id = hold.merchant_id
				 AND acknowledged_audit.store_id = hold.store_id
				 AND acknowledged_audit.old_data = pg_catalog.jsonb_build_object('state','HOLD_PENDING')
				 AND acknowledged_audit.new_data = pg_catalog.jsonb_build_object(
					'state','MANUAL_REVIEW','ack_id',hold.ack_id,
					'api_key_id',hold.acknowledged_by_api_key_id,
					'processing_result','REJECTED',
					'merchant_order_status',hold.merchant_order_status,
					'event_id',hold.event_id,'delivery_id',hold.delivery_id)
				 AND acknowledged_audit.reason IS NULL
				 AND acknowledged_audit.ip_address IS NOT NULL
				 AND acknowledged_audit.created_at = hold.acknowledged_at
				 AND rejected_audit.id IS NOT NULL
				 AND rejected_audit.merchant_id = hold.merchant_id
				 AND rejected_audit.store_id = hold.store_id
				 AND rejected_audit.old_data = pg_catalog.jsonb_build_object('state','HOLD_PENDING')
				 AND rejected_audit.new_data = pg_catalog.jsonb_build_object(
					'state','MANUAL_REVIEW','processing_result','REJECTED')
				 AND rejected_audit.reason = 'merchant rejected paid event processing'
				 AND rejected_audit.ip_address = acknowledged_audit.ip_address
				 AND rejected_audit.created_at = hold.acknowledged_at
				 AND rejected_outbox.id IS NOT NULL
				 AND rejected_outbox.aggregate_version = hold.invoice_version
				 AND rejected_outbox.payload = pg_catalog.jsonb_build_object(
					'ack_id',hold.ack_id,'invoice_id',hold.invoice_id,
					'event_id',hold.event_id,'delivery_id',hold.delivery_id,
					'reason','MERCHANT_REJECTED','processing_result','REJECTED',
					'merchant_order_status',hold.merchant_order_status)
				 AND rejected_outbox.available_at = hold.acknowledged_at)
			 ))
		 )
		THEN pg_catalog.encode(public.digest(pg_catalog.convert_to(
			pg_catalog.jsonb_build_array(
				hold.id::text,hold.ack_id,hold.invoice_id::text,
				hold.merchant_id::text,hold.store_id::text,
				hold.webhook_event_id::text,hold.webhook_delivery_id::text,
				hold.event_id,hold.delivery_id,hold.invoice_version,
				hold.state,hold.ack_deadline,hold.acknowledged_at,
				hold.manual_review_at,hold.acknowledged_by_api_key_id::text,
				hold.processing_result,hold.merchant_order_status,
				pg_catalog.encode(hold.idempotency_key_hash,'hex'),
				pg_catalog.encode(hold.request_fingerprint,'hex'),
				hold.version,hold.created_at,hold.updated_at,
				paid_outbox.id::text,paid_outbox.event_id,
				webhook_event.id::text,webhook_event.event_id,
				delivery.id::text,delivery.delivery_id,delivery.status,
				acknowledged_audit.id::text,acknowledged_audit.old_data,
				acknowledged_audit.new_data,acknowledged_audit.ip_address::text,
				acknowledged_audit.created_at,
				rejected_audit.id::text,rejected_audit.old_data,
				rejected_audit.new_data,rejected_audit.reason,
				rejected_audit.ip_address::text,rejected_audit.created_at,
				rejected_outbox.id::text,rejected_outbox.event_id,
				rejected_outbox.aggregate_version,rejected_outbox.payload,
				rejected_outbox.available_at
			)::text,'UTF8'),'sha256'),'hex')
		ELSE '<MISMATCH>'
	END
FROM candidate
LEFT JOIN payments.invoices AS invoice ON invoice.id = candidate.invoice_id
LEFT JOIN fulfillment.holds AS hold ON hold.invoice_id = candidate.invoice_id
LEFT JOIN infra.outbox_events AS paid_outbox
	ON paid_outbox.aggregate_type = 'INVOICE'
	AND paid_outbox.aggregate_id = candidate.invoice_id
	AND paid_outbox.event_type = 'payment.paid'
LEFT JOIN webhook.events AS webhook_event
	ON webhook_event.source_outbox_event_id = paid_outbox.id
LEFT JOIN webhook.deliveries AS delivery
	ON delivery.webhook_event_id = webhook_event.id
LEFT JOIN audit.audit_logs AS acknowledged_audit
	ON acknowledged_audit.action = 'fulfillment.acknowledged'
	AND acknowledged_audit.resource_type = 'FULFILLMENT_HOLD'
	AND acknowledged_audit.resource_id = hold.id
LEFT JOIN audit.audit_logs AS rejected_audit
	ON rejected_audit.action = 'fulfillment.rejected'
	AND rejected_audit.resource_type = 'FULFILLMENT_HOLD'
	AND rejected_audit.resource_id = hold.id
LEFT JOIN infra.outbox_events AS rejected_outbox
	ON rejected_outbox.aggregate_type = 'INVOICE'
	AND rejected_outbox.aggregate_id = hold.invoice_id
	AND rejected_outbox.event_type = 'fulfillment.manual_review'
	AND rejected_outbox.payload->>'ack_id' = hold.ack_id
	AND rejected_outbox.payload->>'reason' = 'MERCHANT_REJECTED'
ORDER BY candidate.invoice_id,hold.id NULLS FIRST,hold.ack_id NULLS FIRST`
}

func schema56PostgresAdminPlaneAuditFulfillmentHoldACK(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneFulfillmentHoldACKAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
	}
	rows, err := transaction.loadFulfillmentHoldACKRows(
		ctx, capability, schema56PostgresAdminPlaneFulfillmentHoldACKAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
	}
	return schema56PostgresAdminPlaneClassifyFulfillmentHoldACKRows(rows)
}

func schema56PostgresAdminPlaneClassifyFulfillmentHoldACKRows(rows [][]string) ([sha256.Size]byte, error) {
	previousKey := ""
	for _, row := range rows {
		key, err := schema56PostgresAdminPlaneValidateFulfillmentHoldACKRow(row)
		if err != nil || previousKey != "" && previousKey >= key {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
		}
		previousKey = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneFulfillmentHoldACKAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneFulfillmentHoldACKAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidateFulfillmentHoldACKRow(row []string) (string, error) {
	if len(row) != schema56PostgresAdminPlaneFulfillmentHoldACKRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[1]) ||
		!schema56PostgresAdminPlaneFulfillmentACKIDPattern.MatchString(row[2]) ||
		!schema56PostgresAdminPlaneInvoiceHistoryDigestPattern.MatchString(row[8]) {
		return "", errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
	}
	if row[4] != "<EMPTY>" && !schema56PostgresAdminPlanePaidOutboxEventIDPattern.MatchString(row[4]) {
		return "", errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
	}
	if row[5] != "<EMPTY>" && !schema56PostgresAdminPlaneFulfillmentDeliveryIDPattern.MatchString(row[5]) ||
		row[5] != "<EMPTY>" && row[4] == "<EMPTY>" {
		return "", errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
	}
	deadline, err := time.Parse(schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout, row[6])
	if err != nil || deadline.UTC().Format(schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout) != row[6] {
		return "", errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
	}
	switch row[3] {
	case "HOLD_PENDING", "ACKNOWLEDGED":
		if row[7] != "<EMPTY>" || row[3] == "ACKNOWLEDGED" && row[5] == "<EMPTY>" {
			return "", errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
		}
	case "MANUAL_REVIEW":
		manualReviewAt, parseErr := time.Parse(schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout, row[7])
		if parseErr != nil || manualReviewAt.UTC().Format(schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout) != row[7] {
			return "", errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
		}
	default:
		return "", errSchema56PostgresAdminPlaneFulfillmentHoldACKAudit
	}
	return row[0] + "\x00" + row[1] + "\x00" + row[2], nil
}
