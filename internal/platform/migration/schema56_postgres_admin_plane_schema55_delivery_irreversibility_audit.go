package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
)

const (
	schema56PostgresAdminPlaneDeliveryIrreversibilityAuditVersion = "schema55-delivery-irreversibility-uncertainty-audit-v1"
	schema56PostgresAdminPlaneDeliveryIrreversibilityAuditDomain  = "w2cpay/schema56/admin-plane/schema55/delivery-irreversibility-uncertainty-audit/v1"
	schema56PostgresAdminPlaneDeliveryIrreversibilityRawWidth     = 9
)

var errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit = errors.New(
	"schema56 PostgreSQL admin-plane delivery irreversibility/uncertainty audit refused",
)

type schema56PostgresAdminPlaneDeliveryIrreversibilityAuditTransaction interface {
	loadDeliveryIrreversibilityRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

func schema56PostgresAdminPlaneDeliveryIrreversibilityAuditSQL() string {
	return `
WITH attempt_summary AS (
	SELECT attempt.delivery_id,
		count(*)::bigint AS attempt_count,
		min(attempt.attempt_no)::bigint AS minimum_attempt,
		max(attempt.attempt_no)::bigint AS maximum_attempt,
		count(*) FILTER (WHERE attempt.outcome = 'IN_PROGRESS')::bigint AS in_progress_count,
		count(*) FILTER (WHERE attempt.outcome = 'SUCCEEDED')::bigint AS succeeded_count
	FROM webhook.delivery_attempts AS attempt
	GROUP BY attempt.delivery_id
), paid AS (
	SELECT outbox.*
	FROM infra.outbox_events AS outbox
	WHERE outbox.aggregate_type = 'INVOICE'
	  AND outbox.event_type = 'payment.paid'
)
SELECT
	COALESCE(paid.aggregate_id::text,'<NULL>'),
	COALESCE(paid.aggregate_version::text,'<NULL>'),
	COALESCE(delivery.delivery_id::text,'<EMPTY>'),
	COALESCE(attempt.attempt_no::text,'<EMPTY>'),
	CASE WHEN hold.state = 'ACKNOWLEDGED' OR hold.acknowledged_at IS NOT NULL
		THEN COALESCE(hold.ack_id::text,'<NULL>') ELSE '<EMPTY>' END,
	CASE
		WHEN hold.state = 'ACKNOWLEDGED' OR hold.acknowledged_at IS NOT NULL THEN 'ACKNOWLEDGED'
		WHEN COALESCE(summary.succeeded_count,0) > 0 OR delivery.status = 'DELIVERED' THEN 'DELIVERED'
		WHEN COALESCE(summary.attempt_count,0) > 0 OR delivery.status = 'PROCESSING' THEN 'SEND_STARTED'
		WHEN webhook_event.id IS NOT NULL THEN 'PUBLISHED'
		ELSE 'NONE'
	END,
	CASE
		WHEN hold.state = 'ACKNOWLEDGED' OR hold.acknowledged_at IS NOT NULL THEN 'EXTERNAL_FULFILLMENT_REQUIRES_OPERATOR'
		WHEN COALESCE(summary.succeeded_count,0) > 0 OR delivery.status = 'DELIVERED' THEN 'HTTP_ACCEPTED_FULFILLMENT_UNKNOWN'
		WHEN COALESCE(summary.attempt_count,0) > 0 OR delivery.status = 'PROCESSING' THEN 'SEND_OUTCOME_UNCERTAIN'
		WHEN webhook_event.id IS NOT NULL THEN 'MATERIALIZED_NOT_SENT_UNPROVEN'
		ELSE 'NO_ESCAPE_EVIDENCE'
	END,
	CASE
		WHEN hold.state = 'ACKNOWLEDGED' OR hold.acknowledged_at IS NOT NULL THEN 'ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED'
		WHEN COALESCE(summary.succeeded_count,0) > 0 OR delivery.status = 'DELIVERED' THEN 'DELIVERED_EXTERNAL_ACTION_REQUIRED'
		WHEN COALESCE(summary.attempt_count,0) > 0 OR delivery.status = 'PROCESSING' THEN 'SEND_OUTCOME_UNCERTAIN'
		WHEN webhook_event.id IS NOT NULL THEN 'PUBLISHED_EXTERNAL_ACTION_REQUIRED'
		WHEN paid.state = 'DEAD' THEN 'PRE_PUBLICATION_CONTAINED'
		ELSE 'NO_CONTAINMENT_REQUIRED'
	END,
	CASE
		WHEN invoice.id IS NOT NULL
		 AND paid.id IS NOT NULL
		 AND paid.aggregate_id = invoice.id
		 AND paid.aggregate_version >= 1
		 AND paid.aggregate_version <= invoice.invoice_version
		 AND (
			(paid.state = 'PUBLISHED' AND webhook_event.id IS NOT NULL)
			OR (paid.state <> 'PUBLISHED' AND webhook_event.id IS NULL)
		 )
		 AND (webhook_event.id IS NULL OR (
			webhook_event.source_outbox_event_id = paid.id
			AND webhook_event.invoice_id = invoice.id
			AND webhook_event.invoice_version = paid.aggregate_version
			AND webhook_event.merchant_id = invoice.merchant_id
			AND webhook_event.store_id = invoice.store_id
			AND webhook_event.event_type = 'payment.paid'
		 ))
		 AND (delivery.id IS NULL OR (
			delivery.webhook_event_id = webhook_event.id
			AND delivery.attempt_count = COALESCE(summary.attempt_count,0)
			AND (COALESCE(summary.attempt_count,0) = 0 OR (
				summary.minimum_attempt = 1
				AND summary.maximum_attempt = summary.attempt_count
			))
			AND ((delivery.status = 'PROCESSING' AND summary.in_progress_count = 1)
				OR (delivery.status <> 'PROCESSING' AND COALESCE(summary.in_progress_count,0) = 0))
			AND (delivery.status <> 'DELIVERED' OR summary.succeeded_count > 0)
		 ))
		 AND (attempt.id IS NULL OR (
			attempt.delivery_id = delivery.id
			AND attempt.attempt_no BETWEEN 1 AND delivery.attempt_count
			AND attempt.lease_generation BETWEEN 1 AND delivery.lease_generation
			AND attempt.secret_version = delivery.secret_version
			AND attempt.lease_expires_at > attempt.started_at
			AND ((attempt.outcome = 'IN_PROGRESS'
				AND attempt.completed_at IS NULL
				AND delivery.status = 'PROCESSING'
				AND attempt.lease_generation = delivery.lease_generation
				AND attempt.lease_owner = delivery.lease_owner)
			 OR (attempt.outcome <> 'IN_PROGRESS' AND attempt.completed_at IS NOT NULL))
		 ))
		 AND NOT (COALESCE(summary.succeeded_count,0) > 0 AND delivery.status <> 'DELIVERED')
		 AND (hold.id IS NULL OR hold.invoice_id = invoice.id)
		 AND (hold.id IS NULL OR NOT (hold.state = 'ACKNOWLEDGED' AND hold.acknowledged_at IS NULL))
		 AND NOT (hold.acknowledged_at IS NOT NULL AND (
			hold.state <> 'ACKNOWLEDGED'
			OR hold.webhook_event_id IS DISTINCT FROM webhook_event.id
			OR hold.webhook_delivery_id IS DISTINCT FROM delivery.id
			OR hold.event_id IS DISTINCT FROM webhook_event.event_id
			OR hold.delivery_id IS DISTINCT FROM delivery.delivery_id
			OR hold.invoice_version <> paid.aggregate_version
		 ))
		THEN pg_catalog.encode(public.digest(pg_catalog.convert_to(
			pg_catalog.jsonb_build_array(
				invoice.id::text,invoice.invoice_version,invoice.status,invoice.paid_at,
				paid.id::text,paid.event_id,paid.aggregate_version,paid.state,
				paid.locked_by::text,paid.locked_until,paid.published_at,
				webhook_event.id::text,webhook_event.event_id,webhook_event.invoice_version,
				delivery.id::text,delivery.delivery_id,delivery.status,delivery.attempt_count,
				delivery.lease_owner::text,delivery.lease_generation,delivery.locked_until,
				delivery.last_error_code,delivery.last_http_status,delivery.delivered_at,
				attempt.id::text,attempt.attempt_no,attempt.lease_generation,
				attempt.lease_owner::text,attempt.started_at,attempt.lease_expires_at,
				attempt.completed_at,attempt.outcome,attempt.response_status,
				attempt.error_code,attempt.next_retry_at,
				hold.id::text,hold.ack_id,hold.state,hold.acknowledged_at,
				hold.webhook_event_id::text,hold.webhook_delivery_id::text
			)::text,'UTF8'),'sha256'),'hex')
		ELSE '<MISMATCH>'
	END
FROM paid
LEFT JOIN payments.invoices AS invoice ON invoice.id = paid.aggregate_id
LEFT JOIN webhook.events AS webhook_event ON webhook_event.source_outbox_event_id = paid.id
LEFT JOIN webhook.deliveries AS delivery ON delivery.webhook_event_id = webhook_event.id
LEFT JOIN attempt_summary AS summary ON summary.delivery_id = delivery.id
LEFT JOIN webhook.delivery_attempts AS attempt ON attempt.delivery_id = delivery.id
LEFT JOIN fulfillment.holds AS hold ON hold.invoice_id = paid.aggregate_id
ORDER BY paid.aggregate_id,paid.aggregate_version,delivery.delivery_id NULLS FIRST,attempt.attempt_no NULLS FIRST`
}

func schema56PostgresAdminPlaneAuditDeliveryIrreversibility(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneDeliveryIrreversibilityAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
	}
	rows, err := transaction.loadDeliveryIrreversibilityRows(
		ctx, capability, schema56PostgresAdminPlaneDeliveryIrreversibilityAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
	}
	return schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows(rows)
}

func schema56PostgresAdminPlaneClassifyDeliveryIrreversibilityRows(rows [][]string) ([sha256.Size]byte, error) {
	previousKey := ""
	for _, row := range rows {
		key, err := schema56PostgresAdminPlaneValidateDeliveryIrreversibilityRow(row)
		if err != nil || previousKey != "" && previousKey >= key {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
		}
		previousKey = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneDeliveryIrreversibilityAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneDeliveryIrreversibilityAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidateDeliveryIrreversibilityRow(row []string) (string, error) {
	if len(row) != schema56PostgresAdminPlaneDeliveryIrreversibilityRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneInvoiceHistoryDigestPattern.MatchString(row[8]) {
		return "", errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
	}
	generation, err := strconv.ParseInt(row[1], 10, 64)
	if err != nil || generation < 1 || strconv.FormatInt(generation, 10) != row[1] {
		return "", errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
	}
	if row[2] != "<EMPTY>" && !schema56PostgresAdminPlaneFulfillmentDeliveryIDPattern.MatchString(row[2]) {
		return "", errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
	}
	attempt := int64(0)
	if row[3] != "<EMPTY>" {
		attempt, err = strconv.ParseInt(row[3], 10, 64)
		if err != nil || attempt < 1 || strconv.FormatInt(attempt, 10) != row[3] || row[2] == "<EMPTY>" {
			return "", errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
		}
	}
	if row[4] != "<EMPTY>" && !schema56PostgresAdminPlaneFulfillmentACKIDPattern.MatchString(row[4]) ||
		row[4] != "<EMPTY>" && row[2] == "<EMPTY>" {
		return "", errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
	}
	triplet := row[5] + "\x00" + row[6] + "\x00" + row[7]
	allowed := map[string]struct{}{
		"ACKNOWLEDGED\x00EXTERNAL_FULFILLMENT_REQUIRES_OPERATOR\x00ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED": {},
		"DELIVERED\x00HTTP_ACCEPTED_FULFILLMENT_UNKNOWN\x00DELIVERED_EXTERNAL_ACTION_REQUIRED":            {},
		"SEND_STARTED\x00SEND_OUTCOME_UNCERTAIN\x00SEND_OUTCOME_UNCERTAIN":                                {},
		"PUBLISHED\x00MATERIALIZED_NOT_SENT_UNPROVEN\x00PUBLISHED_EXTERNAL_ACTION_REQUIRED":               {},
		"NONE\x00NO_ESCAPE_EVIDENCE\x00PRE_PUBLICATION_CONTAINED":                                         {},
		"NONE\x00NO_ESCAPE_EVIDENCE\x00NO_CONTAINMENT_REQUIRED":                                           {},
	}
	if _, ok := allowed[triplet]; !ok || row[5] == "ACKNOWLEDGED" && row[4] == "<EMPTY>" {
		return "", errSchema56PostgresAdminPlaneDeliveryIrreversibilityAudit
	}
	return row[0] + "\x00" + fmt.Sprintf("%020d", generation) + "\x00" + row[2] + "\x00" + fmt.Sprintf("%020d", attempt), nil
}
