package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"strconv"
	"time"
)

const (
	schema56PostgresAdminPlanePaidOutboxEffectAuditVersion = "schema55-paid-outbox-effect-audit-v1"
	schema56PostgresAdminPlanePaidOutboxEffectAuditDomain  = "w2cpay/schema56/admin-plane/schema55/paid-outbox-effect-audit/v1"
	schema56PostgresAdminPlanePaidOutboxEffectRawWidth     = 9
)

var errSchema56PostgresAdminPlanePaidOutboxEffectAudit = errors.New(
	"schema56 PostgreSQL admin-plane paid outbox effect audit refused",
)

var schema56PostgresAdminPlanePaidOutboxEventIDPattern = regexp.MustCompile(`^evt_[0-9a-f]{32}$`)

type schema56PostgresAdminPlanePaidOutboxEffectAuditTransaction interface {
	loadPaidOutboxEffectRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

func schema56PostgresAdminPlanePaidOutboxEffectAuditSQL() string {
	return `
WITH paid_invoice AS (
	SELECT invoice.*
	FROM payments.invoices AS invoice
	WHERE invoice.status = 'PAID'
	  AND invoice.funding_outcome = 'EXACT'
	  AND invoice.review_required = false
),
allocation_set AS (
	SELECT paid.id AS invoice_id,count(allocation.id)::bigint AS allocation_count
	FROM paid_invoice AS paid
	LEFT JOIN payments.payment_allocations AS allocation
	  ON allocation.invoice_id = paid.id
	GROUP BY paid.id
)
SELECT
	paid.id::text,
	COALESCE(outbox.id::text,'<NULL>'),
	COALESCE(outbox.event_type::text,'<NULL>'),
	COALESCE(outbox.aggregate_version::text,'<NULL>'),
	COALESCE(outbox.event_id::text,'<NULL>'),
	CASE
		WHEN allocation_set.allocation_count = 1
		 AND outbox.aggregate_version = paid.invoice_version
		 AND pg_catalog.jsonb_typeof(outbox.payload) = 'object'
		 AND (SELECT count(*) FROM pg_catalog.jsonb_object_keys(outbox.payload)) = 18
		 AND outbox.payload->>'match_contract_version' = '1'
		 AND outbox.payload->>'payment_id' = intent.payment_id
		 AND outbox.payload->>'invoice_no' = paid.invoice_no
		 AND (outbox.payload->>'order_id') IS NOT DISTINCT FROM intent.external_order_id
		 AND outbox.payload->>'status' = paid.status
		 AND outbox.payload->>'funding_outcome' = paid.funding_outcome
		 AND (outbox.payload->>'invoice_version')::bigint = paid.invoice_version
		 AND outbox.payload->>'network' = paid.network
		 AND outbox.payload->>'asset' = paid.asset
		 AND (outbox.payload->>'token_contract') IS NOT DISTINCT FROM paid.token_contract
		 AND outbox.payload->>'address' = paid.payment_address
		 AND outbox.payload->>'expected_amount_atomic' = paid.expected_amount_atomic::text
		 AND outbox.payload->>'received_amount_atomic' = paid.received_amount_atomic::text
		 AND outbox.payload->>'txid' = transaction_state.txid
		 AND (outbox.payload->>'event_index')::integer = transaction_state.event_index
		 AND (outbox.payload->>'block_number')::bigint = transaction_state.block_number
		 AND (outbox.payload->>'block_timestamp')::timestamptz = transaction_state.block_timestamp
		 AND (outbox.payload->>'paid_at')::timestamptz = paid.paid_at
		THEN pg_catalog.encode(
			public.digest(pg_catalog.convert_to(outbox.payload::text,'UTF8'),'sha256'),
			'hex'
		)
		ELSE '<MISMATCH>'
	END,
	COALESCE(outbox.state::text,'<NULL>'),
	CASE WHEN outbox.state = 'DEAD' THEN 'true' ELSE 'false' END,
	COALESCE(
		pg_catalog.to_char(outbox.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
		'<NULL>'
	)
FROM paid_invoice AS paid
JOIN allocation_set ON allocation_set.invoice_id = paid.id
JOIN payments.payment_intents AS intent ON intent.id = paid.payment_intent_id
LEFT JOIN infra.outbox_events AS outbox
  ON outbox.aggregate_type = 'INVOICE'
 AND outbox.aggregate_id = paid.id
 AND outbox.event_type = 'payment.paid'
LEFT JOIN payments.payment_allocations AS allocation ON allocation.invoice_id = paid.id
LEFT JOIN chain.blockchain_transactions AS transaction_state
  ON transaction_state.id = allocation.blockchain_transaction_id
ORDER BY paid.id,outbox.aggregate_version NULLS FIRST,outbox.id NULLS FIRST`
}

func schema56PostgresAdminPlaneAuditPaidOutboxEffect(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlanePaidOutboxEffectAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlanePaidOutboxEffectAudit
	}
	rows, err := transaction.loadPaidOutboxEffectRows(
		ctx, capability, schema56PostgresAdminPlanePaidOutboxEffectAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlanePaidOutboxEffectAudit
	}
	return schema56PostgresAdminPlaneClassifyPaidOutboxEffectRows(rows)
}

func schema56PostgresAdminPlaneClassifyPaidOutboxEffectRows(rows [][]string) ([sha256.Size]byte, error) {
	previousInvoice := ""
	for _, row := range rows {
		invoiceID, err := schema56PostgresAdminPlaneValidatePaidOutboxEffectRow(row)
		if err != nil || previousInvoice != "" && previousInvoice >= invoiceID {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlanePaidOutboxEffectAudit
		}
		previousInvoice = invoiceID
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlanePaidOutboxEffectAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlanePaidOutboxEffectAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidatePaidOutboxEffectRow(row []string) (string, error) {
	if len(row) != schema56PostgresAdminPlanePaidOutboxEffectRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[1]) ||
		row[2] != "payment.paid" || !schema56PostgresAdminPlanePaidOutboxEventIDPattern.MatchString(row[4]) ||
		!schema56PostgresAdminPlaneInvoiceHistoryDigestPattern.MatchString(row[5]) ||
		(row[7] != "true" && row[7] != "false") {
		return "", errSchema56PostgresAdminPlanePaidOutboxEffectAudit
	}
	version, err := strconv.ParseUint(row[3], 10, 63)
	if err != nil || version < 4 || strconv.FormatUint(version, 10) != row[3] {
		return "", errSchema56PostgresAdminPlanePaidOutboxEffectAudit
	}
	switch row[6] {
	case "PENDING", "PROCESSING", "PUBLISHED", "FAILED":
		if row[7] != "false" {
			return "", errSchema56PostgresAdminPlanePaidOutboxEffectAudit
		}
	case "DEAD":
		if row[7] != "true" {
			return "", errSchema56PostgresAdminPlanePaidOutboxEffectAudit
		}
	default:
		return "", errSchema56PostgresAdminPlanePaidOutboxEffectAudit
	}
	stamp, err := time.Parse(schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout, row[8])
	if err != nil || stamp.UTC().Format(schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout) != row[8] {
		return "", errSchema56PostgresAdminPlanePaidOutboxEffectAudit
	}
	return row[0], nil
}
