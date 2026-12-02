package migration

import (
	"context"
	"crypto/sha256"
	"errors"
)

const (
	schema56PostgresAdminPlaneM29ManualReviewAuditVersion = "schema55-m29-manual-review-audit-v1"
	schema56PostgresAdminPlaneM29ManualReviewAuditDomain  = "w2cpay/schema56/admin-plane/schema55/m29-manual-review-audit/v1"
	schema56PostgresAdminPlaneM29ManualReviewRawWidth     = 9
)

var errSchema56PostgresAdminPlaneM29ManualReviewAudit = errors.New(
	"schema56 PostgreSQL admin-plane M29 manual-review audit refused",
)

type schema56PostgresAdminPlaneM29ManualReviewAuditTransaction interface {
	loadM29ManualReviewRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

func schema56PostgresAdminPlaneM29ManualReviewAuditSQL() string {
	return `
WITH candidate AS (
	SELECT finding.invoice_id,finding.review_invoice_version
	FROM payments.payment_reconciliation_findings AS finding
	UNION
	SELECT history.invoice_id,history.invoice_version
	FROM payments.invoice_status_history AS history
	WHERE history.reason_code IN (
		'V29_LATE_FINALITY_CONTRADICTION',
		'V29_CANONICAL_REORG_CONFLICT',
		'V29_ADDITIONAL_EXACT_TRANSFER'
	)
	UNION
	SELECT outbox.aggregate_id,outbox.aggregate_version
	FROM infra.outbox_events AS outbox
	WHERE outbox.aggregate_type = 'INVOICE'
	  AND outbox.event_type = 'payment.manual_review'
	UNION
	SELECT review_case.invoice_id,COALESCE(finding.review_invoice_version,-1)
	FROM payments.manual_review_cases AS review_case
	LEFT JOIN payments.payment_reconciliation_findings AS finding
	  ON finding.id::text = review_case.risk_snapshot->>'finding_id'
	WHERE review_case.reason_code IN (
		'V29_LATE_FINALITY_CONTRADICTION',
		'V29_CANONICAL_REORG_CONFLICT',
		'V29_ADDITIONAL_EXACT_TRANSFER'
	)
	UNION
	SELECT invoice.id,-1::bigint
	FROM payments.invoices AS invoice
	WHERE payments.invoice_has_unrecorded_paid_reconciliation_v1(invoice.id)
), authority_event AS (
	SELECT
		finding.id AS finding_id,
		CASE finding.finding_type
			WHEN 'LATE_FINALITY_CONTRADICTION' THEN finding.trigger_attestation_id
			WHEN 'CANONICAL_REORG_CONFLICT' THEN finding.trigger_conflict_witness_id
			WHEN 'ADDITIONAL_EXACT_TRANSFER' THEN finding.trigger_transaction_id
			ELSE NULL
		END AS event_id
	FROM payments.payment_reconciliation_findings AS finding
)
SELECT
	COALESCE(candidate.invoice_id::text,'<NULL>'),
	COALESCE(finding.id::text,'<NULL>'),
	COALESCE(review_case.id::text,'<NULL>'),
	COALESCE(authority_event.event_id::text,'<MISMATCH>'),
	COALESCE(finding.reason_code::text,'<NULL>'),
	CASE
		WHEN finding.id IS NOT NULL
		 AND invoice.id IS NOT NULL
		 AND review_case.id IS NOT NULL
		 AND allocation.id IS NOT NULL
		 AND settlement.id IS NOT NULL
		 AND paid_outbox.id IS NOT NULL
		 AND authority_event.event_id IS NOT NULL
		 AND finding.finding_fingerprint_sha256 =
			payments.compute_paid_reconciliation_fingerprint_v1(
				finding.invoice_id,
				finding.finding_type,
				finding.trigger_transaction_id,
				finding.trigger_attestation_id,
				finding.trigger_discovery_batch_id,
				finding.trigger_conflict_witness_id
			)
		 AND finding.evidence = payments.recompute_paid_reconciliation_evidence_v1(finding.id)
		 AND finding.evidence_sha256 = public.digest(
			pg_catalog.convert_to(finding.evidence::text,'UTF8'),'sha256'
		 )
		 AND review_case.invoice_id = finding.invoice_id
		 AND review_case.merchant_id = invoice.merchant_id
		 AND review_case.store_id = invoice.store_id
		 AND review_case.transaction_id = finding.settlement_transaction_id
		 AND allocation.invoice_id = finding.invoice_id
		 AND allocation.blockchain_transaction_id = finding.settlement_transaction_id
		 AND allocation.status = 'CONFIRMED'
		 AND allocation.match_contract_version = 1
		 AND settlement.match_status = 'ALLOCATED'
		 AND settlement.finality_status = 'SATISFIED'
		 AND paid_outbox.aggregate_type = 'INVOICE'
		 AND paid_outbox.aggregate_id = finding.invoice_id
		 AND paid_outbox.aggregate_version = finding.prior_paid_outbox_aggregate_version
		 AND paid_outbox.event_type = 'payment.paid'
		 AND (
			(finding.prior_paid_outbox_state = 'PUBLISHED'
			 AND paid_outbox.state = 'PUBLISHED'
			 AND paid_outbox.attempt_count = finding.prior_paid_outbox_attempt_count
			 AND paid_outbox.available_at IS NOT DISTINCT FROM finding.prior_paid_outbox_available_at
			 AND paid_outbox.locked_by IS NOT DISTINCT FROM finding.prior_paid_outbox_locked_by
			 AND paid_outbox.locked_until IS NOT DISTINCT FROM finding.prior_paid_outbox_locked_until
			 AND paid_outbox.last_error_code IS NOT DISTINCT FROM finding.prior_paid_outbox_last_error_code
			 AND paid_outbox.published_at IS NOT DISTINCT FROM finding.prior_paid_outbox_published_at)
			OR
			(finding.prior_paid_outbox_state <> 'PUBLISHED'
			 AND paid_outbox.state = 'DEAD'
			 AND paid_outbox.attempt_count = finding.prior_paid_outbox_attempt_count
			 AND paid_outbox.available_at IS NOT DISTINCT FROM finding.paid_outbox_superseded_at
			 AND paid_outbox.locked_by IS NULL
			 AND paid_outbox.locked_until IS NULL
			 AND paid_outbox.last_error_code = 'V29_SUPERSEDED_MANUAL_REVIEW'
			 AND paid_outbox.published_at IS NULL)
		 )
		THEN pg_catalog.encode(public.digest(pg_catalog.convert_to(
			pg_catalog.jsonb_build_object(
				'finding_id',finding.id::text,
				'finding_type',finding.finding_type,
				'finding_fingerprint_sha256',pg_catalog.encode(finding.finding_fingerprint_sha256,'hex'),
				'evidence_sha256',pg_catalog.encode(finding.evidence_sha256,'hex'),
				'case_id',review_case.id::text,
				'allocation_id',finding.allocation_id::text,
				'settlement_transaction_id',finding.settlement_transaction_id::text,
				'prior_paid_outbox_id',finding.prior_paid_outbox_id::text,
				'prior_paid_outbox_state',finding.prior_paid_outbox_state,
				'prior_invoice_version',finding.prior_invoice_version,
				'review_invoice_version',finding.review_invoice_version
			)::text,'UTF8'),'sha256'),'hex')
		ELSE '<MISMATCH>'
	END,
	CASE
		WHEN history.id IS NOT NULL
		 AND history.from_status = finding.prior_status
		 AND history.to_status = 'MANUAL_REVIEW'
		 AND history.invoice_version = finding.review_invoice_version
		 AND history.cause_type = CASE finding.finding_type WHEN 'CANONICAL_REORG_CONFLICT' THEN 'REORG' ELSE 'CHAIN_EVENT' END
		 AND history.cause_id = finding.id
		 AND history.actor_type = 'SYSTEM'
		 AND history.actor_user_id IS NULL
		 AND history.reason_code = finding.reason_code
		 AND history.reason IS NULL
		 AND history.snapshot = payments.build_paid_reconciliation_history_v1(finding.id)
		THEN history.id::text
		ELSE '<MISMATCH>'
	END,
	CASE
		WHEN corrective_outbox.id IS NOT NULL
		 AND corrective_outbox.aggregate_type = 'INVOICE'
		 AND corrective_outbox.aggregate_id = finding.invoice_id
		 AND corrective_outbox.aggregate_version = finding.review_invoice_version
		 AND corrective_outbox.event_type = 'payment.manual_review'
		 AND corrective_outbox.payload = payments.build_paid_reconciliation_outbox_v1(finding.id)
		THEN corrective_outbox.id::text
		ELSE '<MISMATCH>'
	END,
	CASE
		WHEN invoice.status = 'MANUAL_REVIEW'
		 AND invoice.review_required
		 AND invoice.invoice_version >= finding.review_invoice_version
		 AND review_case.status IN ('OPEN','IN_PROGRESS')
		 AND review_case.pending_chain_work
		 AND review_case.watcher_safe_at IS NULL
		THEN 'MANUAL_REVIEW'
		ELSE '<MISMATCH>'
	END
FROM candidate
LEFT JOIN payments.invoices AS invoice ON invoice.id = candidate.invoice_id
LEFT JOIN payments.payment_reconciliation_findings AS finding
  ON finding.invoice_id = candidate.invoice_id
 AND finding.review_invoice_version = candidate.review_invoice_version
LEFT JOIN authority_event ON authority_event.finding_id = finding.id
LEFT JOIN payments.manual_review_cases AS review_case ON review_case.id = finding.manual_review_case_id
LEFT JOIN payments.payment_allocations AS allocation ON allocation.id = finding.allocation_id
LEFT JOIN chain.blockchain_transactions AS settlement ON settlement.id = finding.settlement_transaction_id
LEFT JOIN infra.outbox_events AS paid_outbox ON paid_outbox.id = finding.prior_paid_outbox_id
LEFT JOIN payments.invoice_status_history AS history
  ON history.invoice_id = candidate.invoice_id
 AND history.invoice_version = candidate.review_invoice_version
LEFT JOIN infra.outbox_events AS corrective_outbox
  ON corrective_outbox.aggregate_type = 'INVOICE'
 AND corrective_outbox.aggregate_id = candidate.invoice_id
 AND corrective_outbox.aggregate_version = candidate.review_invoice_version
ORDER BY candidate.invoice_id,authority_event.event_id NULLS FIRST,finding.id NULLS FIRST`
}

func schema56PostgresAdminPlaneAuditM29ManualReview(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneM29ManualReviewAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneM29ManualReviewAudit
	}
	rows, err := transaction.loadM29ManualReviewRows(
		ctx, capability, schema56PostgresAdminPlaneM29ManualReviewAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneM29ManualReviewAudit
	}
	return schema56PostgresAdminPlaneClassifyM29ManualReviewRows(rows)
}

func schema56PostgresAdminPlaneClassifyM29ManualReviewRows(rows [][]string) ([sha256.Size]byte, error) {
	previousKey := ""
	for _, row := range rows {
		key, err := schema56PostgresAdminPlaneValidateM29ManualReviewRow(row)
		if err != nil || previousKey != "" && previousKey >= key {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneM29ManualReviewAudit
		}
		previousKey = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneM29ManualReviewAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneM29ManualReviewAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidateM29ManualReviewRow(row []string) (string, error) {
	if len(row) != schema56PostgresAdminPlaneM29ManualReviewRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[1]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[2]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[3]) ||
		!schema56PostgresAdminPlaneInvoiceHistoryDigestPattern.MatchString(row[5]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[6]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[7]) ||
		row[8] != "MANUAL_REVIEW" {
		return "", errSchema56PostgresAdminPlaneM29ManualReviewAudit
	}
	switch row[4] {
	case "V29_LATE_FINALITY_CONTRADICTION", "V29_CANONICAL_REORG_CONFLICT", "V29_ADDITIONAL_EXACT_TRANSFER":
	default:
		return "", errSchema56PostgresAdminPlaneM29ManualReviewAudit
	}
	return row[0] + "\x00" + row[3] + "\x00" + row[1], nil
}
