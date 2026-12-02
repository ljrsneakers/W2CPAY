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
	schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditVersion = "schema55-invoice-history-paid-generation-audit-v1"
	schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditDomain  = "w2cpay/schema56/admin-plane/schema55/invoice-history-paid-generation-audit/v1"
	schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRawWidth     = 8
	schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout            = "2006-01-02T15:04:05.000000Z"
)

var errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit = errors.New(
	"schema56 PostgreSQL admin-plane invoice history paid generation audit refused",
)

var schema56PostgresAdminPlaneInvoiceHistoryDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditTransaction interface {
	loadInvoiceHistoryPaidGenerationRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The LEFT JOIN deliberately emits an invalid sentinel row when a PAID Invoice
// has no V28 history. Allocation cardinality and every immutable snapshot field
// are rechecked from base rows; a mismatch becomes an invalid facts digest and
// cannot disappear behind a WHERE filter.
func schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditSQL() string {
	return `
WITH paid_invoice AS (
	SELECT invoice.id AS invoice_id,invoice.invoice_version,invoice.expires_at
	FROM payments.invoices AS invoice
	WHERE invoice.status = 'PAID'
	  AND invoice.funding_outcome = 'EXACT'
	  AND invoice.review_required = false
),
allocation_set AS (
	SELECT
		paid.invoice_id,
		count(allocation.id)::bigint AS allocation_count,
		pg_catalog.encode(
			public.digest(
				pg_catalog.convert_to(
					COALESCE(
						pg_catalog.jsonb_agg(
							allocation.id::text ORDER BY allocation.id::text
						) FILTER (WHERE allocation.id IS NOT NULL),
						'[]'::jsonb
					)::text,
					'UTF8'
				),
				'sha256'
			),
			'hex'
		) AS allocation_keyset_sha256
	FROM paid_invoice AS paid
	LEFT JOIN payments.payment_allocations AS allocation
	  ON allocation.invoice_id = paid.invoice_id
	GROUP BY paid.invoice_id
)
SELECT
	paid.invoice_id::text,
	COALESCE(history.id::text,'<NULL>'),
	COALESCE(history.from_status::text,'<NULL>'),
	COALESCE(history.to_status::text,'<NULL>'),
	COALESCE(history.invoice_version::text,'<NULL>'),
	allocation_set.allocation_keyset_sha256,
	CASE
		WHEN allocation_set.allocation_count = 1
		 AND allocation.status = 'CONFIRMED'
		 AND allocation.match_contract_version = 1
		 AND history.cause_type = 'CHAIN_EVENT'
		 AND history.cause_id = transaction_state.id
		 AND history.actor_type = 'SYSTEM'
		 AND history.actor_user_id IS NULL
		 AND history.reason IS NULL
		 AND pg_catalog.jsonb_typeof(history.snapshot) = 'object'
		 AND (
			SELECT count(*)
			FROM pg_catalog.jsonb_object_keys(history.snapshot)
		 ) = 12
		 AND history.snapshot->>'match_contract_version' = '1'
		 AND history.snapshot->>'allocation_id' = allocation.id::text
		 AND history.snapshot->>'blockchain_transaction_id' = transaction_state.id::text
		 AND history.snapshot->>'finality_decision_id' = allocation.finality_decision_id::text
		 AND history.snapshot->>'discovery_batch_id' = allocation.discovery_batch_id::text
		 AND history.snapshot->>'wallet_compliance_check_id' = allocation.wallet_compliance_check_id::text
		 AND history.snapshot->>'amount_atomic' = transaction_state.amount_atomic::text
		 AND history.snapshot->>'txid' = transaction_state.txid
		 AND (history.snapshot->>'event_index')::integer = transaction_state.event_index
		 AND (history.snapshot->>'block_number')::bigint = transaction_state.block_number
		 AND (history.snapshot->>'block_timestamp')::timestamptz = transaction_state.block_timestamp
		 AND (history.snapshot->>'delayed_detection')::boolean = (
			transaction_state.first_seen_at > paid.expires_at
			OR history.from_status = 'EXPIRED'
			OR EXISTS (
				SELECT 1
				FROM payments.invoice_status_history AS delayed_history
				WHERE delayed_history.invoice_id = paid.invoice_id
				  AND delayed_history.from_status = 'EXPIRED'
				  AND delayed_history.to_status = 'DETECTED'
			)
		 )
		 AND (
			(history.to_status = 'DETECTED'
			 AND history.from_status IN ('PENDING','EXPIRED')
			 AND history.reason_code = 'V28_FINALIZED_EXACT_DETECTED'
			 AND history.invoice_version = paid.invoice_version - 2)
			OR
			(history.to_status = 'CONFIRMING'
			 AND history.from_status = 'DETECTED'
			 AND history.reason_code = 'V28_FINALIZED_EXACT_CONFIRMING'
			 AND history.invoice_version = paid.invoice_version - 1)
			OR
			(history.to_status = 'PAID'
			 AND history.from_status = 'CONFIRMING'
			 AND history.reason_code = 'V28_FINALIZED_EXACT_PAID'
			 AND history.invoice_version = paid.invoice_version)
		 )
		THEN pg_catalog.encode(
			public.digest(
				pg_catalog.convert_to(
					pg_catalog.jsonb_build_array(
						history.cause_type,history.cause_id::text,
						history.actor_type,history.reason_code,history.snapshot
					)::text,
					'UTF8'
				),
				'sha256'
			),
			'hex'
		)
		ELSE '<MISMATCH>'
	END,
	COALESCE(
		pg_catalog.to_char(
			history.created_at AT TIME ZONE 'UTC',
			'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
		),
		'<NULL>'
	)
FROM paid_invoice AS paid
JOIN allocation_set ON allocation_set.invoice_id = paid.invoice_id
LEFT JOIN payments.invoice_status_history AS history
  ON history.invoice_id = paid.invoice_id
 AND history.reason_code LIKE 'V28_FINALIZED_EXACT\_%' ESCAPE '\'
LEFT JOIN payments.payment_allocations AS allocation
  ON allocation.invoice_id = paid.invoice_id
LEFT JOIN chain.blockchain_transactions AS transaction_state
  ON transaction_state.id = allocation.blockchain_transaction_id
ORDER BY paid.invoice_id,history.invoice_version NULLS FIRST,history.id NULLS FIRST`
}

func schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
	}
	rows, err := transaction.loadInvoiceHistoryPaidGenerationRows(
		ctx, capability, schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
	}
	return schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(rows)
}

func schema56PostgresAdminPlaneClassifyInvoiceHistoryPaidGenerationRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	currentInvoice := ""
	group := make([][]string, 0, 3)
	for _, row := range rows {
		if len(row) != schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRawWidth {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
		}
		if currentInvoice == "" {
			currentInvoice = row[0]
		}
		if row[0] != currentInvoice {
			if row[0] <= currentInvoice || len(group) != 3 ||
				schema56PostgresAdminPlaneValidatePaidHistoryGeneration(group) != nil {
				return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
			}
			currentInvoice = row[0]
			group = group[:0]
		}
		group = append(group, row)
	}
	if len(group) != 0 && (len(group) != 3 ||
		schema56PostgresAdminPlaneValidatePaidHistoryGeneration(group) != nil) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidatePaidHistoryGeneration(rows [][]string) error {
	versions := [3]uint64{}
	created := [3]time.Time{}
	for index, row := range rows {
		if len(row) != schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRawWidth ||
			!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
			!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[1]) ||
			!schema56PostgresAdminPlaneInvoiceHistoryDigestPattern.MatchString(row[5]) ||
			!schema56PostgresAdminPlaneInvoiceHistoryDigestPattern.MatchString(row[6]) {
			return errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
		}
		version, err := strconv.ParseUint(row[4], 10, 63)
		if err != nil || strconv.FormatUint(version, 10) != row[4] {
			return errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
		}
		stamp, err := time.Parse(schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout, row[7])
		if err != nil || stamp.UTC().Format(schema56PostgresAdminPlaneInvoiceHistoryTimestampLayout) != row[7] {
			return errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
		}
		versions[index], created[index] = version, stamp
		if index > 0 && (rows[index-1][0] != row[0] || rows[index-1][5] != row[5] ||
			versions[index-1]+1 != version || created[index].Before(created[index-1])) {
			return errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
		}
	}
	if versions[0] < 2 ||
		(rows[0][2] != "PENDING" && rows[0][2] != "EXPIRED") || rows[0][3] != "DETECTED" ||
		rows[1][2] != "DETECTED" || rows[1][3] != "CONFIRMING" ||
		rows[2][2] != "CONFIRMING" || rows[2][3] != "PAID" {
		return errSchema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAudit
	}
	return nil
}
