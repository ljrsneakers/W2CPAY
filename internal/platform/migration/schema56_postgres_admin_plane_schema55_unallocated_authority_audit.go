package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	schema56PostgresAdminPlaneUnallocatedAuthorityAuditVersion = "schema55-unallocated-positive-authority-audit-v1"
	schema56PostgresAdminPlaneUnallocatedAuthorityAuditDomain  = "w2cpay/schema56/admin-plane/schema55/unallocated-positive-authority-audit/v1"
	schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout = "2006-01-02T15:04:05.000000Z"
	schema56PostgresAdminPlaneUnallocatedAuthorityRawWidth     = 10
)

var errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit = errors.New(
	"schema56 PostgreSQL admin-plane unallocated positive authority audit refused",
)

var (
	schema56PostgresAdminPlaneAuditUUIDPattern = regexp.MustCompile(
		`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
	)
	schema56PostgresAdminPlaneAuditNetworkPattern = regexp.MustCompile(
		`^[A-Z][A-Z0-9_]{1,19}$`,
	)
	schema56PostgresAdminPlaneAuditTXIDPattern = regexp.MustCompile(
		`^[0-9a-f]{64}$`,
	)
	schema56PostgresAdminPlaneAuditAtomicPattern = regexp.MustCompile(
		`^[1-9][0-9]{0,77}$`,
	)
)

type schema56PostgresAdminPlaneUnallocatedAuthorityAuditTransaction interface {
	loadUnallocatedPositiveAuthorityRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The query returns every successful, confirmed and final V2/V3 transfer that
// matches an Invoice's immutable asset, destination and matching window. It
// intentionally keeps incomplete or conflicting discovery authority in the
// result so the projector can refuse it instead of silently treating it as no
// money. The final column counts only exact confirmed allocations bound to the
// same Invoice, Reservation and transfer amount.
func schema56PostgresAdminPlaneUnallocatedAuthorityAuditSQL() string {
	return `
WITH candidate AS (
	SELECT
		invoice.id AS invoice_id,
		reservation.id AS reservation_id,
		transaction.id AS transaction_id,
		transaction.chain_asset_id,
		transaction.network,
		btrim(transaction.txid) AS txid,
		transaction.event_index,
		transaction.discovery_contract_version,
		transaction.amount_atomic,
		invoice.created_at AS window_start,
		invoice.matching_until AS window_end,
		transaction.block_timestamp AS event_time,
		transaction.transaction_status,
		transaction.confirmation_status,
		transaction.finality_status
	FROM payments.invoices AS invoice
	JOIN payments.invoice_amount_reservations AS reservation
	  ON reservation.invoice_id = invoice.id
	JOIN chain.blockchain_transactions AS transaction
	  ON transaction.chain_asset_id = invoice.chain_asset_id
	 AND transaction.to_address_canonical = invoice.payment_address_canonical
	 AND transaction.block_timestamp BETWEEN invoice.created_at AND invoice.matching_until
	WHERE transaction.discovery_contract_version IN (2, 3)
	  AND transaction.transaction_status = 'SUCCESS'
	  AND transaction.confirmation_status = 'CONFIRMED'
	  AND transaction.finality_status = 'SATISFIED'
	  AND invoice.status IN (
		'PENDING','PARTIAL','CONFIRMING','PAID','OVERPAID',
		'EXPIRED','CANCELLED','MANUAL_REVIEW'
	  )
),
classified AS (
	SELECT
		candidate.*,
		CASE candidate.discovery_contract_version
			WHEN 2 THEN (
				SELECT count(*)::bigint
				FROM chain.chain_dual_discovery_event_decisions AS decision
				JOIN chain.chain_dual_discovery_batches AS batch
				  ON batch.batch_id = decision.batch_id
				 AND batch.chain_asset_id = candidate.chain_asset_id
				WHERE decision.blockchain_transaction_id = candidate.transaction_id
				  AND decision.observation_status = 'SHARED'
			)
			ELSE 0::bigint
		END AS v2_proof_count,
		CASE candidate.discovery_contract_version
			WHEN 3 THEN (
				SELECT count(*)::bigint
				FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
				JOIN chain.chain_discovery_aggregations_v3 AS aggregation
				  ON aggregation.id = provenance.aggregation_id
				 AND aggregation.status = 'COMMITTED'
				JOIN chain.chain_discovery_promotions_v1 AS promotion
				  ON promotion.aggregation_id = aggregation.id
				 AND promotion.status = 'PROMOTED'
				 AND promotion.activation_attestation_id = provenance.activation_attestation_id
				JOIN chain.chain_production_activation_attestations_v1 AS activation
				  ON activation.id = provenance.activation_attestation_id
				JOIN chain.chain_activation_requests_v1 AS activation_request
				  ON activation_request.id = activation.request_id
				 AND activation_request.status = 'ATTESTED'
				LEFT JOIN chain.chain_production_activation_revocations_v1 AS revocation
				  ON revocation.attestation_id = activation.id
				WHERE provenance.blockchain_transaction_id = candidate.transaction_id
				  AND provenance.activation_attribution = 'EXACT'
				  AND candidate.event_time BETWEEN activation.valid_from AND activation.valid_until
				  AND revocation.id IS NULL
			)
			ELSE 0::bigint
		END AS v3_proof_count,
		(
			SELECT count(*)::bigint
			FROM payments.payment_allocations AS allocation
			WHERE allocation.blockchain_transaction_id = candidate.transaction_id
			  AND allocation.invoice_id = candidate.invoice_id
			  AND allocation.reservation_id = candidate.reservation_id
			  AND allocation.status = 'CONFIRMED'
			  AND allocation.allocated_amount_atomic = candidate.amount_atomic
			  AND allocation.match_contract_version =
				CASE candidate.discovery_contract_version WHEN 2 THEN 1 ELSE 2 END
		) AS exact_allocation_count
	FROM candidate
)
SELECT
	invoice_id::text,
	reservation_id::text,
	network::text,
	txid::text,
	event_index::text,
	CASE discovery_contract_version WHEN 2 THEN 'V2' ELSE 'V3' END,
	amount_atomic::text,
	to_char(window_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
	to_char(window_end AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
	to_char(event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
	transaction_status || '|' || confirmation_status || '|' || finality_status || '|' ||
	CASE
		WHEN discovery_contract_version = 2 AND v2_proof_count = 1 THEN 'V2_SHARED'
		WHEN discovery_contract_version = 3 AND v3_proof_count = 1 THEN 'V3_EXACT'
		ELSE 'AUTHORITY_GRAPH_REFUSAL'
	END,
	exact_allocation_count::text
FROM classified
ORDER BY invoice_id, network, txid, event_index, discovery_contract_version`
}

func schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneUnallocatedAuthorityAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	rows, err := transaction.loadUnallocatedPositiveAuthorityRows(
		ctx, capability, schema56PostgresAdminPlaneUnallocatedAuthorityAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	return schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(rows)
}

func schema56PostgresAdminPlaneClassifyUnallocatedPositiveAuthorityRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	var previous schema56PostgresAdminPlaneUnallocatedAuthoritySortKey
	seen := make(map[schema56PostgresAdminPlaneUnallocatedAuthoritySortKey]struct{}, len(rows))
	for index, row := range rows {
		key, err := schema56PostgresAdminPlaneValidateUnallocatedPositiveAuthorityRow(row)
		if err != nil || (index > 0 && !previous.less(key)) {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
		}
		if _, exists := seen[key]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
		}
		seen[key] = struct{}{}
		previous = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneUnallocatedAuthorityAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneUnallocatedAuthorityAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

type schema56PostgresAdminPlaneUnallocatedAuthoritySortKey struct {
	invoiceID        string
	network          string
	txid             string
	eventIndex       uint64
	authorityVersion string
}

func (left schema56PostgresAdminPlaneUnallocatedAuthoritySortKey) less(
	right schema56PostgresAdminPlaneUnallocatedAuthoritySortKey,
) bool {
	if left.invoiceID != right.invoiceID {
		return left.invoiceID < right.invoiceID
	}
	if left.network != right.network {
		return left.network < right.network
	}
	if left.txid != right.txid {
		return left.txid < right.txid
	}
	if left.eventIndex != right.eventIndex {
		return left.eventIndex < right.eventIndex
	}
	return left.authorityVersion < right.authorityVersion
}

func schema56PostgresAdminPlaneValidateUnallocatedPositiveAuthorityRow(
	row []string,
) (schema56PostgresAdminPlaneUnallocatedAuthoritySortKey, error) {
	if len(row) != schema56PostgresAdminPlaneUnallocatedAuthorityRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[1]) ||
		!schema56PostgresAdminPlaneAuditNetworkPattern.MatchString(row[2]) ||
		!schema56PostgresAdminPlaneAuditTXIDPattern.MatchString(row[3]) ||
		!schema56PostgresAdminPlaneAuditAtomicPattern.MatchString(row[6]) {
		return schema56PostgresAdminPlaneUnallocatedAuthoritySortKey{},
			errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	eventIndex, err := strconv.ParseUint(row[4], 10, 31)
	if err != nil || strconv.FormatUint(eventIndex, 10) != row[4] {
		return schema56PostgresAdminPlaneUnallocatedAuthoritySortKey{},
			errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	if row[5] != "V2" && row[5] != "V3" {
		return schema56PostgresAdminPlaneUnallocatedAuthoritySortKey{},
			errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	window := strings.Split(row[7], "|")
	if len(window) != 3 {
		return schema56PostgresAdminPlaneUnallocatedAuthoritySortKey{},
			errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	start, startErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, window[0])
	end, endErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, window[1])
	event, eventErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, window[2])
	if startErr != nil || endErr != nil || eventErr != nil || event.Before(start) || event.After(end) {
		return schema56PostgresAdminPlaneUnallocatedAuthoritySortKey{},
			errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	wantFinality := "SUCCESS|CONFIRMED|SATISFIED|V2_SHARED"
	if row[5] == "V3" {
		wantFinality = "SUCCESS|CONFIRMED|SATISFIED|V3_EXACT"
	}
	allocationCount, allocationErr := strconv.ParseUint(row[9], 10, 63)
	if row[8] != wantFinality || allocationErr != nil ||
		strconv.FormatUint(allocationCount, 10) != row[9] || allocationCount != 1 {
		return schema56PostgresAdminPlaneUnallocatedAuthoritySortKey{},
			errSchema56PostgresAdminPlaneUnallocatedAuthorityAudit
	}
	return schema56PostgresAdminPlaneUnallocatedAuthoritySortKey{
		invoiceID: row[0], network: row[2], txid: row[3],
		eventIndex: eventIndex, authorityVersion: row[5],
	}, nil
}
