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
	schema56PostgresAdminPlaneCompetingSplitAuthorityAuditVersion = "schema55-competing-and-split-authority-audit-v1"
	schema56PostgresAdminPlaneCompetingSplitAuthorityAuditDomain  = "w2cpay/schema56/admin-plane/schema55/competing-and-split-authority-audit/v1"
	schema56PostgresAdminPlaneCompetingSplitAuthorityRawWidth     = 10
)

var errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit = errors.New(
	"schema56 PostgreSQL admin-plane competing and split authority audit refused",
)

var schema56PostgresAdminPlaneCompetingSplitDestinationPattern = regexp.MustCompile(`^[0-9a-f]{2,192}$`)

type schema56PostgresAdminPlaneCompetingSplitAuthorityAuditTransaction interface {
	loadCompetingSplitAuthorityRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The query starts from every immutable Invoice/Reservation window and every
// matching final transfer. It never starts from Allocation rows: doing so would
// hide a second positive authority that the funding projection did not consume.
// Invalid or ambiguous V2/V3 proof remains visible through the NULL sentinel.
func schema56PostgresAdminPlaneCompetingSplitAuthorityAuditSQL() string {
	return `
WITH candidate AS (
	SELECT
		reservation.id AS reservation_id,
		invoice.id AS invoice_id,
		transaction.id AS transaction_id,
		transaction.chain_asset_id,
		transaction.network,
		btrim(transaction.txid) AS txid,
		transaction.event_index,
		encode(transaction.to_address_canonical,'hex') AS destination,
		invoice.created_at AS window_start,
		invoice.matching_until AS window_end,
		transaction.block_timestamp AS event_time,
		transaction.discovery_contract_version
	FROM payments.invoices AS invoice
	JOIN payments.invoice_amount_reservations AS reservation
	  ON reservation.invoice_id = invoice.id
	 AND reservation.chain_asset_id = invoice.chain_asset_id
	 AND reservation.expected_amount_atomic = invoice.expected_amount_atomic
	JOIN chain.blockchain_transactions AS transaction
	  ON transaction.chain_asset_id = reservation.chain_asset_id
	 AND transaction.to_address_canonical = invoice.payment_address_canonical
	 AND transaction.amount_atomic = reservation.expected_amount_atomic
	 AND transaction.block_timestamp BETWEEN invoice.created_at AND invoice.matching_until
	WHERE transaction.discovery_contract_version IN (2, 3)
	  AND transaction.transaction_status = 'SUCCESS'
	  AND transaction.confirmation_status = 'CONFIRMED'
	  AND transaction.finality_status = 'SATISFIED'
	  AND invoice.status IN (
		'PENDING','PARTIAL','CONFIRMING','PAID','OVERPAID',
		'EXPIRED','CANCELLED','MANUAL_REVIEW'
	  )
), authority AS (
	SELECT
		candidate.*,
		CASE candidate.discovery_contract_version
			WHEN 2 THEN (
				SELECT CASE WHEN count(*) = 1
					THEN min(encode(decision.fact_fingerprint_sha256,'hex'))
					ELSE '<NULL>' END
				FROM chain.chain_dual_discovery_event_decisions AS decision
				JOIN chain.chain_dual_discovery_batches AS batch
				  ON batch.batch_id = decision.batch_id
				 AND batch.chain_asset_id = candidate.chain_asset_id
				 AND batch.outcome_status = 'COMMITTED'
				JOIN chain.blockchain_transactions AS exact_transaction
				  ON exact_transaction.id = candidate.transaction_id
				WHERE decision.blockchain_transaction_id = candidate.transaction_id
				  AND decision.txid = candidate.txid
				  AND decision.event_index = candidate.event_index
				  AND decision.observation_status = 'SHARED'
				  AND decision.fact_fingerprint_sha256 = exact_transaction.discovery_event_fingerprint_sha256
			)
			WHEN 3 THEN (
				SELECT CASE WHEN count(*) = 1
					THEN min(encode(provenance.canonical_evidence_sha256,'hex'))
					ELSE '<NULL>' END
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
				JOIN chain.blockchain_transactions AS exact_transaction
				  ON exact_transaction.id = candidate.transaction_id
				 AND exact_transaction.canonical_evidence_digest_sha256 = provenance.canonical_evidence_sha256
				LEFT JOIN chain.chain_production_activation_revocations_v1 AS revocation
				  ON revocation.attestation_id = activation.id
				WHERE provenance.blockchain_transaction_id = candidate.transaction_id
				  AND provenance.activation_attribution = 'EXACT'
				  AND candidate.event_time BETWEEN activation.valid_from AND activation.valid_until
				  AND revocation.id IS NULL
			)
			ELSE '<NULL>'
		END AS authority_sha256
	FROM candidate
)
SELECT
	reservation_id::text,
	invoice_id::text,
	network::text,
	txid::text,
	event_index::text,
	chain_asset_id::text,
	destination::text,
	to_char(window_start AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
	to_char(window_end AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
	to_char(event_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
	CASE discovery_contract_version WHEN 2 THEN 'V2' ELSE 'V3' END,
	authority_sha256
FROM authority
ORDER BY reservation_id, network, txid, event_index, discovery_contract_version`
}

func schema56PostgresAdminPlaneAuditCompetingSplitAuthority(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneCompetingSplitAuthorityAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
	}
	rows, err := transaction.loadCompetingSplitAuthorityRows(
		ctx, capability, schema56PostgresAdminPlaneCompetingSplitAuthorityAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
	}
	return schema56PostgresAdminPlaneClassifyCompetingSplitAuthorityRows(rows)
}

type schema56PostgresAdminPlaneCompetingSplitAuthoritySortKey struct {
	reservationID    string
	network          string
	txid             string
	eventIndex       uint64
	authorityVersion string
}

func (left schema56PostgresAdminPlaneCompetingSplitAuthoritySortKey) less(
	right schema56PostgresAdminPlaneCompetingSplitAuthoritySortKey,
) bool {
	if left.reservationID != right.reservationID {
		return left.reservationID < right.reservationID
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

func schema56PostgresAdminPlaneClassifyCompetingSplitAuthorityRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	var previous schema56PostgresAdminPlaneCompetingSplitAuthoritySortKey
	reservations := make(map[string]struct{}, len(rows))
	events := make(map[string]struct{}, len(rows))
	authorities := make(map[string]struct{}, len(rows))
	for index, row := range rows {
		key, eventKey, authority, err := schema56PostgresAdminPlaneValidateCompetingSplitAuthorityRow(row)
		if err != nil || (index > 0 && !previous.less(key)) {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
		}
		if _, exists := reservations[key.reservationID]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
		}
		if _, exists := events[eventKey]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
		}
		if _, exists := authorities[authority]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
		}
		reservations[key.reservationID] = struct{}{}
		events[eventKey] = struct{}{}
		authorities[authority] = struct{}{}
		previous = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneCompetingSplitAuthorityAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneCompetingSplitAuthorityAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidateCompetingSplitAuthorityRow(
	row []string,
) (schema56PostgresAdminPlaneCompetingSplitAuthoritySortKey, string, string, error) {
	refuse := func() (schema56PostgresAdminPlaneCompetingSplitAuthoritySortKey, string, string, error) {
		return schema56PostgresAdminPlaneCompetingSplitAuthoritySortKey{}, "", "",
			errSchema56PostgresAdminPlaneCompetingSplitAuthorityAudit
	}
	if len(row) != schema56PostgresAdminPlaneCompetingSplitAuthorityRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[1]) ||
		!schema56PostgresAdminPlaneAuditNetworkPattern.MatchString(row[2]) ||
		!schema56PostgresAdminPlaneAuditTXIDPattern.MatchString(row[3]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[5]) ||
		!schema56PostgresAdminPlaneCompetingSplitDestinationPattern.MatchString(row[6]) ||
		len(row[6])%2 != 0 || !schema56PostgresAdminPlaneAuditTXIDPattern.MatchString(row[9]) {
		return refuse()
	}
	eventIndex, err := strconv.ParseUint(row[4], 10, 31)
	if err != nil || strconv.FormatUint(eventIndex, 10) != row[4] ||
		(row[8] != "V2" && row[8] != "V3") {
		return refuse()
	}
	window := strings.Split(row[7], "|")
	if len(window) != 3 {
		return refuse()
	}
	start, startErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, window[0])
	end, endErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, window[1])
	event, eventErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, window[2])
	if startErr != nil || endErr != nil || eventErr != nil || event.Before(start) || event.After(end) {
		return refuse()
	}
	key := schema56PostgresAdminPlaneCompetingSplitAuthoritySortKey{
		reservationID: row[0], network: row[2], txid: row[3],
		eventIndex: eventIndex, authorityVersion: row[8],
	}
	eventKey := strings.Join([]string{row[2], row[3], row[4]}, "|")
	return key, eventKey, row[9], nil
}
