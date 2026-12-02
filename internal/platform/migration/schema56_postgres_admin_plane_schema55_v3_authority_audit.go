package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

const (
	schema56PostgresAdminPlaneV3AuthorityAuditVersion = "schema55-v3-authority-audit-v1"
	schema56PostgresAdminPlaneV3AuthorityAuditDomain  = "w2cpay/schema56/admin-plane/schema55/v3-authority-audit/v1"
	schema56PostgresAdminPlaneV3AuthorityRawWidth     = 10
	schema56PostgresAdminPlaneV3AuthorityRefusal      = "partial-spliced-ambiguous-revoked-or-unreconciled-v3-authority"
)

var errSchema56PostgresAdminPlaneV3AuthorityAudit = errors.New(
	"schema56 PostgreSQL admin-plane V3 authority audit refused",
)

var (
	schema56PostgresAdminPlaneV3TxIDPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	schema56PostgresAdminPlaneV3ProofPattern    = regexp.MustCompile(`^(EXACT|COMMITTED|PROMOTED|ATTESTED)\|[0-9a-f]{64}$`)
	schema56PostgresAdminPlaneV3EvidencePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type schema56PostgresAdminPlaneV3AuthorityAuditTransaction interface {
	loadV3AuthorityRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The historical contract fixes the ten cells, sort key and refusal rule, but
// not their internal encoding. This candidate starts from every V3 base event
// and uses LEFT joins so a missing or spliced fact becomes a refusal sentinel
// instead of disappearing behind a positive WHERE clause.
func schema56PostgresAdminPlaneV3AuthorityAuditSQL() string {
	return `
WITH v3_keys AS (
	SELECT transaction_state.id
	FROM chain.blockchain_transactions AS transaction_state
	WHERE transaction_state.discovery_contract_version = 3
	UNION
	SELECT provenance.blockchain_transaction_id
	FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
),
v3_base AS (
	SELECT transaction_state.*
	FROM v3_keys
	JOIN chain.blockchain_transactions AS transaction_state ON transaction_state.id = v3_keys.id
),
authority AS (
	SELECT
		base.*,
		provenance.aggregation_id AS provenance_aggregation_id,
		provenance.source_a_observation_id AS provenance_source_a,
		provenance.source_b_observation_id AS provenance_source_b,
		provenance.canonical_evidence_sha256 AS provenance_evidence,
		provenance.activation_attestation_id AS provenance_activation,
		provenance.activation_attribution,
		provenance.created_at AS provenance_created_at,
		aggregation.id AS aggregation_id,
		aggregation.status AS aggregation_status,
		aggregation.result_sha256 AS aggregation_result,
		aggregation.chain_asset_id AS aggregation_asset,
		aggregation.source_a_observation_id AS aggregation_source_a,
		aggregation.source_b_observation_id AS aggregation_source_b,
		observation_a.id AS observation_a_id,
		observation_a.chain_asset_id AS observation_a_asset,
		observation_a.provider_group_id AS group_a,
		observation_a.provider_manifest_id AS manifest_a,
		observation_a.scan_from_block AS observation_a_from,
		observation_a.scan_through_block AS observation_a_through,
		observation_a.payload_sha256 AS payload_a,
		observation_a.manifest AS block_manifest_a,
		observation_a.events AS events_a,
		observation_b.id AS observation_b_id,
		observation_b.chain_asset_id AS observation_b_asset,
		observation_b.provider_group_id AS group_b,
		observation_b.provider_manifest_id AS manifest_b,
		observation_b.scan_from_block AS observation_b_from,
		observation_b.scan_through_block AS observation_b_through,
		observation_b.payload_sha256 AS payload_b,
		observation_b.manifest AS block_manifest_b,
		observation_b.events AS events_b,
		promotion.id AS promotion_id,
		promotion.status AS promotion_status,
		promotion.result_sha256 AS promotion_result,
		promotion.activation_attestation_id AS promotion_activation,
		promotion.promoted_count,
		promotion.promoted_through_block,
		promotion.first_block_hash,
		promotion.last_block_hash,
		promotion.recovery_request_id,
		promotion.recovery_v2_request_id,
		promotion.promoted_at,
		(SELECT count(*) FROM chain.chain_discovery_transaction_provenance_v1 AS sibling
		 WHERE sibling.aggregation_id = promotion.aggregation_id)::bigint AS promotion_provenance_count,
		aggregation.scan_through_block AS aggregation_scan_through,
		aggregation.scan_from_block AS aggregation_scan_from,
		attestation.id AS attestation_id,
		attestation.request_id AS attestation_request,
		attestation.provider_group_a_id AS attestation_group_a,
		attestation.provider_manifest_a_id AS attestation_manifest_a,
		attestation.provider_group_b_id AS attestation_group_b,
		attestation.provider_manifest_b_id AS attestation_manifest_b,
		attestation.independence_claim_sha256,
		attestation.infrastructure_evidence_sha256 AS attestation_infrastructure,
		attestation.test_report_sha256 AS attestation_test_report,
		attestation.valid_from AS attestation_valid_from,
		attestation.valid_until AS attestation_valid_until,
		request.id AS request_id,
		request.status AS request_status,
		request.request_fingerprint_sha256,
		security.id AS security_approval_id,
		security.approver_user_id AS security_approver_user,
		security.evidence_sha256 AS security_evidence,
		operations.id AS operations_approval_id,
		operations.approver_user_id AS operations_approver_user,
		operations.evidence_sha256 AS operations_evidence,
		(SELECT count(*) FROM chain.chain_production_activation_revocations_v1 AS revocation
		 WHERE revocation.attestation_id = attestation.id)::bigint AS revocation_count,
		(SELECT count(*) FROM chain.chain_discovery_recovery_requests_v2 AS recovery
		 WHERE recovery.blocked_promotion_id = promotion.id)::bigint AS recovery_count,
		(SELECT count(*) FROM chain.chain_discovery_recovery_requests_v1 AS recovery
		 WHERE recovery.promotion_id = promotion.id)::bigint AS legacy_recovery_count,
		event_a.event_count AS event_a_count,
		event_a.event AS event_a,
		event_b.event_count AS event_b_count,
		event_b.event AS event_b,
		block_a.block_count AS block_a_count,
		block_a.block AS block_a,
		block_b.block_count AS block_b_count,
		block_b.block AS block_b,
		window_a.provider_group_id AS window_group_a,
		window_a.provider_group_config_version AS window_group_version_a,
		window_a.provider_id AS window_provider_a,
		window_a.provider_config_version AS window_provider_version_a,
		window_a.endpoint_id AS window_endpoint_a,
		window_a.endpoint_config_version AS window_endpoint_version_a
		,window_a.chain_asset_id AS window_asset_a
		,window_a.provider_manifest_id AS window_manifest_a
		,window_a.scan_from_block AS window_from_a
		,window_a.scan_through_block AS window_through_a
		,window_a.status AS window_status_a
		,window_b.chain_asset_id AS window_asset_b
		,window_b.provider_group_id AS window_group_b
		,window_b.provider_manifest_id AS window_manifest_b
		,window_b.scan_from_block AS window_from_b
		,window_b.scan_through_block AS window_through_b
		,window_b.status AS window_status_b
		,manifest_a_row.operator_identity_sha256 AS operator_a
		,manifest_a_row.trust_root_sha256 AS trust_a
		,manifest_a_row.infrastructure_control_sha256 AS infrastructure_a
		,manifest_b_row.operator_identity_sha256 AS operator_b
		,manifest_b_row.trust_root_sha256 AS trust_b
		,manifest_b_row.infrastructure_control_sha256 AS infrastructure_b
		,manifest_revocation_a.provider_manifest_id AS manifest_revocation_a
		,manifest_revocation_b.provider_manifest_id AS manifest_revocation_b
		,(SELECT (array_agg(item.value->>'hash' ORDER BY (item.value->>'number')::bigint))[1]
		  FROM jsonb_array_elements(observation_a.manifest->'blocks') AS item(value)) AS manifest_first_hash
		,(SELECT (array_agg(item.value->>'hash' ORDER BY (item.value->>'number')::bigint DESC))[1]
		  FROM jsonb_array_elements(observation_a.manifest->'blocks') AS item(value)) AS manifest_last_hash
	FROM v3_base AS base
	LEFT JOIN chain.chain_discovery_transaction_provenance_v1 AS provenance
	  ON provenance.blockchain_transaction_id = base.id
	LEFT JOIN chain.chain_discovery_aggregations_v3 AS aggregation
	  ON aggregation.id = provenance.aggregation_id
	LEFT JOIN chain.chain_discovery_observations_v3 AS observation_a
	  ON observation_a.id = provenance.source_a_observation_id
	LEFT JOIN chain.chain_discovery_observations_v3 AS observation_b
	  ON observation_b.id = provenance.source_b_observation_id
	LEFT JOIN chain.chain_discovery_windows_v3 AS window_a
	  ON window_a.id = observation_a.window_id
	LEFT JOIN chain.chain_discovery_windows_v3 AS window_b
	  ON window_b.id = observation_b.window_id
	LEFT JOIN chain.chain_provider_manifests AS manifest_a_row
	  ON manifest_a_row.id = observation_a.provider_manifest_id
	LEFT JOIN chain.chain_provider_manifests AS manifest_b_row
	  ON manifest_b_row.id = observation_b.provider_manifest_id
	LEFT JOIN chain.chain_provider_manifest_revocations AS manifest_revocation_a
	  ON manifest_revocation_a.provider_manifest_id = observation_a.provider_manifest_id
	LEFT JOIN chain.chain_provider_manifest_revocations AS manifest_revocation_b
	  ON manifest_revocation_b.provider_manifest_id = observation_b.provider_manifest_id
	LEFT JOIN chain.chain_discovery_promotions_v1 AS promotion
	  ON promotion.aggregation_id = provenance.aggregation_id
	LEFT JOIN chain.chain_production_activation_attestations_v1 AS attestation
	  ON attestation.id = provenance.activation_attestation_id
	LEFT JOIN chain.chain_activation_requests_v1 AS request
	  ON request.id = attestation.request_id
	LEFT JOIN chain.chain_activation_approvals_v1 AS security
	  ON security.id = attestation.security_approval_id
	 AND security.request_id = request.id
	 AND security.duty = 'SECURITY_REVIEWER'
	 AND security.decision = 'APPROVE'
	LEFT JOIN chain.chain_activation_approvals_v1 AS operations
	  ON operations.id = attestation.operations_approval_id
	 AND operations.request_id = request.id
	 AND operations.duty = 'OPERATIONS_APPROVER'
	 AND operations.decision = 'APPROVE'
	LEFT JOIN LATERAL (
		SELECT count(*)::bigint AS event_count, min(item.value::text)::jsonb AS event
		FROM jsonb_array_elements(observation_a.events->'transfers') AS item(value)
		WHERE item.value->>'txid' = btrim(base.txid)
		  AND item.value->>'event_index' = base.event_index::text
	) AS event_a ON true
	LEFT JOIN LATERAL (
		SELECT count(*)::bigint AS event_count, min(item.value::text)::jsonb AS event
		FROM jsonb_array_elements(observation_b.events->'transfers') AS item(value)
		WHERE item.value->>'txid' = btrim(base.txid)
		  AND item.value->>'event_index' = base.event_index::text
	) AS event_b ON true
	LEFT JOIN LATERAL (
		SELECT count(*)::bigint AS block_count, min(item.value::text)::jsonb AS block
		FROM jsonb_array_elements(observation_a.manifest->'blocks') AS item(value)
		WHERE item.value->>'number' = base.block_number::text
	) AS block_a ON true
	LEFT JOIN LATERAL (
		SELECT count(*)::bigint AS block_count, min(item.value::text)::jsonb AS block
		FROM jsonb_array_elements(observation_b.manifest->'blocks') AS item(value)
		WHERE item.value->>'number' = base.block_number::text
	) AS block_b ON true
)
SELECT
	network::text,
	btrim(txid)::text,
	event_index::text,
	CASE WHEN discovery_contract_version = 3
		AND activation_attribution = 'EXACT'
		AND provenance_activation = attestation_id
		AND provenance_evidence = canonical_evidence_digest_sha256
		AND event_a_count = 1 AND event_b_count = 1
		AND block_a_count = 1 AND block_b_count = 1
		AND event_a = event_b AND block_a = block_b
		AND event_a ?& ARRAY['block_number','txid','event_index','contract','from','to','amount_atomic','from_address_canonical','to_address_canonical','transaction_status']
		AND event_a - ARRAY['block_number','txid','event_index','contract','from','to','amount_atomic','from_address_canonical','to_address_canonical','transaction_status']::text[] = '{}'::jsonb
		AND event_a->>'block_number' = block_number::text
		AND event_a->>'txid' = btrim(txid)
		AND event_a->>'event_index' = event_index::text
		AND event_a->>'contract' = token_contract
		AND event_a->>'from' = from_address
		AND event_a->>'to' = to_address
		AND event_a->>'from_address_canonical' = encode(from_address_canonical, 'hex')
		AND event_a->>'to_address_canonical' = encode(to_address_canonical, 'hex')
		AND event_a->>'amount_atomic' = amount_atomic::text
		AND event_a->>'transaction_status' = transaction_status
		AND block_a ?& ARRAY['number','hash','parent_hash','timestamp']
		AND block_a - ARRAY['number','hash','parent_hash','timestamp']::text[] = '{}'::jsonb
		AND block_a->>'hash' = block_hash
		AND chain.parse_tron_discovery_timestamp_v3(block_a->>'timestamp') = block_timestamp
		AND provenance_evidence = public.digest(convert_to(event_a::text, 'UTF8') || decode(block_hash, 'hex') || payload_a || payload_b, 'sha256')
		AND discovery_provider_group_id = window_group_a
		AND discovery_provider_group_config_version = window_group_version_a
		AND discovery_provider_id = window_provider_a
		AND discovery_provider_config_version = window_provider_version_a
		AND discovery_endpoint_id = window_endpoint_a
		AND discovery_endpoint_config_version = window_endpoint_version_a
		THEN 'EXACT|' || encode(provenance_evidence, 'hex') ELSE '<MISMATCH>' END,
	CASE WHEN discovery_contract_version = 3
		AND aggregation_id = provenance_aggregation_id
		AND aggregation_status = 'COMMITTED'
		AND aggregation_asset = chain_asset_id
		AND aggregation_source_a = provenance_source_a
		AND aggregation_source_b = provenance_source_b
		AND observation_a_id = provenance_source_a
		AND observation_b_id = provenance_source_b
		AND observation_a_id <> observation_b_id
		AND observation_a_asset = chain_asset_id
		AND observation_b_asset = chain_asset_id
		AND group_a <> group_b AND manifest_a <> manifest_b
		AND aggregation_scan_from = observation_a_from
		AND aggregation_scan_from = observation_b_from
		AND aggregation_scan_through = observation_a_through
		AND aggregation_scan_through = observation_b_through
		AND window_asset_a = chain_asset_id AND window_asset_b = chain_asset_id
		AND window_group_a = group_a AND window_group_b = group_b
		AND window_manifest_a = manifest_a AND window_manifest_b = manifest_b
		AND window_from_a = aggregation_scan_from AND window_from_b = aggregation_scan_from
		AND window_through_a = aggregation_scan_through AND window_through_b = aggregation_scan_through
		AND window_status_a = 'AGGREGATED' AND window_status_b = 'AGGREGATED'
		AND operator_a <> operator_b AND trust_a <> trust_b AND infrastructure_a <> infrastructure_b
		AND manifest_revocation_a IS NULL AND manifest_revocation_b IS NULL
		AND block_manifest_a = block_manifest_b AND events_a = events_b
		AND aggregation_result = public.digest(payload_a || payload_b, 'sha256')
		THEN 'COMMITTED|' || encode(aggregation_result, 'hex') ELSE '<MISMATCH>' END,
	CASE WHEN discovery_contract_version = 3
		AND promotion_id IS NOT NULL
		AND promotion_status = 'PROMOTED'
		AND promotion_activation = provenance_activation
		AND promotion_result IS NOT NULL
		AND promoted_count > 0
		AND promoted_count = promotion_provenance_count
		AND promoted_through_block = aggregation_scan_through
		AND first_block_hash = manifest_first_hash
		AND last_block_hash = manifest_last_hash
		AND recovery_request_id IS NULL AND recovery_v2_request_id IS NULL
		THEN 'PROMOTED|' || encode(promotion_result, 'hex') ELSE '<MISMATCH>' END,
	CASE WHEN discovery_contract_version = 3
		AND attestation_id = provenance_activation
		AND promotion_activation = attestation_id
		AND attestation_request = request_id
		AND request_status = 'ATTESTED'
		AND attestation_group_a = group_a
		AND attestation_manifest_a = manifest_a
		AND attestation_group_b = group_b
		AND attestation_manifest_b = manifest_b
		AND security_approval_id IS NOT NULL
		AND operations_approval_id IS NOT NULL
		AND security_approval_id <> operations_approval_id
		AND security_approver_user <> operations_approver_user
		AND security_evidence <> operations_evidence
		AND block_timestamp BETWEEN attestation_valid_from AND attestation_valid_until
		AND provenance_created_at BETWEEN attestation_valid_from AND attestation_valid_until
		AND promoted_at BETWEEN attestation_valid_from AND attestation_valid_until
		THEN 'ATTESTED|' || encode(public.digest(
			request_fingerprint_sha256 || independence_claim_sha256 ||
			attestation_infrastructure || attestation_test_report ||
			uuid_send(security_approval_id) || uuid_send(operations_approval_id) ||
			uuid_send(security_approver_user) || uuid_send(operations_approver_user) ||
			security_evidence || operations_evidence,
			'sha256'
		), 'hex') ELSE '<MISMATCH>' END,
	CASE WHEN revocation_count = 0 THEN 'NOT_REVOKED' ELSE '<MISMATCH>' END,
	CASE WHEN recovery_count = 0 AND legacy_recovery_count = 0
		AND recovery_request_id IS NULL AND recovery_v2_request_id IS NULL
		THEN 'NOT_REQUIRED' ELSE '<MISMATCH>' END,
	CASE WHEN network = 'TRON'
		AND discovery_contract_version = 3
		AND transaction_status = 'SUCCESS'
		AND raw_response_digest_sha256 IS NULL
		AND canonical_evidence_digest_sha256 IS NOT NULL
		AND provenance_evidence = canonical_evidence_digest_sha256
		AND activation_attribution = 'EXACT'
		AND aggregation_status = 'COMMITTED'
		AND promotion_status = 'PROMOTED'
		AND request_status = 'ATTESTED'
		AND revocation_count = 0 AND recovery_count = 0 AND legacy_recovery_count = 0
		THEN encode(public.digest(convert_to(jsonb_build_object(
			'contract', 'w2cpay-schema55-v3-authority-audit-v1',
			'event', network || '|' || btrim(txid) || '|' || event_index::text,
			'provenance', encode(provenance_evidence, 'hex'),
			'aggregation', encode(aggregation_result, 'hex'),
			'promotion', encode(promotion_result, 'hex'),
			'activation', attestation_id::text,
			'activation_request', request_id::text,
			'revocation_count', revocation_count,
			'recovery_count', recovery_count,
			'legacy_recovery_count', legacy_recovery_count
		)::text, 'UTF8'), 'sha256'), 'hex') ELSE '<MISMATCH>' END
FROM authority
ORDER BY network, txid, event_index, provenance_evidence`
}

func schema56PostgresAdminPlaneAuditV3Authority(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneV3AuthorityAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneV3AuthorityAudit
	}
	rows, err := transaction.loadV3AuthorityRows(ctx, capability, schema56PostgresAdminPlaneV3AuthorityAuditSQL())
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneV3AuthorityAudit
	}
	return schema56PostgresAdminPlaneClassifyV3AuthorityRows(rows)
}

func schema56PostgresAdminPlaneClassifyV3AuthorityRows(rows [][]string) ([sha256.Size]byte, error) {
	var previous schema56PostgresAdminPlaneV3AuthoritySortKey
	seen := make(map[schema56PostgresAdminPlaneV3AuthoritySortKey]struct{}, len(rows))
	for index, row := range rows {
		key, err := schema56PostgresAdminPlaneValidateV3AuthorityRow(row)
		if err != nil || (index > 0 && !previous.less(key)) {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneV3AuthorityAudit
		}
		if _, exists := seen[key]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneV3AuthorityAudit
		}
		seen[key] = struct{}{}
		previous = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneV3AuthorityAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneV3AuthorityAuditVersion)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneV3AuthorityRefusal)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

type schema56PostgresAdminPlaneV3AuthoritySortKey struct {
	network    string
	txid       string
	eventIndex uint64
	provenance string
}

func (left schema56PostgresAdminPlaneV3AuthoritySortKey) less(right schema56PostgresAdminPlaneV3AuthoritySortKey) bool {
	if left.network != right.network {
		return left.network < right.network
	}
	if left.txid != right.txid {
		return left.txid < right.txid
	}
	if left.eventIndex != right.eventIndex {
		return left.eventIndex < right.eventIndex
	}
	return left.provenance < right.provenance
}

func schema56PostgresAdminPlaneValidateV3AuthorityRow(row []string) (schema56PostgresAdminPlaneV3AuthoritySortKey, error) {
	if len(row) != schema56PostgresAdminPlaneV3AuthorityRawWidth || row[0] != "TRON" ||
		!schema56PostgresAdminPlaneV3TxIDPattern.MatchString(row[1]) ||
		!schema56PostgresAdminPlaneV3ProofPattern.MatchString(row[3]) ||
		!strings.HasPrefix(row[3], "EXACT|") ||
		!schema56PostgresAdminPlaneV3ProofPattern.MatchString(row[4]) ||
		!strings.HasPrefix(row[4], "COMMITTED|") ||
		!schema56PostgresAdminPlaneV3ProofPattern.MatchString(row[5]) ||
		!strings.HasPrefix(row[5], "PROMOTED|") ||
		!schema56PostgresAdminPlaneV3ProofPattern.MatchString(row[6]) ||
		!strings.HasPrefix(row[6], "ATTESTED|") || row[7] != "NOT_REVOKED" ||
		row[8] != "NOT_REQUIRED" || !schema56PostgresAdminPlaneV3EvidencePattern.MatchString(row[9]) ||
		row[9] == strings.Repeat("0", sha256.Size*2) {
		return schema56PostgresAdminPlaneV3AuthoritySortKey{}, errSchema56PostgresAdminPlaneV3AuthorityAudit
	}
	eventIndex, err := strconv.ParseUint(row[2], 10, 31)
	if err != nil || strconv.FormatUint(eventIndex, 10) != row[2] {
		return schema56PostgresAdminPlaneV3AuthoritySortKey{}, errSchema56PostgresAdminPlaneV3AuthorityAudit
	}
	return schema56PostgresAdminPlaneV3AuthoritySortKey{
		network: row[0], txid: row[1], eventIndex: eventIndex, provenance: row[3],
	}, nil
}
