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
	schema56PostgresAdminPlaneV2AuthoritativeTransferAuditVersion = "schema55-v2-authoritative-transfer-audit-v1"
	schema56PostgresAdminPlaneV2AuthoritativeTransferAuditDomain  = "w2cpay/schema56/admin-plane/schema55/v2-authoritative-transfer-audit/v1"
	schema56PostgresAdminPlaneV2AuthoritativeTransferRawWidth     = 12
	schema56PostgresAdminPlaneV2AuthoritativeTransferTimeLayout   = "2006-01-02T15:04:05.000000Z"
	schema56PostgresAdminPlaneV2AuthoritativeTransferAsset        = "TRON|mainnet|USDT|TRC20|41a614f803b6fd780986a42c78ec9c7f77e6ded13c|6|SOLIDIFIED|ACTIVE"
	schema56PostgresAdminPlaneV2AuthoritativeTransferRefusal      = "missing-duplicate-conflicting-or-noncanonical-v2-authority"
)

var errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit = errors.New(
	"schema56 PostgreSQL admin-plane V2 authoritative transfer audit refused",
)

var (
	schema56PostgresAdminPlaneV2DestinationPattern = regexp.MustCompile(`^41[0-9a-f]{40}$`)
	schema56PostgresAdminPlaneV2BlockHashPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	schema56PostgresAdminPlaneV2AuthorityPattern   = regexp.MustCompile(`^V2_SHARED\|[0-9a-f]{64}$`)
	schema56PostgresAdminPlaneV2EvidencePattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type schema56PostgresAdminPlaneV2AuthoritativeTransferAuditTransaction interface {
	loadV2AuthoritativeTransferRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The query starts from every V2 base event. Incomplete or conflicting facts
// remain visible as refusal sentinels; they are never removed by a positive
// WHERE predicate. The two digests below are candidate encodings introduced by
// this audit: the historical 12-cell contract did not prescribe their internal
// composition.
func schema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQL() string {
	return `
WITH v2_base AS (
	SELECT
		transaction_state.*,
		asset.network AS asset_network,
		asset.chain_id,
		asset.asset_code,
		asset.token_standard,
		asset.contract_address AS asset_contract_address,
		asset.contract_address_canonical AS asset_contract_canonical,
		asset.decimals,
		asset.finality_policy,
		asset.status AS asset_status
	FROM chain.blockchain_transactions AS transaction_state
	LEFT JOIN chain.chain_assets AS asset
	  ON asset.id = transaction_state.chain_asset_id
	WHERE transaction_state.discovery_contract_version = 2
),
discovery_proof AS (
	SELECT
		base.id AS transaction_id,
		count(DISTINCT (decision.batch_id, decision.txid, decision.event_index))::bigint AS decision_count,
		count(observation.batch_id)::bigint AS observation_count,
		count(observation.batch_id) FILTER (
			WHERE decision.observation_status = 'SHARED'
			  AND batch.outcome_status = 'COMMITTED'
			  AND batch.comparison_status = 'AGREED'
			  AND batch.chain_asset_id = base.chain_asset_id
			  AND decision.blockchain_transaction_id = base.id
			  AND decision.txid = base.txid
			  AND decision.event_index = base.event_index
			  AND decision.fact_fingerprint_sha256 = base.discovery_event_fingerprint_sha256
			  AND observation.source_slot IN ('A', 'B')
			  AND observation.blockchain_transaction_id = base.id
			  AND observation.txid = base.txid
			  AND observation.event_index = base.event_index
			  AND observation.block_number = base.block_number
			  AND observation.block_hash = base.block_hash
			  AND observation.block_timestamp = base.block_timestamp
			  AND observation.token_contract = base.token_contract
			  AND observation.token_contract_canonical = base.asset_contract_canonical
			  AND observation.from_address_canonical = base.from_address_canonical
			  AND observation.to_address_canonical = base.to_address_canonical
			  AND observation.amount_atomic = base.amount_atomic
			  AND observation.fact_fingerprint_sha256 = base.discovery_event_fingerprint_sha256
			  AND observation.observation_fingerprint_sha256 = CASE observation.source_slot
				WHEN 'A' THEN decision.source_a_observation_fingerprint_sha256
				ELSE decision.source_b_observation_fingerprint_sha256
			  END
			  AND observation.provider_group_id = CASE observation.source_slot
				WHEN 'A' THEN batch.source_a_provider_group_id
				ELSE batch.source_b_provider_group_id
			  END
			  AND observation.provider_group_config_version = CASE observation.source_slot
				WHEN 'A' THEN batch.source_a_provider_group_config_version
				ELSE batch.source_b_provider_group_config_version
			  END
			  AND observation.provider_id = CASE observation.source_slot
				WHEN 'A' THEN batch.source_a_provider_id
				ELSE batch.source_b_provider_id
			  END
			  AND observation.provider_config_version = CASE observation.source_slot
				WHEN 'A' THEN batch.source_a_provider_config_version
				ELSE batch.source_b_provider_config_version
			  END
			  AND observation.endpoint_id = CASE observation.source_slot
				WHEN 'A' THEN batch.source_a_endpoint_id
				ELSE batch.source_b_endpoint_id
			  END
			  AND observation.endpoint_config_version = CASE observation.source_slot
				WHEN 'A' THEN batch.source_a_endpoint_config_version
				ELSE batch.source_b_endpoint_config_version
			  END
		) ::bigint AS exact_observation_count,
		count(observation.batch_id) FILTER (
			WHERE observation.provider_group_id = base.discovery_provider_group_id
			  AND observation.provider_group_config_version = base.discovery_provider_group_config_version
			  AND observation.provider_id = base.discovery_provider_id
			  AND observation.provider_config_version = base.discovery_provider_config_version
			  AND observation.endpoint_id = base.discovery_endpoint_id
			  AND observation.endpoint_config_version = base.discovery_endpoint_config_version
			  AND observation.raw_response_digest_sha256 = base.raw_response_digest_sha256
		) ::bigint AS representative_count,
		min(encode(batch.batch_fingerprint_sha256, 'hex')) AS batch_fingerprint,
		encode(public.digest(convert_to(jsonb_build_object(
			'contract', 'w2cpay-schema55-v2-discovery-authority-audit-v1',
			'transaction_id', base.id::text,
			'event_fingerprint', encode(base.discovery_event_fingerprint_sha256, 'hex'),
			'decisions', COALESCE(jsonb_agg(jsonb_build_object(
				'batch', decision.batch_id::text,
				'slot', observation.source_slot,
				'observation', encode(observation.observation_fingerprint_sha256, 'hex'),
				'raw', encode(observation.raw_response_digest_sha256, 'hex'),
				'batch_fingerprint', encode(batch.batch_fingerprint_sha256, 'hex')
			) ORDER BY decision.batch_id, observation.source_slot), '[]'::jsonb)
		)::text, 'UTF8'), 'sha256'), 'hex') AS authority_sha256
	FROM v2_base AS base
	LEFT JOIN chain.chain_dual_discovery_event_decisions AS decision
	  ON decision.blockchain_transaction_id = base.id
	LEFT JOIN chain.chain_dual_discovery_batches AS batch
	  ON batch.batch_id = decision.batch_id
	LEFT JOIN chain.chain_dual_discovery_event_observations AS observation
	  ON observation.batch_id = decision.batch_id
	 AND observation.txid = decision.txid
	 AND observation.event_index = decision.event_index
	GROUP BY base.id, base.chain_asset_id, base.txid, base.event_index,
		base.block_number, base.block_hash, base.block_timestamp,
		base.token_contract, base.asset_contract_canonical,
		base.from_address_canonical, base.to_address_canonical,
		base.amount_atomic, base.discovery_event_fingerprint_sha256,
		base.discovery_provider_group_id, base.discovery_provider_group_config_version,
		base.discovery_provider_id, base.discovery_provider_config_version,
		base.discovery_endpoint_id, base.discovery_endpoint_config_version,
		base.raw_response_digest_sha256
),
finality_proof AS (
	SELECT
		base.id AS transaction_id,
		count(DISTINCT decision.id)::bigint AS decision_count,
		count(evidence.decision_id)::bigint AS evidence_count,
		count(DISTINCT evidence.provider_group_id)::bigint AS independent_group_count,
		count(evidence.decision_id) FILTER (
			WHERE attestation.observation_result = 'PRESENT'
			  AND attestation.receipt_success IS TRUE
			  AND attestation.txid = base.txid
			  AND attestation.event_index = base.event_index
			  AND attestation.transaction_block_number = base.block_number
			  AND attestation.transaction_block_hash = base.block_hash
			  AND attestation.block_timestamp = base.block_timestamp
			  AND attestation.token_contract = base.token_contract
			  AND attestation.token_contract_canonical = base.asset_contract_canonical
			  AND attestation.from_address_canonical = base.from_address_canonical
			  AND attestation.to_address_canonical = base.to_address_canonical
			  AND attestation.amount_atomic = base.amount_atomic
			  AND attestation.event_fingerprint_sha256 = base.discovery_event_fingerprint_sha256
			  AND evidence.event_fingerprint_sha256 = base.discovery_event_fingerprint_sha256
		)::bigint AS exact_evidence_count,
		min(decision.required_independent_groups)::bigint AS required_groups,
		count(DISTINCT snapshot.finality_decision_id)::bigint AS snapshot_count,
		count(DISTINCT snapshot.finality_decision_id) FILTER (
			WHERE snapshot.blockchain_transaction_id = base.id
			  AND snapshot.chain_asset_id = base.chain_asset_id
			  AND snapshot.policy_version = decision.policy_version
			  AND snapshot.required_independent_groups = decision.required_independent_groups
			  AND snapshot.decision_decided_at = decision.decided_at
			  AND snapshot.snapshot_sha256 = chain.compute_finality_policy_snapshot_sha256_v1(
				decision.id, base.id, base.chain_asset_id, decision.policy_version,
				decision.required_independent_groups,
				snapshot.not_found_solidified_margin_blocks,
				snapshot.snapshot_basis, decision.decided_at
			  )
		)::bigint AS exact_snapshot_count,
		encode(public.digest(convert_to(jsonb_build_object(
			'contract', 'w2cpay-schema55-v2-finality-authority-audit-v1',
			'decision', min(decision.id::text),
			'policy_snapshot', min(encode(snapshot.snapshot_sha256, 'hex')),
			'evidence', COALESCE(jsonb_agg(jsonb_build_object(
				'group', evidence.provider_group_id::text,
				'attestation', evidence.attestation_id::text,
				'fingerprint', encode(evidence.event_fingerprint_sha256, 'hex'),
				'content', encode(attestation.content_fingerprint_sha256, 'hex'),
				'receipt', encode(attestation.receipt_digest_sha256, 'hex')
			) ORDER BY evidence.provider_group_id), '[]'::jsonb)
		)::text, 'UTF8'), 'sha256'), 'hex') AS finality_sha256
	FROM v2_base AS base
	LEFT JOIN chain.chain_finality_decisions AS decision
	  ON decision.id = base.finality_decision_id
	 AND decision.blockchain_transaction_id = base.id
	LEFT JOIN chain.chain_finality_decision_policy_snapshots AS snapshot
	  ON snapshot.finality_decision_id = decision.id
	LEFT JOIN chain.chain_finality_decision_evidence AS evidence
	  ON evidence.decision_id = decision.id
	 AND evidence.blockchain_transaction_id = base.id
	LEFT JOIN chain.chain_finality_attestations AS attestation
	  ON attestation.id = evidence.attestation_id
	 AND attestation.blockchain_transaction_id = base.id
	 AND attestation.provider_group_id = evidence.provider_group_id
	WHERE decision.id IS NULL OR (
		decision.status = 'SATISFIED'
		AND decision.agreed_event_fingerprint_sha256 = base.discovery_event_fingerprint_sha256
		AND decision.revoked_at IS NULL
	)
	GROUP BY base.id, base.chain_asset_id, base.txid, base.event_index,
		base.block_number, base.block_hash, base.block_timestamp,
		base.token_contract, base.asset_contract_canonical,
		base.from_address_canonical, base.to_address_canonical,
		base.amount_atomic, base.discovery_event_fingerprint_sha256
),
classified AS (
	SELECT
		base.*,
		discovery.decision_count AS discovery_decision_count,
		discovery.observation_count,
		discovery.exact_observation_count,
		discovery.representative_count,
		discovery.batch_fingerprint,
		discovery.authority_sha256,
		finality.decision_count AS finality_decision_count,
		finality.evidence_count,
		finality.independent_group_count,
		finality.exact_evidence_count,
		finality.required_groups,
		finality.snapshot_count,
		finality.exact_snapshot_count,
		finality.finality_sha256
	FROM v2_base AS base
	LEFT JOIN discovery_proof AS discovery ON discovery.transaction_id = base.id
	LEFT JOIN finality_proof AS finality ON finality.transaction_id = base.id
)
SELECT
	network::text,
	btrim(txid)::text,
	event_index::text,
	CASE WHEN asset_network = 'TRON' AND chain_id = 'mainnet'
		AND asset_code = 'USDT' AND token_standard = 'TRC20'
		AND asset_contract_address = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
		AND asset_contract_canonical = decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex')
		AND decimals = 6 AND finality_policy = 'SOLIDIFIED' AND asset_status = 'ACTIVE'
		AND token_contract = asset_contract_address
		THEN 'TRON|mainnet|USDT|TRC20|41a614f803b6fd780986a42c78ec9c7f77e6ded13c|6|SOLIDIFIED|ACTIVE'
		ELSE '<MISMATCH>' END,
	encode(to_address_canonical, 'hex'),
	amount_atomic::text,
	block_number::text || '|' || block_hash::text || '|' ||
		to_char(block_timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
	transaction_status::text,
	confirmation_status::text,
	finality_status::text,
	CASE WHEN discovery_decision_count = 1 AND observation_count = 2
		AND exact_observation_count = 2 AND representative_count = 1
		AND batch_fingerprint ~ '^[0-9a-f]{64}$'
		THEN 'V2_SHARED|' || authority_sha256 ELSE '<MISMATCH>' END,
	CASE WHEN transaction_status = 'SUCCESS' AND confirmation_status = 'CONFIRMED'
		AND finality_status = 'SATISFIED' AND canonical_evidence_digest_sha256 IS NULL
		AND discovery_event_fingerprint_sha256 = chain.compute_tron_usdt_transfer_event_fingerprint_v1(
			btrim(txid), event_index, block_number, block_hash, block_timestamp,
			asset_contract_canonical, from_address_canonical, to_address_canonical, amount_atomic
		)
		AND discovery_decision_count = 1 AND observation_count = 2
		AND exact_observation_count = 2 AND representative_count = 1
		AND finality_decision_count = 1
		AND evidence_count = required_groups
		AND independent_group_count = required_groups
		AND exact_evidence_count = required_groups
		AND snapshot_count = 1 AND exact_snapshot_count = 1
		THEN encode(public.digest(convert_to(jsonb_build_object(
			'contract', 'w2cpay-schema55-v2-authoritative-transfer-evidence-v1',
			'transaction', id::text,
			'event', network || '|' || btrim(txid) || '|' || event_index::text,
			'discovery', authority_sha256,
			'finality', finality_sha256,
			'fingerprint', encode(discovery_event_fingerprint_sha256, 'hex')
		)::text, 'UTF8'), 'sha256'), 'hex')
		ELSE '<MISMATCH>' END
FROM classified
ORDER BY network, txid, event_index`
}

func schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneV2AuthoritativeTransferAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit
	}
	rows, err := transaction.loadV2AuthoritativeTransferRows(
		ctx, capability, schema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit
	}
	return schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(rows)
}

func schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	var previous schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey
	seen := make(map[schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey]struct{}, len(rows))
	for index, row := range rows {
		key, err := schema56PostgresAdminPlaneValidateV2AuthoritativeTransferRow(row)
		if err != nil || (index > 0 && !previous.less(key)) {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit
		}
		if _, exists := seen[key]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit
		}
		seen[key] = struct{}{}
		previous = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneV2AuthoritativeTransferAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneV2AuthoritativeTransferAuditVersion)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneV2AuthoritativeTransferRefusal)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

type schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey struct {
	network    string
	txid       string
	eventIndex uint64
}

func (left schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey) less(
	right schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey,
) bool {
	if left.network != right.network {
		return left.network < right.network
	}
	if left.txid != right.txid {
		return left.txid < right.txid
	}
	return left.eventIndex < right.eventIndex
}

func schema56PostgresAdminPlaneValidateV2AuthoritativeTransferRow(
	row []string,
) (schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey, error) {
	refuse := func() (schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey, error) {
		return schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey{},
			errSchema56PostgresAdminPlaneV2AuthoritativeTransferAudit
	}
	if len(row) != schema56PostgresAdminPlaneV2AuthoritativeTransferRawWidth ||
		row[0] != "TRON" || !schema56PostgresAdminPlaneAuditTXIDPattern.MatchString(row[1]) ||
		row[3] != schema56PostgresAdminPlaneV2AuthoritativeTransferAsset ||
		!schema56PostgresAdminPlaneV2DestinationPattern.MatchString(row[4]) ||
		!schema56PostgresAdminPlaneAuditAtomicPattern.MatchString(row[5]) ||
		row[7] != "SUCCESS" || row[8] != "CONFIRMED" || row[9] != "SATISFIED" ||
		!schema56PostgresAdminPlaneV2AuthorityPattern.MatchString(row[10]) ||
		!schema56PostgresAdminPlaneV2EvidencePattern.MatchString(row[11]) ||
		row[11] == strings.Repeat("0", 64) {
		return refuse()
	}
	eventIndex, err := strconv.ParseUint(row[2], 10, 31)
	if err != nil || strconv.FormatUint(eventIndex, 10) != row[2] {
		return refuse()
	}
	block := strings.Split(row[6], "|")
	if len(block) != 3 || !schema56PostgresAdminPlaneV2BlockHashPattern.MatchString(block[1]) {
		return refuse()
	}
	blockNumber, err := strconv.ParseUint(block[0], 10, 63)
	if err != nil || blockNumber == 0 || strconv.FormatUint(blockNumber, 10) != block[0] {
		return refuse()
	}
	parsed, err := time.Parse(schema56PostgresAdminPlaneV2AuthoritativeTransferTimeLayout, block[2])
	if err != nil || parsed.Format(schema56PostgresAdminPlaneV2AuthoritativeTransferTimeLayout) != block[2] {
		return refuse()
	}
	return schema56PostgresAdminPlaneV2AuthoritativeTransferSortKey{
		network: row[0], txid: row[1], eventIndex: eventIndex,
	}, nil
}
