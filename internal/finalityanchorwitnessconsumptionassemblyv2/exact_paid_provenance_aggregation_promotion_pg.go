package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidProvenanceQueryV1 = `SELECT
  provenance.blockchain_transaction_id,
  provenance.aggregation_id,
  provenance.source_a_observation_id,
  provenance.source_b_observation_id,
  provenance.canonical_evidence_sha256,
  provenance.created_at,
  provenance.activation_attestation_id,
  provenance.activation_attribution
FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
WHERE provenance.blockchain_transaction_id = $1
ORDER BY provenance.blockchain_transaction_id
FOR SHARE OF provenance`

const exactPaidAggregationQueryV1 = `SELECT
  aggregation.id,
  aggregation.chain_asset_id,
  aggregation.scan_from_block,
  aggregation.scan_through_block,
  aggregation.source_a_observation_id,
  aggregation.source_b_observation_id,
  aggregation.lease_owner,
  aggregation.lease_generation,
  aggregation.lease_expires_at,
  aggregation.status,
  aggregation.result_sha256,
  aggregation.created_at,
  aggregation.committed_at
FROM chain.chain_discovery_aggregations_v3 AS aggregation
WHERE aggregation.id = $1
ORDER BY aggregation.id
FOR SHARE OF aggregation`

const exactPaidPromotionQueryV1 = `SELECT
  promotion.id,
  promotion.aggregation_id,
  promotion.lease_owner,
  promotion.lease_generation,
  promotion.lease_expires_at,
  promotion.status,
  promotion.promoted_count,
  promotion.promoted_through_block,
  promotion.first_block_hash,
  promotion.last_block_hash,
  promotion.result_sha256,
  promotion.blocked_reason_code,
  promotion.blocked_evidence_sha256,
  promotion.created_at,
  promotion.promoted_at,
  promotion.abandoned_at,
  promotion.recovery_request_id,
  promotion.activation_attestation_id,
  promotion.recovery_v2_request_id
FROM chain.chain_discovery_promotions_v1 AS promotion
WHERE promotion.aggregation_id = $1
ORDER BY promotion.id
FOR SHARE OF promotion`

type exactPaidProvenanceRawV1 struct {
	blockchainTransactionID pgtype.UUID
	aggregationID           pgtype.UUID
	sourceAObservationID    pgtype.UUID
	sourceBObservationID    pgtype.UUID
	canonicalEvidenceSHA256 []byte
	createdAt               time.Time
	activationAttestationID pgtype.UUID
	activationAttribution   string
}

type exactPaidAggregationRawV1 struct {
	id                   pgtype.UUID
	chainAssetID         pgtype.UUID
	scanFromBlock        int64
	scanThroughBlock     int64
	sourceAObservationID pgtype.UUID
	sourceBObservationID pgtype.UUID
	leaseOwner           pgtype.UUID
	leaseGeneration      int64
	leaseExpiresAt       time.Time
	status               string
	resultSHA256         []byte
	createdAt            time.Time
	committedAt          pgtype.Timestamptz
}

type exactPaidPromotionRawV1 struct {
	id                      pgtype.UUID
	aggregationID           pgtype.UUID
	leaseOwner              pgtype.UUID
	leaseGeneration         int64
	leaseExpiresAt          time.Time
	status                  string
	promotedCount           pgtype.Int8
	promotedThroughBlock    pgtype.Int8
	firstBlockHash          pgtype.Text
	lastBlockHash           pgtype.Text
	resultSHA256            []byte
	blockedReasonCode       pgtype.Text
	blockedEvidenceSHA256   []byte
	createdAt               time.Time
	promotedAt              pgtype.Timestamptz
	abandonedAt             pgtype.Timestamptz
	recoveryRequestID       pgtype.UUID
	activationAttestationID pgtype.UUID
	recoveryV2RequestID     pgtype.UUID
}

func scanExactPaidProvenanceRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidProvenanceRawV1, error) {
	var value exactPaidProvenanceRawV1
	err := row.Scan(
		&value.blockchainTransactionID, &value.aggregationID,
		&value.sourceAObservationID, &value.sourceBObservationID,
		&value.canonicalEvidenceSHA256, &value.createdAt,
		&value.activationAttestationID, &value.activationAttribution,
	)
	return value, err
}

func scanExactPaidAggregationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidAggregationRawV1, error) {
	var value exactPaidAggregationRawV1
	err := row.Scan(
		&value.id, &value.chainAssetID, &value.scanFromBlock,
		&value.scanThroughBlock, &value.sourceAObservationID,
		&value.sourceBObservationID, &value.leaseOwner,
		&value.leaseGeneration, &value.leaseExpiresAt, &value.status,
		&value.resultSHA256, &value.createdAt, &value.committedAt,
	)
	return value, err
}

func scanExactPaidPromotionRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidPromotionRawV1, error) {
	var value exactPaidPromotionRawV1
	err := row.Scan(
		&value.id, &value.aggregationID, &value.leaseOwner,
		&value.leaseGeneration, &value.leaseExpiresAt, &value.status,
		&value.promotedCount, &value.promotedThroughBlock,
		&value.firstBlockHash, &value.lastBlockHash, &value.resultSHA256,
		&value.blockedReasonCode, &value.blockedEvidenceSHA256,
		&value.createdAt, &value.promotedAt, &value.abandonedAt,
		&value.recoveryRequestID, &value.activationAttestationID,
		&value.recoveryV2RequestID,
	)
	return value, err
}
