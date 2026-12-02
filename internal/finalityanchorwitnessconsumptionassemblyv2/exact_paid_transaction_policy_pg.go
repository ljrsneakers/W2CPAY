package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidTransactionQueryV1 = `SELECT
  id,
  network,
  chain_asset_id,
  txid,
  event_index,
  block_number,
  block_hash,
  token_contract,
  from_address,
  to_address,
  from_address_canonical,
  to_address_canonical,
  amount,
  amount_atomic,
  transaction_status,
  confirmation_status,
  finality_status,
  match_status,
  block_timestamp,
  raw_payload,
  first_seen_at,
  confirmed_at,
  created_at,
  finality_decision_id,
  discovery_contract_version,
  discovery_provider_group_id,
  discovery_provider_group_config_version,
  discovery_provider_id,
  discovery_provider_config_version,
  discovery_endpoint_id,
  discovery_endpoint_config_version,
  discovery_event_fingerprint_sha256,
  raw_response_digest_sha256,
  last_seen_at,
  canonical_evidence_digest_sha256
FROM chain.blockchain_transactions
WHERE id = $1
ORDER BY id
FOR UPDATE`

const exactPaidFinalityPolicyQueryV1 = `SELECT
  chain_asset_id,
  policy_version,
  required_independent_groups,
  attestation_max_age_seconds,
  max_future_skew_seconds,
  not_found_solidified_margin_blocks,
  recheck_interval_seconds,
  failure_threshold,
  base_backoff_seconds,
  max_backoff_seconds,
  status,
  updated_at
FROM chain.chain_finality_policies
WHERE chain_asset_id = $1
ORDER BY chain_asset_id
FOR SHARE`

type exactPaidTransactionRawV1 struct {
	id                              pgtype.UUID
	network                         string
	chainAssetID                    pgtype.UUID
	txID                            string
	eventIndex                      int32
	blockNumber                     int64
	blockHash                       string
	tokenContract                   string
	fromAddress                     string
	toAddress                       string
	fromAddressCanonical            []byte
	toAddressCanonical              []byte
	amount                          pgtype.Numeric
	amountAtomic                    pgtype.Numeric
	transactionStatus               string
	confirmationStatus              string
	finalityStatus                  string
	matchStatus                     string
	blockTimestamp                  time.Time
	rawPayload                      []byte
	firstSeenAt                     time.Time
	confirmedAt                     pgtype.Timestamptz
	createdAt                       time.Time
	finalityDecisionID              pgtype.UUID
	discoveryContractVersion        pgtype.Int2
	discoveryProviderGroupID        pgtype.UUID
	discoveryProviderGroupVersion   pgtype.Int4
	discoveryProviderID             pgtype.UUID
	discoveryProviderVersion        pgtype.Int4
	discoveryEndpointID             pgtype.UUID
	discoveryEndpointVersion        pgtype.Int4
	discoveryEventFingerprintSHA256 []byte
	rawResponseDigestSHA256         []byte
	lastSeenAt                      pgtype.Timestamptz
	canonicalEvidenceDigestSHA256   []byte
}

type exactPaidFinalityPolicyRawV1 struct {
	chainAssetID                   pgtype.UUID
	policyVersion                  int32
	requiredIndependentGroups      int16
	attestationMaxAgeSeconds       int32
	maxFutureSkewSeconds           int32
	notFoundSolidifiedMarginBlocks int32
	recheckIntervalSeconds         int32
	failureThreshold               int16
	baseBackoffSeconds             int32
	maxBackoffSeconds              int32
	status                         string
	updatedAt                      time.Time
}

func scanExactPaidTransactionRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidTransactionRawV1, error) {
	var value exactPaidTransactionRawV1
	err := row.Scan(
		&value.id, &value.network, &value.chainAssetID, &value.txID,
		&value.eventIndex, &value.blockNumber, &value.blockHash, &value.tokenContract,
		&value.fromAddress, &value.toAddress, &value.fromAddressCanonical, &value.toAddressCanonical,
		&value.amount, &value.amountAtomic, &value.transactionStatus, &value.confirmationStatus,
		&value.finalityStatus, &value.matchStatus, &value.blockTimestamp, &value.rawPayload,
		&value.firstSeenAt, &value.confirmedAt, &value.createdAt, &value.finalityDecisionID,
		&value.discoveryContractVersion, &value.discoveryProviderGroupID,
		&value.discoveryProviderGroupVersion, &value.discoveryProviderID,
		&value.discoveryProviderVersion, &value.discoveryEndpointID,
		&value.discoveryEndpointVersion, &value.discoveryEventFingerprintSHA256,
		&value.rawResponseDigestSHA256, &value.lastSeenAt, &value.canonicalEvidenceDigestSHA256,
	)
	return value, err
}

func scanExactPaidFinalityPolicyRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidFinalityPolicyRawV1, error) {
	var value exactPaidFinalityPolicyRawV1
	err := row.Scan(
		&value.chainAssetID, &value.policyVersion, &value.requiredIndependentGroups,
		&value.attestationMaxAgeSeconds, &value.maxFutureSkewSeconds,
		&value.notFoundSolidifiedMarginBlocks, &value.recheckIntervalSeconds,
		&value.failureThreshold, &value.baseBackoffSeconds, &value.maxBackoffSeconds,
		&value.status, &value.updatedAt,
	)
	return value, err
}
