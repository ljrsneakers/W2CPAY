package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidLegacyDiscoveryExactAdvisoryQueryV1 = `SELECT pg_catalog.pg_advisory_lock(
  pg_catalog.hashtextextended(
    'w2cpay-v28-exact:' || $1 || ':' || $2 || ':' || $3,
    0
  )
)`

const exactPaidLegacyDiscoveryConflictAdvisoryQueryV1 = `SELECT pg_catalog.pg_advisory_lock_shared(
  pg_catalog.hashtextextended(
    'w2cpay-v28-discovery-conflict:' || $1,
    0
  )
)`

const exactPaidLegacyDiscoveryRawQueryV1 = `SELECT
  batch_state.batch_id,
  batch_state.cursor_id,
  batch_state.chain_asset_id,
  batch_state.lease_generation,
  batch_state.discovery_cohort_id,
  batch_state.discovery_cohort_config_version,
  batch_state.independence_evidence_sha256,
  batch_state.independence_checked_at,
  batch_state.independence_valid_until,
  batch_state.network_identity,
  batch_state.scan_from_block,
  batch_state.scan_through_block,
  batch_state.manifest_block_count,
  batch_state.source_a_provider_group_id,
  batch_state.source_a_provider_group_config_version,
  batch_state.source_a_operator_key_snapshot,
  batch_state.source_a_trust_domain_snapshot,
  batch_state.source_a_provider_id,
  batch_state.source_a_provider_config_version,
  batch_state.source_a_endpoint_id,
  batch_state.source_a_endpoint_config_version,
  batch_state.source_a_endpoint_authority_snapshot,
  batch_state.source_a_latest_block,
  batch_state.source_a_latest_block_hash,
  batch_state.source_a_solidified_block,
  batch_state.source_a_solidified_block_hash,
  batch_state.source_a_event_count,
  batch_state.source_a_observation_fingerprint_sha256,
  batch_state.source_b_provider_group_id,
  batch_state.source_b_provider_group_config_version,
  batch_state.source_b_operator_key_snapshot,
  batch_state.source_b_trust_domain_snapshot,
  batch_state.source_b_provider_id,
  batch_state.source_b_provider_config_version,
  batch_state.source_b_endpoint_id,
  batch_state.source_b_endpoint_config_version,
  batch_state.source_b_endpoint_authority_snapshot,
  batch_state.source_b_latest_block,
  batch_state.source_b_latest_block_hash,
  batch_state.source_b_solidified_block,
  batch_state.source_b_solidified_block_hash,
  batch_state.source_b_event_count,
  batch_state.source_b_observation_fingerprint_sha256,
  batch_state.union_event_count,
  batch_state.shared_event_count,
  batch_state.source_a_only_event_count,
  batch_state.source_b_only_event_count,
  batch_state.diverged_block_count,
  batch_state.inserted_transaction_count,
  batch_state.replayed_transaction_count,
  batch_state.initialized_probe_count,
  batch_state.outcome_status,
  batch_state.comparison_status,
  batch_state.committed_next_block_number,
  batch_state.replay_scope_fingerprint_sha256,
  batch_state.comparison_fingerprint_sha256,
  batch_state.batch_fingerprint_sha256,
  batch_state.recorded_at,
  event_state.batch_id,
  event_state.blockchain_transaction_id,
  event_state.txid,
  event_state.event_index,
  event_state.observation_status,
  event_state.source_a_observation_fingerprint_sha256,
  event_state.source_b_observation_fingerprint_sha256,
  event_state.fact_fingerprint_sha256,
  event_state.created_at
FROM chain.chain_dual_discovery_event_decisions AS event_state
JOIN chain.chain_dual_discovery_batches AS batch_state
  ON batch_state.batch_id = event_state.batch_id
WHERE event_state.blockchain_transaction_id = $1
  AND event_state.txid = $2
  AND event_state.event_index = $3
  AND event_state.observation_status = 'SHARED'
  AND event_state.fact_fingerprint_sha256 = $4
  AND batch_state.chain_asset_id = $5
  AND batch_state.outcome_status = 'COMMITTED'
ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
LIMIT 1
FOR SHARE OF batch_state, event_state`

const exactPaidLegacyDiscoveryRereadQueryV1 = `SELECT
  batch_state.batch_id,
  batch_state.cursor_id,
  batch_state.chain_asset_id,
  batch_state.lease_generation,
  batch_state.discovery_cohort_id,
  batch_state.discovery_cohort_config_version,
  batch_state.independence_evidence_sha256,
  batch_state.independence_checked_at,
  batch_state.independence_valid_until,
  batch_state.network_identity,
  batch_state.scan_from_block,
  batch_state.scan_through_block,
  batch_state.manifest_block_count,
  batch_state.source_a_provider_group_id,
  batch_state.source_a_provider_group_config_version,
  batch_state.source_a_operator_key_snapshot,
  batch_state.source_a_trust_domain_snapshot,
  batch_state.source_a_provider_id,
  batch_state.source_a_provider_config_version,
  batch_state.source_a_endpoint_id,
  batch_state.source_a_endpoint_config_version,
  batch_state.source_a_endpoint_authority_snapshot,
  batch_state.source_a_latest_block,
  batch_state.source_a_latest_block_hash,
  batch_state.source_a_solidified_block,
  batch_state.source_a_solidified_block_hash,
  batch_state.source_a_event_count,
  batch_state.source_a_observation_fingerprint_sha256,
  batch_state.source_b_provider_group_id,
  batch_state.source_b_provider_group_config_version,
  batch_state.source_b_operator_key_snapshot,
  batch_state.source_b_trust_domain_snapshot,
  batch_state.source_b_provider_id,
  batch_state.source_b_provider_config_version,
  batch_state.source_b_endpoint_id,
  batch_state.source_b_endpoint_config_version,
  batch_state.source_b_endpoint_authority_snapshot,
  batch_state.source_b_latest_block,
  batch_state.source_b_latest_block_hash,
  batch_state.source_b_solidified_block,
  batch_state.source_b_solidified_block_hash,
  batch_state.source_b_event_count,
  batch_state.source_b_observation_fingerprint_sha256,
  batch_state.union_event_count,
  batch_state.shared_event_count,
  batch_state.source_a_only_event_count,
  batch_state.source_b_only_event_count,
  batch_state.diverged_block_count,
  batch_state.inserted_transaction_count,
  batch_state.replayed_transaction_count,
  batch_state.initialized_probe_count,
  batch_state.outcome_status,
  batch_state.comparison_status,
  batch_state.committed_next_block_number,
  batch_state.replay_scope_fingerprint_sha256,
  batch_state.comparison_fingerprint_sha256,
  batch_state.batch_fingerprint_sha256,
  batch_state.recorded_at,
  event_state.batch_id,
  event_state.blockchain_transaction_id,
  event_state.txid,
  event_state.event_index,
  event_state.observation_status,
  event_state.source_a_observation_fingerprint_sha256,
  event_state.source_b_observation_fingerprint_sha256,
  event_state.fact_fingerprint_sha256,
  event_state.created_at
FROM chain.chain_dual_discovery_event_decisions AS event_state
JOIN chain.chain_dual_discovery_batches AS batch_state
  ON batch_state.batch_id = event_state.batch_id
WHERE event_state.blockchain_transaction_id = $1
  AND event_state.txid = $2
  AND event_state.event_index = $3
  AND event_state.observation_status = 'SHARED'
  AND event_state.fact_fingerprint_sha256 = $4
  AND batch_state.chain_asset_id = $5
  AND batch_state.outcome_status = 'COMMITTED'
ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
LIMIT 1`

type exactPaidLegacyDiscoveryBatchRawV1 struct {
	BatchID                             pgtype.UUID
	CursorID                            pgtype.UUID
	ChainAssetID                        pgtype.UUID
	LeaseGeneration                     int64
	DiscoveryCohortID                   pgtype.UUID
	DiscoveryCohortConfigVersion        int32
	IndependenceEvidenceSHA256          []byte
	IndependenceCheckedAt               time.Time
	IndependenceValidUntil              time.Time
	NetworkIdentity                     string
	ScanFromBlock                       int64
	ScanThroughBlock                    int64
	ManifestBlockCount                  int32
	SourceAProviderGroupID              pgtype.UUID
	SourceAProviderGroupConfigVersion   int32
	SourceAOperatorKeySnapshot          string
	SourceATrustDomainSnapshot          string
	SourceAProviderID                   pgtype.UUID
	SourceAProviderConfigVersion        int32
	SourceAEndpointID                   pgtype.UUID
	SourceAEndpointConfigVersion        int32
	SourceAEndpointAuthoritySnapshot    string
	SourceALatestBlock                  int64
	SourceALatestBlockHash              string
	SourceASolidifiedBlock              int64
	SourceASolidifiedBlockHash          string
	SourceAEventCount                   int32
	SourceAObservationFingerprintSHA256 []byte
	SourceBProviderGroupID              pgtype.UUID
	SourceBProviderGroupConfigVersion   int32
	SourceBOperatorKeySnapshot          string
	SourceBTrustDomainSnapshot          string
	SourceBProviderID                   pgtype.UUID
	SourceBProviderConfigVersion        int32
	SourceBEndpointID                   pgtype.UUID
	SourceBEndpointConfigVersion        int32
	SourceBEndpointAuthoritySnapshot    string
	SourceBLatestBlock                  int64
	SourceBLatestBlockHash              string
	SourceBSolidifiedBlock              int64
	SourceBSolidifiedBlockHash          string
	SourceBEventCount                   int32
	SourceBObservationFingerprintSHA256 []byte
	UnionEventCount                     int32
	SharedEventCount                    int32
	SourceAOnlyEventCount               int32
	SourceBOnlyEventCount               int32
	DivergedBlockCount                  int32
	InsertedTransactionCount            int32
	ReplayedTransactionCount            int32
	InitializedProbeCount               int32
	OutcomeStatus                       string
	ComparisonStatus                    string
	CommittedNextBlockNumber            pgtype.Int8
	ReplayScopeFingerprintSHA256        []byte
	ComparisonFingerprintSHA256         []byte
	BatchFingerprintSHA256              []byte
	RecordedAt                          time.Time
}

type exactPaidLegacyDiscoveryEventRawV1 struct {
	BatchID                             pgtype.UUID
	BlockchainTransactionID             pgtype.UUID
	TxID                                string
	EventIndex                          int32
	ObservationStatus                   string
	SourceAObservationFingerprintSHA256 []byte
	SourceBObservationFingerprintSHA256 []byte
	FactFingerprintSHA256               []byte
	CreatedAt                           time.Time
}

type exactPaidLegacyDiscoveryRawResultV1 struct {
	Batch exactPaidLegacyDiscoveryBatchRawV1
	Event exactPaidLegacyDiscoveryEventRawV1
}

var errExactPaidLegacyDiscoveryRawV1 = errors.New("exact-paid A29 V28 legacy discovery raw authority invariant")

func acquireExactPaidLegacyDiscoverySessionFencesV1(
	ctx context.Context,
	connection *pgx.Conn,
	chainAssetID string,
	toAddressCanonicalHex string,
	amountAtomic string,
) error {
	if !validExactPaidLegacyAdvisoryTupleV1(chainAssetID, toAddressCanonicalHex, amountAtomic) {
		return errExactPaidLegacyDiscoveryRawV1
	}
	if _, err := connection.Exec(ctx, exactPaidLegacyDiscoveryExactAdvisoryQueryV1,
		chainAssetID, toAddressCanonicalHex, amountAtomic,
	); err != nil {
		return err
	}
	if _, err := connection.Exec(ctx, exactPaidLegacyDiscoveryConflictAdvisoryQueryV1, chainAssetID); err != nil {
		return err
	}
	return nil
}

func scanExactPaidLegacyDiscoveryRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidLegacyDiscoveryRawResultV1, error) {
	var value exactPaidLegacyDiscoveryRawResultV1
	b := &value.Batch
	e := &value.Event
	err := row.Scan(
		&b.BatchID, &b.CursorID, &b.ChainAssetID, &b.LeaseGeneration,
		&b.DiscoveryCohortID, &b.DiscoveryCohortConfigVersion,
		&b.IndependenceEvidenceSHA256, &b.IndependenceCheckedAt, &b.IndependenceValidUntil,
		&b.NetworkIdentity, &b.ScanFromBlock, &b.ScanThroughBlock, &b.ManifestBlockCount,
		&b.SourceAProviderGroupID, &b.SourceAProviderGroupConfigVersion,
		&b.SourceAOperatorKeySnapshot, &b.SourceATrustDomainSnapshot,
		&b.SourceAProviderID, &b.SourceAProviderConfigVersion,
		&b.SourceAEndpointID, &b.SourceAEndpointConfigVersion, &b.SourceAEndpointAuthoritySnapshot,
		&b.SourceALatestBlock, &b.SourceALatestBlockHash,
		&b.SourceASolidifiedBlock, &b.SourceASolidifiedBlockHash,
		&b.SourceAEventCount, &b.SourceAObservationFingerprintSHA256,
		&b.SourceBProviderGroupID, &b.SourceBProviderGroupConfigVersion,
		&b.SourceBOperatorKeySnapshot, &b.SourceBTrustDomainSnapshot,
		&b.SourceBProviderID, &b.SourceBProviderConfigVersion,
		&b.SourceBEndpointID, &b.SourceBEndpointConfigVersion, &b.SourceBEndpointAuthoritySnapshot,
		&b.SourceBLatestBlock, &b.SourceBLatestBlockHash,
		&b.SourceBSolidifiedBlock, &b.SourceBSolidifiedBlockHash,
		&b.SourceBEventCount, &b.SourceBObservationFingerprintSHA256,
		&b.UnionEventCount, &b.SharedEventCount, &b.SourceAOnlyEventCount, &b.SourceBOnlyEventCount,
		&b.DivergedBlockCount, &b.InsertedTransactionCount, &b.ReplayedTransactionCount, &b.InitializedProbeCount,
		&b.OutcomeStatus, &b.ComparisonStatus, &b.CommittedNextBlockNumber,
		&b.ReplayScopeFingerprintSHA256, &b.ComparisonFingerprintSHA256, &b.BatchFingerprintSHA256, &b.RecordedAt,
		&e.BatchID, &e.BlockchainTransactionID, &e.TxID, &e.EventIndex, &e.ObservationStatus,
		&e.SourceAObservationFingerprintSHA256, &e.SourceBObservationFingerprintSHA256,
		&e.FactFingerprintSHA256, &e.CreatedAt,
	)
	return value, err
}

func validateExactPaidLegacyDiscoveryRawV1(
	asset exactPaidChainAssetRawV1,
	transaction exactPaidTransactionRawV1,
	groups []exactPaidProviderGroupRawV1,
	providers []exactPaidProviderRawV1,
	endpoints []exactPaidProviderEndpointRawV1,
	value exactPaidLegacyDiscoveryRawResultV1,
) error {
	b := value.Batch
	e := value.Event
	if !sameExactPaidPGUUIDV1(b.ChainAssetID, asset.id) || b.LeaseGeneration < 1 ||
		!sameExactPaidPGUUIDV1(e.BatchID, b.BatchID) || !sameExactPaidPGUUIDV1(e.BlockchainTransactionID, transaction.id) ||
		e.TxID != transaction.txID || e.EventIndex != transaction.eventIndex || e.ObservationStatus != "SHARED" ||
		!bytes.Equal(e.FactFingerprintSHA256, transaction.discoveryEventFingerprintSHA256) ||
		b.OutcomeStatus != "COMMITTED" || b.ComparisonStatus != "AGREED" ||
		len(groups) != 2 || len(providers) != 2 || len(endpoints) != 2 {
		return errExactPaidLegacyDiscoveryRawV1
	}
	groupByID := make(map[[16]byte]exactPaidProviderGroupRawV1, len(groups))
	for _, group := range groups {
		if !group.id.Valid || groupByID[group.id.Bytes].id.Valid {
			return errExactPaidLegacyDiscoveryRawV1
		}
		groupByID[group.id.Bytes] = group
	}
	providerByID := make(map[[16]byte]exactPaidProviderRawV1, len(providers))
	for _, provider := range providers {
		if !provider.id.Valid || providerByID[provider.id.Bytes].id.Valid {
			return errExactPaidLegacyDiscoveryRawV1
		}
		providerByID[provider.id.Bytes] = provider
	}
	endpointByID := make(map[[16]byte]exactPaidProviderEndpointRawV1, len(endpoints))
	for _, endpoint := range endpoints {
		if !endpoint.id.Valid || endpointByID[endpoint.id.Bytes].id.Valid {
			return errExactPaidLegacyDiscoveryRawV1
		}
		endpointByID[endpoint.id.Bytes] = endpoint
	}
	for _, source := range []struct {
		groupID, providerID, endpointID                pgtype.UUID
		groupVersion, providerVersion, endpointVersion int32
	}{
		{b.SourceAProviderGroupID, b.SourceAProviderID, b.SourceAEndpointID, b.SourceAProviderGroupConfigVersion, b.SourceAProviderConfigVersion, b.SourceAEndpointConfigVersion},
		{b.SourceBProviderGroupID, b.SourceBProviderID, b.SourceBEndpointID, b.SourceBProviderGroupConfigVersion, b.SourceBProviderConfigVersion, b.SourceBEndpointConfigVersion},
	} {
		group, groupOK := groupByID[source.groupID.Bytes]
		provider, providerOK := providerByID[source.providerID.Bytes]
		endpoint, endpointOK := endpointByID[source.endpointID.Bytes]
		if !source.groupID.Valid || !source.providerID.Valid || !source.endpointID.Valid ||
			!groupOK || !providerOK || !endpointOK || group.configVersion != source.groupVersion ||
			!sameExactPaidPGUUIDV1(provider.providerGroupID, source.groupID) || provider.configVersion != source.providerVersion ||
			!sameExactPaidPGUUIDV1(endpoint.providerID, source.providerID) || endpoint.configVersion != source.endpointVersion {
			return errExactPaidLegacyDiscoveryRawV1
		}
	}
	if sameExactPaidPGUUIDV1(b.SourceAProviderGroupID, b.SourceBProviderGroupID) ||
		sameExactPaidPGUUIDV1(b.SourceAProviderID, b.SourceBProviderID) ||
		sameExactPaidPGUUIDV1(b.SourceAEndpointID, b.SourceBEndpointID) {
		return errExactPaidLegacyDiscoveryRawV1
	}
	return nil
}
