package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidLegacyDiscoveryRawCandidateA29V1 = "A29_TEST_ONLY_V28_LEGACY_DISCOVERY_BATCH_EVENT_RAW_ABI_V1"

const exactPaidLegacyDiscoveryExactAdvisoryQueryCandidateA29V1 = `SELECT pg_catalog.pg_advisory_lock(
  pg_catalog.hashtextextended(
    'w2cpay-v28-exact:' || $1 || ':' || $2 || ':' || $3,
    0
  )
)`

const exactPaidLegacyDiscoveryConflictAdvisoryQueryCandidateA29V1 = `SELECT pg_catalog.pg_advisory_lock_shared(
  pg_catalog.hashtextextended(
    'w2cpay-v28-discovery-conflict:' || $1,
    0
  )
)`

const exactPaidLegacyDiscoveryRawQueryCandidateA29V1 = `SELECT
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

const exactPaidLegacyDiscoveryRereadQueryCandidateA29V1 = `SELECT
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

type exactPaidLegacyDiscoveryBatchRawCandidateA29V1 struct {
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

type exactPaidLegacyDiscoveryEventRawCandidateA29V1 struct {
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

type exactPaidLegacyDiscoveryRawCandidateA29ResultV1 struct {
	Batch exactPaidLegacyDiscoveryBatchRawCandidateA29V1
	Event exactPaidLegacyDiscoveryEventRawCandidateA29V1
}

var errExactPaidLegacyDiscoveryRawCandidateA29V1 = errors.New("exact-paid A29 V28 legacy discovery raw authority invariant")

func acquireExactPaidLegacyDiscoverySessionFencesCandidateA29V1(
	ctx context.Context,
	connection *pgx.Conn,
	chainAssetID string,
	toAddressCanonicalHex string,
	amountAtomic string,
) error {
	if chainAssetID == "" || toAddressCanonicalHex == "" || amountAtomic == "" {
		return errExactPaidLegacyDiscoveryRawCandidateA29V1
	}
	if _, err := connection.Exec(ctx, exactPaidLegacyDiscoveryExactAdvisoryQueryCandidateA29V1,
		chainAssetID, toAddressCanonicalHex, amountAtomic,
	); err != nil {
		return err
	}
	if _, err := connection.Exec(ctx, exactPaidLegacyDiscoveryConflictAdvisoryQueryCandidateA29V1, chainAssetID); err != nil {
		return err
	}
	return nil
}

type exactPaidRawScannerCandidateA29V1 interface {
	Scan(...any) error
}

func scanExactPaidLegacyDiscoveryRawCandidateA29V1(row exactPaidRawScannerCandidateA29V1) (exactPaidLegacyDiscoveryRawCandidateA29ResultV1, error) {
	var value exactPaidLegacyDiscoveryRawCandidateA29ResultV1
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

func validateExactPaidLegacyDiscoveryRawCandidateA29V1(
	asset exactPaidChainAssetRawCandidateA4V1,
	transaction exactPaidTransactionRawCandidateA5V1,
	groups []exactPaidProviderGroupRawCandidateA7V1,
	providers []exactPaidProviderRawCandidateA7V1,
	endpoints []exactPaidProviderEndpointRawCandidateA7V1,
	value exactPaidLegacyDiscoveryRawCandidateA29ResultV1,
) error {
	b := value.Batch
	e := value.Event
	if !b.BatchID.Valid || !b.CursorID.Valid || !b.ChainAssetID.Valid || !asset.ID.Valid ||
		b.ChainAssetID.Bytes != asset.ID.Bytes || b.LeaseGeneration < 1 || !b.DiscoveryCohortID.Valid ||
		b.DiscoveryCohortConfigVersion < 1 || len(b.IndependenceEvidenceSHA256) != 32 ||
		b.IndependenceCheckedAt.IsZero() || !b.IndependenceValidUntil.After(b.IndependenceCheckedAt) ||
		b.ScanFromBlock < 1 || transaction.BlockNumber < b.ScanFromBlock || transaction.BlockNumber > b.ScanThroughBlock ||
		b.ManifestBlockCount != int32(b.ScanThroughBlock-b.ScanFromBlock+1) ||
		b.OutcomeStatus != "COMMITTED" || b.ComparisonStatus != "AGREED" ||
		b.SourceAOnlyEventCount != 0 || b.SourceBOnlyEventCount != 0 || b.DivergedBlockCount != 0 ||
		len(b.ComparisonFingerprintSHA256) != 32 || len(b.BatchFingerprintSHA256) != 32 ||
		!e.BatchID.Valid || e.BatchID.Bytes != b.BatchID.Bytes || !e.BlockchainTransactionID.Valid ||
		!transaction.ID.Valid || e.BlockchainTransactionID.Bytes != transaction.ID.Bytes ||
		e.TxID != transaction.TxID || e.EventIndex != transaction.EventIndex || e.ObservationStatus != "SHARED" ||
		len(e.SourceAObservationFingerprintSHA256) != 32 || len(e.SourceBObservationFingerprintSHA256) != 32 ||
		len(e.FactFingerprintSHA256) != 32 || !bytes.Equal(e.FactFingerprintSHA256, transaction.DiscoveryEventFingerprintSHA256) {
		return errExactPaidLegacyDiscoveryRawCandidateA29V1
	}

	groupByID := make(map[[16]byte]exactPaidProviderGroupRawCandidateA7V1, len(groups))
	for _, group := range groups {
		if !group.ID.Valid {
			return errExactPaidLegacyDiscoveryRawCandidateA29V1
		}
		groupByID[group.ID.Bytes] = group
	}
	providerByID := make(map[[16]byte]exactPaidProviderRawCandidateA7V1, len(providers))
	for _, provider := range providers {
		if !provider.ID.Valid {
			return errExactPaidLegacyDiscoveryRawCandidateA29V1
		}
		providerByID[provider.ID.Bytes] = provider
	}
	endpointByID := make(map[[16]byte]exactPaidProviderEndpointRawCandidateA7V1, len(endpoints))
	for _, endpoint := range endpoints {
		if !endpoint.ID.Valid {
			return errExactPaidLegacyDiscoveryRawCandidateA29V1
		}
		endpointByID[endpoint.ID.Bytes] = endpoint
	}
	for _, source := range []struct {
		groupID   pgtype.UUID
		groupV    int32
		provider  pgtype.UUID
		providerV int32
		endpoint  pgtype.UUID
		endpointV int32
	}{
		{b.SourceAProviderGroupID, b.SourceAProviderGroupConfigVersion, b.SourceAProviderID, b.SourceAProviderConfigVersion, b.SourceAEndpointID, b.SourceAEndpointConfigVersion},
		{b.SourceBProviderGroupID, b.SourceBProviderGroupConfigVersion, b.SourceBProviderID, b.SourceBProviderConfigVersion, b.SourceBEndpointID, b.SourceBEndpointConfigVersion},
	} {
		group, groupOK := groupByID[source.groupID.Bytes]
		provider, providerOK := providerByID[source.provider.Bytes]
		endpoint, endpointOK := endpointByID[source.endpoint.Bytes]
		if !source.groupID.Valid || !source.provider.Valid || !source.endpoint.Valid ||
			!groupOK || !providerOK || !endpointOK || group.ConfigVersion != source.groupV ||
			!provider.ProviderGroupID.Valid || provider.ProviderGroupID.Bytes != source.groupID.Bytes || provider.ConfigVersion != source.providerV ||
			!endpoint.ProviderID.Valid || endpoint.ProviderID.Bytes != source.provider.Bytes || endpoint.ConfigVersion != source.endpointV {
			return errExactPaidLegacyDiscoveryRawCandidateA29V1
		}
	}
	if b.SourceAProviderGroupID.Bytes == b.SourceBProviderGroupID.Bytes ||
		b.SourceAProviderID.Bytes == b.SourceBProviderID.Bytes || b.SourceAEndpointID.Bytes == b.SourceBEndpointID.Bytes {
		return errExactPaidLegacyDiscoveryRawCandidateA29V1
	}
	return nil
}

func TestExactPaidLegacyDiscoveryRawCandidateA29ShapeV1(t *testing.T) {
	if exactPaidLegacyDiscoveryRawCandidateA29V1 != "A29_TEST_ONLY_V28_LEGACY_DISCOVERY_BATCH_EVENT_RAW_ABI_V1" {
		t.Fatal("candidate A29 identity drifted")
	}
	if reflect.TypeOf(exactPaidLegacyDiscoveryBatchRawCandidateA29V1{}).NumField() != 58 ||
		reflect.TypeOf(exactPaidLegacyDiscoveryEventRawCandidateA29V1{}).NumField() != 9 {
		t.Fatal("candidate A29 lost the exact legacy batch/event cell inventory")
	}
	locked := strings.ToLower(exactPaidLegacyDiscoveryRawQueryCandidateA29V1)
	reread := strings.ToLower(exactPaidLegacyDiscoveryRereadQueryCandidateA29V1)
	if !strings.Contains(locked, "for share of batch_state, event_state") || strings.Contains(reread, "for share") ||
		strings.Count(locked, "order by") != 1 || strings.Count(reread, "order by") != 1 ||
		strings.Count(locked, "limit 1") != 1 || strings.Count(reread, "limit 1") != 1 {
		t.Fatal("candidate A29 lost latest committed lock/reread semantics")
	}
	for _, query := range []string{locked, reread} {
		for _, forbidden := range []string{"select *", "clock_timestamp", "statement_timestamp", "current_timestamp", "insert ", "update ", "delete "} {
			if strings.Contains(query, forbidden) {
				t.Fatalf("candidate A29 query contains forbidden mechanism %q", forbidden)
			}
		}
	}
	for _, query := range []string{
		exactPaidLegacyDiscoveryExactAdvisoryQueryCandidateA29V1,
		exactPaidLegacyDiscoveryConflictAdvisoryQueryCandidateA29V1,
	} {
		if strings.Contains(strings.ToLower(query), "clock_timestamp") || strings.Contains(strings.ToLower(query), "statement_timestamp") {
			t.Fatal("candidate A29 advisory query gained a clock")
		}
		if strings.Contains(strings.ToLower(query), "xact_lock") {
			t.Fatal("candidate A29 must acquire its compatibility fence before the SERIALIZABLE transaction")
		}
	}
}
