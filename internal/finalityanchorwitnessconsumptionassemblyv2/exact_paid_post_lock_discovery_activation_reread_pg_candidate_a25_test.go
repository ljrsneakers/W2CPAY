package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const exactPaidPostLockDiscoveryActivationRereadCandidateA25V1 = "A25_PROGRESS_TEST_ONLY_A8_A10_PLUS_A24_AND_COMPETING_ACTIVATION_NO_RELOCK_REREAD_V1"

const exactPaidLegacyConflictRereadQueryCandidateA25V1 = `SELECT
  chain.payment_fact_has_conflict_v1($1, $2, $3) AS has_conflict
ORDER BY has_conflict`

const exactPaidProvenanceRereadQueryCandidateA25V1 = `SELECT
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
ORDER BY provenance.blockchain_transaction_id`

const exactPaidAggregationRereadQueryCandidateA25V1 = `SELECT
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
ORDER BY aggregation.id`

const exactPaidPromotionRereadQueryCandidateA25V1 = `SELECT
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
ORDER BY promotion.id`

const exactPaidObservationARereadQueryCandidateA25V1 = `SELECT
  observation_a.id,
  observation_a.window_id,
  observation_a.chain_asset_id,
  observation_a.provider_group_id,
  observation_a.provider_manifest_id,
  observation_a.collector_login_role,
  observation_a.scan_from_block,
  observation_a.scan_through_block,
  observation_a.manifest,
  observation_a.events,
  observation_a.payload_sha256,
  observation_a.observed_at,
  observation_a.created_at
FROM chain.chain_discovery_observations_v3 AS observation_a
WHERE observation_a.id = $1
ORDER BY observation_a.id`

const exactPaidObservationBRereadQueryCandidateA25V1 = `SELECT
  observation_b.id,
  observation_b.window_id,
  observation_b.chain_asset_id,
  observation_b.provider_group_id,
  observation_b.provider_manifest_id,
  observation_b.collector_login_role,
  observation_b.scan_from_block,
  observation_b.scan_through_block,
  observation_b.manifest,
  observation_b.events,
  observation_b.payload_sha256,
  observation_b.observed_at,
  observation_b.created_at
FROM chain.chain_discovery_observations_v3 AS observation_b
WHERE observation_b.id = $1
ORDER BY observation_b.id`

const exactPaidObservationProviderGroupsRereadQueryCandidateA25V1 = `SELECT
  provider_group.id,
  provider_group.group_code,
  provider_group.network,
  provider_group.chain_id,
  provider_group.operator_key,
  provider_group.operator_name,
  provider_group.trust_domain,
  provider_group.assurance_type,
  provider_group.expected_network_identity,
  provider_group.status,
  provider_group.status_reason_code,
  provider_group.config_version,
  provider_group.public_metadata,
  provider_group.created_at,
  provider_group.updated_at,
  provider_group.status_changed_at
FROM chain.chain_provider_groups AS provider_group
WHERE provider_group.id IN ($1, $2)
ORDER BY provider_group.id`

const exactPaidProviderManifestsRereadQueryCandidateA25V1 = `SELECT
  provider_manifest.id,
  provider_manifest.provider_group_id,
  provider_manifest.provider_group_config_version,
  provider_manifest.manifest_version,
  provider_manifest.operator_identity_sha256,
  provider_manifest.trust_root_sha256,
  provider_manifest.infrastructure_control_sha256,
  provider_manifest.manifest_payload_sha256,
  provider_manifest.approval_evidence_sha256,
  provider_manifest.approved_at,
  provider_manifest.valid_until,
  provider_manifest.created_at
FROM chain.chain_provider_manifests AS provider_manifest
WHERE provider_manifest.id IN ($1, $2)
ORDER BY provider_manifest.id`

const exactPaidActivationAttestationRereadQueryCandidateA25V1 = `SELECT
  activation_attestation.id,
  activation_attestation.request_id,
  activation_attestation.provider_group_a_id,
  activation_attestation.provider_manifest_a_id,
  activation_attestation.provider_group_b_id,
  activation_attestation.provider_manifest_b_id,
  activation_attestation.independence_claim_sha256,
  activation_attestation.infrastructure_evidence_sha256,
  activation_attestation.test_report_sha256,
  activation_attestation.security_approval_id,
  activation_attestation.operations_approval_id,
  activation_attestation.valid_from,
  activation_attestation.valid_until,
  activation_attestation.created_at
FROM chain.chain_production_activation_attestations_v1 AS activation_attestation
WHERE activation_attestation.id = $1
ORDER BY activation_attestation.id`

const exactPaidActivationRequestRereadQueryCandidateA25V1 = `SELECT
  activation_request.id,
  activation_request.provider_group_a_id,
  activation_request.provider_manifest_a_id,
  activation_request.provider_group_b_id,
  activation_request.provider_manifest_b_id,
  activation_request.legal_entity_a_sha256,
  activation_request.legal_entity_b_sha256,
  activation_request.asn_a,
  activation_request.asn_b,
  activation_request.cloud_account_a_sha256,
  activation_request.cloud_account_b_sha256,
  activation_request.cloud_region_a,
  activation_request.cloud_region_b,
  activation_request.egress_ip_a,
  activation_request.egress_ip_b,
  activation_request.node_backend_a_sha256,
  activation_request.node_backend_b_sha256,
  activation_request.infrastructure_evidence_sha256,
  activation_request.test_report_sha256,
  activation_request.requester_user_id,
  activation_request.requester_login_role,
  activation_request.idempotency_key_sha256,
  activation_request.request_fingerprint_sha256,
  activation_request.status,
  activation_request.valid_from,
  activation_request.valid_until,
  activation_request.created_at
FROM chain.chain_activation_requests_v1 AS activation_request
WHERE activation_request.id = $1
ORDER BY activation_request.id`

const exactPaidSamePairActivationsRereadQueryCandidateA25V1 = `SELECT
  activation_attestation.id,
  activation_attestation.request_id,
  activation_attestation.provider_group_a_id,
  activation_attestation.provider_manifest_a_id,
  activation_attestation.provider_group_b_id,
  activation_attestation.provider_manifest_b_id,
  activation_attestation.independence_claim_sha256,
  activation_attestation.infrastructure_evidence_sha256,
  activation_attestation.test_report_sha256,
  activation_attestation.security_approval_id,
  activation_attestation.operations_approval_id,
  activation_attestation.valid_from,
  activation_attestation.valid_until,
  activation_attestation.created_at,
  activation_request.id,
  activation_request.provider_group_a_id,
  activation_request.provider_manifest_a_id,
  activation_request.provider_group_b_id,
  activation_request.provider_manifest_b_id,
  activation_request.legal_entity_a_sha256,
  activation_request.legal_entity_b_sha256,
  activation_request.asn_a,
  activation_request.asn_b,
  activation_request.cloud_account_a_sha256,
  activation_request.cloud_account_b_sha256,
  activation_request.cloud_region_a,
  activation_request.cloud_region_b,
  activation_request.egress_ip_a,
  activation_request.egress_ip_b,
  activation_request.node_backend_a_sha256,
  activation_request.node_backend_b_sha256,
  activation_request.infrastructure_evidence_sha256,
  activation_request.test_report_sha256,
  activation_request.requester_user_id,
  activation_request.requester_login_role,
  activation_request.idempotency_key_sha256,
  activation_request.request_fingerprint_sha256,
  activation_request.status,
  activation_request.valid_from,
  activation_request.valid_until,
  activation_request.created_at
FROM chain.chain_production_activation_attestations_v1 AS activation_attestation
JOIN chain.chain_activation_requests_v1 AS activation_request
  ON activation_request.id = activation_attestation.request_id
WHERE activation_attestation.provider_group_a_id = $1
  AND activation_attestation.provider_manifest_a_id = $2
  AND activation_attestation.provider_group_b_id = $3
  AND activation_attestation.provider_manifest_b_id = $4
ORDER BY activation_attestation.id`

const exactPaidSamePairActivationRevocationsRereadQueryCandidateA25V1 = `SELECT
  revocation.id,
  revocation.attestation_id,
  revocation.revoker_user_id,
  revocation.revoker_login_role::text,
  revocation.reason,
  revocation.evidence_sha256,
  revocation.idempotency_key_sha256,
  revocation.request_fingerprint_sha256,
  revocation.revoked_at
FROM chain.chain_production_activation_revocations_v1 AS revocation
JOIN chain.chain_production_activation_attestations_v1 AS activation_attestation
  ON activation_attestation.id = revocation.attestation_id
WHERE activation_attestation.provider_group_a_id = $1
  AND activation_attestation.provider_manifest_a_id = $2
  AND activation_attestation.provider_group_b_id = $3
  AND activation_attestation.provider_manifest_b_id = $4
ORDER BY revocation.attestation_id,
  revocation.id`

type exactPaidSamePairActivationRawCandidateA25V1 struct {
	Attestation exactPaidActivationAttestationRawCandidateA10V1
	Request     exactPaidActivationRequestRawCandidateA10V1
}

type exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1 struct {
	Head                  exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1
	LegacyDiscovery       exactPaidLegacyDiscoveryRawCandidateA29ResultV1
	LegacyConflict        bool
	Provenance            exactPaidProvenanceRawCandidateA8V1
	Aggregation           exactPaidAggregationRawCandidateA8V1
	Promotion             exactPaidPromotionRawCandidateA8V1
	ObservationA          exactPaidObservationRawCandidateA9V1
	ObservationB          exactPaidObservationRawCandidateA9V1
	ObservationGroups     []exactPaidProviderGroupRawCandidateA7V1
	ProviderManifests     []exactPaidProviderManifestRawCandidateA9V1
	ManifestRevocations   []exactPaidManifestRevocationRawCandidateA24V1
	Attestation           exactPaidActivationAttestationRawCandidateA10V1
	Request               exactPaidActivationRequestRawCandidateA10V1
	ActivationRevocations []exactPaidActivationRevocationRawCandidateA24V1
	SamePairActivations   []exactPaidSamePairActivationRawCandidateA25V1
	SamePairRevocations   []exactPaidActivationRevocationRawCandidateA24V1
}

var errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1 = errors.New("exact-paid A25 post-lock A8-A10 discovery/activation reread invariant")

func queryExactPaidA25A9SetV1[T any](rows pgx.Rows, scan func(exactPaidRawScannerCandidateA9V1) (T, error)) ([]T, error) {
	defer rows.Close()
	var values []T
	for rows.Next() {
		value, err := scan(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

func scanExactPaidSamePairActivationRawCandidateA25V1(row exactPaidRawScannerCandidateA10V1) (exactPaidSamePairActivationRawCandidateA25V1, error) {
	var value exactPaidSamePairActivationRawCandidateA25V1
	err := row.Scan(
		&value.Attestation.ID, &value.Attestation.RequestID,
		&value.Attestation.ProviderGroupAID, &value.Attestation.ProviderManifestAID,
		&value.Attestation.ProviderGroupBID, &value.Attestation.ProviderManifestBID,
		&value.Attestation.IndependenceClaimSHA256, &value.Attestation.InfrastructureEvidenceSHA256,
		&value.Attestation.TestReportSHA256, &value.Attestation.SecurityApprovalID,
		&value.Attestation.OperationsApprovalID, &value.Attestation.ValidFrom,
		&value.Attestation.ValidUntil, &value.Attestation.CreatedAt,
		&value.Request.ID, &value.Request.ProviderGroupAID,
		&value.Request.ProviderManifestAID, &value.Request.ProviderGroupBID,
		&value.Request.ProviderManifestBID, &value.Request.LegalEntityASHA256,
		&value.Request.LegalEntityBSHA256, &value.Request.ASNA, &value.Request.ASNB,
		&value.Request.CloudAccountASHA256, &value.Request.CloudAccountBSHA256,
		&value.Request.CloudRegionA, &value.Request.CloudRegionB,
		&value.Request.EgressIPA, &value.Request.EgressIPB,
		&value.Request.NodeBackendASHA256, &value.Request.NodeBackendBSHA256,
		&value.Request.InfrastructureEvidenceSHA256, &value.Request.TestReportSHA256,
		&value.Request.RequesterUserID, &value.Request.RequesterLoginRole,
		&value.Request.IdempotencyKeySHA256, &value.Request.RequestFingerprintSHA256,
		&value.Request.Status, &value.Request.ValidFrom, &value.Request.ValidUntil,
		&value.Request.CreatedAt,
	)
	return value, err
}

func queryExactPaidA25A10SetV1[T any](rows pgx.Rows, scan func(exactPaidRawScannerCandidateA10V1) (T, error)) ([]T, error) {
	defer rows.Close()
	var values []T
	for rows.Next() {
		value, err := scan(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

func exactPaidHasCompetingActivationCandidateA25V1(value exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1) bool {
	revoked := make(map[[16]byte]bool, len(value.SamePairRevocations))
	for _, revocation := range value.SamePairRevocations {
		if revocation.AttestationID.Valid {
			revoked[revocation.AttestationID.Bytes] = true
		}
	}
	blockTime := value.Head.Transaction.BlockTimestamp
	for _, candidate := range value.SamePairActivations {
		attestation := candidate.Attestation
		if !attestation.ID.Valid || attestation.ID.Bytes == value.Attestation.ID.Bytes ||
			candidate.Request.Status != "ATTESTED" || revoked[attestation.ID.Bytes] {
			continue
		}
		if !blockTime.Before(attestation.ValidFrom) && !blockTime.After(attestation.ValidUntil) {
			return true
		}
	}
	return false
}

func validateExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
	value exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1,
) error {
	head := value.Head
	if validateExactPaidLegacyDiscoveryRawCandidateA29V1(
		head.Asset, head.Transaction, head.ProviderGroups, head.Providers, head.ProviderEndpoints, value.LegacyDiscovery,
	) != nil || value.LegacyConflict || !reflect.DeepEqual(value.LegacyDiscovery, locked.Prefix.Money.LegacyDiscovery) {
		return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	oldA11 := locked.Prefix.Money.A15.A14.A13.A12.A11
	oldA10 := oldA11.A10
	if !value.Provenance.BlockchainTransactionID.Valid || value.Provenance.BlockchainTransactionID.Bytes != head.Transaction.ID.Bytes ||
		!value.Provenance.AggregationID.Valid || !value.Aggregation.ID.Valid || value.Provenance.AggregationID.Bytes != value.Aggregation.ID.Bytes ||
		!value.Aggregation.ChainAssetID.Valid || value.Aggregation.ChainAssetID.Bytes != head.Asset.ID.Bytes ||
		!value.Aggregation.SourceAObservationID.Valid || !value.Aggregation.SourceBObservationID.Valid ||
		value.Aggregation.SourceAObservationID.Bytes == value.Aggregation.SourceBObservationID.Bytes ||
		!value.Provenance.SourceAObservationID.Valid || value.Provenance.SourceAObservationID.Bytes != value.Aggregation.SourceAObservationID.Bytes ||
		!value.Provenance.SourceBObservationID.Valid || value.Provenance.SourceBObservationID.Bytes != value.Aggregation.SourceBObservationID.Bytes ||
		!bytes.Equal(value.Provenance.CanonicalEvidenceSHA256, head.Transaction.CanonicalEvidenceDigestSHA256) ||
		!value.Promotion.ID.Valid || !value.Promotion.AggregationID.Valid || value.Promotion.AggregationID.Bytes != value.Aggregation.ID.Bytes ||
		!value.Provenance.ActivationAttestationID.Valid || !value.Promotion.ActivationAttestationID.Valid ||
		value.Provenance.ActivationAttestationID.Bytes != value.Promotion.ActivationAttestationID.Bytes ||
		!value.ObservationA.ID.Valid || value.ObservationA.ID.Bytes != value.Aggregation.SourceAObservationID.Bytes ||
		!value.ObservationB.ID.Valid || value.ObservationB.ID.Bytes != value.Aggregation.SourceBObservationID.Bytes ||
		!value.ObservationA.ChainAssetID.Valid || value.ObservationA.ChainAssetID.Bytes != head.Asset.ID.Bytes ||
		!value.ObservationB.ChainAssetID.Valid || value.ObservationB.ChainAssetID.Bytes != head.Asset.ID.Bytes {
		return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	prefix := exactPaidA10RetainedPrefixV1{
		Provenance: value.Provenance, Aggregation: value.Aggregation, Promotion: value.Promotion,
		ObservationA: value.ObservationA, ObservationB: value.ObservationB,
		GroupIDs:    []string{exactPaidUUIDTextCandidateA8V1(value.ObservationA.ProviderGroupID), exactPaidUUIDTextCandidateA8V1(value.ObservationB.ProviderGroupID)},
		ManifestIDs: []string{exactPaidUUIDTextCandidateA8V1(value.ObservationA.ProviderManifestID), exactPaidUUIDTextCandidateA8V1(value.ObservationB.ProviderManifestID)},
	}
	sort.Strings(prefix.GroupIDs)
	sort.Strings(prefix.ManifestIDs)
	if exactPaidValidateA19ObservationSetsV1(head.Asset, prefix, head.ProviderGroups, value.ObservationGroups, value.ProviderManifests) != nil ||
		exactPaidValidateA10BindingsV1(prefix, value.Attestation, value.Request) != nil {
		return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	if !oldA10.Provenance.AggregationID.Valid || oldA10.Provenance.AggregationID.Bytes != value.Provenance.AggregationID.Bytes ||
		!oldA10.Aggregation.ID.Valid || oldA10.Aggregation.ID.Bytes != value.Aggregation.ID.Bytes ||
		!oldA10.Promotion.ID.Valid || oldA10.Promotion.ID.Bytes != value.Promotion.ID.Bytes ||
		!oldA10.ObservationA.ID.Valid || oldA10.ObservationA.ID.Bytes != value.ObservationA.ID.Bytes ||
		!oldA10.ObservationB.ID.Valid || oldA10.ObservationB.ID.Bytes != value.ObservationB.ID.Bytes ||
		!oldA11.Attestation.ID.Valid || oldA11.Attestation.ID.Bytes != value.Attestation.ID.Bytes ||
		!oldA11.Request.ID.Valid || oldA11.Request.ID.Bytes != value.Request.ID.Bytes {
		return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	activationIDs := make(map[[16]byte]bool, len(value.SamePairActivations))
	targetCount := 0
	for index, candidate := range value.SamePairActivations {
		attestation := candidate.Attestation
		request := candidate.Request
		if !attestation.ID.Valid || !attestation.RequestID.Valid || !request.ID.Valid ||
			attestation.RequestID.Bytes != request.ID.Bytes ||
			!attestation.ProviderGroupAID.Valid || attestation.ProviderGroupAID.Bytes != value.ObservationA.ProviderGroupID.Bytes ||
			!attestation.ProviderManifestAID.Valid || attestation.ProviderManifestAID.Bytes != value.ObservationA.ProviderManifestID.Bytes ||
			!attestation.ProviderGroupBID.Valid || attestation.ProviderGroupBID.Bytes != value.ObservationB.ProviderGroupID.Bytes ||
			!attestation.ProviderManifestBID.Valid || attestation.ProviderManifestBID.Bytes != value.ObservationB.ProviderManifestID.Bytes ||
			!request.ProviderGroupAID.Valid || request.ProviderGroupAID.Bytes != attestation.ProviderGroupAID.Bytes ||
			!request.ProviderManifestAID.Valid || request.ProviderManifestAID.Bytes != attestation.ProviderManifestAID.Bytes ||
			!request.ProviderGroupBID.Valid || request.ProviderGroupBID.Bytes != attestation.ProviderGroupBID.Bytes ||
			!request.ProviderManifestBID.Valid || request.ProviderManifestBID.Bytes != attestation.ProviderManifestBID.Bytes ||
			!bytes.Equal(attestation.IndependenceClaimSHA256, request.RequestFingerprintSHA256) ||
			!bytes.Equal(attestation.InfrastructureEvidenceSHA256, request.InfrastructureEvidenceSHA256) ||
			!bytes.Equal(attestation.TestReportSHA256, request.TestReportSHA256) ||
			(index > 0 && bytes.Compare(value.SamePairActivations[index-1].Attestation.ID.Bytes[:], attestation.ID.Bytes[:]) >= 0) ||
			activationIDs[attestation.ID.Bytes] {
			return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
		}
		activationIDs[attestation.ID.Bytes] = true
		if attestation.ID.Bytes == value.Attestation.ID.Bytes {
			targetCount++
			if !reflect.DeepEqual(attestation, value.Attestation) || !reflect.DeepEqual(request, value.Request) {
				return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
			}
		}
	}
	if targetCount != 1 {
		return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	var targetRevocations []exactPaidActivationRevocationRawCandidateA24V1
	for index, revocation := range value.SamePairRevocations {
		if !revocation.ID.Valid || !revocation.AttestationID.Valid || !activationIDs[revocation.AttestationID.Bytes] {
			return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
		}
		if index > 0 {
			previous := value.SamePairRevocations[index-1]
			order := bytes.Compare(previous.AttestationID.Bytes[:], revocation.AttestationID.Bytes[:])
			if order > 0 || (order == 0 && bytes.Compare(previous.ID.Bytes[:], revocation.ID.Bytes[:]) >= 0) {
				return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
			}
		}
		if revocation.AttestationID.Bytes == value.Attestation.ID.Bytes {
			targetRevocations = append(targetRevocations, revocation)
		}
	}
	if !reflect.DeepEqual(targetRevocations, value.ActivationRevocations) {
		return errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	return nil
}

func acquireExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(
	ctx context.Context,
	transaction pgx.Tx,
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
	head exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1,
) (exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1, error) {
	legacyDiscovery, err := scanExactPaidLegacyDiscoveryRawCandidateA29V1(transaction.QueryRow(
		ctx, exactPaidLegacyDiscoveryRereadQueryCandidateA29V1,
		head.Transaction.ID, head.Transaction.TxID, head.Transaction.EventIndex,
		head.Transaction.DiscoveryEventFingerprintSHA256, head.Transaction.ChainAssetID,
	))
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	provenance, err := scanExactPaidProvenanceRawCandidateA8V1(
		transaction.QueryRow(ctx, exactPaidProvenanceRereadQueryCandidateA25V1, head.Transaction.ID),
	)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	aggregation, err := scanExactPaidAggregationRawCandidateA8V1(
		transaction.QueryRow(ctx, exactPaidAggregationRereadQueryCandidateA25V1, provenance.AggregationID),
	)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	promotion, err := scanExactPaidPromotionRawCandidateA8V1(
		transaction.QueryRow(ctx, exactPaidPromotionRereadQueryCandidateA25V1, aggregation.ID),
	)
	if err != nil || !provenance.ActivationAttestationID.Valid || !promotion.ActivationAttestationID.Valid ||
		provenance.ActivationAttestationID.Bytes != promotion.ActivationAttestationID.Bytes {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	observationA, err := scanExactPaidObservationRawCandidateA9V1(
		transaction.QueryRow(ctx, exactPaidObservationARereadQueryCandidateA25V1, aggregation.SourceAObservationID),
	)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	observationB, err := scanExactPaidObservationRawCandidateA9V1(
		transaction.QueryRow(ctx, exactPaidObservationBRereadQueryCandidateA25V1, aggregation.SourceBObservationID),
	)
	if err != nil || !observationA.ProviderGroupID.Valid || !observationB.ProviderGroupID.Valid ||
		!observationA.ProviderManifestID.Valid || !observationB.ProviderManifestID.Valid {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	groupIDs := []string{exactPaidUUIDTextCandidateA8V1(observationA.ProviderGroupID), exactPaidUUIDTextCandidateA8V1(observationB.ProviderGroupID)}
	manifestIDs := []string{exactPaidUUIDTextCandidateA8V1(observationA.ProviderManifestID), exactPaidUUIDTextCandidateA8V1(observationB.ProviderManifestID)}
	sort.Strings(groupIDs)
	sort.Strings(manifestIDs)
	if groupIDs[0] == "" || groupIDs[0] >= groupIDs[1] || manifestIDs[0] == "" || manifestIDs[0] >= manifestIDs[1] {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	rows, err := transaction.Query(ctx, exactPaidObservationProviderGroupsRereadQueryCandidateA25V1, groupIDs[0], groupIDs[1])
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	observationGroups, err := queryExactPaidA25SetV1(rows, scanExactPaidProviderGroupRawCandidateA7V1)
	if err != nil || len(observationGroups) != 2 || exactPaidUUIDTextCandidateA8V1(observationGroups[0].ID) != groupIDs[0] ||
		exactPaidUUIDTextCandidateA8V1(observationGroups[1].ID) != groupIDs[1] {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	rows, err = transaction.Query(ctx, exactPaidProviderManifestsRereadQueryCandidateA25V1, manifestIDs[0], manifestIDs[1])
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	manifests, err := queryExactPaidA25A9SetV1(rows, scanExactPaidProviderManifestRawCandidateA9V1)
	if err != nil || len(manifests) != 2 || exactPaidUUIDTextCandidateA8V1(manifests[0].ID) != manifestIDs[0] ||
		exactPaidUUIDTextCandidateA8V1(manifests[1].ID) != manifestIDs[1] {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	rows, err = transaction.Query(ctx, exactPaidManifestRevocationRereadQueryCandidateA24V1, manifests[0].ID, manifests[1].ID)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	manifestRevocations, err := queryExactPaidA24SetV1(rows, scanExactPaidManifestRevocationRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	attestation, err := scanExactPaidActivationAttestationRawCandidateA10V1(
		transaction.QueryRow(ctx, exactPaidActivationAttestationRereadQueryCandidateA25V1, provenance.ActivationAttestationID),
	)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	request, err := scanExactPaidActivationRequestRawCandidateA10V1(
		transaction.QueryRow(ctx, exactPaidActivationRequestRereadQueryCandidateA25V1, attestation.RequestID),
	)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidActivationRevocationRereadQueryCandidateA24V1, attestation.ID)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	activationRevocations, err := queryExactPaidA24SetV1(rows, scanExactPaidActivationRevocationRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidSamePairActivationsRereadQueryCandidateA25V1,
		observationA.ProviderGroupID, observationA.ProviderManifestID,
		observationB.ProviderGroupID, observationB.ProviderManifestID)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	samePairActivations, err := queryExactPaidA25A10SetV1(rows, scanExactPaidSamePairActivationRawCandidateA25V1)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidSamePairActivationRevocationsRereadQueryCandidateA25V1,
		observationA.ProviderGroupID, observationA.ProviderManifestID,
		observationB.ProviderGroupID, observationB.ProviderManifestID)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	samePairRevocations, err := queryExactPaidA24SetV1(rows, scanExactPaidActivationRevocationRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	var legacyConflict bool
	if err = transaction.QueryRow(ctx, exactPaidLegacyConflictRereadQueryCandidateA25V1,
		head.Transaction.ID, head.FinalityDecision.ID, legacyDiscovery.Batch.BatchID,
	).Scan(&legacyConflict); err != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, err
	}
	result := exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{
		Head: head, LegacyDiscovery: legacyDiscovery, LegacyConflict: legacyConflict,
		Provenance: provenance, Aggregation: aggregation, Promotion: promotion,
		ObservationA: observationA, ObservationB: observationB, ObservationGroups: observationGroups,
		ProviderManifests: manifests, ManifestRevocations: manifestRevocations,
		Attestation: attestation, Request: request, ActivationRevocations: activationRevocations,
		SamePairActivations: samePairActivations, SamePairRevocations: samePairRevocations,
	}
	if validateExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(locked, result) != nil {
		return exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1{}, errExactPaidPostLockDiscoveryActivationRereadCandidateA25V1
	}
	return result, nil
}

func TestExactPaidPostLockDiscoveryActivationRereadCandidateA25ShapeV1(t *testing.T) {
	if exactPaidPostLockDiscoveryActivationRereadCandidateA25V1 != "A25_PROGRESS_TEST_ONLY_A8_A10_PLUS_A24_AND_COMPETING_ACTIVATION_NO_RELOCK_REREAD_V1" {
		t.Fatal("candidate A25 A8-A10 identity drifted")
	}
	queries := map[string]string{
		"legacy-discovery": exactPaidLegacyDiscoveryRereadQueryCandidateA29V1,
		"legacy-conflict":  exactPaidLegacyConflictRereadQueryCandidateA25V1,
		"provenance":       exactPaidProvenanceRereadQueryCandidateA25V1, "aggregation": exactPaidAggregationRereadQueryCandidateA25V1,
		"promotion": exactPaidPromotionRereadQueryCandidateA25V1, "observation-a": exactPaidObservationARereadQueryCandidateA25V1,
		"observation-b": exactPaidObservationBRereadQueryCandidateA25V1, "observation-groups": exactPaidObservationProviderGroupsRereadQueryCandidateA25V1,
		"manifests": exactPaidProviderManifestsRereadQueryCandidateA25V1, "attestation": exactPaidActivationAttestationRereadQueryCandidateA25V1,
		"request":               exactPaidActivationRequestRereadQueryCandidateA25V1,
		"same-pair-activations": exactPaidSamePairActivationsRereadQueryCandidateA25V1,
		"same-pair-revocations": exactPaidSamePairActivationRevocationsRereadQueryCandidateA25V1,
	}
	for name, query := range queries {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", " for update", " for share", "clock_timestamp", "statement_timestamp", "current_timestamp", "insert ", "update ", "delete ", "execute ", "format("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A25 %s query contains forbidden post-lock mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "ORDER BY") != 1 {
			t.Fatalf("candidate A25 %s query lost deterministic ordering", name)
		}
	}
	wantDigests := map[string]string{
		"legacy-discovery":      "e769fdfb11e5a15cd1159370e1b6714c509f7cab7d9ef8e327923e28c9f4f7b1",
		"legacy-conflict":       "d53683fcc189037d31e345ae0d7668fbe834d10f8032f6f87e2ae867abf6514e",
		"provenance":            "6a6bc64a9b934c56497f1755197ea85a3938e428146605395cd89eddd18c63aa",
		"aggregation":           "d965d990906b790d0e8b78da851749bebc24dc7d9e59e66b795aff50495bcca3",
		"promotion":             "ce8af294105102075ad7b651978468be27963a027355d20639e07e20c74def5e",
		"observation-a":         "5f11add94e2db10797a94c2d8b2672722f07174c3316bcd0ecabb31a0669ed89",
		"observation-b":         "d1590c555f13fabf72645c66135c47517bc78dc41fbde1d33331ebcd267cae13",
		"observation-groups":    "75cf55c4aa4433814734e416a617e00d1d7d90c6784180797fd629da71c8cfc7",
		"manifests":             "9ecb29f8e2f48a21bab9c90eddee10b2a533fa5d7b0c183d0fede1ab6286f820",
		"attestation":           "59e4bc7f85107740e98bd2d4f48116a2a94ee03704648695a42261e19b2405f4",
		"request":               "5ae82d1ced7a1a2f13efaae079b7af314eab7b6f0e2364d61e534aeb1822c2c3",
		"same-pair-activations": "1cd688ceb0a1e9b8e8d33681f7de3dee1acbc7750bb06048b6fe86becd0a77d7",
		"same-pair-revocations": "88ba786998febfd29778bcc8741eed5187d92ec64d1d7584e9f7ed65dcd0a908",
	}
	for name, query := range queries {
		if got := exactPaidRawQueryDigestCandidateA22V1(query); got != wantDigests[name] {
			t.Fatalf("candidate A25 %s query digest drifted: got %s want %s", name, got, wantDigests[name])
		}
	}
}

func TestExactPaidPostLockDiscoveryActivationRereadCandidateA25SourceOrderV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_discovery_activation_reread_pg_candidate_a25_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockDiscoveryActivationRereadCandidateA25V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidLegacyDiscoveryRereadQueryCandidateA29V1",
		"exactPaidProvenanceRereadQueryCandidateA25V1", "exactPaidAggregationRereadQueryCandidateA25V1",
		"exactPaidPromotionRereadQueryCandidateA25V1", "exactPaidObservationARereadQueryCandidateA25V1",
		"exactPaidObservationBRereadQueryCandidateA25V1", "exactPaidObservationProviderGroupsRereadQueryCandidateA25V1",
		"exactPaidProviderManifestsRereadQueryCandidateA25V1", "exactPaidManifestRevocationRereadQueryCandidateA24V1",
		"exactPaidActivationAttestationRereadQueryCandidateA25V1", "exactPaidActivationRequestRereadQueryCandidateA25V1",
		"exactPaidActivationRevocationRereadQueryCandidateA24V1", "exactPaidSamePairActivationsRereadQueryCandidateA25V1",
		"exactPaidSamePairActivationRevocationsRereadQueryCandidateA25V1",
		"exactPaidLegacyConflictRereadQueryCandidateA25V1", "validateExactPaidPostLockDiscoveryActivationRereadCandidateA25V1",
	)
	for _, forbidden := range []string{
		"acquireExactPaidBusinessRootHandleCandidateA22V1", "exactPaidAcquireA10RetainedPrefixV1",
		"acquireExactPaidPostLockEvidenceSupplementCandidateA24V1", "clock_timestamp", ".Exec(", ".Commit(", "strings.Replace",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A25 discovery/activation contains forbidden relock/stale/write mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockDiscoveryActivationRereadCandidateA25PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_DISCOVERY_ACTIVATION_REREAD_A25_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock A8-A10 reread A25 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA21V1(t, ctx, connection)
	var advisoryLockCount int
	if err = connection.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_locks WHERE pid=pg_catalog.pg_backend_pid() AND locktype='advisory' AND granted`).Scan(&advisoryLockCount); err != nil {
		t.Fatal(err)
	}
	if advisoryLockCount != 2 {
		t.Fatalf("candidate A29 must hold exactly two pre-transaction compatibility fences, got %d", advisoryLockCount)
	}
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	locked, err := acquireExactPaidBusinessRootHandleCandidateA22V1(t, ctx, transaction, keys, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := acquireExactPaidPostLockAuthorityRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	head, err := acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1(ctx, transaction, locked, authority)
	if err != nil {
		t.Fatal(err)
	}
	locked.Prefix.Money.A15.A14.A13.A12.A11.A10.Promotion.Status = "STALE"
	locked.Prefix.Money.A15.A14.A13.A12.A11.A10.ObservationA.CollectorLoginRole = "stale-role"
	locked.Prefix.Money.A15.A14.A13.A12.A11.Request.Status = "STALE"
	result, err := acquireExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(ctx, transaction, locked, head)
	if err != nil {
		t.Fatal(err)
	}
	if result.Promotion.Status == "STALE" || result.ObservationA.CollectorLoginRole == "stale-role" ||
		result.Request.Status == "STALE" || len(result.ObservationGroups) != 2 || len(result.ProviderManifests) != 2 ||
		len(result.ManifestRevocations) != 0 || len(result.ActivationRevocations) != 0 ||
		len(result.SamePairActivations) != 1 || len(result.SamePairRevocations) != 0 ||
		exactPaidHasCompetingActivationCandidateA25V1(result) {
		t.Fatalf("candidate A25 A8-A10 projected stale A22 facts or lost exact absence sets: %+v", result)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_DISCOVERY_ACTIVATION_A8_A10_REREAD_A25_PG16_OK|1")
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_V28_LEGACY_DISCOVERY_A29_PG16_OK|1")
}

func TestExactPaidPostLockDiscoveryActivationRereadCandidateA25RemainsTestOnlyV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{exactPaidPostLockDiscoveryActivationRereadCandidateA25V1, "W2CPAY_EXACT_PAID_POST_LOCK_DISCOVERY_ACTIVATION_REREAD_A25_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A25 A8-A10 reread acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
