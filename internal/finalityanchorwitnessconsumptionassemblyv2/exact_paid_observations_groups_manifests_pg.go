package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidObservationAQueryV1 = `SELECT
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
ORDER BY observation_a.id
FOR SHARE OF observation_a`

const exactPaidObservationBQueryV1 = `SELECT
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
ORDER BY observation_b.id
FOR SHARE OF observation_b`

const exactPaidObservationProviderGroupsQueryV1 = `SELECT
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
ORDER BY provider_group.id
FOR SHARE OF provider_group`

const exactPaidProviderManifestsQueryV1 = `SELECT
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
ORDER BY provider_manifest.id
FOR UPDATE OF provider_manifest`

type exactPaidObservationRawV1 struct {
	id                 pgtype.UUID
	windowID           pgtype.UUID
	chainAssetID       pgtype.UUID
	providerGroupID    pgtype.UUID
	providerManifestID pgtype.UUID
	collectorLoginRole string
	scanFromBlock      int64
	scanThroughBlock   int64
	manifest           []byte
	events             []byte
	payloadSHA256      []byte
	observedAt         time.Time
	createdAt          time.Time
}

type exactPaidProviderManifestRawV1 struct {
	id                          pgtype.UUID
	providerGroupID             pgtype.UUID
	providerGroupConfigVersion  int32
	manifestVersion             int32
	operatorIdentitySHA256      []byte
	trustRootSHA256             []byte
	infrastructureControlSHA256 []byte
	manifestPayloadSHA256       []byte
	approvalEvidenceSHA256      []byte
	approvedAt                  time.Time
	validUntil                  time.Time
	createdAt                   time.Time
}

func scanExactPaidObservationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidObservationRawV1, error) {
	var value exactPaidObservationRawV1
	err := row.Scan(
		&value.id, &value.windowID, &value.chainAssetID,
		&value.providerGroupID, &value.providerManifestID,
		&value.collectorLoginRole, &value.scanFromBlock,
		&value.scanThroughBlock, &value.manifest, &value.events,
		&value.payloadSHA256, &value.observedAt, &value.createdAt,
	)
	return value, err
}

func scanExactPaidProviderManifestRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidProviderManifestRawV1, error) {
	var value exactPaidProviderManifestRawV1
	err := row.Scan(
		&value.id, &value.providerGroupID, &value.providerGroupConfigVersion,
		&value.manifestVersion, &value.operatorIdentitySHA256,
		&value.trustRootSHA256, &value.infrastructureControlSHA256,
		&value.manifestPayloadSHA256, &value.approvalEvidenceSHA256,
		&value.approvedAt, &value.validUntil, &value.createdAt,
	)
	return value, err
}
