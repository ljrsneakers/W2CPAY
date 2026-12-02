package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidProviderGroupQueryV1 = `SELECT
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
WHERE provider_group.id IN (
  SELECT evidence.provider_group_id
  FROM chain.chain_finality_decision_evidence AS evidence
  WHERE evidence.decision_id = $1
)
ORDER BY provider_group.id
FOR SHARE OF provider_group`

const exactPaidProviderQueryV1 = `SELECT
  provider.id,
  provider.provider_group_id,
  provider.provider_code,
  provider.display_name,
  provider.provider_type,
  provider.purpose,
  provider.priority,
  provider.status,
  provider.status_reason_code,
  provider.config_version,
  provider.public_metadata,
  provider.created_at,
  provider.updated_at,
  provider.status_changed_at
FROM chain.chain_providers AS provider
WHERE provider.id IN (
  SELECT attestation.provider_id
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  WHERE evidence.decision_id = $1
)
ORDER BY provider.id
FOR SHARE OF provider`

const exactPaidProviderEndpointQueryV1 = `SELECT
  endpoint.id,
  endpoint.provider_id,
  endpoint.endpoint_code,
  endpoint.host,
  endpoint.port,
  endpoint.base_path,
  endpoint.auth_scheme,
  endpoint.credential_secret_ref,
  endpoint.credential_fingerprint_sha256,
  endpoint.tls_spki_sha256,
  endpoint.priority,
  endpoint.connect_timeout_ms,
  endpoint.request_timeout_ms,
  endpoint.max_response_bytes,
  endpoint.max_redirects,
  endpoint.status,
  endpoint.status_reason_code,
  endpoint.config_version,
  endpoint.public_metadata,
  endpoint.created_at,
  endpoint.updated_at,
  endpoint.status_changed_at
FROM chain.chain_provider_endpoints AS endpoint
WHERE endpoint.id IN (
  SELECT attestation.endpoint_id
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  WHERE evidence.decision_id = $1
)
ORDER BY endpoint.id
FOR SHARE OF endpoint`

type exactPaidProviderGroupRawV1 struct {
	id                      pgtype.UUID
	groupCode               string
	network                 string
	chainID                 string
	operatorKey             string
	operatorName            string
	trustDomain             string
	assuranceType           string
	expectedNetworkIdentity string
	status                  string
	statusReasonCode        pgtype.Text
	configVersion           int32
	publicMetadata          []byte
	createdAt               time.Time
	updatedAt               time.Time
	statusChangedAt         time.Time
}

type exactPaidProviderRawV1 struct {
	id               pgtype.UUID
	providerGroupID  pgtype.UUID
	providerCode     string
	displayName      string
	providerType     string
	purpose          string
	priority         int16
	status           string
	statusReasonCode pgtype.Text
	configVersion    int32
	publicMetadata   []byte
	createdAt        time.Time
	updatedAt        time.Time
	statusChangedAt  time.Time
}

type exactPaidProviderEndpointRawV1 struct {
	id                          pgtype.UUID
	providerID                  pgtype.UUID
	endpointCode                string
	host                        string
	port                        int32
	basePath                    string
	authScheme                  string
	credentialSecretRef         pgtype.Text
	credentialFingerprintSHA256 []byte
	tlsSPKISHA256               []byte
	priority                    int16
	connectTimeoutMS            int32
	requestTimeoutMS            int32
	maxResponseBytes            int32
	maxRedirects                int16
	status                      string
	statusReasonCode            pgtype.Text
	configVersion               int32
	publicMetadata              []byte
	createdAt                   time.Time
	updatedAt                   time.Time
	statusChangedAt             time.Time
}

func scanExactPaidProviderGroupRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidProviderGroupRawV1, error) {
	var value exactPaidProviderGroupRawV1
	err := row.Scan(
		&value.id, &value.groupCode, &value.network, &value.chainID,
		&value.operatorKey, &value.operatorName, &value.trustDomain, &value.assuranceType,
		&value.expectedNetworkIdentity, &value.status, &value.statusReasonCode,
		&value.configVersion, &value.publicMetadata, &value.createdAt,
		&value.updatedAt, &value.statusChangedAt,
	)
	return value, err
}

func scanExactPaidProviderRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidProviderRawV1, error) {
	var value exactPaidProviderRawV1
	err := row.Scan(
		&value.id, &value.providerGroupID, &value.providerCode, &value.displayName,
		&value.providerType, &value.purpose, &value.priority, &value.status,
		&value.statusReasonCode, &value.configVersion, &value.publicMetadata,
		&value.createdAt, &value.updatedAt, &value.statusChangedAt,
	)
	return value, err
}

func scanExactPaidProviderEndpointRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidProviderEndpointRawV1, error) {
	var value exactPaidProviderEndpointRawV1
	err := row.Scan(
		&value.id, &value.providerID, &value.endpointCode, &value.host,
		&value.port, &value.basePath, &value.authScheme, &value.credentialSecretRef,
		&value.credentialFingerprintSHA256, &value.tlsSPKISHA256, &value.priority,
		&value.connectTimeoutMS, &value.requestTimeoutMS, &value.maxResponseBytes,
		&value.maxRedirects, &value.status, &value.statusReasonCode, &value.configVersion,
		&value.publicMetadata, &value.createdAt, &value.updatedAt, &value.statusChangedAt,
	)
	return value, err
}
