package finalityanchorwitnessconsumptionassemblyv2

import (
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidActivationAttestationQueryV1 = `SELECT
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
ORDER BY activation_attestation.id
FOR UPDATE OF activation_attestation`

const exactPaidActivationRequestQueryV1 = `SELECT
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
ORDER BY activation_request.id
FOR UPDATE OF activation_request`

type exactPaidActivationAttestationRawV1 struct {
	id                           pgtype.UUID
	requestID                    pgtype.UUID
	providerGroupAID             pgtype.UUID
	providerManifestAID          pgtype.UUID
	providerGroupBID             pgtype.UUID
	providerManifestBID          pgtype.UUID
	independenceClaimSHA256      []byte
	infrastructureEvidenceSHA256 []byte
	testReportSHA256             []byte
	securityApprovalID           pgtype.UUID
	operationsApprovalID         pgtype.UUID
	validFrom                    time.Time
	validUntil                   time.Time
	createdAt                    time.Time
}

type exactPaidActivationRequestRawV1 struct {
	id                           pgtype.UUID
	providerGroupAID             pgtype.UUID
	providerManifestAID          pgtype.UUID
	providerGroupBID             pgtype.UUID
	providerManifestBID          pgtype.UUID
	legalEntityASHA256           []byte
	legalEntityBSHA256           []byte
	asnA                         int64
	asnB                         int64
	cloudAccountASHA256          []byte
	cloudAccountBSHA256          []byte
	cloudRegionA                 string
	cloudRegionB                 string
	egressIPA                    netip.Addr
	egressIPB                    netip.Addr
	nodeBackendASHA256           []byte
	nodeBackendBSHA256           []byte
	infrastructureEvidenceSHA256 []byte
	testReportSHA256             []byte
	requesterUserID              pgtype.UUID
	requesterLoginRole           string
	idempotencyKeySHA256         []byte
	requestFingerprintSHA256     []byte
	status                       string
	validFrom                    time.Time
	validUntil                   time.Time
	createdAt                    time.Time
}

func scanExactPaidActivationAttestationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidActivationAttestationRawV1, error) {
	var value exactPaidActivationAttestationRawV1
	err := row.Scan(
		&value.id, &value.requestID, &value.providerGroupAID,
		&value.providerManifestAID, &value.providerGroupBID,
		&value.providerManifestBID, &value.independenceClaimSHA256,
		&value.infrastructureEvidenceSHA256, &value.testReportSHA256,
		&value.securityApprovalID, &value.operationsApprovalID,
		&value.validFrom, &value.validUntil, &value.createdAt,
	)
	return value, err
}

func scanExactPaidActivationRequestRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidActivationRequestRawV1, error) {
	var value exactPaidActivationRequestRawV1
	err := row.Scan(
		&value.id, &value.providerGroupAID, &value.providerManifestAID,
		&value.providerGroupBID, &value.providerManifestBID,
		&value.legalEntityASHA256, &value.legalEntityBSHA256,
		&value.asnA, &value.asnB, &value.cloudAccountASHA256,
		&value.cloudAccountBSHA256, &value.cloudRegionA, &value.cloudRegionB,
		&value.egressIPA, &value.egressIPB, &value.nodeBackendASHA256,
		&value.nodeBackendBSHA256, &value.infrastructureEvidenceSHA256,
		&value.testReportSHA256, &value.requesterUserID,
		&value.requesterLoginRole, &value.idempotencyKeySHA256,
		&value.requestFingerprintSHA256, &value.status, &value.validFrom,
		&value.validUntil, &value.createdAt,
	)
	return value, err
}
