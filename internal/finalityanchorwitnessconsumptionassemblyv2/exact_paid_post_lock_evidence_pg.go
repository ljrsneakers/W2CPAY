package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidQuorumEvidenceRereadQueryV1 = `SELECT
  evidence.decision_id,
  evidence.blockchain_transaction_id,
  evidence.provider_group_id,
  evidence.attestation_id,
  evidence.event_fingerprint_sha256,
  evidence.created_at,
  attestation.blockchain_transaction_id,
  attestation.provider_group_id,
  attestation.provider_group_config_version,
  attestation.provider_id,
  attestation.provider_config_version,
  attestation.endpoint_id,
  attestation.endpoint_config_version,
  attestation.observation_result,
  attestation.solidified_head_number,
  attestation.transaction_block_number,
  attestation.receipt_success,
  attestation.event_fingerprint_sha256,
  attestation.valid_until,
  attestation.created_at
FROM chain.chain_finality_decision_evidence AS evidence
JOIN chain.chain_finality_attestations AS attestation
  ON attestation.id = evidence.attestation_id
 AND attestation.blockchain_transaction_id = evidence.blockchain_transaction_id
 AND attestation.provider_group_id = evidence.provider_group_id
WHERE evidence.decision_id = $1
ORDER BY evidence.provider_group_id, evidence.attestation_id`

const exactPaidTransactionAttestationRereadQueryV1 = `SELECT
  attestation.id,
  attestation.observation_result,
  attestation.receipt_success,
  attestation.event_fingerprint_sha256,
  attestation.solidified_head_number,
  attestation.created_at
FROM chain.chain_finality_attestations AS attestation
WHERE attestation.blockchain_transaction_id = $1
  AND attestation.created_at >= $2
ORDER BY attestation.id`

const exactPaidManifestRevocationRereadQueryV1 = `SELECT
  revocation.provider_manifest_id,
  revocation.reason_code,
  revocation.evidence_sha256,
  revocation.revoked_at
FROM chain.chain_provider_manifest_revocations AS revocation
WHERE revocation.provider_manifest_id IN ($1, $2)
ORDER BY revocation.provider_manifest_id`

const exactPaidActivationRevocationRereadQueryV1 = `SELECT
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
WHERE revocation.attestation_id = $1
ORDER BY revocation.id`

type exactPaidQuorumEvidenceRawV1 struct {
	DecisionID                  pgtype.UUID
	EvidenceTransactionID       pgtype.UUID
	EvidenceProviderGroupID     pgtype.UUID
	AttestationID               pgtype.UUID
	EvidenceEventFingerprint    []byte
	EvidenceCreatedAt           time.Time
	AttestationTransactionID    pgtype.UUID
	AttestationProviderGroupID  pgtype.UUID
	ProviderGroupConfigVersion  int32
	ProviderID                  pgtype.UUID
	ProviderConfigVersion       int32
	EndpointID                  pgtype.UUID
	EndpointConfigVersion       int32
	ObservationResult           string
	SolidifiedHeadNumber        int64
	TransactionBlockNumber      pgtype.Int8
	ReceiptSuccess              pgtype.Bool
	AttestationEventFingerprint []byte
	AttestationValidUntil       time.Time
	AttestationCreatedAt        time.Time
}

type exactPaidTransactionAttestationRawV1 struct {
	ID                   pgtype.UUID
	ObservationResult    string
	ReceiptSuccess       pgtype.Bool
	EventFingerprint     []byte
	SolidifiedHeadNumber int64
	CreatedAt            time.Time
}

type exactPaidManifestRevocationRawV1 struct {
	ProviderManifestID pgtype.UUID
	ReasonCode         string
	EvidenceSHA256     []byte
	RevokedAt          time.Time
}

type exactPaidActivationRevocationRawV1 struct {
	ID                       pgtype.UUID
	AttestationID            pgtype.UUID
	RevokerUserID            pgtype.UUID
	RevokerLoginRole         string
	Reason                   string
	EvidenceSHA256           []byte
	IdempotencyKeySHA256     []byte
	RequestFingerprintSHA256 []byte
	RevokedAt                time.Time
}

func scanExactPaidQuorumEvidenceRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidQuorumEvidenceRawV1, error) {
	var value exactPaidQuorumEvidenceRawV1
	err := row.Scan(
		&value.DecisionID, &value.EvidenceTransactionID, &value.EvidenceProviderGroupID,
		&value.AttestationID, &value.EvidenceEventFingerprint, &value.EvidenceCreatedAt,
		&value.AttestationTransactionID, &value.AttestationProviderGroupID,
		&value.ProviderGroupConfigVersion, &value.ProviderID, &value.ProviderConfigVersion,
		&value.EndpointID, &value.EndpointConfigVersion, &value.ObservationResult,
		&value.SolidifiedHeadNumber, &value.TransactionBlockNumber, &value.ReceiptSuccess,
		&value.AttestationEventFingerprint, &value.AttestationValidUntil, &value.AttestationCreatedAt,
	)
	return value, err
}

func scanExactPaidTransactionAttestationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidTransactionAttestationRawV1, error) {
	var value exactPaidTransactionAttestationRawV1
	err := row.Scan(&value.ID, &value.ObservationResult, &value.ReceiptSuccess, &value.EventFingerprint,
		&value.SolidifiedHeadNumber, &value.CreatedAt)
	return value, err
}

func scanExactPaidManifestRevocationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidManifestRevocationRawV1, error) {
	var value exactPaidManifestRevocationRawV1
	err := row.Scan(&value.ProviderManifestID, &value.ReasonCode, &value.EvidenceSHA256, &value.RevokedAt)
	return value, err
}

func scanExactPaidActivationRevocationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidActivationRevocationRawV1, error) {
	var value exactPaidActivationRevocationRawV1
	err := row.Scan(&value.ID, &value.AttestationID, &value.RevokerUserID, &value.RevokerLoginRole,
		&value.Reason, &value.EvidenceSHA256, &value.IdempotencyKeySHA256,
		&value.RequestFingerprintSHA256, &value.RevokedAt)
	return value, err
}
