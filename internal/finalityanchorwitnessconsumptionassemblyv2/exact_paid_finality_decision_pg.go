package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidFinalityDecisionQueryV1 = `SELECT
  id,
  blockchain_transaction_id,
  policy_version,
  required_independent_groups,
  agreed_event_fingerprint_sha256,
  status,
  reason_code,
  decision_version,
  decided_at,
  revoked_at,
  created_at,
  updated_at
FROM chain.chain_finality_decisions
WHERE id = $1
ORDER BY id
FOR UPDATE`

type exactPaidFinalityDecisionRawV1 struct {
	id                           pgtype.UUID
	blockchainTransactionID      pgtype.UUID
	policyVersion                int32
	requiredIndependentGroups    int16
	agreedEventFingerprintSHA256 []byte
	status                       string
	reasonCode                   pgtype.Text
	decisionVersion              int64
	decidedAt                    pgtype.Timestamptz
	revokedAt                    pgtype.Timestamptz
	createdAt                    time.Time
	updatedAt                    time.Time
}

func scanExactPaidFinalityDecisionRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidFinalityDecisionRawV1, error) {
	var value exactPaidFinalityDecisionRawV1
	err := row.Scan(
		&value.id, &value.blockchainTransactionID, &value.policyVersion,
		&value.requiredIndependentGroups, &value.agreedEventFingerprintSHA256,
		&value.status, &value.reasonCode, &value.decisionVersion,
		&value.decidedAt, &value.revokedAt, &value.createdAt, &value.updatedAt,
	)
	return value, err
}
