package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidExistingAllocationsRawQueryV1 = `SELECT
  allocation_state.id,
  allocation_state.invoice_id,
  allocation_state.blockchain_transaction_id,
  allocation_state.allocated_amount_atomic,
  allocation_state.match_method,
  allocation_state.status,
  allocation_state.created_at,
  allocation_state.updated_at,
  allocation_state.finality_decision_id,
  allocation_state.reservation_id,
  allocation_state.discovery_batch_id,
  allocation_state.wallet_compliance_check_id,
  allocation_state.match_contract_version,
  allocation_state.match_evidence_sha256,
  allocation_state.confirmed_at,
  allocation_state.allocation_sequence,
  allocation_state.eligibility_class,
  allocation_state.idempotency_key_sha256,
  allocation_state.cumulative_evidence_sha256,
  allocation_state.discovery_evidence_contract_version,
  allocation_state.discovery_provenance_transaction_id,
  allocation_state.discovery_aggregation_id,
  allocation_state.discovery_promotion_id,
  allocation_state.activation_attestation_id
FROM payments.payment_allocations AS allocation_state
WHERE allocation_state.invoice_id = $1
ORDER BY allocation_state.allocation_sequence NULLS FIRST,
  allocation_state.id
FOR UPDATE OF allocation_state`

type exactPaidAllocationRawV1 struct {
	ID                               pgtype.UUID
	InvoiceID                        pgtype.UUID
	BlockchainTransactionID          pgtype.UUID
	AllocatedAmountAtomic            pgtype.Numeric
	MatchMethod                      string
	Status                           string
	CreatedAt                        time.Time
	UpdatedAt                        time.Time
	FinalityDecisionID               pgtype.UUID
	ReservationID                    pgtype.UUID
	DiscoveryBatchID                 pgtype.UUID
	WalletComplianceCheckID          pgtype.UUID
	MatchContractVersion             pgtype.Int2
	MatchEvidenceSHA256              []byte
	ConfirmedAt                      pgtype.Timestamptz
	AllocationSequence               pgtype.Int8
	EligibilityClass                 pgtype.Text
	IdempotencyKeySHA256             []byte
	CumulativeEvidenceSHA256         []byte
	DiscoveryEvidenceContractVersion pgtype.Int2
	DiscoveryProvenanceTransactionID pgtype.UUID
	DiscoveryAggregationID           pgtype.UUID
	DiscoveryPromotionID             pgtype.UUID
	ActivationAttestationID          pgtype.UUID
}

func scanExactPaidAllocationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidAllocationRawV1, error) {
	var value exactPaidAllocationRawV1
	err := row.Scan(
		&value.ID, &value.InvoiceID, &value.BlockchainTransactionID,
		&value.AllocatedAmountAtomic, &value.MatchMethod, &value.Status,
		&value.CreatedAt, &value.UpdatedAt, &value.FinalityDecisionID,
		&value.ReservationID, &value.DiscoveryBatchID,
		&value.WalletComplianceCheckID, &value.MatchContractVersion,
		&value.MatchEvidenceSHA256, &value.ConfirmedAt,
		&value.AllocationSequence, &value.EligibilityClass,
		&value.IdempotencyKeySHA256, &value.CumulativeEvidenceSHA256,
		&value.DiscoveryEvidenceContractVersion,
		&value.DiscoveryProvenanceTransactionID,
		&value.DiscoveryAggregationID, &value.DiscoveryPromotionID,
		&value.ActivationAttestationID,
	)
	return value, err
}

func scanExactPaidAllocationSetRawV1(rows pgx.Rows) ([]exactPaidAllocationRawV1, error) {
	defer rows.Close()
	var values []exactPaidAllocationRawV1
	for rows.Next() {
		value, err := scanExactPaidAllocationRawV1(rows)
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

func sumExactPaidAllocationSetAfterLockV1(values []exactPaidAllocationRawV1) (*big.Int, error) {
	total := new(big.Int)
	for _, value := range values {
		if !value.AllocatedAmountAtomic.Valid || value.AllocatedAmountAtomic.Int == nil ||
			value.AllocatedAmountAtomic.NaN || value.AllocatedAmountAtomic.InfinityModifier != pgtype.Finite ||
			value.AllocatedAmountAtomic.Exp != 0 {
			return nil, errors.New("exact-paid A14 Allocation amount is not a finite integer")
		}
		total.Add(total, value.AllocatedAmountAtomic.Int)
	}
	return total, nil
}
