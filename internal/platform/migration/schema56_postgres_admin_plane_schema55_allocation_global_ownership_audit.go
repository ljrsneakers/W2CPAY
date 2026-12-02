package migration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

const (
	schema56PostgresAdminPlaneAllocationOwnershipAuditVersion = "schema55-allocation-global-ownership-audit-v1"
	schema56PostgresAdminPlaneAllocationOwnershipAuditDomain  = "w2cpay/schema56/admin-plane/schema55/allocation-global-ownership-audit/v1"
	schema56PostgresAdminPlaneAllocationProjectionDomain      = "W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1\x00"
	schema56PostgresAdminPlaneAllocationNull                  = "<NULL>"
	schema56PostgresAdminPlaneAllocationTimestampLayout       = "2006-01-02T15:04:05.000000Z"
	schema56PostgresAdminPlaneAllocationRawWidth              = 40
)

var errSchema56PostgresAdminPlaneAllocationOwnershipAudit = errors.New(
	"schema56 PostgreSQL admin-plane allocation global ownership audit refused",
)

type schema56PostgresAdminPlaneAllocationOwnershipAuditTransaction interface {
	loadAllocationGlobalOwnershipRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

func schema56PostgresAdminPlaneAllocationOwnershipAuditSQL() string {
	return `
SELECT
	encode(convert_to('W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1','UTF8') || decode('00','hex'),'hex'),
	COALESCE(allocation.id::text,'<NULL>'),
	COALESCE(allocation.invoice_id::text,'<NULL>'),
	COALESCE(allocation.blockchain_transaction_id::text,'<NULL>'),
	COALESCE(transaction.network::text,'<NULL>'),
	COALESCE(btrim(transaction.txid),'<NULL>'),
	COALESCE(transaction.event_index::text,'<NULL>'),
	COALESCE(allocation.allocated_amount_atomic::text,'<NULL>'),
	COALESCE(allocation.match_method::text,'<NULL>'),
	COALESCE(allocation.status::text,'<NULL>'),
	COALESCE(allocation.match_contract_version::text,'<NULL>'),
	COALESCE(allocation.reservation_id::text,'<NULL>'),
	COALESCE(allocation.discovery_batch_id::text,'<NULL>'),
	COALESCE(allocation.finality_decision_id::text,'<NULL>'),
	COALESCE(allocation.wallet_compliance_check_id::text,'<NULL>'),
	CASE WHEN allocation.match_evidence_sha256 IS NULL THEN '<NULL>'
	     ELSE encode(allocation.match_evidence_sha256,'hex') END,
	CASE WHEN allocation.confirmed_at IS NULL THEN '<NULL>'
	     ELSE to_char(allocation.confirmed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') END,
	COALESCE(allocation.allocation_sequence::text,'<NULL>'),
	COALESCE(allocation.eligibility_class::text,'<NULL>'),
	CASE WHEN allocation.idempotency_key_sha256 IS NULL THEN '<NULL>'
	     ELSE encode(allocation.idempotency_key_sha256,'hex') END,
	CASE WHEN allocation.cumulative_evidence_sha256 IS NULL THEN '<NULL>'
	     ELSE encode(allocation.cumulative_evidence_sha256,'hex') END,
	COALESCE(allocation.discovery_evidence_contract_version::text,'<NULL>'),
	COALESCE(allocation.discovery_provenance_transaction_id::text,'<NULL>'),
	COALESCE(allocation.discovery_aggregation_id::text,'<NULL>'),
	COALESCE(allocation.discovery_promotion_id::text,'<NULL>'),
	COALESCE(allocation.activation_attestation_id::text,'<NULL>'),
	to_char(allocation.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
	COALESCE(transaction.amount_atomic::text,'<NULL>'),
	COALESCE(reservation.invoice_id::text,'<NULL>'),
	COALESCE(transaction.match_status::text,'<NULL>'),
	COALESCE(transaction.discovery_contract_version::text,'<NULL>'),
	COALESCE(transaction.transaction_status || '|' || transaction.confirmation_status || '|' || transaction.finality_status,'<NULL>'),
	(SELECT count(*)::text FROM chain.chain_finality_decisions AS decision
	 WHERE decision.id=allocation.finality_decision_id
	   AND decision.blockchain_transaction_id=allocation.blockchain_transaction_id
	   AND decision.status='SATISFIED'
	   AND decision.agreed_event_fingerprint_sha256=transaction.discovery_event_fingerprint_sha256),
	(SELECT count(*)::text FROM chain.chain_dual_discovery_batches AS batch
	 JOIN chain.chain_dual_discovery_event_decisions AS event_decision
	   ON event_decision.batch_id=batch.batch_id
	  AND event_decision.blockchain_transaction_id=allocation.blockchain_transaction_id
	  AND event_decision.txid=transaction.txid
	  AND event_decision.event_index=transaction.event_index
	  AND event_decision.observation_status='SHARED'
	  AND event_decision.fact_fingerprint_sha256=transaction.discovery_event_fingerprint_sha256
	 WHERE batch.batch_id=allocation.discovery_batch_id
	   AND batch.chain_asset_id=transaction.chain_asset_id
	   AND batch.outcome_status='COMMITTED'),
	(SELECT count(*)::text FROM wallet.wallet_compliance_checks AS compliance
	 WHERE compliance.id=allocation.wallet_compliance_check_id
	   AND compliance.result='CLEAR'
	   AND compliance.evidence_hash IS NOT NULL
	   AND octet_length(compliance.evidence_hash)=32),
	CASE WHEN allocation.match_contract_version=1
	          AND allocation.reservation_id IS NOT NULL
	          AND allocation.finality_decision_id IS NOT NULL
	          AND allocation.discovery_batch_id IS NOT NULL
	          AND allocation.wallet_compliance_check_id IS NOT NULL
	     THEN encode(payments.compute_finalized_exact_match_evidence_v1(
	          allocation.blockchain_transaction_id,allocation.invoice_id,
	          allocation.reservation_id,allocation.finality_decision_id,
	          allocation.discovery_batch_id,allocation.wallet_compliance_check_id),'hex')
	     ELSE '<NULL>' END,
	(SELECT count(*)::text FROM payments.payment_allocations AS same_transaction
	 WHERE same_transaction.blockchain_transaction_id=allocation.blockchain_transaction_id),
	(SELECT count(*)::text FROM payments.payment_allocations AS same_event
	 JOIN chain.blockchain_transactions AS same_event_transaction
	   ON same_event_transaction.id=same_event.blockchain_transaction_id
	 WHERE same_event_transaction.network=transaction.network
	   AND same_event_transaction.txid=transaction.txid
	   AND same_event_transaction.event_index=transaction.event_index),
	(SELECT count(*)::text FROM payments.payment_allocations AS same_reservation
	 WHERE same_reservation.reservation_id=allocation.reservation_id),
	(SELECT count(*)::text FROM payments.invoice_amount_reservations AS exact_reservation
	 WHERE exact_reservation.id=allocation.reservation_id
	   AND exact_reservation.invoice_id=allocation.invoice_id)
FROM payments.payment_allocations AS allocation
LEFT JOIN chain.blockchain_transactions AS transaction
  ON transaction.id=allocation.blockchain_transaction_id
LEFT JOIN payments.invoice_amount_reservations AS reservation
  ON reservation.id=allocation.reservation_id
ORDER BY allocation.invoice_id, allocation.allocation_sequence NULLS FIRST,
	transaction.network, btrim(transaction.txid), transaction.event_index, allocation.id`
}

func schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneAllocationOwnershipAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
	}
	rows, err := transaction.loadAllocationGlobalOwnershipRows(
		ctx, capability, schema56PostgresAdminPlaneAllocationOwnershipAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
	}
	return schema56PostgresAdminPlaneClassifyAllocationGlobalOwnershipRows(rows)
}

type schema56PostgresAdminPlaneAllocationOwnershipParsedRow struct {
	allocation schema56projection.Allocation
	eventKey   string
	evidence   string
}

func schema56PostgresAdminPlaneClassifyAllocationGlobalOwnershipRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	allocations := make(map[schema56projection.UUID][]schema56projection.Allocation)
	allocationIDs := make(map[schema56projection.UUID]struct{}, len(rows))
	transactionIDs := make(map[schema56projection.UUID]struct{}, len(rows))
	eventKeys := make(map[string]struct{}, len(rows))
	auditRows := make([][]string, 0, len(rows))
	previous := ""
	for _, row := range rows {
		parsed, err := schema56PostgresAdminPlaneParseAllocationOwnershipRow(row)
		if err != nil || parsed.allocation.MatchContractVersion != 1 {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
		}
		if _, exists := allocationIDs[parsed.allocation.ID]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
		}
		if _, exists := transactionIDs[parsed.allocation.BlockchainTransactionID]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
		}
		if _, exists := eventKeys[parsed.eventKey]; exists {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
		}
		allocationIDs[parsed.allocation.ID] = struct{}{}
		transactionIDs[parsed.allocation.BlockchainTransactionID] = struct{}{}
		eventKeys[parsed.eventKey] = struct{}{}
		allocations[parsed.allocation.InvoiceID] = append(
			allocations[parsed.allocation.InvoiceID], parsed.allocation,
		)
		auditRow := []string{
			schema56PostgresAdminPlaneFormatAllocationUUID(parsed.allocation.ID),
			schema56PostgresAdminPlaneFormatAllocationUUID(parsed.allocation.InvoiceID),
			schema56PostgresAdminPlaneFormatAllocationUUID(parsed.allocation.BlockchainTransactionID),
			parsed.eventKey, "1", schema56PostgresAdminPlaneAllocationNull,
			schema56PostgresAdminPlaneAllocationNull,
			parsed.allocation.AllocatedAmountAtomic, parsed.allocation.Status, parsed.evidence,
		}
		sortKey := strings.Join([]string{auditRow[1], auditRow[5], auditRow[3], auditRow[0]}, "|")
		if previous != "" && previous >= sortKey {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
		}
		previous = sortKey
		auditRows = append(auditRows, auditRow)
	}
	for invoiceID, members := range allocations {
		if _, err := schema56projection.EncodeAllocationSet(schema56projection.AllocationSet{
			InvoiceID: invoiceID, Allocations: members,
		}); err != nil {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneAllocationOwnershipAudit
		}
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneAllocationOwnershipAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneAllocationOwnershipAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(auditRows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneParseAllocationOwnershipRow(
	row []string,
) (schema56PostgresAdminPlaneAllocationOwnershipParsedRow, error) {
	refuse := func() (schema56PostgresAdminPlaneAllocationOwnershipParsedRow, error) {
		return schema56PostgresAdminPlaneAllocationOwnershipParsedRow{},
			errSchema56PostgresAdminPlaneAllocationOwnershipAudit
	}
	if len(row) != schema56PostgresAdminPlaneAllocationRawWidth ||
		row[0] != hex.EncodeToString([]byte(schema56PostgresAdminPlaneAllocationProjectionDomain)) {
		return refuse()
	}
	allocationID, ok := schema56PostgresAdminPlaneParseAllocationUUID(row[1])
	if !ok {
		return refuse()
	}
	invoiceID, ok := schema56PostgresAdminPlaneParseAllocationUUID(row[2])
	if !ok {
		return refuse()
	}
	transactionID, ok := schema56PostgresAdminPlaneParseAllocationUUID(row[3])
	if !ok {
		return refuse()
	}
	reservationID, ok := schema56PostgresAdminPlaneParseAllocationUUID(row[11])
	if !ok || row[28] != row[2] {
		return refuse()
	}
	discoveryBatchID, ok := schema56PostgresAdminPlaneParseOptionalAllocationUUID(row[12])
	if !ok {
		return refuse()
	}
	finalityDecisionID, ok := schema56PostgresAdminPlaneParseAllocationUUID(row[13])
	if !ok {
		return refuse()
	}
	walletComplianceID, ok := schema56PostgresAdminPlaneParseAllocationUUID(row[14])
	if !ok {
		return refuse()
	}
	matchEvidence, ok := schema56PostgresAdminPlaneParseOptionalAllocationDigest(row[15])
	if !ok {
		return refuse()
	}
	confirmedAt, err := time.Parse(schema56PostgresAdminPlaneAllocationTimestampLayout, row[16])
	if err != nil {
		return refuse()
	}
	sequence, ok := schema56PostgresAdminPlaneParseOptionalAllocationInt64(row[17])
	if !ok {
		return refuse()
	}
	eligibility, ok := schema56PostgresAdminPlaneParseOptionalAllocationText(row[18])
	if !ok {
		return refuse()
	}
	idempotency, ok := schema56PostgresAdminPlaneParseOptionalAllocationDigest(row[19])
	if !ok {
		return refuse()
	}
	cumulative, ok := schema56PostgresAdminPlaneParseOptionalAllocationDigest(row[20])
	if !ok {
		return refuse()
	}
	discoveryVersion, ok := schema56PostgresAdminPlaneParseOptionalAllocationInt16(row[21])
	if !ok {
		return refuse()
	}
	provenanceID, ok := schema56PostgresAdminPlaneParseOptionalAllocationUUID(row[22])
	if !ok {
		return refuse()
	}
	aggregationID, ok := schema56PostgresAdminPlaneParseOptionalAllocationUUID(row[23])
	if !ok {
		return refuse()
	}
	promotionID, ok := schema56PostgresAdminPlaneParseOptionalAllocationUUID(row[24])
	if !ok {
		return refuse()
	}
	activationID, ok := schema56PostgresAdminPlaneParseOptionalAllocationUUID(row[25])
	if !ok {
		return refuse()
	}
	createdAt, err := time.Parse(schema56PostgresAdminPlaneAllocationTimestampLayout, row[26])
	if err != nil {
		return refuse()
	}
	eventIndex, err := strconv.ParseInt(row[6], 10, 32)
	if err != nil || strconv.FormatInt(eventIndex, 10) != row[6] {
		return refuse()
	}
	contractVersion, err := strconv.ParseInt(row[10], 10, 16)
	if err != nil || strconv.FormatInt(contractVersion, 10) != row[10] {
		return refuse()
	}
	if row[29] != "ALLOCATED" || row[30] != "2" ||
		row[31] != "SUCCESS|CONFIRMED|SATISFIED" ||
		row[32] != "1" || row[33] != "1" || row[34] != "1" ||
		row[35] != row[15] || row[36] != "1" || row[37] != "1" ||
		row[38] != "1" || row[39] != "1" {
		return refuse()
	}
	allocation := schema56projection.Allocation{
		ID: allocationID, InvoiceID: invoiceID, BlockchainTransactionID: transactionID,
		Network: row[4], TxID: row[5], EventIndex: int32(eventIndex),
		AllocatedAmountAtomic: row[7], TransactionAmountAtomic: row[27],
		MatchMethod: row[8], Status: row[9], MatchContractVersion: int16(contractVersion),
		ReservationID: reservationID, DiscoveryBatchID: discoveryBatchID,
		FinalityDecisionID: finalityDecisionID, WalletComplianceCheckID: walletComplianceID,
		MatchEvidenceSHA256: matchEvidence, ConfirmedAt: confirmedAt,
		AllocationSequence: sequence, EligibilityClass: eligibility,
		IdempotencyKeySHA256: idempotency, CumulativeEvidenceSHA256: cumulative,
		DiscoveryEvidenceVersion:         discoveryVersion,
		DiscoveryProvenanceTransactionID: provenanceID,
		DiscoveryAggregationID:           aggregationID, DiscoveryPromotionID: promotionID,
		ActivationAttestationID: activationID, CreatedAt: createdAt,
	}
	return schema56PostgresAdminPlaneAllocationOwnershipParsedRow{
		allocation: allocation,
		eventKey:   strings.Join([]string{row[4], row[5], row[6]}, "|"),
		evidence:   row[15],
	}, nil
}

func schema56PostgresAdminPlaneParseAllocationUUID(value string) (schema56projection.UUID, bool) {
	var result schema56projection.UUID
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return result, false
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || len(decoded) != len(result) {
		return result, false
	}
	copy(result[:], decoded)
	return result, result.Valid() && schema56PostgresAdminPlaneFormatAllocationUUID(result) == value
}

func schema56PostgresAdminPlaneFormatAllocationUUID(value schema56projection.UUID) string {
	encoded := hex.EncodeToString(value[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:]
}

func schema56PostgresAdminPlaneParseOptionalAllocationUUID(
	value string,
) (schema56projection.OptionalUUID, bool) {
	if value == schema56PostgresAdminPlaneAllocationNull {
		return schema56projection.OptionalUUID{}, true
	}
	parsed, ok := schema56PostgresAdminPlaneParseAllocationUUID(value)
	return schema56projection.OptionalUUID{Value: parsed, Valid: ok}, ok
}

func schema56PostgresAdminPlaneParseOptionalAllocationDigest(
	value string,
) (schema56projection.OptionalDigest, bool) {
	if value == schema56PostgresAdminPlaneAllocationNull {
		return schema56projection.OptionalDigest{}, true
	}
	var result schema56projection.Digest
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != len(result) {
		return schema56projection.OptionalDigest{}, false
	}
	copy(result[:], decoded)
	return schema56projection.OptionalDigest{Value: result, Valid: true}, result.Valid()
}

func schema56PostgresAdminPlaneParseOptionalAllocationInt64(
	value string,
) (schema56projection.OptionalInt64, bool) {
	if value == schema56PostgresAdminPlaneAllocationNull {
		return schema56projection.OptionalInt64{}, true
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	return schema56projection.OptionalInt64{Value: parsed, Valid: err == nil},
		err == nil && strconv.FormatInt(parsed, 10) == value
}

func schema56PostgresAdminPlaneParseOptionalAllocationInt16(
	value string,
) (schema56projection.OptionalInt16, bool) {
	if value == schema56PostgresAdminPlaneAllocationNull {
		return schema56projection.OptionalInt16{}, true
	}
	parsed, err := strconv.ParseInt(value, 10, 16)
	return schema56projection.OptionalInt16{Value: int16(parsed), Valid: err == nil},
		err == nil && strconv.FormatInt(parsed, 10) == value
}

func schema56PostgresAdminPlaneParseOptionalAllocationText(
	value string,
) (schema56projection.OptionalText, bool) {
	if value == schema56PostgresAdminPlaneAllocationNull {
		return schema56projection.OptionalText{}, true
	}
	return schema56projection.OptionalText{Value: value, Valid: value != ""}, value != ""
}
