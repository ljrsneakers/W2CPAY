package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

var errExactPaidPermanentHistoryProjectionV1 = errors.New("exact-paid permanent History projection invariant")

type exactPaidPermanentHistorySnapshotV1 struct {
	MatchContractVersion    int16  `json:"match_contract_version"`
	AllocationID            string `json:"allocation_id"`
	BlockchainTransactionID string `json:"blockchain_transaction_id"`
	FinalityDecisionID      string `json:"finality_decision_id"`
	DiscoveryBatchID        string `json:"discovery_batch_id"`
	WalletComplianceCheckID string `json:"wallet_compliance_check_id"`
	AmountAtomic            string `json:"amount_atomic"`
	TxID                    string `json:"txid"`
	EventIndex              int32  `json:"event_index"`
	BlockNumber             string `json:"block_number"`
	BlockTimestamp          string `json:"block_timestamp"`
	DelayedDetection        bool   `json:"delayed_detection"`
}

func projectExactPaidPermanentHistorySetV1(
	raw []exactPaidInvoiceStatusHistoryRawV1,
	receipt ExactPaidReceiptFieldsV1,
	allocation schema56projection.Allocation,
	transaction exactPaidTransactionRawV1,
	paid schema56projection.ExactPaidInvoiceAuthoritySnapshotV1,
) (schema56projection.ExactPaidHistorySetFieldsV1, error) {
	versions := [3]int64{int64(receipt.DetectedInvoiceVersion), int64(receipt.ConfirmingInvoiceVersion), int64(receipt.PaidInvoiceVersion)}
	rows := make([]exactPaidInvoiceStatusHistoryRawV1, 0, 3)
	for _, value := range raw {
		if value.InvoiceVersion == versions[0] || value.InvoiceVersion == versions[1] || value.InvoiceVersion == versions[2] {
			rows = append(rows, value)
		}
	}
	if len(rows) != 3 || rows[0].InvoiceVersion != versions[0] || rows[1].InvoiceVersion != versions[1] || rows[2].InvoiceVersion != versions[2] ||
		!rows[0].FromStatus.Valid {
		return schema56projection.ExactPaidHistorySetFieldsV1{}, errExactPaidPermanentHistoryProjectionV1
	}
	ownerTime, ownerErr := time.Parse(exactPaidReceiptTimeLayoutV1, receipt.PaidAt)
	amount, amountErr := exactPaidProjectionNumericTextV1(transaction.amountAtomic)
	if ownerErr != nil || amountErr != nil || !allocation.DiscoveryBatchID.Valid {
		return schema56projection.ExactPaidHistorySetFieldsV1{}, errExactPaidPermanentHistoryProjectionV1
	}
	fields := schema56projection.ExactPaidHistorySetFieldsV1{
		DetectedHistoryID: schema56projection.UUID(rows[0].ID.Bytes), ConfirmingHistoryID: schema56projection.UUID(rows[1].ID.Bytes),
		PaidHistoryID: schema56projection.UUID(rows[2].ID.Bytes), InvoiceID: paid.ID,
		PredecessorStatus: rows[0].FromStatus.String, PreviousInvoiceVersion: int64(receipt.PreviousInvoiceVersion),
		AllocationID: allocation.ID, BlockchainTransactionID: allocation.BlockchainTransactionID,
		FinalityDecisionID: allocation.FinalityDecisionID, DiscoveryBatchID: allocation.DiscoveryBatchID.Value,
		WalletComplianceCheckID: allocation.WalletComplianceCheckID, AmountAtomic: amount,
		TxID: transaction.txID, EventIndex: transaction.eventIndex, BlockNumber: transaction.blockNumber,
		BlockTimestamp: transaction.blockTimestamp, TransactionFirstSeenAt: transaction.firstSeenAt,
		InvoiceExpiresAt: paid.ExpiresAt, OwnerTime: ownerTime,
	}
	if !validExactPaidPermanentHistoryRowsV1(rows, fields, receipt) {
		return schema56projection.ExactPaidHistorySetFieldsV1{}, errExactPaidPermanentHistoryProjectionV1
	}
	encoded, err := schema56projection.EncodeV28ExactPaidHistorySetV1(fields)
	if err != nil || exactPaidProjectionDigestTextV1(encoded.Detected.Digest) != receipt.DetectedHistorySHA256 ||
		exactPaidProjectionDigestTextV1(encoded.Confirming.Digest) != receipt.ConfirmingHistorySHA256 ||
		exactPaidProjectionDigestTextV1(encoded.Paid.Digest) != receipt.PaidHistorySHA256 {
		return schema56projection.ExactPaidHistorySetFieldsV1{}, errExactPaidPermanentHistoryProjectionV1
	}
	return fields, nil
}

func validExactPaidPermanentHistoryRowsV1(rows []exactPaidInvoiceStatusHistoryRawV1, fields schema56projection.ExactPaidHistorySetFieldsV1, receipt ExactPaidReceiptFieldsV1) bool {
	ids := [3]string{receipt.DetectedHistoryID, receipt.ConfirmingHistoryID, receipt.PaidHistoryID}
	from := [3]string{fields.PredecessorStatus, "DETECTED", "CONFIRMING"}
	to := [3]string{"DETECTED", "CONFIRMING", "PAID"}
	reasons := [3]string{"V28_FINALIZED_EXACT_DETECTED", "V28_FINALIZED_EXACT_CONFIRMING", "V28_FINALIZED_EXACT_PAID"}
	for index, row := range rows {
		if !row.ID.Valid || exactPaidPGUUIDTextV1(row.ID) != ids[index] || !sameExactPaidPGUUIDV1(row.InvoiceID, pgtype.UUID{Bytes: [16]byte(fields.InvoiceID), Valid: true}) ||
			!row.FromStatus.Valid || row.FromStatus.String != from[index] || row.ToStatus != to[index] || row.CauseType != "CHAIN_EVENT" ||
			!sameExactPaidPGUUIDV1(row.CauseID, pgtype.UUID{Bytes: [16]byte(fields.BlockchainTransactionID), Valid: true}) || row.ActorType != "SYSTEM" ||
			row.ActorUserID.Valid || row.ReasonCode != reasons[index] || row.Reason.Valid || !row.CreatedAt.Equal(fields.OwnerTime) ||
			!validExactPaidPermanentHistorySnapshotV1(row.Snapshot, fields) {
			return false
		}
	}
	return true
}

func validExactPaidPermanentHistorySnapshotV1(raw []byte, fields schema56projection.ExactPaidHistorySetFieldsV1) bool {
	var snapshot exactPaidPermanentHistorySnapshotV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&snapshot) != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	blockTime, ok := parseExactPaidPostgresTimestampTextV1(snapshot.BlockTimestamp)
	delayed := fields.PredecessorStatus == "EXPIRED" || fields.TransactionFirstSeenAt.After(fields.InvoiceExpiresAt)
	return ok && snapshot.MatchContractVersion == 1 && snapshot.AllocationID == exactPaidProjectionUUIDTextV1(fields.AllocationID) &&
		snapshot.BlockchainTransactionID == exactPaidProjectionUUIDTextV1(fields.BlockchainTransactionID) &&
		snapshot.FinalityDecisionID == exactPaidProjectionUUIDTextV1(fields.FinalityDecisionID) &&
		snapshot.DiscoveryBatchID == exactPaidProjectionUUIDTextV1(fields.DiscoveryBatchID) &&
		snapshot.WalletComplianceCheckID == exactPaidProjectionUUIDTextV1(fields.WalletComplianceCheckID) &&
		snapshot.AmountAtomic == fields.AmountAtomic && snapshot.TxID == fields.TxID && snapshot.EventIndex == fields.EventIndex &&
		snapshot.BlockNumber == exactPaidInt64TextV1(fields.BlockNumber) && blockTime.Equal(fields.BlockTimestamp) && snapshot.DelayedDetection == delayed
}

func parseExactPaidPostgresTimestampTextV1(value string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999Z07:00", "2006-01-02 15:04:05.999999Z07", "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05Z07"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

func exactPaidInt64TextV1(value int64) string { return strconv.FormatInt(value, 10) }
