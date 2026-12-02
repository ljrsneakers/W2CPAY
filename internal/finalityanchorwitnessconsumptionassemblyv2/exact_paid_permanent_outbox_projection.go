package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

var errExactPaidPermanentOutboxProjectionV1 = errors.New("exact-paid permanent Outbox projection invariant")

type exactPaidPermanentOutboxPayloadV1 struct {
	MatchContractVersion int16   `json:"match_contract_version"`
	PaymentID            string  `json:"payment_id"`
	InvoiceNo            string  `json:"invoice_no"`
	OrderID              string  `json:"order_id"`
	Status               string  `json:"status"`
	FundingOutcome       string  `json:"funding_outcome"`
	InvoiceVersion       int64   `json:"invoice_version"`
	Network              string  `json:"network"`
	Asset                string  `json:"asset"`
	TokenContract        string  `json:"token_contract"`
	Address              string  `json:"address"`
	ExpectedAmountAtomic string  `json:"expected_amount_atomic"`
	ReceivedAmountAtomic string  `json:"received_amount_atomic"`
	TxID                 string  `json:"txid"`
	EventIndex           int32   `json:"event_index"`
	BlockNumber          string  `json:"block_number"`
	BlockTimestamp       string  `json:"block_timestamp"`
	PaidAt               *string `json:"paid_at"`
}

func projectExactPaidPermanentOutboxSetV1(
	raw []exactPaidOutboxRawV1,
	receipt ExactPaidReceiptFieldsV1,
	paid schema56projection.ExactPaidInvoiceAuthoritySnapshotV1,
	paymentID, orderID string,
	transaction exactPaidTransactionRawV1,
) (schema56projection.ExactPaidOutboxSetFieldsV1, error) {
	versions := [3]int64{int64(receipt.DetectedInvoiceVersion), int64(receipt.ConfirmingInvoiceVersion), int64(receipt.PaidInvoiceVersion)}
	rows := make([]exactPaidOutboxRawV1, 0, 3)
	for _, value := range raw {
		if value.AggregateVersion == versions[0] || value.AggregateVersion == versions[1] || value.AggregateVersion == versions[2] {
			rows = append(rows, value)
		}
	}
	if len(rows) != 3 || rows[0].AggregateVersion != versions[0] || rows[1].AggregateVersion != versions[1] || rows[2].AggregateVersion != versions[2] {
		return schema56projection.ExactPaidOutboxSetFieldsV1{}, errExactPaidPermanentOutboxProjectionV1
	}
	ownerTime, err := time.Parse(exactPaidReceiptTimeLayoutV1, receipt.PaidAt)
	if err != nil {
		return schema56projection.ExactPaidOutboxSetFieldsV1{}, errExactPaidPermanentOutboxProjectionV1
	}
	fields := schema56projection.ExactPaidOutboxSetFieldsV1{
		DetectedOutboxID: schema56projection.UUID(rows[0].ID.Bytes), ConfirmingOutboxID: schema56projection.UUID(rows[1].ID.Bytes),
		PaidOutboxID: schema56projection.UUID(rows[2].ID.Bytes), DetectedEventID: rows[0].EventID,
		ConfirmingEventID: rows[1].EventID, PaidEventID: rows[2].EventID,
		InvoiceID: paid.ID, PaymentID: paymentID, InvoiceNo: paid.InvoiceNo, OrderID: orderID,
		PreviousInvoiceVersion: int64(receipt.PreviousInvoiceVersion), Network: paid.Network, Asset: paid.Asset,
		TokenContract: paid.TokenContract, Address: paid.PaymentAddress, ExpectedAmountAtomic: paid.ExpectedAmountAtomic,
		TxID: transaction.txID, EventIndex: transaction.eventIndex, BlockNumber: transaction.blockNumber,
		BlockTimestamp: transaction.blockTimestamp, OwnerTime: ownerTime,
	}
	if !validExactPaidPermanentOutboxRowsV1(rows, fields, receipt) {
		return schema56projection.ExactPaidOutboxSetFieldsV1{}, errExactPaidPermanentOutboxProjectionV1
	}
	encoded, err := schema56projection.EncodeV28ExactPaidOutboxSetV1(fields)
	if err != nil || exactPaidProjectionDigestTextV1(encoded.Detected.Digest) != receipt.DetectedOutboxSHA256 ||
		exactPaidProjectionDigestTextV1(encoded.Confirming.Digest) != receipt.ConfirmingOutboxSHA256 ||
		exactPaidProjectionDigestTextV1(encoded.Paid.Digest) != receipt.PaidOutboxSHA256 ||
		exactPaidProjectionDigestTextV1(encoded.PaidPayload.Digest) != receipt.PaidPayloadSHA256 {
		return schema56projection.ExactPaidOutboxSetFieldsV1{}, errExactPaidPermanentOutboxProjectionV1
	}
	return fields, nil
}

func validExactPaidPermanentOutboxRowsV1(rows []exactPaidOutboxRawV1, fields schema56projection.ExactPaidOutboxSetFieldsV1, receipt ExactPaidReceiptFieldsV1) bool {
	ids := [3]string{receipt.DetectedOutboxID, receipt.ConfirmingOutboxID, receipt.PaidOutboxID}
	events := [3]string{receipt.DetectedOutboxEventID, receipt.ConfirmingOutboxEventID, receipt.PaidOutboxEventID}
	types := [3]string{"payment.detected", "payment.confirming", "payment.paid"}
	for index, row := range rows {
		if !row.ID.Valid || exactPaidPGUUIDTextV1(row.ID) != ids[index] || row.EventID != events[index] ||
			row.AggregateType != "INVOICE" || !sameExactPaidPGUUIDV1(row.AggregateID, pgtype.UUID{Bytes: [16]byte(fields.InvoiceID), Valid: true}) ||
			row.EventType != types[index] || !row.CreatedAt.Equal(fields.OwnerTime) ||
			!validExactPaidPermanentOutboxPayloadV1(row.Payload, fields, index) {
			return false
		}
	}
	return true
}

func validExactPaidPermanentOutboxPayloadV1(raw []byte, fields schema56projection.ExactPaidOutboxSetFieldsV1, index int) bool {
	var payload exactPaidPermanentOutboxPayloadV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&payload) != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	statuses := [3]string{"DETECTED", "CONFIRMING", "PAID"}
	blockTime, blockOK := parseExactPaidPostgresTimestampTextV1(payload.BlockTimestamp)
	paidAtOK := payload.PaidAt == nil
	if index == 2 {
		parsed, ok := parseExactPaidPostgresTimestampTextV1(valueOrEmptyExactPaidV1(payload.PaidAt))
		paidAtOK = ok && parsed.Equal(fields.OwnerTime)
	}
	return blockOK && paidAtOK && payload.MatchContractVersion == 1 && payload.PaymentID == fields.PaymentID &&
		payload.InvoiceNo == fields.InvoiceNo && payload.OrderID == fields.OrderID && payload.Status == statuses[index] &&
		payload.FundingOutcome == "EXACT" &&
		payload.InvoiceVersion == fields.PreviousInvoiceVersion+int64(index)+1 && payload.Network == fields.Network &&
		payload.Asset == fields.Asset && payload.TokenContract == fields.TokenContract && payload.Address == fields.Address &&
		payload.ExpectedAmountAtomic == fields.ExpectedAmountAtomic && payload.ReceivedAmountAtomic == fields.ExpectedAmountAtomic &&
		payload.TxID == fields.TxID && payload.EventIndex == fields.EventIndex && payload.BlockNumber == exactPaidInt64TextV1(fields.BlockNumber) &&
		blockTime.Equal(fields.BlockTimestamp)
}

func valueOrEmptyExactPaidV1(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
