package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
)

const (
	ExactPaidReceiptSchemaV1     = "w2cpay.finality-anchor-witness-v28-exact-paid-receipt.v1"
	ExactPaidOperationKindV1     = "apply-v28-exact-paid-v1"
	maximumExactPaidReceiptV1    = 32 << 10
	exactPaidReceiptTimeLayoutV1 = "2006-01-02T15:04:05.000000Z"
	exactPaidZeroDigestV1        = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	ErrExactPaidReceiptV1       = errors.New("finality authority exact-paid receipt invariant")
	exactPaidIdentifierV1       = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
	exactPaidDigestV1           = regexp.MustCompile(`^[0-9a-f]{64}$`)
	exactPaidUUIDV1             = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	exactPaidInvoiceNoV1        = regexp.MustCompile(`^inv_[0-9A-HJKMNP-TV-Z]{26}$`)
	exactPaidOutboxEventIDV1    = regexp.MustCompile(`^evt_[0-9a-f]{32}$`)
	exactPaidFulfillmentAckIDV1 = regexp.MustCompile(`^fack_[0-9a-f]{64}$`)
)

// ExactPaidReceiptFieldsV1 binds one sealed authority consumption to the
// complete legacy V28 PENDING -> DETECTED -> CONFIRMING -> PAID generation.
// Every identifier is discovered by the future owner transaction; none is a
// caller-selected business fact.
type ExactPaidReceiptFieldsV1 struct {
	Schema                               string `json:"schema"`
	BusinessRootID                       string `json:"business_root_id"`
	EffectID                             string `json:"effect_id"`
	IntentID                             string `json:"intent_id"`
	DurableIntentSHA256                  string `json:"durable_intent_sha256"`
	MutationRequestSHA256                string `json:"mutation_request_sha256"`
	ProtectedEffectPayloadSHA256         string `json:"protected_effect_payload_sha256"`
	RecordSHA256                         string `json:"record_sha256"`
	StoredConsumptionOutcomeSHA256       string `json:"stored_consumption_outcome_sha256"`
	ConsumedFenceSHA256                  string `json:"consumed_fence_sha256"`
	OperationKind                        string `json:"operation_kind"`
	InvoiceID                            string `json:"invoice_id"`
	InvoiceNo                            string `json:"invoice_no"`
	InvoiceBeforeSHA256                  string `json:"invoice_before_sha256"`
	InvoicePaidSHA256                    string `json:"invoice_paid_sha256"`
	PreviousInvoiceVersion               uint64 `json:"previous_invoice_version"`
	DetectedInvoiceVersion               uint64 `json:"detected_invoice_version"`
	ConfirmingInvoiceVersion             uint64 `json:"confirming_invoice_version"`
	PaidInvoiceVersion                   uint64 `json:"paid_invoice_version"`
	AllocationID                         string `json:"allocation_id"`
	AllocationSHA256                     string `json:"allocation_sha256"`
	BlockchainTransactionID              string `json:"blockchain_transaction_id"`
	MatchEvidenceSHA256                  string `json:"match_evidence_sha256"`
	DetectedHistoryID                    string `json:"detected_history_id"`
	DetectedHistorySHA256                string `json:"detected_history_sha256"`
	ConfirmingHistoryID                  string `json:"confirming_history_id"`
	ConfirmingHistorySHA256              string `json:"confirming_history_sha256"`
	PaidHistoryID                        string `json:"paid_history_id"`
	PaidHistorySHA256                    string `json:"paid_history_sha256"`
	DetectedOutboxID                     string `json:"detected_outbox_id"`
	DetectedOutboxEventID                string `json:"detected_outbox_event_id"`
	DetectedOutboxSHA256                 string `json:"detected_outbox_sha256"`
	ConfirmingOutboxID                   string `json:"confirming_outbox_id"`
	ConfirmingOutboxEventID              string `json:"confirming_outbox_event_id"`
	ConfirmingOutboxSHA256               string `json:"confirming_outbox_sha256"`
	PaidOutboxID                         string `json:"paid_outbox_id"`
	PaidOutboxEventID                    string `json:"paid_outbox_event_id"`
	PaidOutboxSHA256                     string `json:"paid_outbox_sha256"`
	PaidPayloadSHA256                    string `json:"paid_payload_sha256"`
	FulfillmentHoldID                    string `json:"fulfillment_hold_id"`
	FulfillmentAckID                     string `json:"fulfillment_ack_id"`
	FulfillmentHoldSHA256                string `json:"fulfillment_hold_sha256"`
	FulfillmentHoldDeadline              string `json:"fulfillment_hold_deadline"`
	ProtectedConsumerOutboxID            string `json:"protected_consumer_outbox_id"`
	ProtectedConsumerOutboxPayloadSHA256 string `json:"protected_consumer_outbox_payload_sha256"`
	PaidAt                               string `json:"paid_at"`
}

type exactPaidReceiptBindingV1 struct {
	fields ExactPaidReceiptFieldsV1
	raw    []byte
	sha    string
}

// ExactPaidReceiptV1 is immutable comparator evidence. It authorizes neither a
// second Invoice transition nor external delivery.
type ExactPaidReceiptV1 struct{ binding *exactPaidReceiptBindingV1 }

func NewExactPaidReceiptV1(fields ExactPaidReceiptFieldsV1) (ExactPaidReceiptV1, error) {
	if !validExactPaidReceiptFieldsV1(fields) {
		return ExactPaidReceiptV1{}, ErrExactPaidReceiptV1
	}
	raw, err := json.Marshal(fields)
	if err != nil || len(raw) == 0 || len(raw) > maximumExactPaidReceiptV1 {
		return ExactPaidReceiptV1{}, ErrExactPaidReceiptV1
	}
	return ExactPaidReceiptV1{binding: &exactPaidReceiptBindingV1{
		fields: fields,
		raw:    append([]byte(nil), raw...),
		sha:    exactPaidDigestBytesV1(raw),
	}}, nil
}

func ParseCanonicalExactPaidReceiptV1(raw []byte) (ExactPaidReceiptV1, error) {
	if len(raw) == 0 || len(raw) > maximumExactPaidReceiptV1 {
		return ExactPaidReceiptV1{}, ErrExactPaidReceiptV1
	}
	var fields ExactPaidReceiptFieldsV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&fields) != nil {
		return ExactPaidReceiptV1{}, ErrExactPaidReceiptV1
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return ExactPaidReceiptV1{}, ErrExactPaidReceiptV1
	}
	rebuilt, err := NewExactPaidReceiptV1(fields)
	if err != nil || !bytes.Equal(rebuilt.binding.raw, raw) {
		return ExactPaidReceiptV1{}, ErrExactPaidReceiptV1
	}
	return rebuilt, nil
}

func (value ExactPaidReceiptV1) snapshotV1() (ExactPaidReceiptFieldsV1, []byte, string, error) {
	if value.binding == nil || len(value.binding.raw) == 0 || len(value.binding.raw) > maximumExactPaidReceiptV1 {
		return ExactPaidReceiptFieldsV1{}, nil, "", ErrExactPaidReceiptV1
	}
	rebuilt, err := NewExactPaidReceiptV1(value.binding.fields)
	if err != nil || !bytes.Equal(rebuilt.binding.raw, value.binding.raw) ||
		subtle.ConstantTimeCompare([]byte(rebuilt.binding.sha), []byte(value.binding.sha)) != 1 {
		return ExactPaidReceiptFieldsV1{}, nil, "", ErrExactPaidReceiptV1
	}
	return value.binding.fields, append([]byte(nil), value.binding.raw...), value.binding.sha, nil
}

func (value ExactPaidReceiptV1) FieldsV1() (ExactPaidReceiptFieldsV1, error) {
	fields, _, _, err := value.snapshotV1()
	return fields, err
}

func (value ExactPaidReceiptV1) CanonicalCopyV1() ([]byte, error) {
	_, raw, _, err := value.snapshotV1()
	return raw, err
}

func (value ExactPaidReceiptV1) SHA256V1() (string, error) {
	_, _, digest, err := value.snapshotV1()
	return digest, err
}

func validExactPaidReceiptFieldsV1(fields ExactPaidReceiptFieldsV1) bool {
	paidAt, err := time.Parse(exactPaidReceiptTimeLayoutV1, fields.PaidAt)
	holdDeadline, deadlineErr := time.Parse(exactPaidReceiptTimeLayoutV1, fields.FulfillmentHoldDeadline)
	if err != nil || paidAt.Format(exactPaidReceiptTimeLayoutV1) != fields.PaidAt ||
		deadlineErr != nil || holdDeadline.Format(exactPaidReceiptTimeLayoutV1) != fields.FulfillmentHoldDeadline ||
		!holdDeadline.Equal(paidAt.Add(24*time.Hour)) ||
		fields.Schema != ExactPaidReceiptSchemaV1 || fields.OperationKind != ExactPaidOperationKindV1 ||
		!exactPaidIdentifierV1.MatchString(fields.BusinessRootID) ||
		!validExactPaidDigestV1(fields.EffectID) ||
		!exactPaidIdentifierV1.MatchString(fields.IntentID) ||
		!validExactPaidDigestV1(fields.DurableIntentSHA256) ||
		!validExactPaidDigestV1(fields.MutationRequestSHA256) ||
		!validExactPaidDigestV1(fields.ProtectedEffectPayloadSHA256) ||
		!validExactPaidDigestV1(fields.RecordSHA256) ||
		!validExactPaidDigestV1(fields.StoredConsumptionOutcomeSHA256) ||
		!validExactPaidDigestV1(fields.ConsumedFenceSHA256) ||
		!exactPaidUUIDV1.MatchString(fields.InvoiceID) ||
		!exactPaidInvoiceNoV1.MatchString(fields.InvoiceNo) ||
		!validExactPaidDigestV1(fields.InvoiceBeforeSHA256) ||
		!validExactPaidDigestV1(fields.InvoicePaidSHA256) ||
		fields.InvoiceBeforeSHA256 == fields.InvoicePaidSHA256 ||
		fields.PreviousInvoiceVersion == 0 ||
		fields.DetectedInvoiceVersion != fields.PreviousInvoiceVersion+1 ||
		fields.ConfirmingInvoiceVersion != fields.DetectedInvoiceVersion+1 ||
		fields.PaidInvoiceVersion != fields.ConfirmingInvoiceVersion+1 ||
		!exactPaidUUIDV1.MatchString(fields.AllocationID) ||
		!validExactPaidDigestV1(fields.AllocationSHA256) ||
		!exactPaidUUIDV1.MatchString(fields.BlockchainTransactionID) ||
		!validExactPaidDigestV1(fields.MatchEvidenceSHA256) ||
		!exactPaidUUIDV1.MatchString(fields.DetectedHistoryID) ||
		!validExactPaidDigestV1(fields.DetectedHistorySHA256) ||
		!exactPaidUUIDV1.MatchString(fields.ConfirmingHistoryID) ||
		!validExactPaidDigestV1(fields.ConfirmingHistorySHA256) ||
		!exactPaidUUIDV1.MatchString(fields.PaidHistoryID) ||
		!validExactPaidDigestV1(fields.PaidHistorySHA256) ||
		!exactPaidUUIDV1.MatchString(fields.DetectedOutboxID) ||
		!exactPaidOutboxEventIDV1.MatchString(fields.DetectedOutboxEventID) ||
		!validExactPaidDigestV1(fields.DetectedOutboxSHA256) ||
		!exactPaidUUIDV1.MatchString(fields.ConfirmingOutboxID) ||
		!exactPaidOutboxEventIDV1.MatchString(fields.ConfirmingOutboxEventID) ||
		!validExactPaidDigestV1(fields.ConfirmingOutboxSHA256) ||
		!exactPaidUUIDV1.MatchString(fields.PaidOutboxID) ||
		!exactPaidOutboxEventIDV1.MatchString(fields.PaidOutboxEventID) ||
		!validExactPaidDigestV1(fields.PaidOutboxSHA256) ||
		!validExactPaidDigestV1(fields.PaidPayloadSHA256) ||
		!exactPaidUUIDV1.MatchString(fields.FulfillmentHoldID) ||
		!exactPaidFulfillmentAckIDV1.MatchString(fields.FulfillmentAckID) ||
		!validExactPaidDigestV1(fields.FulfillmentHoldSHA256) ||
		!exactPaidIdentifierV1.MatchString(fields.ProtectedConsumerOutboxID) ||
		!validExactPaidDigestV1(fields.ProtectedConsumerOutboxPayloadSHA256) {
		return false
	}
	identities := []string{
		fields.InvoiceID, fields.AllocationID, fields.BlockchainTransactionID,
		fields.DetectedHistoryID, fields.ConfirmingHistoryID, fields.PaidHistoryID,
		fields.DetectedOutboxID, fields.ConfirmingOutboxID, fields.PaidOutboxID,
		fields.FulfillmentHoldID,
	}
	seen := make(map[string]struct{}, len(identities))
	for _, identity := range identities {
		if _, duplicate := seen[identity]; duplicate {
			return false
		}
		seen[identity] = struct{}{}
	}
	return fields.DetectedOutboxEventID != fields.ConfirmingOutboxEventID &&
		fields.DetectedOutboxEventID != fields.PaidOutboxEventID &&
		fields.ConfirmingOutboxEventID != fields.PaidOutboxEventID
}

func validExactPaidDigestV1(value string) bool {
	return value != exactPaidZeroDigestV1 && exactPaidDigestV1.MatchString(value)
}

func exactPaidDigestBytesV1(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
