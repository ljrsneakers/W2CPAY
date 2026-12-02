package tron

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func TestSuccessfulTransferReceiptBuildsStableCompleteFingerprint(
	t *testing.T,
) {
	receipt := validReceiptFixture(t, 0, 100, 1)
	if !receipt.Valid() ||
		receipt.TransactionID().String() != strings.Repeat("11", 32) ||
		receipt.EventIndex() != 0 ||
		receipt.Block().Number() != 100 ||
		receipt.BlockTimestamp() != time.UnixMilli(1_800_000_000_000).UTC() ||
		!receipt.Execution().Successful() ||
		!receipt.Transfer().Valid() ||
		!receipt.Fingerprint().Valid() ||
		len(receipt.Fingerprint().Hex()) != 64 {
		t.Fatalf("invalid receipt projection: %+v", receipt)
	}
	if got := receipt.Fingerprint().Hex(); got !=
		"46269667c6da951415249d0ebc8819442c8a53488d84ef1df7066f5dea2cff24" {
		t.Fatalf("event fingerprint = %q", got)
	}

	same := validReceiptFixture(t, 0, 100, 1)
	if same.Fingerprint() != receipt.Fingerprint() {
		t.Fatal("same receipt produced different event fingerprints")
	}

	tampered := receipt
	tampered.fingerprint[0] ^= 1
	if tampered.Valid() {
		t.Fatal("tampered receipt fingerprint remained valid")
	}
}

func TestSuccessfulTransferReceiptRejectsFailedOrMalformedEvidence(
	t *testing.T,
) {
	txID := mustTransactionID(t, strings.Repeat("11", 32))
	block := mustBlock(t, 100, strings.Repeat("22", 32))
	transfer := mustTransfer(t, 1)
	timestamp := time.UnixMilli(1_800_000_000_000).UTC()

	if _, err := NewSuccessfulTransferReceipt(
		txID,
		0,
		block,
		timestamp,
		ReceiptExecutionFailed,
		transfer,
	); !errors.Is(err, ErrInvalidReceipt) ||
		!errors.Is(err, ErrReceiptNotSuccessful) {
		t.Fatalf("failed receipt error = %v", err)
	}

	tests := map[string]struct {
		tx        TransactionID
		event     uint32
		block     BlockReference
		timestamp time.Time
		execution ReceiptExecution
		transfer  TransferEvent
	}{
		"zero txid": {
			event: 0, block: block, timestamp: timestamp,
			execution: ReceiptExecutionSuccess, transfer: transfer,
		},
		"event index database overflow": {
			tx: txID, event: math.MaxInt32 + 1, block: block,
			timestamp: timestamp, execution: ReceiptExecutionSuccess,
			transfer: transfer,
		},
		"invalid block": {
			tx: txID, event: 0, timestamp: timestamp,
			execution: ReceiptExecutionSuccess, transfer: transfer,
		},
		"pre epoch timestamp": {
			tx: txID, event: 0, block: block,
			timestamp: time.Unix(0, 0).UTC(),
			execution: ReceiptExecutionSuccess, transfer: transfer,
		},
		"sub millisecond timestamp": {
			tx: txID, event: 0, block: block,
			timestamp: timestamp.Add(time.Nanosecond),
			execution: ReceiptExecutionSuccess, transfer: transfer,
		},
		"unknown execution": {
			tx: txID, event: 0, block: block, timestamp: timestamp,
			execution: "UNKNOWN", transfer: transfer,
		},
		"invalid transfer": {
			tx: txID, event: 0, block: block, timestamp: timestamp,
			execution: ReceiptExecutionSuccess,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			receipt, err := NewSuccessfulTransferReceipt(
				test.tx,
				test.event,
				test.block,
				test.timestamp,
				test.execution,
				test.transfer,
			)
			if !errors.Is(err, ErrInvalidReceipt) || receipt.Valid() {
				t.Fatalf("receipt = %+v, error = %v", receipt, err)
			}
		})
	}
}

func TestIndependentFinalityObservationsAgreeAcrossDifferentHeads(
	t *testing.T,
) {
	receipt := validReceiptFixture(t, 7, 100, 1)
	firstHead := mustBlock(t, 120, strings.Repeat("33", 32))
	secondHead := mustBlock(t, 125, strings.Repeat("44", 32))
	first, err := NewSolidifiedFinalityObservation(
		"operator-a.example",
		receipt.BlockTimestamp().Add(time.Minute),
		firstHead,
		receipt,
	)
	if err != nil {
		t.Fatalf("first observation error = %v", err)
	}
	second, err := NewSolidifiedFinalityObservation(
		"operator-b.example",
		receipt.BlockTimestamp().Add(2*time.Minute),
		secondHead,
		receipt,
	)
	if err != nil {
		t.Fatalf("second observation error = %v", err)
	}
	if !first.Valid() ||
		!second.Valid() ||
		first.Result() != FinalityObservationSolidified ||
		first.TrustDomain() != "operator-a.example" ||
		first.SolidifiedHead().Number() != 120 ||
		first.Receipt().Fingerprint() != first.EventFingerprint() {
		t.Fatalf("invalid observations: %+v %+v", first, second)
	}
	relation, err := CompareIndependentFinalityObservations(first, second)
	if err != nil || relation != FinalityObservationsConsistent {
		t.Fatalf("comparison = %q, %v", relation, err)
	}
}

func TestFinalityComparisonRejectsSameDomainAndEventConflicts(
	t *testing.T,
) {
	baseReceipt := validReceiptFixture(t, 0, 100, 1)
	head := mustBlock(t, 120, strings.Repeat("33", 32))
	first := mustObservation(
		t,
		"operator-a.example",
		head,
		baseReceipt,
	)
	sameDomain := mustObservation(
		t,
		"operator-a.example",
		head,
		baseReceipt,
	)
	if relation, err := CompareIndependentFinalityObservations(
		first,
		sameDomain,
	); relation != "" || !errors.Is(err, ErrNonIndependentTrustDomain) {
		t.Fatalf("same-domain comparison = %q, %v", relation, err)
	}

	conflictCases := map[string]TransferReceipt{
		"transaction ID": receiptWithTransactionID(
			t,
			baseReceipt,
			strings.Repeat("55", 32),
		),
		"event index":  validReceiptFixture(t, 1, 100, 1),
		"block number": validReceiptFixture(t, 0, 101, 1),
		"block hash": receiptWithBlockHash(
			t,
			baseReceipt,
			strings.Repeat("66", 32),
		),
		"block timestamp": validReceiptFixture(t, 0, 100, 2),
		"amount":          validReceiptFixture(t, 0, 100, 2),
	}
	// The timestamp and amount cases above share a convenient fixture builder.
	// Replace amount with the same timestamp but a distinct uint256.
	conflictCases["amount"] = receiptWithAmount(t, baseReceipt, 2)

	for name, receipt := range conflictCases {
		t.Run(name, func(t *testing.T) {
			otherHead := head
			if receipt.Block().Number() > otherHead.Number() {
				otherHead = mustBlock(
					t,
					receipt.Block().Number()+1,
					strings.Repeat("77", 32),
				)
			}
			other := mustObservation(
				t,
				"operator-b.example",
				otherHead,
				receipt,
			)
			relation, err := CompareIndependentFinalityObservations(
				first,
				other,
			)
			if relation != FinalityObservationsConflict ||
				!errors.Is(err, ErrFinalityObservationConflict) {
				t.Fatalf("comparison = %q, %v", relation, err)
			}
		})
	}
}

func TestFinalityObservationRejectsLaggingHeadTimeAndBadDomain(
	t *testing.T,
) {
	receipt := validReceiptFixture(t, 0, 100, 1)
	goodHead := mustBlock(t, 120, strings.Repeat("33", 32))
	badDomains := []string{
		"",
		"Operator.example",
		".operator.example",
		"operator.example.",
		"operator..example",
		"-operator.example",
		"operator-.example",
		"operator_example",
		strings.Repeat("a", maxTrustDomainLength+1),
	}
	for _, domain := range badDomains {
		if observation, err := NewSolidifiedFinalityObservation(
			domain,
			receipt.BlockTimestamp().Add(time.Second),
			goodHead,
			receipt,
		); !errors.Is(err, ErrInvalidFinalityObservation) ||
			observation.Valid() {
			t.Fatalf("domain %q result = %+v, %v", domain, observation, err)
		}
	}

	laggingHead := mustBlock(t, 99, strings.Repeat("44", 32))
	for name, observedAt := range map[string]time.Time{
		"zero":         {},
		"before block": receipt.BlockTimestamp().Add(-time.Millisecond),
	} {
		t.Run(name, func(t *testing.T) {
			observation, err := NewSolidifiedFinalityObservation(
				"operator.example",
				observedAt,
				goodHead,
				receipt,
			)
			if !errors.Is(err, ErrInvalidFinalityObservation) ||
				observation.Valid() {
				t.Fatalf("observation = %+v, error = %v", observation, err)
			}
		})
	}
	if observation, err := NewSolidifiedFinalityObservation(
		"operator.example",
		receipt.BlockTimestamp().Add(time.Second),
		laggingHead,
		receipt,
	); !errors.Is(err, ErrInvalidFinalityObservation) ||
		observation.Valid() {
		t.Fatalf("lagging observation = %+v, %v", observation, err)
	}
	conflictingSameHeight := mustBlock(
		t,
		receipt.Block().Number(),
		strings.Repeat("55", 32),
	)
	if observation, err := NewSolidifiedFinalityObservation(
		"operator.example",
		receipt.BlockTimestamp().Add(time.Second),
		conflictingSameHeight,
		receipt,
	); !errors.Is(err, ErrInvalidFinalityObservation) ||
		observation.Valid() {
		t.Fatalf("same-height conflict = %+v, %v", observation, err)
	}

	if relation, err := CompareIndependentFinalityObservations(
		FinalityObservation{},
		FinalityObservation{},
	); relation != "" || !errors.Is(err, ErrInvalidFinalityObservation) {
		t.Fatalf("invalid comparison = %q, %v", relation, err)
	}
}

func TestBlockReferenceAndReceiptEnumsFailClosed(t *testing.T) {
	hash := mustBlockHash(t, strings.Repeat("22", 32))
	if block, err := NewBlockReference(0, hash); block.Valid() ||
		!errors.Is(err, ErrInvalidFinalityObservation) {
		t.Fatalf("zero block = %+v, %v", block, err)
	}
	if block, err := NewBlockReference(1, BlockHash{}); block.Valid() ||
		!errors.Is(err, ErrInvalidFinalityObservation) {
		t.Fatalf("zero hash block = %+v, %v", block, err)
	}
	if block, err := NewBlockReference(1, hash); block.Valid() ||
		!errors.Is(err, ErrInvalidFinalityObservation) {
		t.Fatalf("mismatched block identifier = %+v, %v", block, err)
	}
	tooHigh := uint64(math.MaxInt64) + 1
	tooHighHash := mustBlockHash(
		t,
		fmt.Sprintf(
			"%016x%s",
			tooHigh,
			strings.Repeat("22", 24),
		),
	)
	if block, err := NewBlockReference(
		tooHigh,
		tooHighHash,
	); block.Valid() ||
		!errors.Is(err, ErrInvalidFinalityObservation) {
		t.Fatalf("overflow block = %+v, %v", block, err)
	}
	if !ReceiptExecutionSuccess.Valid() ||
		!ReceiptExecutionSuccess.Successful() ||
		!ReceiptExecutionFailed.Valid() ||
		ReceiptExecutionFailed.Successful() ||
		ReceiptExecution("UNKNOWN").Valid() ||
		FinalityObservationResult("FOUND").Valid() ||
		(EventFingerprint{}).Hex() != "" {
		t.Fatal("receipt/finality enum accepted an invalid state")
	}
}

func validReceiptFixture(
	t *testing.T,
	eventIndex uint32,
	blockNumber uint64,
	variant byte,
) TransferReceipt {
	t.Helper()
	txID := mustTransactionID(t, strings.Repeat("11", 32))
	blockHashText := strings.Repeat("22", 32)
	block := mustBlock(t, blockNumber, blockHashText)
	transfer := mustTransfer(t, variant)
	timestamp := time.UnixMilli(
		1_800_000_000_000 + int64(variant-1),
	).UTC()
	receipt, err := NewSuccessfulTransferReceipt(
		txID,
		eventIndex,
		block,
		timestamp,
		ReceiptExecutionSuccess,
		transfer,
	)
	if err != nil {
		t.Fatalf("NewSuccessfulTransferReceipt() error = %v", err)
	}
	return receipt
}

func mustTransfer(t *testing.T, amountLastByte byte) TransferEvent {
	t.Helper()
	contract, topics, data := validTransferLogFixture()
	for index := range data {
		data[index] = 0
	}
	data[len(data)-1] = amountLastByte
	event, err := DecodeOfficialUSDTTransfer(contract, topics, data)
	if err != nil {
		t.Fatalf("DecodeOfficialUSDTTransfer() error = %v", err)
	}
	return event
}

func mustTransactionID(t *testing.T, value string) TransactionID {
	t.Helper()
	result, err := ParseTransactionID(value)
	if err != nil {
		t.Fatalf("ParseTransactionID() error = %v", err)
	}
	return result
}

func mustBlockHash(t *testing.T, value string) BlockHash {
	t.Helper()
	result, err := ParseBlockHash(value)
	if err != nil {
		t.Fatalf("ParseBlockHash() error = %v", err)
	}
	return result
}

func mustBlock(
	t *testing.T,
	number uint64,
	hashText string,
) BlockReference {
	t.Helper()
	if len(hashText) != canonicalHashLength {
		t.Fatalf("block hash fixture length = %d", len(hashText))
	}
	hashText = fmt.Sprintf("%016x%s", number, hashText[16:])
	result, err := NewBlockReference(number, mustBlockHash(t, hashText))
	if err != nil {
		t.Fatalf("NewBlockReference() error = %v", err)
	}
	return result
}

func mustObservation(
	t *testing.T,
	domain string,
	head BlockReference,
	receipt TransferReceipt,
) FinalityObservation {
	t.Helper()
	result, err := NewSolidifiedFinalityObservation(
		domain,
		receipt.BlockTimestamp().Add(time.Minute),
		head,
		receipt,
	)
	if err != nil {
		t.Fatalf("NewSolidifiedFinalityObservation() error = %v", err)
	}
	return result
}

func receiptWithTransactionID(
	t *testing.T,
	base TransferReceipt,
	txIDText string,
) TransferReceipt {
	t.Helper()
	result, err := NewSuccessfulTransferReceipt(
		mustTransactionID(t, txIDText),
		base.EventIndex(),
		base.Block(),
		base.BlockTimestamp(),
		base.Execution(),
		base.Transfer(),
	)
	if err != nil {
		t.Fatalf("transaction mutation error = %v", err)
	}
	return result
}

func receiptWithBlockHash(
	t *testing.T,
	base TransferReceipt,
	hashText string,
) TransferReceipt {
	t.Helper()
	block := mustBlock(t, base.Block().Number(), hashText)
	result, err := NewSuccessfulTransferReceipt(
		base.TransactionID(),
		base.EventIndex(),
		block,
		base.BlockTimestamp(),
		base.Execution(),
		base.Transfer(),
	)
	if err != nil {
		t.Fatalf("block hash mutation error = %v", err)
	}
	return result
}

func receiptWithAmount(
	t *testing.T,
	base TransferReceipt,
	amountLastByte byte,
) TransferReceipt {
	t.Helper()
	result, err := NewSuccessfulTransferReceipt(
		base.TransactionID(),
		base.EventIndex(),
		base.Block(),
		base.BlockTimestamp(),
		base.Execution(),
		mustTransfer(t, amountLastByte),
	)
	if err != nil {
		t.Fatalf("amount mutation error = %v", err)
	}
	return result
}
