package chainscanner

import (
	"errors"
	"reflect"
	"testing"
)

func TestFitBatchToCommitBudgetAcceptsExactBlockBoundary(
	t *testing.T,
) {
	t.Parallel()

	claim := validScannerClaim(maxCommitBlocks)
	batch := validBudgetBatch(t, claim)
	for index := range batch.Blocks {
		batch.Blocks[index].TransactionCount = 0
		batch.Blocks[index].Transfers = nil
	}

	fitted, err := fitBatchToCommitBudget(batch, claim)
	if err != nil {
		t.Fatal(err)
	}
	if len(fitted.Blocks) != maxCommitBlocks ||
		fitted.ScanThroughBlock != claim.ScanThroughBlock {
		t.Fatalf(
			"fit = %d blocks through %d, want %d blocks through %d",
			len(fitted.Blocks),
			fitted.ScanThroughBlock,
			maxCommitBlocks,
			claim.ScanThroughBlock,
		)
	}
	assertCommitPayloadWithinBudget(t, fitted)
	if err := fitted.ValidateV1(claim); err != nil {
		t.Fatalf("fitted.ValidateV1() error = %v", err)
	}
}

func TestFitBatchToCommitBudgetTruncatesBeforeSecondBlock(
	t *testing.T,
) {
	t.Parallel()

	claim := validScannerClaim(2)
	batch := validBudgetBatch(t, claim)
	batch.Blocks[0].Transfers = budgetTransfers(
		t,
		1,
		1,
		"1",
		"0.000001",
	)
	batch.Blocks[1].Transfers = budgetTransfers(
		t,
		2,
		maxCommitEvents,
		"1",
		"0.000001",
	)

	fitted, err := fitBatchToCommitBudget(batch, claim)
	if err != nil {
		t.Fatal(err)
	}
	if len(fitted.Blocks) != 1 ||
		fitted.ScanThroughBlock != claim.ScanFromBlock {
		t.Fatalf(
			"fit = %d blocks through %d, want first block only",
			len(fitted.Blocks),
			fitted.ScanThroughBlock,
		)
	}
	assertCommitPayloadWithinBudget(t, fitted)
}

func TestFitBatchToCommitBudgetRejectsOversizedFirstBlock(
	t *testing.T,
) {
	t.Parallel()

	claim := validScannerClaim(1)
	batch := validBudgetBatch(t, claim)
	batch.Blocks[0].Transfers = budgetTransfers(
		t,
		1,
		maxCommitEvents+1,
		"1",
		"0.000001",
	)

	_, err := fitBatchToCommitBudget(batch, claim)
	if !errors.Is(err, ErrCommitBudgetExceeded) {
		t.Fatalf(
			"fitBatchToCommitBudget() error = %v, want %v",
			err,
			ErrCommitBudgetExceeded,
		)
	}
}

func TestFitBatchToCommitBudgetEnforcesSerializedByteBudget(
	t *testing.T,
) {
	t.Parallel()

	claim := validScannerClaim(2)
	batch := validBudgetBatch(t, claim)
	batch.Blocks[0].Transfers = budgetTransfers(
		t,
		1,
		1,
		"1",
		"0.000001",
	)
	batch.Blocks[1].Transfers = budgetTransfers(
		t,
		2,
		maxCommitEvents-2,
		"99999999999999999999999999",
		"99999999999999999999.999999",
	)
	_, oversizedEvents, err := marshalBatch(batch)
	if err != nil {
		t.Fatal(err)
	}
	if len(oversizedEvents) <= maxCommitEventsJSONBytes {
		t.Fatalf(
			"test fixture events JSON = %d bytes, want over %d",
			len(oversizedEvents),
			maxCommitEventsJSONBytes,
		)
	}

	fitted, err := fitBatchToCommitBudget(batch, claim)
	if err != nil {
		t.Fatal(err)
	}
	if len(fitted.Blocks) != 1 {
		t.Fatalf("fitted block count = %d, want 1", len(fitted.Blocks))
	}
	assertCommitPayloadWithinBudget(t, fitted)
}

func TestFitBatchToCommitBudgetReturnsIndependentDeepCopy(
	t *testing.T,
) {
	t.Parallel()

	claim := validScannerClaim(2)
	batch := validBudgetBatch(t, claim)
	batch.Blocks[1].Transfers = budgetTransfers(
		t,
		2,
		maxCommitEvents,
		"1",
		"0.000001",
	)
	before := batch.clone()

	fitted, err := fitBatchToCommitBudget(batch, claim)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(batch, before) {
		t.Fatal("input batch was mutated")
	}
	fitted.Blocks[0].Transfers[0].AmountAtomic = "2"
	fitted.Blocks[0].Hash = scannerBlockHash(
		fitted.Blocks[0].Number,
		0xee,
	)
	if !reflect.DeepEqual(batch, before) {
		t.Fatal("fitted batch aliases input storage")
	}
}

func TestFitBatchToCommitBudgetRejectsInvalidInput(
	t *testing.T,
) {
	t.Parallel()

	claim := validScannerClaim(1)
	batch := validBudgetBatch(t, claim)
	batch.BatchID = "predictable"

	_, err := fitBatchToCommitBudget(batch, claim)
	if !errors.Is(err, ErrInvalidContract) {
		t.Fatalf(
			"fitBatchToCommitBudget() error = %v, want %v",
			err,
			ErrInvalidContract,
		)
	}
}

func validBudgetBatch(t *testing.T, claim Claim) Batch {
	t.Helper()
	batch := validScannerBatch(t, claim)
	for index := range batch.Blocks {
		if !nonzeroDigest(batch.Blocks[index].NetworkResponseSHA256) {
			batch.Blocks[index].NetworkResponseSHA256 = scannerDigest(1)
		}
		if !nonzeroDigest(batch.Blocks[index].HeaderResponseSHA256) {
			batch.Blocks[index].HeaderResponseSHA256 = scannerDigest(2)
		}
		if !nonzeroDigest(
			batch.Blocks[index].TransactionCountResponseSHA256,
		) {
			batch.Blocks[index].TransactionCountResponseSHA256 =
				scannerDigest(3)
		}
		if !nonzeroDigest(batch.Blocks[index].ReceiptsResponseSHA256) {
			batch.Blocks[index].ReceiptsResponseSHA256 = scannerDigest(4)
		}
	}
	if err := batch.ValidateV1(claim); err != nil {
		t.Fatalf("fixture ValidateV1() error = %v", err)
	}
	return batch
}

func budgetTransfers(
	t *testing.T,
	transactionNumber uint64,
	count int,
	atomic string,
	decimal string,
) []Transfer {
	t.Helper()
	template := validScannerTransfer(
		t,
		transactionNumber,
		0,
		0x01,
		atomic,
		decimal,
	)
	result := make([]Transfer, count)
	for index := range result {
		result[index] = template
		result[index].EventIndex = uint32(index)
	}
	return result
}

func assertCommitPayloadWithinBudget(t *testing.T, batch Batch) {
	t.Helper()
	manifest, events, err := marshalBatch(batch)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest) > maxCommitManifestJSONBytes {
		t.Fatalf(
			"manifest JSON = %d bytes, budget = %d",
			len(manifest),
			maxCommitManifestJSONBytes,
		)
	}
	if len(events) > maxCommitEventsJSONBytes {
		t.Fatalf(
			"events JSON = %d bytes, budget = %d",
			len(events),
			maxCommitEventsJSONBytes,
		)
	}
}
