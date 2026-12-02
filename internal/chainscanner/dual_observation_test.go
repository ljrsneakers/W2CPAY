package chainscanner

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestDualObservationClassifiesOmissionAsDisputed(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	right.Batch.Blocks[0].Transfers = nil

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.ComparisonStatus != DualComparisonDisputed ||
		result.Conflict != nil ||
		len(result.Blocks) != 1 ||
		len(result.Blocks[0].Transfers) != 1 {
		t.Fatalf("unexpected comparison result: %#v", result)
	}
	event := result.Blocks[0].Transfers[0]
	if event.Status != DualTransferSourceOnly ||
		event.SourceProviderGroupID != left.Claim.ProviderGroupID {
		t.Fatalf("source-only event = %#v", event)
	}
}

func TestDualObservationClassifiesInventedEventWithoutChoosingTruth(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	invented := validScannerTransfer(
		t,
		900,
		4,
		0x01,
		"2000000",
		"2.000000",
	)
	left.Batch.Blocks[0].TransactionCount = 2
	right.Batch.Blocks[0].TransactionCount = 2
	right.Batch.Blocks[0].Transfers = append(
		right.Batch.Blocks[0].Transfers,
		invented,
	)

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.ComparisonStatus != DualComparisonDisputed ||
		len(result.Blocks[0].Transfers) != 2 {
		t.Fatalf("unexpected comparison result: %#v", result)
	}
	if result.Blocks[0].Transfers[0].Status != DualTransferAgreed {
		t.Fatalf(
			"first event status = %q",
			result.Blocks[0].Transfers[0].Status,
		)
	}
	sourceOnly := result.Blocks[0].Transfers[1]
	if sourceOnly.Transfer != invented ||
		sourceOnly.Status != DualTransferSourceOnly ||
		sourceOnly.SourceProviderGroupID !=
			right.Claim.ProviderGroupID {
		t.Fatalf("source-only event = %#v", sourceOnly)
	}
}

func TestDualObservationIsArgumentAndEventOrderIndependent(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	extra := validScannerTransfer(
		t,
		2,
		3,
		0x01,
		"3000000",
		"3.000000",
	)
	left.Batch.Blocks[0].TransactionCount = 2
	right.Batch.Blocks[0].TransactionCount = 2
	left.Batch.Blocks[0].Transfers = append(
		left.Batch.Blocks[0].Transfers,
		extra,
	)
	right.Batch.Blocks[0].Transfers = append(
		right.Batch.Blocks[0].Transfers,
		extra,
	)
	slices.Reverse(right.Batch.Blocks[0].Transfers)

	forward, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}
	reverse, err := CompareDualObservations(
		scannerFixtureNow,
		right,
		left,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(forward, reverse) {
		t.Fatalf(
			"argument order changed result:\nforward=%#v\nreverse=%#v",
			forward,
			reverse,
		)
	}
	if !nonzeroDigest(forward.FingerprintSHA256) {
		t.Fatal("fingerprint is zero")
	}
}

func TestDualObservationRejectsSameProviderGroup(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	right.Claim.ProviderGroupID = left.Claim.ProviderGroupID

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("error = %v, want %v", err, ErrInvalidContract)
	}
	if !reflect.DeepEqual(result, DualBatch{}) {
		t.Fatalf("invalid source produced witness: %#v", result)
	}
}

func TestDualObservationRejectsMixedLeaseSnapshot(
	t *testing.T,
) {
	t.Parallel()

	tests := map[string]func(*Claim){
		"cursor": func(claim *Claim) {
			claim.CursorID =
				"00000000-0000-4000-8000-000000000099"
		},
		"owner": func(claim *Claim) {
			claim.LeaseOwner =
				"00000000-0000-4000-8000-000000000098"
		},
		"generation": func(claim *Claim) {
			claim.LeaseGeneration++
		},
		"expiry": func(claim *Claim) {
			claim.LeaseExpiresAt =
				claim.LeaseExpiresAt.Add(time.Second)
		},
		"next block": func(claim *Claim) {
			claim.NextBlockNumber++
		},
		"leased maximum": func(claim *Claim) {
			claim.ScanThroughBlock++
		},
	}
	for name, mutate := range tests {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			left, right := validDualObservations(t, 2)
			mutate(&right.Claim)
			result, err := CompareDualObservations(
				scannerFixtureNow,
				left,
				right,
			)
			if !errors.Is(err, ErrInvalidContract) {
				t.Fatalf(
					"error = %v, want %v",
					err,
					ErrInvalidContract,
				)
			}
			if !reflect.DeepEqual(result, DualBatch{}) {
				t.Fatalf(
					"mixed lease produced witness: %#v",
					result,
				)
			}
		})
	}
}

func TestDualObservationReturnsImmutableHeaderConflictWitness(
	t *testing.T,
) {
	t.Parallel()

	tests := map[string]struct {
		mutate func(*SourceObservation)
		kind   DualConflictKind
	}{
		"solidified head": {
			mutate: func(observation *SourceObservation) {
				number := observation.Batch.SolidifiedHead.Number
				observation.Batch.SolidifiedHead.Hash =
					scannerBlockHash(number, 0xe2)
			},
			kind: DualConflictSolidifiedHead,
		},
		"block hash": {
			mutate: func(observation *SourceObservation) {
				number := observation.Batch.Blocks[0].Number
				observation.Batch.Blocks[0].Hash =
					scannerBlockHash(number, 0xe3)
			},
			kind: DualConflictBlockHeader,
		},
		"block parent": {
			mutate: func(observation *SourceObservation) {
				number := observation.Batch.Blocks[0].Number
				observation.Batch.Blocks[0].ParentHash =
					scannerBlockHash(number-1, 0xe4)
			},
			kind: DualConflictBlockHeader,
		},
	}
	for name, test := range tests {
		test := test
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			left, right := validDualObservations(t, 1)
			test.mutate(&right)
			result, err := CompareDualObservations(
				scannerFixtureNow,
				left,
				right,
			)
			assertDualConflictWitness(t, result, err, test.kind)
		})
	}
}

func TestDualObservationToleratesUnsolidifiedLatestHeadFork(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	number := right.Batch.LatestHead.Number
	right.Batch.LatestHead.Hash = scannerBlockHash(number, 0xe1)

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.ComparisonStatus != DualComparisonAgreed ||
		result.Conflict != nil {
		t.Fatalf("latest-head fork changed solidified result: %#v", result)
	}
}

func TestDualObservationTransactionCountDifferenceIsDisputedUnion(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	right.Batch.Blocks[0].Transfers = nil
	right.Batch.Blocks[0].TransactionCount = 0

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.ComparisonStatus != DualComparisonDisputed ||
		result.Conflict != nil ||
		len(result.Blocks) != 1 ||
		result.Blocks[0].TransactionCount !=
			left.Batch.Blocks[0].TransactionCount ||
		len(result.Blocks[0].Transfers) != 1 ||
		result.Blocks[0].Transfers[0].Status !=
			DualTransferSourceOnly {
		t.Fatalf("count omission was not retained as disputed union: %#v", result)
	}
}

func TestDualObservationCountOnlyDifferenceIsDisputed(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	left.Batch.Blocks[0].Transfers = nil
	right.Batch.Blocks[0].Transfers = nil
	left.Batch.Blocks[0].TransactionCount = 1
	right.Batch.Blocks[0].TransactionCount = 0

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.ComparisonStatus != DualComparisonDisputed ||
		result.Conflict != nil ||
		len(result.Blocks) != 1 ||
		len(result.Blocks[0].Transfers) != 0 ||
		result.Blocks[0].SourceTransactionCount !=
			[2]uint32{1, 0} {
		t.Fatalf(
			"count-only omission was not retained as disputed: %#v",
			result,
		)
	}
}

func TestDualObservationReturnsEventFactConflictWitness(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	right.Batch.Blocks[0].Transfers[0].AmountAtomic = "2000000"
	right.Batch.Blocks[0].Transfers[0].AmountDecimal = "2.000000"

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	assertDualConflictWitness(
		t,
		result,
		err,
		DualConflictEventFact,
	)
	if result.Conflict.TransactionID !=
		left.Batch.Blocks[0].Transfers[0].TransactionID ||
		result.Conflict.EventIndex !=
			left.Batch.Blocks[0].Transfers[0].EventIndex {
		t.Fatalf("conflict key = %#v", result.Conflict)
	}
}

func TestDualObservationReturnsCrossBlockEventConflictWitness(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 2)
	moved := right.Batch.Blocks[0].Transfers[0]
	right.Batch.Blocks[0].Transfers[0] = validScannerTransfer(
		t,
		800,
		0,
		0x01,
		"1000000",
		"1.000000",
	)
	right.Batch.Blocks[1].Transfers[0] = moved

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	assertDualConflictWitness(
		t,
		result,
		err,
		DualConflictEventBlock,
	)
	if result.ScanThroughBlock != left.Batch.Blocks[1].Number {
		t.Fatalf(
			"witness through = %d, want %d",
			result.ScanThroughBlock,
			left.Batch.Blocks[1].Number,
		)
	}
}

func TestDualObservationAcceptsCompleteEmptyTokenBlock(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	left.Batch.Blocks[0].Transfers = nil
	right.Batch.Blocks[0].Transfers = nil
	left.Batch.Blocks[0].TransactionCount = 3
	right.Batch.Blocks[0].TransactionCount = 3

	result, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.ComparisonStatus != DualComparisonAgreed ||
		len(result.Blocks) != 1 ||
		len(result.Blocks[0].Transfers) != 0 {
		t.Fatalf("empty block comparison = %#v", result)
	}
}

func TestDualObservationBudgetIsExactAndNeverSplitsBlock(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 2)
	full, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}
	exact := DefaultDualObservationBudget()
	exact.MaxBlocks = 2
	exact.MaxEventsPerSource = 2
	exact.MaxUnionEvents = 2
	exact.MaxManifestBytesPerSource = max(
		full.BudgetUsage.SourceManifestBytes[0],
		full.BudgetUsage.SourceManifestBytes[1],
	)
	exact.MaxEventsBytesPerSource = max(
		full.BudgetUsage.SourceEventsBytes[0],
		full.BudgetUsage.SourceEventsBytes[1],
	)
	exact.MaxUnionBytes = full.BudgetUsage.UnionBytes
	exact.MaxTotalBytes = full.BudgetUsage.TotalBytes

	atBoundary, err := FitDualObservationsToBudget(
		scannerFixtureNow,
		left,
		right,
		exact,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(atBoundary.Blocks) != 2 {
		t.Fatalf("exact boundary blocks = %d, want 2", len(atBoundary.Blocks))
	}

	below := exact
	below.MaxTotalBytes--
	fitted, err := FitDualObservationsToBudget(
		scannerFixtureNow,
		left,
		right,
		below,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(fitted.Blocks) != 1 ||
		fitted.ScanThroughBlock != left.Batch.ScanFromBlock ||
		len(fitted.Sources[0].Batch.Blocks) != 1 ||
		len(fitted.Sources[1].Batch.Blocks) != 1 {
		t.Fatalf("fitted result split or skipped a block: %#v", fitted)
	}
}

func TestDualObservationRejectsOversizedFirstBlock(
	t *testing.T,
) {
	t.Parallel()

	left, right := validDualObservations(t, 1)
	extra := validScannerTransfer(
		t,
		700,
		0,
		0x01,
		"1000000",
		"1.000000",
	)
	left.Batch.Blocks[0].TransactionCount = 2
	right.Batch.Blocks[0].TransactionCount = 2
	left.Batch.Blocks[0].Transfers = append(
		left.Batch.Blocks[0].Transfers,
		extra,
	)
	right.Batch.Blocks[0].Transfers = append(
		right.Batch.Blocks[0].Transfers,
		extra,
	)
	budget := DefaultDualObservationBudget()
	budget.MaxEventsPerSource = 1

	result, err := FitDualObservationsToBudget(
		scannerFixtureNow,
		left,
		right,
		budget,
	)
	if !errors.Is(err, ErrDualObservationBudgetExceeded) {
		t.Fatalf(
			"error = %v, want %v",
			err,
			ErrDualObservationBudgetExceeded,
		)
	}
	if !reflect.DeepEqual(result, DualBatch{}) {
		t.Fatalf("oversized first block produced result: %#v", result)
	}
}

func TestDualObservationRejectsInvalidIndividualSourceWithoutWitness(
	t *testing.T,
) {
	t.Parallel()

	tests := map[string]func(*SourceObservation){
		"cross-block duplicate event": func(observation *SourceObservation) {
			observation.Batch.Blocks[1].Transfers[0] =
				observation.Batch.Blocks[0].Transfers[0]
		},
		"non-monotonic timeline": func(observation *SourceObservation) {
			observation.Batch.Blocks[1].Timestamp =
				observation.Batch.Blocks[0].Timestamp.Add(-1)
		},
	}
	for name, mutate := range tests {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			left, right := validDualObservations(t, 2)
			mutate(&right)
			result, err := CompareDualObservations(
				scannerFixtureNow,
				left,
				right,
			)
			if !errors.Is(err, ErrInvalidContract) {
				t.Fatalf(
					"error = %v, want %v",
					err,
					ErrInvalidContract,
				)
			}
			if !reflect.DeepEqual(result, DualBatch{}) {
				t.Fatalf("invalid source produced witness: %#v", result)
			}
		})
	}
}

func validDualObservations(
	t *testing.T,
	blockCount uint64,
) (SourceObservation, SourceObservation) {
	t.Helper()

	leftClaim := validScannerClaim(blockCount)
	left := SourceObservation{
		Claim: leftClaim,
		Batch: validScannerBatch(t, leftClaim),
	}

	rightClaim := leftClaim
	rightClaim.ProviderGroupID =
		"00000000-0000-4000-8000-000000000014"
	rightClaim.ProviderGroupConfigVersion = 8
	rightClaim.ProviderID =
		"00000000-0000-4000-8000-000000000015"
	rightClaim.ProviderConfigVersion = 9
	rightClaim.EndpointID =
		"00000000-0000-4000-8000-000000000016"
	rightClaim.EndpointConfigVersion = 10
	rightClaim.EndpointURL = "https://api.tronstack.io"
	right := SourceObservation{
		Claim: rightClaim,
		Batch: left.Batch.clone(),
	}
	right.Batch.BatchID =
		"00000000-0000-4000-8000-000000000017"
	right.Batch.LatestHead.NetworkResponseSHA256 =
		scannerDigest(0xa1)
	right.Batch.LatestHead.HeadResponseSHA256 =
		scannerDigest(0xa2)
	right.Batch.SolidifiedHead.NetworkResponseSHA256 =
		scannerDigest(0xa3)
	right.Batch.SolidifiedHead.HeadResponseSHA256 =
		scannerDigest(0xa4)
	for index := range right.Batch.Blocks {
		right.Batch.Blocks[index].NetworkResponseSHA256 =
			scannerDigest(byte(0xb0 + index))
		right.Batch.Blocks[index].HeaderResponseSHA256 =
			scannerDigest(byte(0xc0 + index))
		right.Batch.Blocks[index].
			TransactionCountResponseSHA256 =
			scannerDigest(byte(0xd0 + index))
		right.Batch.Blocks[index].ReceiptsResponseSHA256 =
			scannerDigest(byte(0xe0 + index))
	}
	return left, right
}

func assertDualConflictWitness(
	t *testing.T,
	result DualBatch,
	err error,
	kind DualConflictKind,
) {
	t.Helper()
	if !errors.Is(err, ErrDiscoveryConflict) {
		t.Fatalf("error = %v, want %v", err, ErrDiscoveryConflict)
	}
	if result.ComparisonStatus != DualComparisonConflict ||
		result.Conflict == nil ||
		result.Conflict.Kind != kind ||
		len(result.Sources[0].Batch.Blocks) == 0 ||
		len(result.Sources[1].Batch.Blocks) == 0 ||
		len(result.Blocks) != 0 ||
		!nonzeroDigest(result.FingerprintSHA256) {
		t.Fatalf("invalid conflict witness: %#v", result)
	}
}
