package chainscanner

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

func TestRunnerFirstNoCursorDoesNotPublishHealth(t *testing.T) {
	repository := &scannerRepositoryStub{}
	factory := &scannerSourceFactoryStub{}
	runner := newScannerRunner(t, repository, factory, 3, 2)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- runner.Run(ctx)
	}()

	select {
	case <-runner.InitialDone():
	case <-time.After(time.Second):
		t.Fatal("runner did not complete its initial no-claim cycle")
	}
	waitScannerCondition(t, func() bool {
		return runner.Snapshot().NoClaim
	})
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("no configured cursor incorrectly published healthy")
	}
	if snapshot := runner.Snapshot(); !snapshot.NoClaim ||
		!snapshot.LastSuccess.IsZero() {
		t.Fatalf("unexpected no-claim snapshot: %+v", snapshot)
	}
	_, targetCalls, commitCalls, failCalls := repository.callCounts()
	if targetCalls != 0 || commitCalls != 0 || failCalls != 0 {
		t.Fatalf(
			"no-claim cycle crossed later boundaries: target=%d commit=%d fail=%d",
			targetCalls,
			commitCalls,
			failCalls,
		)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run() cancellation error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop after cancellation")
	}
}

func TestRunnerPublishesHealthOnlyAfterCompleteCommit(t *testing.T) {
	claim := validScannerClaim(3)
	batch := validScannerBatch(t, claim)
	repository := &scannerRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{validScannerTarget(t, 0x01, 20)},
		commit:  committedScannerResult(claim, batch),
	}
	source := scannerSourceForBatch(batch)
	factory := &scannerSourceFactoryStub{source: source}
	runner := newScannerRunner(t, repository, factory, 3, 3)

	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("runner was healthy before a committed window")
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- runner.Run(ctx)
	}()
	waitScannerCondition(t, func() bool {
		return !runner.Snapshot().LastSuccess.IsZero()
	})
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop after successful cycle")
	}

	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("complete committed window was not healthy: %v", err)
	}
	snapshot := runner.Snapshot()
	if snapshot.LastCommittedBlock != batch.ScanThroughBlock ||
		snapshot.LastObservedHead != batch.LatestHead.Number ||
		snapshot.LastSolidifiedHead != batch.SolidifiedHead.Number ||
		snapshot.LastCursorLag !=
			batch.LatestHead.Number-batch.ScanThroughBlock ||
		snapshot.InsertedTransactions != len(batch.Blocks) ||
		snapshot.InitializedProbes != len(batch.Blocks)*2 ||
		snapshot.ConsecutiveFailure != 0 {
		t.Fatalf("unexpected successful snapshot: %+v", snapshot)
	}
	_, targetCalls, commitCalls, failCalls := repository.callCounts()
	if targetCalls != 1 || commitCalls != 1 || failCalls != 0 {
		t.Fatalf(
			"unexpected success boundary calls: target=%d commit=%d fail=%d",
			targetCalls,
			commitCalls,
			failCalls,
		)
	}
}

func TestRunnerCommitsOnlyTheSolidifiedClaimPrefix(t *testing.T) {
	claim := validScannerClaim(3)
	fullBatch := validScannerBatch(t, claim)
	fullBatch.SolidifiedHead = validScannerHead(
		claim.ScanFromBlock+1,
		0x63,
	)
	expectedBatch := fullBatch.clone()
	expectedBatch.ScanThroughBlock = claim.ScanFromBlock + 1
	expectedBatch.Blocks = expectedBatch.Blocks[:2]
	repository := &scannerRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{validScannerTarget(t, 0x01, 21)},
		commit:  committedScannerResult(claim, expectedBatch),
	}
	source := scannerSourceForBatch(fullBatch)
	runner := newScannerRunner(
		t,
		repository,
		&scannerSourceFactoryStub{source: source},
		3,
		3,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.committedBlock != expectedBatch.ScanThroughBlock ||
		result.observedHead != fullBatch.LatestHead.Number ||
		result.solidifiedHead != fullBatch.SolidifiedHead.Number {
		t.Fatalf("solidified-prefix result = %+v", result)
	}
	_, _, commitCalls, failCalls := repository.callCounts()
	if commitCalls != 1 || failCalls != 0 {
		t.Fatalf(
			"solidified-prefix calls: commit=%d fail=%d",
			commitCalls,
			failCalls,
		)
	}
	repository.mu.Lock()
	if len(repository.commits) != 1 ||
		repository.commits[0].ScanThroughBlock !=
			fullBatch.SolidifiedHead.Number ||
		len(repository.commits[0].Blocks) != 2 {
		commits := append([]Batch(nil), repository.commits...)
		repository.mu.Unlock()
		t.Fatalf("unexpected committed prefix: %+v", commits)
	}
	repository.mu.Unlock()

	source.mu.Lock()
	scanned := append([]uint64(nil), source.scanCalls...)
	source.mu.Unlock()
	if len(scanned) != 2 {
		t.Fatalf("scanned heights = %v", scanned)
	}
	for _, height := range scanned {
		if height < claim.ScanFromBlock ||
			height > fullBatch.SolidifiedHead.Number {
			t.Fatalf("unfinalized height %d was scanned", height)
		}
	}
}

func TestRunnerCommitsOnlyThePayloadBudgetPrefix(t *testing.T) {
	claim := validScannerClaim(2)
	fullBatch := validScannerBatch(t, claim)
	fullBatch.Blocks[0].Transfers = nil
	fullBatch.Blocks[1].Transfers = budgetTransfers(
		t,
		2,
		maxCommitEvents+1,
		"1",
		"0.000001",
	)
	expectedBatch := fullBatch.clone()
	expectedBatch.ScanThroughBlock = claim.ScanFromBlock
	expectedBatch.Blocks = expectedBatch.Blocks[:1]
	repository := &scannerRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{validScannerTarget(t, 0x01, 22)},
		commit:  committedScannerResult(claim, expectedBatch),
	}
	runner := newScannerRunner(
		t,
		repository,
		&scannerSourceFactoryStub{
			source: scannerSourceForBatch(fullBatch),
		},
		2,
		2,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.committedBlock != claim.ScanFromBlock {
		t.Fatalf("payload-budget result = %+v", result)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.commits) != 1 ||
		len(repository.commits[0].Blocks) != 1 ||
		repository.commits[0].ScanThroughBlock != claim.ScanFromBlock {
		t.Fatalf(
			"payload-budget commits = %+v",
			repository.commits,
		)
	}
}

func TestRunnerFailsClosedWhenOneBlockExceedsCommitBudget(t *testing.T) {
	claim := validScannerClaim(1)
	batch := validScannerBatch(t, claim)
	batch.Blocks[0].Transfers = budgetTransfers(
		t,
		1,
		maxCommitEvents+1,
		"1",
		"0.000001",
	)
	repository := &scannerRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{validScannerTarget(t, 0x01, 23)},
		fail:    failedScannerResult(claim),
	}
	runner := newScannerRunner(
		t,
		repository,
		&scannerSourceFactoryStub{
			source: scannerSourceForBatch(batch),
		},
		1,
		1,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil || !result.providerFailed {
		t.Fatalf("runCycle() = %+v, %v", result, err)
	}
	_, _, commitCalls, failCalls := repository.callCounts()
	if commitCalls != 0 || failCalls != 1 {
		t.Fatalf(
			"oversized-block calls: commit=%d fail=%d",
			commitCalls,
			failCalls,
		)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.failures) != 1 ||
		repository.failures[0].Code != "COMMIT_BUDGET_EXCEEDED" {
		t.Fatalf("oversized-block failures = %+v", repository.failures)
	}
}

func TestRunnerTreatsSolidifiedHeadBehindWindowAsIdle(t *testing.T) {
	claim := validScannerClaim(3)
	batch := validScannerBatch(t, claim)
	batch.SolidifiedHead = validScannerHead(
		claim.ScanFromBlock-1,
		0x64,
	)
	repository := &scannerRepositoryStub{
		claim: &claim,
		fail:  failedScannerResult(claim),
	}
	source := scannerSourceForBatch(batch)
	runner := newScannerRunner(
		t,
		repository,
		&scannerSourceFactoryStub{source: source},
		3,
		2,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil || !result.caughtUp ||
		result.noClaim || result.providerFailed {
		t.Fatalf("runCycle() = %+v, %v", result, err)
	}
	_, targetCalls, commitCalls, failCalls := repository.callCounts()
	if targetCalls != 1 || commitCalls != 0 || failCalls != 1 {
		t.Fatalf(
			"head-not-ready calls: target=%d commit=%d fail=%d",
			targetCalls,
			commitCalls,
			failCalls,
		)
	}
	source.mu.Lock()
	scanCalls := len(source.scanCalls)
	source.mu.Unlock()
	if scanCalls != 0 {
		t.Fatalf("scanned %d blocks beyond solidified head", scanCalls)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.failures) != 1 ||
		repository.failures[0].Code != "HEAD_NOT_READY" {
		t.Fatalf("unexpected idle classification: %+v", repository.failures)
	}
}

func TestRunnerCaughtUpObservationRefreshesOnlyEstablishedHealth(
	t *testing.T,
) {
	t.Run("refreshes prior complete commit", func(t *testing.T) {
		currentNow := scannerFixtureNow
		claim := validScannerClaim(3)
		batch := validScannerBatch(t, claim)
		repository := &scannerRepositoryStub{
			claim:   &claim,
			targets: []WalletTarget{validScannerTarget(t, 0x01, 24)},
			commit:  committedScannerResult(claim, batch),
			fail:    failedScannerResult(claim),
		}
		source := scannerSourceForBatch(batch)
		runner := newScannerRunner(
			t,
			repository,
			&scannerSourceFactoryStub{source: source},
			3,
			3,
		)
		runner.options.Now = func() time.Time { return currentNow }

		committed, err := runner.runCycle(context.Background())
		if err != nil {
			t.Fatalf("initial runCycle() error = %v", err)
		}
		runner.recordSuccess(committed)
		runner.recordFailure("PROVIDER", cycleResult{})

		currentNow = currentNow.Add(
			2*runner.options.Interval +
				runner.options.RunTimeout +
				time.Second,
		)
		source.solidified = validScannerHead(
			claim.ScanFromBlock-1,
			0x65,
		)
		caughtUp, err := runner.runCycle(context.Background())
		if err != nil || !caughtUp.caughtUp {
			t.Fatalf("caught-up runCycle() = %+v, %v", caughtUp, err)
		}
		runner.recordCaughtUp(caughtUp)

		if err := runner.Check(context.Background()); err != nil {
			t.Fatalf("caught-up observation did not refresh health: %v", err)
		}
		snapshot := runner.Snapshot()
		if !snapshot.LastSuccess.Equal(currentNow) ||
			snapshot.ConsecutiveFailure != 0 ||
			snapshot.LastFailureKind != "" ||
			snapshot.LastObservedHead != batch.LatestHead.Number ||
			snapshot.LastSolidifiedHead !=
				claim.ScanFromBlock-1 ||
			snapshot.LastCursorLag !=
				batch.LatestHead.Number-batch.ScanThroughBlock ||
			snapshot.NoClaim {
			t.Fatalf("caught-up snapshot = %+v", snapshot)
		}
	})

	t.Run("cannot establish first health", func(t *testing.T) {
		claim := validScannerClaim(3)
		batch := validScannerBatch(t, claim)
		batch.SolidifiedHead = validScannerHead(
			claim.ScanFromBlock-1,
			0x66,
		)
		repository := &scannerRepositoryStub{
			claim: &claim,
			fail:  failedScannerResult(claim),
		}
		runner := newScannerRunner(
			t,
			repository,
			&scannerSourceFactoryStub{
				source: scannerSourceForBatch(batch),
			},
			3,
			2,
		)

		result, err := runner.runCycle(context.Background())
		if err != nil || !result.caughtUp {
			t.Fatalf("first caught-up runCycle() = %+v, %v", result, err)
		}
		runner.recordCaughtUp(result)
		if err := runner.Check(context.Background()); err == nil {
			t.Fatal("head-only startup observation established health")
		}
		snapshot := runner.Snapshot()
		if !snapshot.LastSuccess.IsZero() ||
			snapshot.LastObservedHead != batch.LatestHead.Number ||
			snapshot.LastSolidifiedHead !=
				batch.SolidifiedHead.Number {
			t.Fatalf("first caught-up snapshot = %+v", snapshot)
		}
	})
}

func TestRunnerRejectsInvalidProviderTimelineBeforeCommit(t *testing.T) {
	tests := map[string]func(*Batch){
		"future latest head": func(value *Batch) {
			value.LatestHead.Timestamp = scannerFixtureNow.Add(
				providerFutureClockSkew + time.Millisecond,
			)
		},
		"future solidified head": func(value *Batch) {
			future := scannerFixtureNow.Add(
				providerFutureClockSkew + time.Millisecond,
			)
			value.LatestHead.Timestamp = future
			value.SolidifiedHead.Timestamp = future
		},
		"solidified timestamp after latest": func(value *Batch) {
			value.LatestHead.Timestamp =
				value.SolidifiedHead.Timestamp.Add(-time.Millisecond)
		},
		"sub-millisecond latest head": func(value *Batch) {
			value.LatestHead.Timestamp =
				value.LatestHead.Timestamp.Add(time.Nanosecond)
		},
		"future block": func(value *Batch) {
			value.Blocks[1].Timestamp = scannerFixtureNow.Add(
				providerFutureClockSkew + time.Millisecond,
			)
		},
		"block after solidified head": func(value *Batch) {
			value.SolidifiedHead.Timestamp =
				value.Blocks[2].Timestamp.Add(-time.Millisecond)
		},
		"descending block timestamps": func(value *Batch) {
			value.Blocks[1].Timestamp =
				value.Blocks[0].Timestamp.Add(-time.Millisecond)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			claim := validScannerClaim(3)
			batch := validScannerBatch(t, claim)
			mutate(&batch)
			repository := &scannerRepositoryStub{
				claim:   &claim,
				targets: []WalletTarget{validScannerTarget(t, 0x01, 22)},
				fail:    failedScannerResult(claim),
			}
			runner := newScannerRunner(
				t,
				repository,
				&scannerSourceFactoryStub{
					source: scannerSourceForBatch(batch),
				},
				3,
				3,
			)

			result, err := runner.runCycle(context.Background())
			if err != nil {
				t.Fatalf("runCycle() error = %v", err)
			}
			if !result.providerFailed {
				t.Fatalf("timeline violation result = %+v", result)
			}
			_, _, commitCalls, failCalls := repository.callCounts()
			if commitCalls != 0 || failCalls != 1 {
				t.Fatalf(
					"timeline violation calls: commit=%d fail=%d",
					commitCalls,
					failCalls,
				)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if len(repository.failures) != 1 ||
				repository.failures[0].Code !=
					"INVALID_PROVIDER_RESPONSE" {
				t.Fatalf(
					"unexpected timeline classification: %+v",
					repository.failures,
				)
			}
		})
	}
}

func TestRunnerAcceptsDefaultRewindPlusRequestedWindow(t *testing.T) {
	const (
		defaultRewind  = uint64(12)
		requestedCount = 16
	)
	claim := validScannerClaim(defaultRewind + requestedCount)
	// SQL returns the cursor's pre-claim next height separately from the
	// rewound leased range.
	claim.NextBlockNumber = claim.ScanFromBlock + defaultRewind
	batch := validScannerBatch(t, claim)
	repository := &scannerRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{validScannerTarget(t, 0x01, 23)},
		commit:  committedScannerResult(claim, batch),
	}
	source := scannerSourceForBatch(batch)
	runner := newScannerRunner(
		t,
		repository,
		&scannerSourceFactoryStub{source: source},
		requestedCount,
		8,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.committedBlock != claim.ScanThroughBlock {
		t.Fatalf("rewound-window result = %+v", result)
	}
	_, _, commitCalls, failCalls := repository.callCounts()
	if commitCalls != 1 || failCalls != 0 {
		t.Fatalf(
			"rewound-window calls: commit=%d fail=%d",
			commitCalls,
			failCalls,
		)
	}
	source.mu.Lock()
	scanCount := len(source.scanCalls)
	source.mu.Unlock()
	if scanCount != int(defaultRewind+requestedCount) {
		t.Fatalf(
			"scanned %d blocks, want %d",
			scanCount,
			defaultRewind+requestedCount,
		)
	}
}

func TestRunnerProviderFailureFailsLeaseAndNeverCommits(t *testing.T) {
	claim := validScannerClaim(3)
	batch := validScannerBatch(t, claim)
	repository := &scannerRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{validScannerTarget(t, 0x01, 30)},
		fail:    failedScannerResult(claim),
	}
	source := scannerSourceForBatch(batch)
	source.latestErr = tron.ErrRPCRequestFailed
	runner := newScannerRunner(
		t,
		repository,
		&scannerSourceFactoryStub{source: source},
		3,
		2,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if !result.providerFailed {
		t.Fatalf("provider failure result = %+v", result)
	}
	_, _, commitCalls, failCalls := repository.callCounts()
	if commitCalls != 0 || failCalls != 1 {
		t.Fatalf(
			"provider failure calls: commit=%d fail=%d",
			commitCalls,
			failCalls,
		)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.failures) != 1 ||
		repository.failures[0].Code != "PROVIDER_NETWORK" {
		t.Fatalf("unexpected failure classification: %+v", repository.failures)
	}
}

func TestRunnerTreatsExpiredAndDatabaseStaleLeasesAsNonCommits(
	t *testing.T,
) {
	t.Run("expired before scan", func(t *testing.T) {
		claim := validScannerClaim(3)
		claim.LeaseExpiresAt = scannerFixtureNow.Add(
			scanCompletionReserve,
		)
		repository := &scannerRepositoryStub{claim: &claim}
		factory := &scannerSourceFactoryStub{}
		runner := newScannerRunner(t, repository, factory, 3, 2)

		result, err := runner.runCycle(context.Background())
		if err != nil || !result.stale {
			t.Fatalf("runCycle() = %+v, %v", result, err)
		}
		_, targetCalls, commitCalls, failCalls :=
			repository.callCounts()
		if targetCalls != 0 || commitCalls != 0 || failCalls != 0 {
			t.Fatalf(
				"expired lease crossed boundaries: target=%d commit=%d fail=%d",
				targetCalls,
				commitCalls,
				failCalls,
			)
		}
		factory.mu.Lock()
		defer factory.mu.Unlock()
		if factory.openCalls != 0 {
			t.Fatal("provider opened for an already-expired lease")
		}
	})

	t.Run("stale at commit", func(t *testing.T) {
		claim := validScannerClaim(3)
		batch := validScannerBatch(t, claim)
		zero := int32(0)
		repository := &scannerRepositoryStub{
			claim:   &claim,
			targets: []WalletTarget{validScannerTarget(t, 0x01, 31)},
			commit: CommitResult{
				Status:                   "STALE_LEASE",
				InsertedTransactionCount: &zero,
				ReplayedTransactionCount: &zero,
				InitializedProbeCount:    &zero,
			},
		}
		runner := newScannerRunner(
			t,
			repository,
			&scannerSourceFactoryStub{
				source: scannerSourceForBatch(batch),
			},
			3,
			3,
		)

		result, err := runner.runCycle(context.Background())
		if err != nil || !result.stale {
			t.Fatalf("runCycle() = %+v, %v", result, err)
		}
		_, _, commitCalls, failCalls := repository.callCounts()
		if commitCalls != 1 || failCalls != 0 {
			t.Fatalf(
				"stale commit calls: commit=%d fail=%d",
				commitCalls,
				failCalls,
			)
		}
	})
}

func TestRunnerCommitConflictIsFatal(t *testing.T) {
	claim := validScannerClaim(3)
	batch := validScannerBatch(t, claim)
	zero := int32(0)
	repository := &scannerRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{validScannerTarget(t, 0x01, 40)},
		commit: CommitResult{
			Status:                   "CONFLICT",
			InsertedTransactionCount: &zero,
			ReplayedTransactionCount: &zero,
			InitializedProbeCount:    &zero,
			BatchFingerprintSHA256:   scannerDigestSlice(0xb1),
		},
	}
	runner := newScannerRunner(
		t,
		repository,
		&scannerSourceFactoryStub{
			source: scannerSourceForBatch(batch),
		},
		3,
		3,
	)

	err := runner.Run(context.Background())
	if !errors.Is(err, ErrDiscoveryConflict) {
		t.Fatalf("Run() conflict error = %v", err)
	}
	if snapshot := runner.Snapshot(); snapshot.LastFailureKind != "CHAIN_CONFLICT" ||
		snapshot.ConsecutiveFailure != 1 ||
		!snapshot.LastSuccess.IsZero() {
		t.Fatalf("conflict snapshot = %+v", snapshot)
	}
	_, _, commitCalls, failCalls := repository.callCounts()
	if commitCalls != 1 || failCalls != 0 {
		t.Fatalf(
			"conflict calls: commit=%d fail=%d",
			commitCalls,
			failCalls,
		)
	}
}

func TestRunnerConcurrentScanFailureRejectsEntireWindow(
	t *testing.T,
) {
	claim := validScannerClaim(3)
	batch := validScannerBatch(t, claim)
	repository := &scannerRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{validScannerTarget(t, 0x01, 50)},
		fail:    failedScannerResult(claim),
	}
	blockByNumber := make(map[uint64]Block, len(batch.Blocks))
	for _, block := range batch.Blocks {
		blockByNumber[block.Number] = block.clone()
	}
	var started atomic.Int32
	var releaseOnce sync.Once
	release := make(chan struct{})
	source := scannerSourceForBatch(batch)
	source.scan = func(
		ctx context.Context,
		number uint64,
	) (Block, error) {
		if started.Add(1) == int32(len(batch.Blocks)) {
			releaseOnce.Do(func() { close(release) })
		}
		select {
		case <-release:
		case <-ctx.Done():
			return Block{}, ctx.Err()
		}
		if number == claim.ScanFromBlock+1 {
			return Block{}, tron.ErrRPCRequestFailed
		}
		return blockByNumber[number].clone(), nil
	}
	runner := newScannerRunner(
		t,
		repository,
		&scannerSourceFactoryStub{source: source},
		3,
		3,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if !result.providerFailed || started.Load() != 3 {
		t.Fatalf(
			"concurrent provider failure result=%+v started=%d",
			result,
			started.Load(),
		)
	}
	_, _, commitCalls, failCalls := repository.callCounts()
	if commitCalls != 0 || failCalls != 1 {
		t.Fatalf(
			"partial window escaped: commit=%d fail=%d",
			commitCalls,
			failCalls,
		)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.commits) != 0 ||
		len(repository.failures) != 1 ||
		repository.failures[0].Code != "PROVIDER_NETWORK" {
		t.Fatalf(
			"unexpected atomic-window boundary calls: commits=%d failures=%+v",
			len(repository.commits),
			repository.failures,
		)
	}
}
