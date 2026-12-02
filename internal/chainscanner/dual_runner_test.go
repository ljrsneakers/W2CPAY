package chainscanner

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

type dualRepositoryStub struct {
	mu sync.Mutex

	claim      *DualClaim
	claimErr   error
	targets    []WalletTarget
	targetsErr error
	commit     func(DualClaim, DualBatch) (DualCommitResult, error)
	fail       FailResult
	failErr    error

	claimCalls  int
	targetCalls int
	commitCalls int
	failCalls   int
	batches     []DualBatch
	failSources []DualFailureSource
	failures    []Failure
}

func (stub *dualRepositoryStub) ClaimDual(
	context.Context,
	string,
	string,
	int,
	int,
) (*DualClaim, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.claimCalls++
	if stub.claim == nil {
		return nil, stub.claimErr
	}
	result := cloneDualClaim(*stub.claim)
	return &result, stub.claimErr
}

func (stub *dualRepositoryStub) ListTargetsDual(
	context.Context,
	DualClaim,
) ([]WalletTarget, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.targetCalls++
	return append([]WalletTarget(nil), stub.targets...), stub.targetsErr
}

func (stub *dualRepositoryStub) CommitDual(
	_ context.Context,
	claim DualClaim,
	batch DualBatch,
) (DualCommitResult, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.commitCalls++
	stub.batches = append(stub.batches, batch.clone())
	if stub.commit == nil {
		return committedDualResult(claim, batch, "COMMITTED"), nil
	}
	return stub.commit(claim, batch)
}

func (stub *dualRepositoryStub) FailDual(
	_ context.Context,
	_ DualClaim,
	source DualFailureSource,
	failure Failure,
) (FailResult, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.failCalls++
	stub.failSources = append(stub.failSources, source)
	stub.failures = append(stub.failures, failure)
	return stub.fail, stub.failErr
}

type dualSourceFactoryStub struct {
	mu sync.Mutex

	sources map[string]Source
	errs    map[string]error
	opens   []string
}

func (stub *dualSourceFactoryStub) Open(claim Claim) (Source, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.opens = append(stub.opens, claim.ProviderGroupID)
	return stub.sources[claim.ProviderGroupID],
		stub.errs[claim.ProviderGroupID]
}

func TestDualRunnerCommitsAgreedWindowUsingOneTargetSnapshot(
	t *testing.T,
) {
	t.Parallel()

	claim := validDualRunnerClaim(t, 2)
	sources := dualRunnerSources(t, claim)
	untracked := validScannerTransfer(
		t,
		900,
		0,
		0x02,
		"2000000",
		"2.000000",
	)
	for sourceIndex := range sources {
		for _, block := range sources[sourceIndex].blocks {
			block.TransactionCount = 2
			block.Transfers = append(block.Transfers, untracked)
			sources[sourceIndex].blocks[block.Number] = block
		}
	}
	repository := validDualRepository(t, claim)
	factory := validDualFactory(claim, sources)
	runner := newDualTestRunner(t, repository, factory, 2, 3)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.committedBlock != claim.ScanThroughBlock ||
		result.comparisonStatus != DualComparisonAgreed {
		t.Fatalf("cycle result = %#v", result)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.targetCalls != 1 ||
		repository.commitCalls != 1 ||
		repository.failCalls != 0 {
		t.Fatalf(
			"calls target=%d commit=%d fail=%d",
			repository.targetCalls,
			repository.commitCalls,
			repository.failCalls,
		)
	}
	batch := repository.batches[0]
	for sourceIndex := range batch.Sources {
		for _, block := range batch.Sources[sourceIndex].Batch.Blocks {
			if len(block.Transfers) != 1 ||
				block.Transfers[0].ToPayload !=
					repository.targets[0].AddressCanonical {
				t.Fatalf(
					"source %d did not use shared target snapshot: %#v",
					sourceIndex,
					block.Transfers,
				)
			}
		}
	}
}

func TestDualRunnerCommitsDisputedSourceOnlyUnion(
	t *testing.T,
) {
	t.Parallel()

	claim := validDualRunnerClaim(t, 1)
	sources := dualRunnerSources(t, claim)
	block := sources[1].blocks[claim.ScanFromBlock]
	block.Transfers = nil
	block.TransactionCount = 0
	sources[1].blocks[claim.ScanFromBlock] = block
	repository := validDualRepository(t, claim)
	factory := validDualFactory(claim, sources)
	runner := newDualTestRunner(t, repository, factory, 1, 2)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.comparisonStatus != DualComparisonDisputed {
		t.Fatalf("comparison status = %q", result.comparisonStatus)
	}
	runner.recordSuccess(result)
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("DISPUTED commit incorrectly reported healthy")
	}
	if runner.Snapshot().LastComparisonStatus !=
		string(DualComparisonDisputed) {
		t.Fatalf("snapshot = %#v", runner.Snapshot())
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	batch := repository.batches[0]
	if batch.ComparisonStatus != DualComparisonDisputed ||
		len(batch.Blocks[0].Transfers) != 1 ||
		batch.Blocks[0].Transfers[0].Status !=
			DualTransferSourceOnly {
		t.Fatalf("committed batch = %#v", batch)
	}
}

func TestDualRunnerCommitsConflictWitnessBeforeFailingClosed(
	t *testing.T,
) {
	t.Parallel()

	for _, outcome := range []string{
		"RECORDED_CONFLICT",
		"REPLAYED_CONFLICT",
	} {
		outcome := outcome
		t.Run(outcome, func(t *testing.T) {
			t.Parallel()

			claim := validDualRunnerClaim(t, 1)
			sources := dualRunnerSources(t, claim)
			block := sources[1].blocks[claim.ScanFromBlock]
			block.Transfers[0].AmountAtomic = "2000000"
			block.Transfers[0].AmountDecimal = "2.000000"
			sources[1].blocks[claim.ScanFromBlock] = block
			repository := validDualRepository(t, claim)
			repository.commit = func(
				claim DualClaim,
				batch DualBatch,
			) (DualCommitResult, error) {
				if batch.ComparisonStatus !=
					DualComparisonConflict ||
					batch.Conflict == nil {
					t.Fatalf(
						"conflict witness was not committed: %#v",
						batch,
					)
				}
				return conflictDualResult(
					claim,
					outcome,
					"EVENT_CONFLICT",
				), nil
			}
			factory := validDualFactory(claim, sources)
			runner := newDualTestRunner(
				t,
				repository,
				factory,
				1,
				2,
			)

			result, err := runner.runCycle(context.Background())
			if !errors.Is(err, ErrDiscoveryConflict) {
				t.Fatalf(
					"error = %v, want %v",
					err,
					ErrDiscoveryConflict,
				)
			}
			if !result.conflictRecorded {
				t.Fatal(
					"recorded conflict was not reflected in cycle result",
				)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.commitCalls != 1 ||
				repository.failCalls != 0 {
				t.Fatalf(
					"commit calls = %d, fail calls = %d",
					repository.commitCalls,
					repository.failCalls,
				)
			}
		})
	}
}

func TestDualRunnerHistoricalReplayConflictNeverRefreshesHealth(
	t *testing.T,
) {
	t.Parallel()

	claim := validDualRunnerClaim(t, 1)
	sources := dualRunnerSources(t, claim)
	repository := validDualRepository(t, claim)
	repository.commit = func(
		claim DualClaim,
		batch DualBatch,
	) (DualCommitResult, error) {
		if batch.ComparisonStatus != DualComparisonAgreed ||
			batch.Conflict != nil {
			t.Fatalf(
				"current peers must agree before the repository history fence: %#v",
				batch,
			)
		}
		return conflictDualResult(
			claim,
			"REPLAYED_CONFLICT",
			"SOURCE_DRIFT",
		), nil
	}
	factory := validDualFactory(claim, sources)
	runner := newDualTestRunner(t, repository, factory, 1, 2)
	previousSuccess := scannerFixtureNow.Add(-time.Minute)
	runner.mu.Lock()
	runner.snapshot.LastSuccess = previousSuccess
	runner.snapshot.ConsecutiveFailure = 2
	runner.snapshot.LastFailureKind = "PROVIDER"
	runner.mu.Unlock()

	err := runner.Run(context.Background())
	if !errors.Is(err, ErrDiscoveryConflict) {
		t.Fatalf(
			"error = %v, want %v",
			err,
			ErrDiscoveryConflict,
		)
	}
	snapshot := runner.Snapshot()
	if !snapshot.LastSuccess.Equal(previousSuccess) ||
		snapshot.ConsecutiveFailure != 3 ||
		snapshot.LastFailureKind != "CHAIN_CONFLICT" {
		t.Fatalf(
			"historical replay conflict refreshed health: %#v",
			snapshot,
		)
	}
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("historical replay conflict was reported healthy")
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.commitCalls != 1 || repository.failCalls != 0 {
		t.Fatalf(
			"commit calls = %d, fail calls = %d",
			repository.commitCalls,
			repository.failCalls,
		)
	}
}

func TestDualRunnerAcceptsIdempotentReplay(
	t *testing.T,
) {
	t.Parallel()

	claim := validDualRunnerClaim(t, 1)
	sources := dualRunnerSources(t, claim)
	repository := validDualRepository(t, claim)
	repository.commit = func(
		claim DualClaim,
		batch DualBatch,
	) (DualCommitResult, error) {
		return committedDualResult(claim, batch, "REPLAYED"), nil
	}
	factory := validDualFactory(claim, sources)
	runner := newDualTestRunner(t, repository, factory, 1, 2)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !result.replayedWindow ||
		result.committedBlock != claim.ScanThroughBlock {
		t.Fatalf("replay result = %#v", result)
	}
}

func TestDualRunnerNeverTreatsLaggingPeerAsAbsence(
	t *testing.T,
) {
	t.Parallel()

	tests := map[string]struct {
		behind      [2]bool
		wantCode    string
		wantCaught  bool
		wantWaiting bool
	}{
		"one peer": {
			behind:      [2]bool{true, false},
			wantCode:    "WAITING_PEER",
			wantWaiting: true,
		},
		"both peers": {
			behind:     [2]bool{true, true},
			wantCode:   "HEAD_NOT_READY",
			wantCaught: true,
		},
	}
	for name, test := range tests {
		test := test
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			claim := validDualRunnerClaim(t, 1)
			sources := dualRunnerSources(t, claim)
			for sourceIndex, behind := range test.behind {
				if behind {
					sources[sourceIndex].solidified =
						validScannerHead(
							claim.ScanFromBlock-1,
							byte(0x90+sourceIndex),
						)
				}
			}
			repository := validDualRepository(t, claim)
			factory := validDualFactory(claim, sources)
			runner := newDualTestRunner(
				t,
				repository,
				factory,
				1,
				2,
			)

			result, err := runner.runCycle(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if result.caughtUp != test.wantCaught ||
				result.waitingPeer != test.wantWaiting {
				t.Fatalf("cycle result = %#v", result)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.commitCalls != 0 ||
				repository.failCalls != 1 ||
				repository.failSources[0] !=
					DualFailureSourceNone ||
				repository.failures[0].Code != test.wantCode {
				t.Fatalf(
					"commit=%d fail=%d source=%q failure=%#v",
					repository.commitCalls,
					repository.failCalls,
					repository.failSources[0],
					repository.failures[0],
				)
			}
		})
	}
}

func TestDualRunnerFailsClosedBelowCommittedHistory(
	t *testing.T,
) {
	t.Parallel()

	claim := validDualRunnerClaim(t, 12)
	claim.NextBlockNumber = claim.ScanFromBlock + 10
	claim.HasCommittedHistory = true
	claim.LastCommittedThrough = claim.NextBlockNumber - 1
	claim.LastCommittedBlockHash = scannerBlockHash(
		claim.LastCommittedThrough,
		0x81,
	)
	for sourceIndex := range claim.Sources {
		claim.Sources[sourceIndex].NextBlockNumber =
			claim.NextBlockNumber
	}
	if err := claim.ValidateV2(4 << 20); err != nil {
		t.Fatalf("history-bearing claim invalid: %v", err)
	}

	sources := dualRunnerSources(t, claim)
	regressedHeight := claim.LastCommittedThrough - 1
	for sourceIndex := range sources {
		sources[sourceIndex].solidified = validScannerHead(
			regressedHeight,
			byte(0x91+sourceIndex),
		)
	}
	repository := validDualRepository(t, claim)
	factory := validDualFactory(claim, sources)
	runner := newDualTestRunner(t, repository, factory, 12, 4)
	previousSuccess := scannerFixtureNow.Add(-time.Minute)
	runner.mu.Lock()
	runner.snapshot.LastSuccess = previousSuccess
	runner.mu.Unlock()

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.historyFailureKind != "HEAD_REGRESSION" ||
		result.caughtUp ||
		result.waitingPeer {
		t.Fatalf("cycle result = %#v", result)
	}
	repository.mu.Lock()
	if repository.commitCalls != 0 ||
		repository.failCalls != 1 ||
		repository.failSources[0] != DualFailureSourceNone ||
		repository.failures[0].Code != "HEAD_REGRESSION" {
		repository.mu.Unlock()
		t.Fatalf(
			"commit=%d fail=%d sources=%#v failures=%#v",
			repository.commitCalls,
			repository.failCalls,
			repository.failSources,
			repository.failures,
		)
	}
	repository.mu.Unlock()
	for sourceIndex := range sources {
		sources[sourceIndex].mu.Lock()
		scanCalls := len(sources[sourceIndex].scanCalls)
		sources[sourceIndex].mu.Unlock()
		if scanCalls != 0 {
			t.Fatalf(
				"source %d scanned %d blocks below baseline",
				sourceIndex,
				scanCalls,
			)
		}
	}

	runner.recordFailure("HEAD_REGRESSION", result)
	snapshot := runner.Snapshot()
	if !snapshot.LastSuccess.Equal(previousSuccess) ||
		snapshot.ConsecutiveFailure != 1 ||
		snapshot.LastFailureKind != "HEAD_REGRESSION" {
		t.Fatalf("regression refreshed health: %#v", snapshot)
	}
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("head regression was reported healthy")
	}
}

func TestDualRunnerRejectsChangedCommittedTipHash(
	t *testing.T,
) {
	t.Parallel()

	claim := validDualRunnerClaim(t, 2)
	claim.NextBlockNumber = claim.ScanFromBlock + 1
	claim.ScanFromBlock = claim.NextBlockNumber
	claim.ScanThroughBlock = claim.NextBlockNumber
	claim.HasCommittedHistory = true
	claim.LastCommittedThrough = claim.NextBlockNumber - 1
	claim.LastCommittedBlockHash = scannerBlockHash(
		claim.LastCommittedThrough,
		0x82,
	)
	for sourceIndex := range claim.Sources {
		claim.Sources[sourceIndex].ScanFromBlock =
			claim.ScanFromBlock
		claim.Sources[sourceIndex].ScanThroughBlock =
			claim.ScanThroughBlock
		claim.Sources[sourceIndex].NextBlockNumber =
			claim.NextBlockNumber
	}
	if err := claim.ValidateV2(4 << 20); err != nil {
		t.Fatalf("history-bearing claim invalid: %v", err)
	}

	sources := dualRunnerSources(t, claim)
	for sourceIndex := range sources {
		sources[sourceIndex].solidified = validScannerHead(
			claim.LastCommittedThrough,
			byte(0xa1+sourceIndex),
		)
	}
	repository := validDualRepository(t, claim)
	factory := validDualFactory(claim, sources)
	runner := newDualTestRunner(t, repository, factory, 1, 2)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.historyFailureKind !=
		"BASELINE_HASH_MISMATCH" ||
		result.caughtUp {
		t.Fatalf("cycle result = %#v", result)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.commitCalls != 0 ||
		repository.failCalls != 1 ||
		repository.failSources[0] != DualFailureSourceNone ||
		repository.failures[0].Code !=
			"BASELINE_HASH_MISMATCH" {
		t.Fatalf(
			"commit=%d fail=%d sources=%#v failures=%#v",
			repository.commitCalls,
			repository.failCalls,
			repository.failSources,
			repository.failures,
		)
	}
}

func TestDualRunnerLabelsActualProviderFailures(
	t *testing.T,
) {
	t.Parallel()

	tests := map[string]struct {
		failed     [2]bool
		wantSource DualFailureSource
	}{
		"source A": {
			failed:     [2]bool{true, false},
			wantSource: DualFailureSourceA,
		},
		"source B": {
			failed:     [2]bool{false, true},
			wantSource: DualFailureSourceB,
		},
		"both": {
			failed:     [2]bool{true, true},
			wantSource: DualFailureSourceBoth,
		},
	}
	for name, test := range tests {
		test := test
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			claim := validDualRunnerClaim(t, 1)
			sources := dualRunnerSources(t, claim)
			for sourceIndex, failed := range test.failed {
				if failed {
					sources[sourceIndex].latestErr =
						tron.ErrRPCRequestFailed
				}
			}
			repository := validDualRepository(t, claim)
			factory := validDualFactory(claim, sources)
			runner := newDualTestRunner(
				t,
				repository,
				factory,
				1,
				2,
			)

			result, err := runner.runCycle(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !result.providerFailed {
				t.Fatal("provider failure was not marked")
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if repository.failCalls != 1 ||
				repository.failSources[0] != test.wantSource ||
				repository.failures[0].Code !=
					"PROVIDER_NETWORK" {
				t.Fatalf(
					"source=%q failure=%#v",
					repository.failSources[0],
					repository.failures[0],
				)
			}
		})
	}
}

func TestDualRunnerUsesMinimumSolidifiedHead(
	t *testing.T,
) {
	t.Parallel()

	claim := validDualRunnerClaim(t, 3)
	sources := dualRunnerSources(t, claim)
	firstBlock := sources[1].blocks[claim.ScanFromBlock]
	sources[1].solidified = headForBlock(firstBlock, 0xa7)
	repository := validDualRepository(t, claim)
	factory := validDualFactory(claim, sources)
	runner := newDualTestRunner(t, repository, factory, 3, 3)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.committedBlock != claim.ScanFromBlock {
		t.Fatalf(
			"committed block = %d, want common solidified %d",
			result.committedBlock,
			claim.ScanFromBlock,
		)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.batches[0].ScanThroughBlock !=
		claim.ScanFromBlock {
		t.Fatalf(
			"batch through = %d",
			repository.batches[0].ScanThroughBlock,
		)
	}
}

func TestDualRunnerSharesOneGlobalScanConcurrencyLimit(
	t *testing.T,
) {
	t.Parallel()

	claim := validDualRunnerClaim(t, 4)
	sources := dualRunnerSources(t, claim)
	var active atomic.Int32
	var maximum atomic.Int32
	for sourceIndex := range sources {
		source := sources[sourceIndex]
		source.scan = func(
			ctx context.Context,
			number uint64,
		) (Block, error) {
			current := active.Add(1)
			defer active.Add(-1)
			for {
				previous := maximum.Load()
				if current <= previous ||
					maximum.CompareAndSwap(previous, current) {
					break
				}
			}
			timer := time.NewTimer(10 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return Block{}, ctx.Err()
			case <-timer.C:
			}
			return source.blocks[number].clone(), nil
		}
	}
	repository := validDualRepository(t, claim)
	factory := validDualFactory(claim, sources)
	const concurrency = 3
	runner := newDualTestRunner(
		t,
		repository,
		factory,
		4,
		concurrency,
	)

	if _, err := runner.runCycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if maximum.Load() > concurrency || maximum.Load() < 2 {
		t.Fatalf(
			"global scan concurrency = %d, limit = %d",
			maximum.Load(),
			concurrency,
		)
	}
}

func TestDualRunnerLoadsBothHeadsConcurrently(
	t *testing.T,
) {
	claim := validDualRunnerClaim(t, 1)
	base := dualRunnerSources(t, claim)
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	sources := [2]Source{
		&headBarrierSource{
			scannerSourceStub: base[0],
			started:           started,
			release:           release,
		},
		&headBarrierSource{
			scannerSourceStub: base[1],
			started:           started,
			release:           release,
		},
	}
	repository := validDualRepository(t, claim)
	factory := &dualSourceFactoryStub{
		sources: map[string]Source{
			claim.Sources[0].ProviderGroupID: sources[0],
			claim.Sources[1].ProviderGroupID: sources[1],
		},
		errs: make(map[string]error),
	}
	runner := newDualTestRunner(t, repository, factory, 1, 2)

	done := make(chan error, 1)
	go func() {
		_, err := runner.runCycle(context.Background())
		done <- err
	}()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for observed := 0; observed < 2; observed++ {
		select {
		case <-started:
		case <-timer.C:
			t.Fatal("both providers did not enter LatestHead concurrently")
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type headBarrierSource struct {
	*scannerSourceStub
	started chan<- struct{}
	release <-chan struct{}
}

func (source *headBarrierSource) LatestHead(
	ctx context.Context,
) (Head, error) {
	select {
	case source.started <- struct{}{}:
	case <-ctx.Done():
		return Head{}, ctx.Err()
	}
	select {
	case <-source.release:
		return source.scannerSourceStub.LatestHead(ctx)
	case <-ctx.Done():
		return Head{}, ctx.Err()
	}
}

func validDualRunnerClaim(
	t *testing.T,
	blockCount uint64,
) DualClaim {
	t.Helper()

	left := validScannerClaim(blockCount)
	left.ScannerName = ScannerNameTRONUSDTDualMainnet
	right := left
	right.ProviderGroupID =
		"00000000-0000-4000-8000-000000000014"
	right.ProviderGroupConfigVersion = 8
	right.ProviderID =
		"00000000-0000-4000-8000-000000000015"
	right.ProviderConfigVersion = 9
	right.EndpointID =
		"00000000-0000-4000-8000-000000000016"
	right.EndpointConfigVersion = 10
	right.EndpointURL = "https://api.tronstack.io"

	claim := DualClaim{
		ScannerName:                  ScannerNameTRONUSDTDualMainnet,
		CursorID:                     left.CursorID,
		ChainAssetID:                 left.ChainAssetID,
		LeaseOwner:                   left.LeaseOwner,
		LeaseGeneration:              left.LeaseGeneration,
		LeaseExpiresAt:               left.LeaseExpiresAt,
		ScanFromBlock:                left.ScanFromBlock,
		ScanThroughBlock:             left.ScanThroughBlock,
		NextBlockNumber:              left.NextBlockNumber,
		DiscoveryCohortID:            "00000000-0000-4000-8000-000000000020",
		DiscoveryCohortConfigVersion: 2,
		IndependenceEvidenceSHA256:   scannerDigest(0xf1),
		IndependenceCheckedAt: scannerFixtureNow.Add(
			-time.Hour,
		),
		IndependenceValidUntil: scannerFixtureNow.Add(time.Hour),
		Sources: [2]DualSourceClaim{
			{
				Claim:       left,
				OperatorKey: "provider-a",
				TrustDomain: "a.example.com",
			},
			{
				Claim:       right,
				OperatorKey: "provider-b",
				TrustDomain: "b.example.com",
			},
		},
		ExpectedNetworkIdentity: left.ExpectedNetworkIdentity,
		TargetCount:             1,
		TargetFingerprintSHA256: scannerDigest(0xf2),
	}
	if err := claim.ValidateV2(4 << 20); err != nil {
		t.Fatalf("dual claim fixture invalid: %v", err)
	}
	return claim
}

func cloneDualClaim(claim DualClaim) DualClaim {
	result := claim
	for sourceIndex := range result.Sources {
		result.Sources[sourceIndex].CredentialFingerprint = append(
			[]byte(nil),
			claim.Sources[sourceIndex].CredentialFingerprint...,
		)
	}
	return result
}

func dualRunnerSources(
	t *testing.T,
	claim DualClaim,
) [2]*scannerSourceStub {
	t.Helper()

	count := int(claim.ScanThroughBlock - claim.ScanFromBlock + 1)
	leftBlocks := validScannerBlocks(
		t,
		claim.ScanFromBlock,
		count,
	)
	rightBlocks := make([]Block, len(leftBlocks))
	for index := range leftBlocks {
		rightBlocks[index] = leftBlocks[index].clone()
		rightBlocks[index].NetworkResponseSHA256 =
			scannerDigest(byte(0xb0 + index))
		rightBlocks[index].HeaderResponseSHA256 =
			scannerDigest(byte(0xc0 + index))
		rightBlocks[index].TransactionCountResponseSHA256 =
			scannerDigest(byte(0xd0 + index))
		rightBlocks[index].ReceiptsResponseSHA256 =
			scannerDigest(byte(0xe0 + index))
	}
	toMap := func(blocks []Block) map[uint64]Block {
		result := make(map[uint64]Block, len(blocks))
		for _, block := range blocks {
			result[block.Number] = block.clone()
		}
		return result
	}
	return [2]*scannerSourceStub{
		{
			latest: validScannerHead(
				claim.ScanThroughBlock+10,
				0x61,
			),
			solidified: validScannerHead(
				claim.ScanThroughBlock+8,
				0x62,
			),
			blocks: toMap(leftBlocks),
		},
		{
			latest: validScannerHead(
				claim.ScanThroughBlock+10,
				0x61,
			),
			solidified: validScannerHead(
				claim.ScanThroughBlock+8,
				0x62,
			),
			blocks: toMap(rightBlocks),
		},
	}
}

func headForBlock(block Block, digest byte) Head {
	return Head{
		Number:                block.Number,
		Hash:                  block.Hash,
		Timestamp:             block.Timestamp,
		NetworkIdentity:       block.NetworkIdentity,
		NetworkResponseSHA256: scannerDigest(digest),
		HeadResponseSHA256:    scannerDigest(digest + 1),
	}
}

func validDualRepository(
	t *testing.T,
	claim DualClaim,
) *dualRepositoryStub {
	t.Helper()
	target := validScannerTarget(t, 0x01, 60)
	failed := failedScannerResult(claim.Sources[0].Claim)
	return &dualRepositoryStub{
		claim:   &claim,
		targets: []WalletTarget{target},
		fail:    failed,
	}
}

func validDualFactory(
	claim DualClaim,
	sources [2]*scannerSourceStub,
) *dualSourceFactoryStub {
	return &dualSourceFactoryStub{
		sources: map[string]Source{
			claim.Sources[0].ProviderGroupID: sources[0],
			claim.Sources[1].ProviderGroupID: sources[1],
		},
		errs: make(map[string]error),
	}
}

func newDualTestRunner(
	t *testing.T,
	repository DualRepository,
	factory SourceFactory,
	blockWindow int,
	maxConcurrency int,
) *DualRunner {
	t.Helper()
	claim := validDualRunnerClaim(t, uint64(blockWindow))
	runner, err := NewDualRunner(
		repository,
		factory,
		RunnerOptions{
			Interval:         time.Second,
			RunTimeout:       3 * time.Second,
			BlockWindow:      blockWindow,
			MaxConcurrency:   maxConcurrency,
			MaxResponseBytes: 1 << 20,
			MaxCursorLag:     100,
			LeaseOwner:       claim.LeaseOwner,
			Now: func() time.Time {
				return scannerFixtureNow
			},
			Logger: slog.New(
				slog.NewTextHandler(io.Discard, nil),
			),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func committedDualResult(
	claim DualClaim,
	batch DualBatch,
	status string,
) DualCommitResult {
	cursorID := claim.CursorID
	generation := claim.LeaseGeneration
	union := int32(0)
	shared := int32(0)
	sourceAOnly := int32(0)
	sourceBOnly := int32(0)
	for _, block := range batch.Blocks {
		for _, event := range block.Transfers {
			union++
			if event.Status == DualTransferAgreed {
				shared++
			} else if event.SourceProviderGroupID ==
				claim.Sources[0].ProviderGroupID {
				sourceAOnly++
			} else {
				sourceBOnly++
			}
		}
	}
	inserted := union
	replayed := int32(0)
	probes := union * 2
	if status == "REPLAYED" {
		inserted = 0
		probes = 0
	}
	next := batch.ScanThroughBlock + 1
	comparison := string(batch.ComparisonStatus)
	return DualCommitResult{
		Status:                   status,
		CursorID:                 &cursorID,
		LeaseGeneration:          &generation,
		InsertedTransactionCount: &inserted,
		ReplayedTransactionCount: &replayed,
		InitializedProbeCount:    &probes,
		UnionEventCount:          &union,
		SharedEventCount:         &shared,
		SourceAOnlyEventCount:    &sourceAOnly,
		SourceBOnlyEventCount:    &sourceBOnly,
		ComparisonStatus:         &comparison,
		NextBlockNumber:          &next,
		ComparisonFingerprint:    scannerDigestSlice(0xf8),
	}
}

func conflictDualResult(
	claim DualClaim,
	status string,
	comparison string,
) DualCommitResult {
	cursorID := claim.CursorID
	generation := claim.LeaseGeneration
	zero := int32(0)
	return DualCommitResult{
		Status:                   status,
		CursorID:                 &cursorID,
		LeaseGeneration:          &generation,
		InsertedTransactionCount: &zero,
		ReplayedTransactionCount: &zero,
		InitializedProbeCount:    &zero,
		UnionEventCount:          &zero,
		SharedEventCount:         &zero,
		SourceAOnlyEventCount:    &zero,
		SourceBOnlyEventCount:    &zero,
		ComparisonStatus:         &comparison,
		ComparisonFingerprint:    scannerDigestSlice(0xf9),
	}
}
