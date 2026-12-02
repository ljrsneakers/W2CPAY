package chainscanner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

type dualCycleResult struct {
	cursorID             string
	committedBlock       uint64
	observedHead         uint64
	solidifiedHead       uint64
	insertedTransactions int
	replayedTransactions int
	initializedProbes    int
	comparisonStatus     DualComparisonStatus
	replayedWindow       bool
	conflictRecorded     bool
	noClaim              bool
	caughtUp             bool
	waitingPeer          bool
	historyFailureKind   string
	stale                bool
	providerFailed       bool
}

// DualRunner is the production V2 discovery scheduler. PostgreSQL fixes the
// two-source cohort and lease; the runner never chooses or substitutes a peer.
type DualRunner struct {
	repository DualRepository
	factory    SourceFactory
	options    RunnerOptions

	initialDone chan struct{}
	initialOnce sync.Once
	runState    atomic.Uint32

	mu       sync.RWMutex
	snapshot Snapshot
}

func NewDualRunner(
	repository DualRepository,
	factory SourceFactory,
	options RunnerOptions,
) (*DualRunner, error) {
	if isNilDependency(repository) ||
		isNilDependency(factory) ||
		options.Interval < time.Second ||
		options.Interval > time.Minute ||
		options.RunTimeout < time.Second ||
		options.RunTimeout > 30*time.Second ||
		options.BlockWindow < 1 ||
		options.BlockWindow > 100 ||
		options.MaxConcurrency < 1 ||
		options.MaxConcurrency > 16 ||
		options.MaxConcurrency > 2*options.BlockWindow ||
		options.MaxResponseBytes < 64<<10 ||
		options.MaxResponseBytes > 4<<20 ||
		options.MaxCursorLag < 1 ||
		options.MaxCursorLag > 1_000_000 ||
		options.Logger == nil {
		return nil, ErrInvalidConfiguration
	}
	if options.LeaseOwner == "" {
		identifier, err := newUUID()
		if err != nil {
			return nil, fmt.Errorf(
				"%w: generate dual lease owner",
				ErrInvalidConfiguration,
			)
		}
		options.LeaseOwner = identifier
	}
	if !validUUID(options.LeaseOwner) {
		return nil, ErrInvalidConfiguration
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &DualRunner{
		repository:  repository,
		factory:     factory,
		options:     options,
		initialDone: make(chan struct{}),
	}, nil
}

func (runner *DualRunner) InitialDone() <-chan struct{} {
	if runner == nil {
		return nil
	}
	return runner.initialDone
}

func (runner *DualRunner) Run(ctx context.Context) error {
	if runner == nil ||
		isNilDependency(runner.repository) ||
		isNilDependency(runner.factory) ||
		ctx == nil {
		return ErrInvalidConfiguration
	}
	if !runner.runState.CompareAndSwap(0, 1) {
		return errors.New("dual chain scanner runner is single-use")
	}
	defer runner.runState.Store(2)

	delay := time.Duration(0)
	for {
		if err := waitFor(ctx, delay); err != nil {
			runner.markInitialDone()
			return nil
		}
		result, err := runner.runCycle(ctx)
		runner.markInitialDone()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			kind := scannerFailureKind(err)
			runner.recordFailure(kind, result)
			runner.options.Logger.Error(
				"dual chain discovery cycle failed",
				slog.String("failure_kind", kind),
			)
			if errors.Is(err, ErrInvalidContract) ||
				errors.Is(err, ErrInvalidConfiguration) ||
				errors.Is(err, ErrDiscoveryConflict) {
				return fmt.Errorf(
					"fatal dual chain discovery cycle: %w",
					err,
				)
			}
		} else {
			switch {
			case result.noClaim:
				runner.recordNoClaim()
				runner.options.Logger.Info(
					"dual chain discovery cursor is not claimable",
				)
			case result.caughtUp:
				runner.recordCaughtUp(result)
				runner.options.Logger.Info(
					"both discovery peers are caught up",
				)
			case result.historyFailureKind != "":
				runner.recordFailure(
					result.historyFailureKind,
					result,
				)
				runner.options.Logger.Error(
					"dual discovery source violated committed history",
					slog.String(
						"failure_kind",
						result.historyFailureKind,
					),
				)
			case result.waitingPeer:
				runner.recordFailure("WAITING_PEER", result)
				runner.options.Logger.Warn(
					"dual chain discovery is waiting for its peer",
				)
			case result.stale:
				runner.recordFailure("STALE_LEASE", result)
				runner.options.Logger.Warn(
					"dual chain discovery lease became stale",
				)
			case result.providerFailed:
				runner.recordFailure("PROVIDER", result)
				runner.options.Logger.Warn(
					"dual chain discovery provider cycle failed",
				)
			default:
				runner.recordSuccess(result)
				runner.options.Logger.Info(
					"dual chain discovery window committed",
					slog.Uint64(
						"committed_block",
						result.committedBlock,
					),
					slog.String(
						"comparison_status",
						string(result.comparisonStatus),
					),
				)
			}
		}
		delay = runner.options.Interval
	}
}

func (runner *DualRunner) runCycle(
	parent context.Context,
) (dualCycleResult, error) {
	attemptedAt := runner.options.Now().UTC().Round(0)
	runner.mu.Lock()
	runner.snapshot.LastAttempt = attemptedAt
	runner.snapshot.NoClaim = false
	runner.mu.Unlock()

	ctx, cancel := context.WithTimeout(parent, runner.options.RunTimeout)
	defer cancel()
	leaseSeconds := int(
		(runner.options.RunTimeout +
			scanCompletionReserve +
			time.Second - 1) / time.Second,
	)
	leaseSeconds = max(
		5,
		min(leaseSeconds, int(maxScannerLease/time.Second)),
	)

	claim, err := runner.repository.ClaimDual(
		ctx,
		ScannerNameTRONUSDTDualMainnet,
		runner.options.LeaseOwner,
		leaseSeconds,
		runner.options.BlockWindow,
	)
	if err != nil {
		return dualCycleResult{}, err
	}
	if claim == nil {
		return dualCycleResult{noClaim: true}, nil
	}
	result := dualCycleResult{cursorID: claim.CursorID}
	if err := claim.ValidateV2(
		runner.options.MaxResponseBytes,
	); err != nil {
		return result, ErrInvalidContract
	}
	if !claim.LeaseExpiresAt.After(
		attemptedAt.Add(scanCompletionReserve),
	) {
		result.stale = true
		return result, nil
	}

	targets, err := runner.repository.ListTargetsDual(ctx, *claim)
	if err != nil {
		return result, err
	}
	if int64(len(targets)) != claim.TargetCount {
		return result, ErrInvalidContract
	}

	sources, sourceErrors := openDualSources(
		runner.factory,
		claim.Sources,
	)
	defer closeDualSources(sources)
	if sourceErrors[0] != nil || sourceErrors[1] != nil {
		return runner.completeProviderFailure(
			ctx,
			*claim,
			result,
			sourceErrors,
		)
	}

	heads, headErrors := loadDualHeads(ctx, sources)
	for sourceIndex := range heads {
		if headErrors[sourceIndex] == nil &&
			!validDualSourceHeads(
				attemptedAt,
				claim.Sources[sourceIndex].Claim,
				heads[sourceIndex],
			) {
			headErrors[sourceIndex] = tron.ErrInvalidRPCResponse
		}
	}
	if headErrors[0] != nil || headErrors[1] != nil {
		return runner.completeProviderFailure(
			ctx,
			*claim,
			result,
			headErrors,
		)
	}

	result.observedHead = min(
		heads[0].latest.Number,
		heads[1].latest.Number,
	)
	result.solidifiedHead = min(
		heads[0].solidified.Number,
		heads[1].solidified.Number,
	)
	if claim.HasCommittedHistory &&
		result.solidifiedHead < claim.LastCommittedThrough {
		result.historyFailureKind = "HEAD_REGRESSION"
		failErr := runner.failClaim(
			ctx,
			*claim,
			DualFailureSourceNone,
			"HEAD_REGRESSION",
			runner.options.Interval,
		)
		return result, failErr
	}
	if claim.HasCommittedHistory {
		for sourceIndex := range heads {
			if heads[sourceIndex].solidified.Number ==
				claim.LastCommittedThrough &&
				heads[sourceIndex].solidified.Hash !=
					claim.LastCommittedBlockHash {
				result.historyFailureKind =
					"BASELINE_HASH_MISMATCH"
				failErr := runner.failClaim(
					ctx,
					*claim,
					DualFailureSourceNone,
					result.historyFailureKind,
					runner.options.Interval,
				)
				return result, failErr
			}
		}
	}
	sourceBehind := [2]bool{
		heads[0].solidified.Number < claim.ScanFromBlock,
		heads[1].solidified.Number < claim.ScanFromBlock,
	}
	if sourceBehind[0] || sourceBehind[1] {
		code := "WAITING_PEER"
		if sourceBehind[0] && sourceBehind[1] {
			code = "HEAD_NOT_READY"
			result.caughtUp = true
		} else {
			result.waitingPeer = true
		}
		failErr := runner.failClaim(
			ctx,
			*claim,
			DualFailureSourceNone,
			code,
			runner.options.Interval,
		)
		return result, failErr
	}

	scanThrough := min(
		claim.ScanThroughBlock,
		heads[0].solidified.Number,
		heads[1].solidified.Number,
	)
	blocks, scanErrors := runner.scanDualBlocks(
		ctx,
		sources,
		claim.ScanFromBlock,
		scanThrough,
	)
	if scanErrors[0] != nil || scanErrors[1] != nil {
		return runner.completeProviderFailure(
			ctx,
			*claim,
			result,
			scanErrors,
		)
	}
	for sourceIndex := range blocks {
		if !validProviderTimeline(
			attemptedAt,
			heads[sourceIndex].latest,
			heads[sourceIndex].solidified,
			blocks[sourceIndex],
		) {
			scanErrors[sourceIndex] = tron.ErrInvalidRPCResponse
		}
	}
	if scanErrors[0] != nil || scanErrors[1] != nil {
		return runner.completeProviderFailure(
			ctx,
			*claim,
			result,
			scanErrors,
		)
	}

	var filtered [2][]Block
	for sourceIndex := range blocks {
		filtered[sourceIndex], err = SortAndFilterTransfers(
			blocks[sourceIndex],
			targets,
		)
		if err != nil {
			failErr := runner.failClaim(
				ctx,
				*claim,
				DualFailureSourceNone,
				"SCANNER_CONTRACT",
				runner.options.Interval,
			)
			return result, errors.Join(err, failErr)
		}
	}

	batchID, err := newUUID()
	if err != nil {
		return result, ErrInvalidConfiguration
	}
	observations := [2]SourceObservation{}
	for sourceIndex := range observations {
		observations[sourceIndex] = SourceObservation{
			Claim: claim.Sources[sourceIndex].Claim,
			Batch: Batch{
				BatchID:          batchID,
				LatestHead:       heads[sourceIndex].latest,
				SolidifiedHead:   heads[sourceIndex].solidified,
				ScanFromBlock:    claim.ScanFromBlock,
				ScanThroughBlock: scanThrough,
				Blocks:           filtered[sourceIndex],
			},
		}
	}

	batch, comparisonErr := FitDualObservationsToBudget(
		attemptedAt,
		observations[0],
		observations[1],
		DefaultDualObservationBudget(),
	)
	if comparisonErr != nil &&
		!errors.Is(comparisonErr, ErrDiscoveryConflict) {
		code := "SCANNER_CONTRACT"
		if errors.Is(
			comparisonErr,
			ErrDualObservationBudgetExceeded,
		) {
			code = "COMMIT_BUDGET_EXCEEDED"
		}
		failErr := runner.failClaim(
			ctx,
			*claim,
			DualFailureSourceNone,
			code,
			runner.options.Interval,
		)
		if errors.Is(comparisonErr, ErrInvalidContract) {
			return result, errors.Join(
				ErrInvalidContract,
				failErr,
			)
		}
		result.providerFailed = true
		return result, failErr
	}

	commitResult, err := runner.repository.CommitDual(
		ctx,
		*claim,
		batch,
	)
	if err != nil {
		return result, err
	}
	switch commitResult.Status {
	case "COMMITTED", "REPLAYED":
		if errors.Is(comparisonErr, ErrDiscoveryConflict) ||
			batch.ComparisonStatus == DualComparisonConflict ||
			commitResult.ComparisonStatus == nil ||
			*commitResult.ComparisonStatus !=
				string(batch.ComparisonStatus) {
			return result, ErrInvalidContract
		}
		result.committedBlock = batch.ScanThroughBlock
		result.comparisonStatus = batch.ComparisonStatus
		result.replayedWindow = commitResult.Status == "REPLAYED"
		result.insertedTransactions = int(
			valueOrZero(commitResult.InsertedTransactionCount),
		)
		result.replayedTransactions = int(
			valueOrZero(commitResult.ReplayedTransactionCount),
		)
		result.initializedProbes = int(
			valueOrZero(commitResult.InitializedProbeCount),
		)
		return result, nil
	case "RECORDED_CONFLICT", "REPLAYED_CONFLICT", "CONFLICT":
		result.conflictRecorded =
			commitResult.Status == "RECORDED_CONFLICT" ||
				commitResult.Status == "REPLAYED_CONFLICT"
		return result, ErrDiscoveryConflict
	case "STALE_LEASE", "STALE_CONFIG":
		result.stale = true
		return result, nil
	case "INVALID_ARGUMENT":
		return result, ErrInvalidContract
	default:
		return result, ErrInvalidContract
	}
}

type dualSourceHeads struct {
	latest     Head
	solidified Head
}

func openDualSources(
	factory SourceFactory,
	claims [2]DualSourceClaim,
) ([2]Source, [2]error) {
	var sources [2]Source
	var errs [2]error
	var wait sync.WaitGroup
	for sourceIndex := range claims {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			source, err := factory.Open(claims[index].Claim)
			if err == nil && isNilDependency(source) {
				err = ErrInvalidConfiguration
			}
			sources[index] = source
			errs[index] = err
		}(sourceIndex)
	}
	wait.Wait()
	return sources, errs
}

func closeDualSources(sources [2]Source) {
	for _, source := range sources {
		if !isNilDependency(source) {
			source.CloseIdleConnections()
		}
	}
}

func loadDualHeads(
	ctx context.Context,
	sources [2]Source,
) ([2]dualSourceHeads, [2]error) {
	var heads [2]dualSourceHeads
	var errs [2]error
	var wait sync.WaitGroup
	for sourceIndex := range sources {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			latest, err := sources[index].LatestHead(ctx)
			if err != nil {
				errs[index] = err
				return
			}
			solidified, err := sources[index].SolidifiedHead(ctx)
			if err != nil {
				errs[index] = err
				return
			}
			heads[index] = dualSourceHeads{
				latest:     latest,
				solidified: solidified,
			}
		}(sourceIndex)
	}
	wait.Wait()
	return heads, errs
}

func validDualSourceHeads(
	now time.Time,
	claim Claim,
	heads dualSourceHeads,
) bool {
	return heads.latest.Valid() &&
		heads.solidified.Valid() &&
		heads.latest.NetworkIdentity ==
			claim.ExpectedNetworkIdentity &&
		heads.solidified.NetworkIdentity ==
			claim.ExpectedNetworkIdentity &&
		heads.solidified.Number <= heads.latest.Number &&
		validProviderTimeline(
			now,
			heads.latest,
			heads.solidified,
			nil,
		)
}

func (runner *DualRunner) scanDualBlocks(
	ctx context.Context,
	sources [2]Source,
	from uint64,
	through uint64,
) ([2][]Block, [2]error) {
	var blocks [2][]Block
	var errs [2]error
	if ctx == nil ||
		isNilDependency(sources[0]) ||
		isNilDependency(sources[1]) ||
		from < 1 ||
		through < from ||
		through-from+1 > maxCommitBlocks {
		errs[0] = ErrInvalidConfiguration
		errs[1] = ErrInvalidConfiguration
		return blocks, errs
	}

	count := int(through - from + 1)
	for sourceIndex := range blocks {
		blocks[sourceIndex] = make([]Block, count)
	}
	type scanJob struct {
		sourceIndex int
		blockIndex  int
	}
	type scanResult struct {
		scanJob
		block Block
		err   error
	}

	jobCount := count * len(sources)
	jobs := make(chan scanJob)
	results := make(chan scanResult, jobCount)
	workerCount := min(runner.options.MaxConcurrency, jobCount)
	var workers sync.WaitGroup
	for worker := 0; worker < workerCount; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range jobs {
				height := from + uint64(job.blockIndex)
				block, err := sources[job.sourceIndex].ScanBlock(
					ctx,
					height,
				)
				if err == nil &&
					(!block.Valid() || block.Number != height) {
					err = tron.ErrInvalidRPCResponse
				}
				// The channel is bounded to the exact job count, so this
				// cannot block. Always retain the provider-specific result
				// even if the shared deadline fires at the same instant.
				results <- scanResult{
					scanJob: job,
					block:   block,
					err:     err,
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for blockIndex := 0; blockIndex < count; blockIndex++ {
			for sourceIndex := range sources {
				select {
				case jobs <- scanJob{
					sourceIndex: sourceIndex,
					blockIndex:  blockIndex,
				}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	go func() {
		workers.Wait()
		close(results)
	}()

	received := [2]int{}
	for result := range results {
		received[result.sourceIndex]++
		if result.err != nil {
			if errs[result.sourceIndex] == nil {
				errs[result.sourceIndex] = result.err
			}
			continue
		}
		blocks[result.sourceIndex][result.blockIndex] =
			result.block.clone()
	}
	for sourceIndex := range sources {
		if received[sourceIndex] != count &&
			errs[sourceIndex] == nil {
			if ctx.Err() != nil {
				errs[sourceIndex] = ctx.Err()
			} else {
				errs[sourceIndex] = ErrProviderUnavailable
			}
		}
	}
	return blocks, errs
}

func (runner *DualRunner) completeProviderFailure(
	ctx context.Context,
	claim DualClaim,
	result dualCycleResult,
	providerErrors [2]error,
) (dualCycleResult, error) {
	source := failedDualSource(providerErrors)
	code, fatal := dualProviderFailureCode(providerErrors)
	failErr := runner.failClaim(
		ctx,
		claim,
		source,
		code,
		runner.options.Interval,
	)
	result.providerFailed = true
	if fatal {
		return result, errors.Join(ErrInvalidContract, failErr)
	}
	return result, failErr
}

func failedDualSource(providerErrors [2]error) DualFailureSource {
	switch {
	case providerErrors[0] != nil && providerErrors[1] != nil:
		return DualFailureSourceBoth
	case providerErrors[0] != nil:
		return DualFailureSourceA
	case providerErrors[1] != nil:
		return DualFailureSourceB
	default:
		return DualFailureSourceNone
	}
}

func dualProviderFailureCode(
	providerErrors [2]error,
) (string, bool) {
	var codes [2]string
	var fatal [2]bool
	for sourceIndex, providerErr := range providerErrors {
		if providerErr != nil {
			codes[sourceIndex], fatal[sourceIndex] =
				providerFailureCode(providerErr)
		}
	}
	if providerErrors[0] != nil && providerErrors[1] != nil {
		if codes[0] == codes[1] {
			return codes[0], fatal[0] || fatal[1]
		}
		return "MULTIPLE_PROVIDER_FAILURES", fatal[0] || fatal[1]
	}
	if providerErrors[0] != nil {
		return codes[0], fatal[0]
	}
	if providerErrors[1] != nil {
		return codes[1], fatal[1]
	}
	return "PROVIDER_UNAVAILABLE", false
}

func (runner *DualRunner) failClaim(
	ctx context.Context,
	claim DualClaim,
	source DualFailureSource,
	code string,
	retryAfter time.Duration,
) error {
	result, err := runner.repository.FailDual(
		ctx,
		claim,
		source,
		Failure{Code: code, RetryAfter: retryAfter},
	)
	if err != nil {
		return err
	}
	switch result.Status {
	case "FAILED", "STALE_LEASE":
		return nil
	case "INVALID_ARGUMENT":
		return ErrInvalidContract
	default:
		return ErrInvalidContract
	}
}

func (runner *DualRunner) Check(ctx context.Context) error {
	if runner == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	snapshot := runner.Snapshot()
	if snapshot.LastSuccess.IsZero() {
		return errors.New(
			"dual chain discovery has not committed a complete window",
		)
	}
	age := runner.options.Now().Sub(snapshot.LastSuccess)
	if age < 0 {
		return errors.New(
			"dual chain discovery success time is in the future",
		)
	}
	if age > 2*runner.options.Interval+runner.options.RunTimeout {
		return errors.New("dual chain discovery success is stale")
	}
	if snapshot.ConsecutiveFailure > 0 {
		return errors.New(
			"dual chain discovery has failed since its last complete window",
		)
	}
	if snapshot.LastComparisonStatus ==
		string(DualComparisonDisputed) {
		return errors.New(
			"dual chain discovery committed disputed evidence",
		)
	}
	if snapshot.LastCursorLag > runner.options.MaxCursorLag {
		return errors.New(
			"dual chain discovery cursor lag exceeds its limit",
		)
	}
	return nil
}

func (runner *DualRunner) Snapshot() Snapshot {
	if runner == nil {
		return Snapshot{}
	}
	runner.mu.RLock()
	defer runner.mu.RUnlock()
	return runner.snapshot
}

func (runner *DualRunner) recordSuccess(result dualCycleResult) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastSuccess = runner.options.Now().UTC().Round(0)
	runner.snapshot.ConsecutiveFailure = 0
	runner.snapshot.LastFailureKind = ""
	runner.snapshot.LastCursorID = result.cursorID
	runner.snapshot.LastCommittedBlock = result.committedBlock
	runner.snapshot.LastObservedHead = result.observedHead
	runner.snapshot.LastSolidifiedHead = result.solidifiedHead
	if result.observedHead > result.committedBlock {
		runner.snapshot.LastCursorLag =
			result.observedHead - result.committedBlock
	} else {
		runner.snapshot.LastCursorLag = 0
	}
	runner.snapshot.InsertedTransactions =
		result.insertedTransactions
	runner.snapshot.ReplayedTransactions =
		result.replayedTransactions
	runner.snapshot.InitializedProbes = result.initializedProbes
	runner.snapshot.LastComparisonStatus =
		string(result.comparisonStatus)
	runner.snapshot.NoClaim = false
}

func (runner *DualRunner) recordFailure(
	kind string,
	result dualCycleResult,
) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.ConsecutiveFailure++
	runner.snapshot.LastFailureKind = kind
	if result.cursorID != "" {
		runner.snapshot.LastCursorID = result.cursorID
	}
	if result.observedHead != 0 {
		runner.snapshot.LastObservedHead = result.observedHead
	}
	if result.solidifiedHead != 0 {
		runner.snapshot.LastSolidifiedHead = result.solidifiedHead
	}
	runner.snapshot.NoClaim = false
}

func (runner *DualRunner) recordNoClaim() {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.NoClaim = true
}

func (runner *DualRunner) recordCaughtUp(result dualCycleResult) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastCursorID = result.cursorID
	runner.snapshot.LastObservedHead = result.observedHead
	runner.snapshot.LastSolidifiedHead = result.solidifiedHead
	if result.observedHead > runner.snapshot.LastCommittedBlock {
		runner.snapshot.LastCursorLag =
			result.observedHead - runner.snapshot.LastCommittedBlock
	} else {
		runner.snapshot.LastCursorLag = 0
	}
	runner.snapshot.NoClaim = false
	if runner.snapshot.LastSuccess.IsZero() {
		return
	}
	runner.snapshot.LastSuccess = runner.options.Now().UTC().Round(0)
	runner.snapshot.ConsecutiveFailure = 0
	runner.snapshot.LastFailureKind = ""
}

func (runner *DualRunner) markInitialDone() {
	runner.initialOnce.Do(func() {
		close(runner.initialDone)
	})
}
