package chainscanner

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

const (
	scanCompletionReserve = time.Second
	maxScannerLease       = 300 * time.Second
)

type RunnerOptions struct {
	Interval         time.Duration
	RunTimeout       time.Duration
	BlockWindow      int
	MaxConcurrency   int
	MaxResponseBytes int
	MaxCursorLag     uint64
	LeaseOwner       string
	Now              func() time.Time
	Logger           *slog.Logger
}

type Snapshot struct {
	LastAttempt          time.Time
	LastSuccess          time.Time
	ConsecutiveFailure   uint64
	LastFailureKind      string
	LastCursorID         string
	LastCommittedBlock   uint64
	LastObservedHead     uint64
	LastSolidifiedHead   uint64
	LastCursorLag        uint64
	InsertedTransactions int
	ReplayedTransactions int
	InitializedProbes    int
	LastComparisonStatus string
	NoClaim              bool
}

type cycleResult struct {
	cursorID             string
	committedBlock       uint64
	observedHead         uint64
	solidifiedHead       uint64
	insertedTransactions int
	replayedTransactions int
	initializedProbes    int
	replayedWindow       bool
	noClaim              bool
	caughtUp             bool
	stale                bool
	providerFailed       bool
}

type Runner struct {
	repository Repository
	factory    SourceFactory
	options    RunnerOptions

	initialDone chan struct{}
	initialOnce sync.Once
	runState    atomic.Uint32

	mu       sync.RWMutex
	snapshot Snapshot
}

func NewRunner(
	repository Repository,
	factory SourceFactory,
	options RunnerOptions,
) (*Runner, error) {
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
		options.MaxConcurrency > options.BlockWindow ||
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
				"%w: generate lease owner",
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
	return &Runner{
		repository:  repository,
		factory:     factory,
		options:     options,
		initialDone: make(chan struct{}),
	}, nil
}

func (runner *Runner) InitialDone() <-chan struct{} {
	if runner == nil {
		return nil
	}
	return runner.initialDone
}

func (runner *Runner) Run(ctx context.Context) error {
	if runner == nil ||
		isNilDependency(runner.repository) ||
		isNilDependency(runner.factory) ||
		ctx == nil {
		return ErrInvalidConfiguration
	}
	if !runner.runState.CompareAndSwap(0, 1) {
		return errors.New("chain scanner runner is single-use")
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
				"chain discovery cycle failed",
				slog.String("failure_kind", kind),
			)
			if errors.Is(err, ErrInvalidContract) ||
				errors.Is(err, ErrInvalidConfiguration) ||
				errors.Is(err, ErrDiscoveryConflict) {
				return fmt.Errorf("fatal chain discovery cycle: %w", err)
			}
		} else if result.noClaim {
			runner.recordNoClaim()
			runner.options.Logger.Info(
				"chain discovery cursor is not currently claimable",
			)
		} else if result.caughtUp {
			runner.recordCaughtUp(result)
			runner.options.Logger.Info(
				"chain discovery is caught up to the solidified head",
				slog.Uint64(
					"observed_head",
					result.observedHead,
				),
				slog.Uint64(
					"solidified_head",
					result.solidifiedHead,
				),
			)
		} else if result.stale {
			runner.recordFailure("STALE_LEASE", result)
			runner.options.Logger.Warn(
				"chain discovery lease became stale",
			)
		} else if result.providerFailed {
			runner.recordFailure("PROVIDER", result)
			runner.options.Logger.Warn(
				"chain discovery provider cycle failed",
			)
		} else {
			runner.recordSuccess(result)
			runner.options.Logger.Info(
				"chain discovery window committed",
				slog.Uint64(
					"committed_block",
					result.committedBlock,
				),
				slog.Uint64(
					"observed_head",
					result.observedHead,
				),
				slog.Int(
					"inserted_transaction_count",
					result.insertedTransactions,
				),
				slog.Int(
					"replayed_transaction_count",
					result.replayedTransactions,
				),
				slog.Int(
					"initialized_probe_count",
					result.initializedProbes,
				),
			)
		}
		delay = runner.options.Interval
	}
}

func (runner *Runner) runCycle(
	parent context.Context,
) (cycleResult, error) {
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
	leaseSeconds = max(5, min(leaseSeconds, int(maxScannerLease/time.Second)))

	claim, err := runner.repository.Claim(
		ctx,
		ScannerNameTRONUSDTMainnet,
		runner.options.LeaseOwner,
		leaseSeconds,
		runner.options.BlockWindow,
	)
	if err != nil {
		return cycleResult{}, err
	}
	if claim == nil {
		return cycleResult{noClaim: true}, nil
	}
	result := cycleResult{cursorID: claim.CursorID}
	if err := claim.ValidateV1(
		runner.options.MaxResponseBytes,
	); err != nil {
		failErr := runner.failClaim(
			ctx,
			*claim,
			"INVALID_PROVIDER_CONFIG",
			runner.options.Interval,
		)
		return result, errors.Join(ErrInvalidContract, failErr)
	}
	if !claim.LeaseExpiresAt.After(
		attemptedAt.Add(scanCompletionReserve),
	) {
		return cycleResult{cursorID: claim.CursorID, stale: true}, nil
	}

	var targets []WalletTarget
	if fenced, ok := runner.repository.(ClaimTargetRepository); ok {
		targets, err = fenced.ListTargetsForClaim(ctx, *claim)
	} else {
		targets, err = runner.repository.ListTargets(ctx, claim.ChainAssetID)
	}
	if err != nil {
		return result, err
	}
	source, err := runner.factory.Open(*claim)
	if err != nil {
		failErr := runner.failClaim(
			ctx,
			*claim,
			"INVALID_PROVIDER_CONFIG",
			runner.options.Interval,
		)
		return result, errors.Join(ErrInvalidConfiguration, failErr)
	}
	defer source.CloseIdleConnections()

	latestHead, err := source.LatestHead(ctx)
	if err != nil {
		return runner.completeProviderFailure(ctx, *claim, result, err)
	}
	if !latestHead.Valid() {
		return runner.completeProviderFailure(
			ctx,
			*claim,
			result,
			tron.ErrInvalidRPCResponse,
		)
	}
	solidifiedHead, err := source.SolidifiedHead(ctx)
	if err != nil {
		return runner.completeProviderFailure(ctx, *claim, result, err)
	}
	if !solidifiedHead.Valid() ||
		solidifiedHead.NetworkIdentity != latestHead.NetworkIdentity ||
		solidifiedHead.Number > latestHead.Number ||
		!validProviderTimeline(
			attemptedAt,
			latestHead,
			solidifiedHead,
			nil,
		) {
		return runner.completeProviderFailure(
			ctx,
			*claim,
			result,
			tron.ErrInvalidRPCResponse,
		)
	}
	result.observedHead = latestHead.Number
	result.solidifiedHead = solidifiedHead.Number

	if solidifiedHead.Number < claim.ScanFromBlock {
		failErr := runner.failClaim(
			ctx,
			*claim,
			"HEAD_NOT_READY",
			runner.options.Interval,
		)
		// Reaching the solidified head is normal steady-state idle behavior,
		// not evidence that the provider or last committed cursor is unhealthy.
		result.caughtUp = true
		return result, failErr
	}
	scanThrough := min(
		claim.ScanThroughBlock,
		solidifiedHead.Number,
	)
	blocks, err := runner.scanBlocks(
		ctx,
		source,
		claim.ScanFromBlock,
		scanThrough,
	)
	if err != nil {
		return runner.completeProviderFailure(ctx, *claim, result, err)
	}
	if !validProviderTimeline(
		attemptedAt,
		latestHead,
		solidifiedHead,
		blocks,
	) {
		return runner.completeProviderFailure(
			ctx,
			*claim,
			result,
			tron.ErrInvalidRPCResponse,
		)
	}
	filtered, err := SortAndFilterTransfers(blocks, targets)
	if err != nil {
		failErr := runner.failClaim(
			ctx,
			*claim,
			"SCANNER_CONTRACT",
			runner.options.Interval,
		)
		return result, errors.Join(err, failErr)
	}

	batchID, err := newUUID()
	if err != nil {
		return result, ErrInvalidConfiguration
	}
	batch := Batch{
		BatchID:          batchID,
		LatestHead:       latestHead,
		SolidifiedHead:   solidifiedHead,
		ScanFromBlock:    claim.ScanFromBlock,
		ScanThroughBlock: scanThrough,
		Blocks:           filtered,
	}
	if err := batch.ValidateV1(*claim); err != nil {
		failErr := runner.failClaim(
			ctx,
			*claim,
			"SCANNER_CONTRACT",
			runner.options.Interval,
		)
		return result, errors.Join(err, failErr)
	}
	batch, err = fitBatchToCommitBudget(batch, *claim)
	if err != nil {
		if errors.Is(err, ErrCommitBudgetExceeded) {
			return runner.completeProviderFailure(
				ctx,
				*claim,
				result,
				err,
			)
		}
		failErr := runner.failClaim(
			ctx,
			*claim,
			"SCANNER_CONTRACT",
			runner.options.Interval,
		)
		return result, errors.Join(err, failErr)
	}
	commitResult, err := runner.repository.Commit(ctx, *claim, batch)
	if err != nil {
		return result, err
	}
	switch commitResult.Status {
	case "COMMITTED", "REPLAYED":
		result.committedBlock = batch.ScanThroughBlock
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
	case "STALE_LEASE", "STALE_CONFIG":
		result.stale = true
		return result, nil
	case "CONFLICT":
		return result, ErrDiscoveryConflict
	case "INVALID_ARGUMENT":
		return result, ErrInvalidContract
	default:
		return result, ErrInvalidContract
	}
}

func (runner *Runner) scanBlocks(
	ctx context.Context,
	source Source,
	from uint64,
	through uint64,
) ([]Block, error) {
	if ctx == nil ||
		isNilDependency(source) ||
		from < 1 ||
		through < from ||
		through-from+1 > maxCommitBlocks {
		return nil, ErrInvalidConfiguration
	}
	count := int(through - from + 1)
	blocks := make([]Block, count)
	type scanResult struct {
		index int
		block Block
		err   error
	}
	jobs := make(chan int)
	results := make(chan scanResult, count)
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	workerCount := min(runner.options.MaxConcurrency, count)
	var workers sync.WaitGroup
	for worker := 0; worker < workerCount; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for index := range jobs {
				if err := scanCtx.Err(); err != nil {
					return
				}
				height := from + uint64(index)
				block, err := source.ScanBlock(scanCtx, height)
				if err != nil {
					select {
					case results <- scanResult{index: index, err: err}:
					case <-scanCtx.Done():
					}
					cancel()
					return
				}
				if !block.Valid() || block.Number != height {
					select {
					case results <- scanResult{
						index: index,
						err:   tron.ErrInvalidRPCResponse,
					}:
					case <-scanCtx.Done():
					}
					cancel()
					return
				}
				select {
				case results <- scanResult{index: index, block: block}:
				case <-scanCtx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for index := 0; index < count; index++ {
			select {
			case jobs <- index:
			case <-scanCtx.Done():
				return
			}
		}
	}()
	go func() {
		workers.Wait()
		close(results)
	}()

	received := 0
	var firstErr error
	for result := range results {
		if result.err != nil {
			if firstErr == nil {
				firstErr = result.err
			}
			continue
		}
		blocks[result.index] = result.block.clone()
		received++
	}
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if received != count {
		return nil, ErrProviderUnavailable
	}
	return blocks, nil
}

func (runner *Runner) completeProviderFailure(
	ctx context.Context,
	claim Claim,
	result cycleResult,
	providerErr error,
) (cycleResult, error) {
	code, fatal := providerFailureCode(providerErr)
	failErr := runner.failClaim(
		ctx,
		claim,
		code,
		runner.options.Interval,
	)
	result.providerFailed = true
	if fatal {
		return result, errors.Join(ErrInvalidContract, failErr)
	}
	return result, failErr
}

func (runner *Runner) failClaim(
	ctx context.Context,
	claim Claim,
	code string,
	retryAfter time.Duration,
) error {
	result, err := runner.repository.Fail(
		ctx,
		claim,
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

func providerFailureCode(err error) (string, bool) {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "PROVIDER_TIMEOUT", false
	case errors.Is(err, context.Canceled):
		return "PROVIDER_CANCELED", false
	case errors.Is(err, tron.ErrRPCWrongNetwork):
		return "WRONG_NETWORK", true
	case errors.Is(err, tron.ErrInvalidRPCConfiguration):
		return "INVALID_PROVIDER_CONFIG", true
	case errors.Is(err, tron.ErrInvalidRPCResponse):
		return "INVALID_PROVIDER_RESPONSE", false
	case errors.Is(err, tron.ErrRPCRequestFailed):
		return "PROVIDER_NETWORK", false
	case errors.Is(err, ErrCommitBudgetExceeded):
		return "COMMIT_BUDGET_EXCEEDED", false
	}
	var statusError *tron.RPCStatusError
	if errors.As(err, &statusError) {
		switch {
		case statusError.StatusCode == 429:
			return "PROVIDER_RATE_LIMITED", false
		case statusError.StatusCode >= 500:
			return "PROVIDER_UPSTREAM", false
		case statusError.StatusCode >= 300 &&
			statusError.StatusCode <= 399:
			return "PROVIDER_REDIRECT", true
		default:
			return "PROVIDER_REJECTED", false
		}
	}
	return "PROVIDER_UNAVAILABLE", false
}

func (runner *Runner) Check(ctx context.Context) error {
	if runner == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	snapshot := runner.Snapshot()
	if snapshot.LastSuccess.IsZero() {
		return errors.New(
			"chain discovery has not committed a complete window",
		)
	}
	age := runner.options.Now().Sub(snapshot.LastSuccess)
	if age < 0 {
		return errors.New("chain discovery success time is in the future")
	}
	if age > 2*runner.options.Interval+runner.options.RunTimeout {
		return errors.New("chain discovery success is stale")
	}
	if snapshot.ConsecutiveFailure > 0 {
		return errors.New(
			"chain discovery has failed since its last complete window",
		)
	}
	if snapshot.LastCursorLag > runner.options.MaxCursorLag {
		return errors.New("chain discovery cursor lag exceeds its limit")
	}
	return nil
}

func (runner *Runner) Snapshot() Snapshot {
	if runner == nil {
		return Snapshot{}
	}
	runner.mu.RLock()
	defer runner.mu.RUnlock()
	return runner.snapshot
}

func (runner *Runner) recordSuccess(result cycleResult) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastSuccess = runner.options.Now().UTC().Round(0)
	runner.snapshot.ConsecutiveFailure = 0
	runner.snapshot.LastFailureKind = ""
	runner.snapshot.LastCursorID = result.cursorID
	runner.snapshot.LastCommittedBlock = result.committedBlock
	runner.snapshot.LastObservedHead = result.observedHead
	runner.snapshot.LastSolidifiedHead = result.solidifiedHead
	runner.snapshot.LastCursorLag =
		result.observedHead - result.committedBlock
	runner.snapshot.InsertedTransactions =
		result.insertedTransactions
	runner.snapshot.ReplayedTransactions =
		result.replayedTransactions
	runner.snapshot.InitializedProbes = result.initializedProbes
	runner.snapshot.NoClaim = false
}

func (runner *Runner) recordFailure(
	kind string,
	result cycleResult,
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

func (runner *Runner) recordNoClaim() {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.NoClaim = true
}

func (runner *Runner) recordCaughtUp(result cycleResult) {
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

	// A head-only observation may keep an already-proven scanner healthy, but
	// it can never establish initial health without one complete commit.
	if runner.snapshot.LastSuccess.IsZero() {
		return
	}
	runner.snapshot.LastSuccess = runner.options.Now().UTC().Round(0)
	runner.snapshot.ConsecutiveFailure = 0
	runner.snapshot.LastFailureKind = ""
}

func (runner *Runner) markInitialDone() {
	runner.initialOnce.Do(func() {
		close(runner.initialDone)
	})
}

func newUUID() (string, error) {
	var raw [16]byte
	if _, err := cryptorand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"%x-%x-%x-%x-%x",
		raw[0:4],
		raw[4:6],
		raw[6:8],
		raw[8:10],
		raw[10:16],
	), nil
}

func waitFor(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func scannerFailureKind(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "TIMEOUT"
	case errors.Is(err, context.Canceled):
		return "CANCELED"
	case errors.Is(err, ErrDiscoveryConflict):
		return "CHAIN_CONFLICT"
	case errors.Is(err, ErrInvalidContract):
		return "DATABASE_CONTRACT"
	case errors.Is(err, ErrInvalidConfiguration):
		return "CONFIGURATION"
	case errors.Is(err, ErrDatabaseUnavailable):
		return "DATABASE"
	default:
		return "INTERNAL"
	}
}

func valueOrZero(value *int32) int32 {
	if value == nil {
		return 0
	}
	return *value
}
