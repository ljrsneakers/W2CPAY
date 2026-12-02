package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
	"github.com/w2cpay/w2c-crypto-pay/internal/ratehttp"
	"github.com/w2cpay/w2c-crypto-pay/internal/rateingestor"
	"github.com/w2cpay/w2c-crypto-pay/internal/rateproviders"
	"github.com/w2cpay/w2c-crypto-pay/internal/rates"
)

const (
	coinbaseExchangeRateHost    = "api.exchange.coinbase.com"
	krakenSpotRateHost          = "api.kraken.com"
	rateDatabaseCloseTimeout    = 2 * time.Second
	rateMaximumCircuitCooldown  = 30 * time.Minute
	rateBackendFailureThreshold = 1
)

var (
	errRateInitialCyclePending = errors.New(
		"rate ingestion initial cycle has not completed",
	)
	errRateRunnerStopped = errors.New(
		"rate ingestion scheduler stopped unexpectedly",
	)
	errRateHeartbeatStopped = errors.New(
		"rate ingestion heartbeat stopped unexpectedly",
	)
)

type rateHTTPClientFactory func(
	connectTimeout time.Duration,
	responseHeaderTimeout time.Duration,
) (rateproviders.HTTPDoer, error)

// rateCollector is the composition boundary between database-authoritative
// claims and provider-neutral observations. It intentionally retains no
// provider, endpoint, credential reference, or dependency error between calls.
type rateCollector struct {
	now           func() time.Time
	newHTTPClient rateHTTPClientFactory
}

func newRateCollector(
	now func() time.Time,
	newHTTPClient rateHTTPClientFactory,
) (*rateCollector, error) {
	if now == nil {
		now = time.Now
	}
	if newHTTPClient == nil {
		return nil, rateingestor.ErrInvalidConfiguration
	}
	return &rateCollector{
		now:           now,
		newHTTPClient: newHTTPClient,
	}, nil
}

func (collector *rateCollector) Collect(
	ctx context.Context,
	claim rateingestor.Claim,
) (rateingestor.Sample, *rateingestor.Failure) {
	if collector == nil ||
		collector.now == nil ||
		collector.newHTTPClient == nil ||
		ctx == nil {
		return rateingestor.Sample{}, permanentRateFailure(
			"COLLECTOR_CONFIG",
		)
	}
	if err := ctx.Err(); err != nil {
		return rateingestor.Sample{}, classifyRateProviderFailure(err)
	}

	pair, err := rates.NewPair(
		claim.PaymentAsset,
		claim.PricingCurrencyCode,
	)
	if err != nil {
		return rateingestor.Sample{}, permanentRateFailure(
			"INVALID_PROVIDER_CONFIG",
		)
	}
	scope, err := rates.NewPairScope(
		claim.ProviderPairConfigID,
		int64(claim.ProviderPairConfigVersion),
		pair,
	)
	if err != nil {
		return rateingestor.Sample{}, permanentRateFailure(
			"INVALID_PROVIDER_CONFIG",
		)
	}

	providerConfig := rateproviders.Config{
		ProviderCode:     rateproviders.ProviderCode(claim.ProviderCode),
		Scope:            scope,
		PairMetadata:     append([]byte(nil), claim.PairMetadata...),
		Validity:         minDuration(claim.MaxValidity, claim.MaxObservationAge),
		MaxResponseBytes: int64(claim.MaxResponseBytes),
		Now:              collector.now,
	}
	var sourceKind rates.SourceKind
	switch claim.ProviderType {
	case "MARKET_API":
		if claim.EndpointURI == nil {
			return rateingestor.Sample{}, permanentRateFailure(
				"INVALID_PROVIDER_CONFIG",
			)
		}
		client, clientErr := collector.newHTTPClient(
			claim.ConnectTimeout,
			claim.RequestTimeout,
		)
		if clientErr != nil {
			return rateingestor.Sample{}, permanentRateFailure(
				"HTTP_CLIENT_CONFIG",
			)
		}
		if idleCloser, ok := client.(interface{ CloseIdleConnections() }); ok {
			defer idleCloser.CloseIdleConnections()
		}
		providerConfig.EndpointURI = *claim.EndpointURI
		providerConfig.Doer = client
		sourceKind = rates.SourceMarket
	case "MANUAL_FIXED":
		if claim.FixedRate == nil {
			return rateingestor.Sample{}, permanentRateFailure(
				"INVALID_PROVIDER_CONFIG",
			)
		}
		providerConfig.FixedRate = *claim.FixedRate
		sourceKind = rates.SourceManualFixed
	default:
		return rateingestor.Sample{}, permanentRateFailure(
			"INVALID_PROVIDER_CONFIG",
		)
	}

	provider, err := rateproviders.New(providerConfig)
	if err != nil {
		return rateingestor.Sample{}, permanentRateFailure(
			"INVALID_PROVIDER_CONFIG",
		)
	}
	captured := &capturingRateProvider{provider: provider}
	registry, err := rates.NewRegistry(rates.RegistryOptions{
		MaxFutureSkew: claim.MaxFutureSkew,
		Now:           collector.now,
	})
	if err != nil {
		return rateingestor.Sample{}, permanentRateFailure(
			"COLLECTOR_CONFIG",
		)
	}
	cooldown := minDuration(
		claim.PollInterval,
		rateMaximumCircuitCooldown,
	)
	if err := registry.Register(rates.Source{
		Name:             claim.SourceName,
		TrustDomain:      claim.TrustDomain,
		Kind:             sourceKind,
		Scopes:           []rates.PairScope{scope},
		MaxAge:           claim.MaxObservationAge,
		HealthStaleAfter: claim.MaxObservationAge,
		Backends: []rates.Backend{{
			ID:               claim.EndpointCode,
			Priority:         0,
			AttemptTimeout:   claim.RequestTimeout,
			FailureThreshold: rateBackendFailureThreshold,
			Cooldown:         cooldown,
			Provider:         captured,
		}},
	}); err != nil {
		return rateingestor.Sample{}, permanentRateFailure(
			"COLLECTOR_CONFIG",
		)
	}

	observation, err := registry.Fetch(ctx, scope, claim.SourceName)
	if err != nil {
		if failure := captured.Failure(); failure != nil {
			return rateingestor.Sample{}, failure
		}
		return rateingestor.Sample{}, classifyRateRegistryFailure(err)
	}
	if !observation.Valid() {
		return rateingestor.Sample{}, transientRateFailure(
			"INVALID_OBSERVATION",
		)
	}
	return rateingestor.Sample{
		ExternalObservationID: observation.Key().Hex(),
		Rate:                  observation.Rate().String(),
		ObservedAt:            observation.ObservedAt(),
		ValidUntil:            observation.SourceValidUntil(),
		EvidenceJSON:          observation.Evidence().JSON(),
	}, nil
}

// capturingRateProvider records only a bounded failure classification and an
// optional numeric HTTP status. Raw dependency errors never cross this wrapper.
type capturingRateProvider struct {
	provider rates.Provider

	mu      sync.Mutex
	failure *rateingestor.Failure
}

func (provider *capturingRateProvider) Fetch(
	ctx context.Context,
	request rates.FetchRequest,
) (
	response rates.FetchResponse,
	returnErr error,
) {
	defer func() {
		if recover() != nil {
			response = rates.FetchResponse{}
			returnErr = rateproviders.ErrRequestFailed
			provider.setFailure(permanentRateFailure("PROVIDER_PANIC"))
		}
	}()
	response, returnErr = provider.provider.Fetch(ctx, request)
	provider.setFailure(classifyRateProviderFailure(returnErr))
	return response, returnErr
}

func (provider *capturingRateProvider) setFailure(
	failure *rateingestor.Failure,
) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.failure = cloneRateFailure(failure)
}

func (provider *capturingRateProvider) Failure() *rateingestor.Failure {
	if provider == nil {
		return permanentRateFailure("COLLECTOR_CONFIG")
	}
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return cloneRateFailure(provider.failure)
}

func cloneRateFailure(
	failure *rateingestor.Failure,
) *rateingestor.Failure {
	if failure == nil {
		return nil
	}
	result := *failure
	if failure.HTTPStatus != nil {
		status := *failure.HTTPStatus
		result.HTTPStatus = &status
	}
	return &result
}

func classifyRateProviderFailure(
	err error,
) *rateingestor.Failure {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return transientRateFailure("PROVIDER_TIMEOUT")
	case errors.Is(err, context.Canceled):
		return transientRateFailure("PROVIDER_CANCELED")
	}
	if status, ok := rateproviders.StatusCode(err); ok {
		outcome := rateingestor.OutcomeTransientFailure
		code := "HTTP_STATUS"
		switch {
		case status == 408 || status == 425:
			code = "HTTP_RETRYABLE"
		case status == 429:
			code = "HTTP_RATE_LIMITED"
		case status >= 500:
			code = "HTTP_UPSTREAM"
		case status >= 300 && status <= 399:
			outcome = rateingestor.OutcomePermanentFailure
			code = "HTTP_REDIRECT"
		case status >= 400 && status <= 499:
			outcome = rateingestor.OutcomePermanentFailure
			code = "HTTP_REJECTED"
		}
		return &rateingestor.Failure{
			Outcome:    outcome,
			Code:       code,
			HTTPStatus: &status,
		}
	}
	switch {
	case errors.Is(err, rateproviders.ErrInvalidConfiguration):
		return permanentRateFailure("INVALID_PROVIDER_CONFIG")
	case errors.Is(err, rateproviders.ErrInvalidResponse):
		return transientRateFailure("INVALID_PROVIDER_RESPONSE")
	case errors.Is(err, rateproviders.ErrRequestFailed):
		return transientRateFailure("PROVIDER_NETWORK")
	default:
		return transientRateFailure("PROVIDER_UNAVAILABLE")
	}
}

func classifyRateRegistryFailure(
	err error,
) *rateingestor.Failure {
	if failure := classifyContextRateFailure(err); failure != nil {
		return failure
	}
	switch {
	case errors.Is(err, rates.ErrInvalidConfiguration),
		errors.Is(err, rates.ErrInvalidPair),
		errors.Is(err, rates.ErrNoProvider):
		return permanentRateFailure("COLLECTOR_CONFIG")
	case errors.Is(err, rates.ErrUnavailable):
		return transientRateFailure("PROVIDER_UNAVAILABLE")
	default:
		return transientRateFailure("INVALID_OBSERVATION")
	}
}

func classifyContextRateFailure(
	err error,
) *rateingestor.Failure {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return transientRateFailure("PROVIDER_TIMEOUT")
	case errors.Is(err, context.Canceled):
		return transientRateFailure("PROVIDER_CANCELED")
	default:
		return nil
	}
}

func permanentRateFailure(code string) *rateingestor.Failure {
	return &rateingestor.Failure{
		Outcome: rateingestor.OutcomePermanentFailure,
		Code:    code,
	}
}

func transientRateFailure(code string) *rateingestor.Failure {
	return &rateingestor.Failure{
		Outcome: rateingestor.OutcomeTransientFailure,
		Code:    code,
	}
}

func newTrustedRateHTTPClient(
	connectTimeout time.Duration,
	responseHeaderTimeout time.Duration,
) (rateproviders.HTTPDoer, error) {
	// The destination set is intentionally compile-time fixed. Database rows
	// select a configured adapter but cannot add an outbound host.
	return ratehttp.New(ratehttp.Options{
		AllowedHosts: []string{
			coinbaseExchangeRateHost,
			krakenSpotRateHost,
		},
		DialTimeout:           connectTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
	})
}

type rateIngestorRunner interface {
	Run(context.Context) error
	Check(context.Context) error
	InitialDone() <-chan struct{}
}

type rateDatabasePinger interface {
	Ping(context.Context) error
}

type rateReadinessMarker interface {
	MarkSuccess() error
}

// RunRateIngestorProcess composes the least-privilege rate database role,
// trusted outbound adapters, ingestion scheduler, and readiness heartbeat. It
// deliberately has no Redis dependency.
func RunRateIngestorProcess() error {
	if err := Harden(); err != nil {
		return err
	}
	cfg, err := config.Load(config.ComponentRateIngestor)
	if err != nil {
		return err
	}
	defer cfg.WipeSecrets()

	logger := logging.New(
		os.Stdout,
		cfg.LogLevel,
		cfg.Component,
		cfg.Environment,
	)
	marker, err := heartbeat.New(cfg.HeartbeatFile)
	if err != nil {
		return err
	}
	ctx, stop := processruntime.SignalContext(context.Background())
	defer stop()

	connectCtx, cancelConnect := context.WithTimeout(
		ctx,
		cfg.DependencyTimeout,
	)
	database, err := postgres.Open(connectCtx, cfg.Database)
	cancelConnect()
	if err != nil {
		return err
	}
	databaseNeedsClose := true
	defer func() {
		if databaseNeedsClose {
			database.Close()
		}
	}()

	repository, err := rateingestor.NewPostgresRepository(database)
	if err != nil {
		return err
	}
	collector, err := newRateCollector(time.Now, newTrustedRateHTTPClient)
	if err != nil {
		return err
	}
	runner, err := rateingestor.NewRunner(
		repository,
		collector,
		rateingestor.RunnerOptions{
			Interval:         cfg.RateIngestor.PollInterval,
			RunTimeout:       cfg.RateIngestor.RunTimeout,
			BatchSize:        cfg.RateIngestor.BatchSize,
			MaxResponseBytes: cfg.RateIngestor.MaxResponseSize,
			Logger:           logger,
		},
	)
	if err != nil {
		return err
	}

	logger.Info("rate ingestor started")
	runErr := runRateIngestorLoops(
		ctx,
		runner,
		func(heartbeatCtx context.Context) error {
			return processruntime.RunHeartbeat(
				heartbeatCtx,
				logger,
				config.ComponentRateIngestor,
				cfg.HeartbeatInterval,
				cfg.DependencyTimeout,
				func(checkCtx context.Context) error {
					return checkRateIngestorReadiness(
						checkCtx,
						database,
						runner,
						marker,
					)
				},
			)
		},
		cfg.ShutdownTimeout,
	)

	databaseNeedsClose = false
	closeErr := closeRateIngestorDatabase(
		database.Close,
		minDuration(rateDatabaseCloseTimeout, cfg.ShutdownTimeout),
	)
	return errors.Join(runErr, closeErr)
}

func checkRateIngestorReadiness(
	ctx context.Context,
	database rateDatabasePinger,
	runner rateIngestorRunner,
	marker rateReadinessMarker,
) error {
	if ctx == nil ||
		database == nil ||
		runner == nil ||
		marker == nil {
		return errors.New("rate ingestor readiness dependencies are required")
	}
	if err := database.Ping(ctx); err != nil {
		return fmt.Errorf("rate database health check: %w", err)
	}
	initialDone := runner.InitialDone()
	if initialDone == nil {
		return errors.New("rate ingestion initial-cycle signal is unavailable")
	}
	select {
	case <-initialDone:
	default:
		return errRateInitialCyclePending
	}
	if err := runner.Check(ctx); err != nil {
		return fmt.Errorf("rate ingestion scheduler health check: %w", err)
	}
	return marker.MarkSuccess()
}

func runRateIngestorLoops(
	ctx context.Context,
	runner rateIngestorRunner,
	runHeartbeat func(context.Context) error,
	shutdownTimeout time.Duration,
) error {
	if ctx == nil || runner == nil || runHeartbeat == nil {
		return errors.New("rate ingestor loop dependencies are required")
	}
	if shutdownTimeout <= 0 {
		return errors.New("rate ingestor shutdown timeout must be positive")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	runnerDone := make(chan error, 1)
	heartbeatDone := make(chan error, 1)
	go func() {
		runnerDone <- runner.Run(runCtx)
	}()
	go func() {
		heartbeatDone <- runHeartbeat(runCtx)
	}()

	runnerFinished := false
	heartbeatFinished := false
	var primaryErr error
	select {
	case runnerErr := <-runnerDone:
		runnerFinished = true
		if runnerErr != nil {
			primaryErr = runnerErr
		} else if ctx.Err() == nil {
			primaryErr = errRateRunnerStopped
		}
	case heartbeatErr := <-heartbeatDone:
		heartbeatFinished = true
		if heartbeatErr != nil {
			primaryErr = heartbeatErr
		} else if ctx.Err() == nil {
			primaryErr = errRateHeartbeatStopped
		}
	case <-ctx.Done():
	}
	cancel()

	shutdownErr := waitForRateIngestorShutdown(
		runnerDone,
		heartbeatDone,
		runnerFinished,
		heartbeatFinished,
		shutdownTimeout,
	)
	return errors.Join(primaryErr, shutdownErr)
}

func waitForRateIngestorShutdown(
	runnerDone <-chan error,
	heartbeatDone <-chan error,
	runnerFinished bool,
	heartbeatFinished bool,
	timeout time.Duration,
) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var shutdownErrors []error
	for !runnerFinished || !heartbeatFinished {
		select {
		case err := <-runnerDone:
			runnerFinished = true
			if err != nil {
				shutdownErrors = append(
					shutdownErrors,
					fmt.Errorf(
						"rate ingestion scheduler shutdown: %w",
						err,
					),
				)
			}
		case err := <-heartbeatDone:
			heartbeatFinished = true
			if err != nil {
				shutdownErrors = append(
					shutdownErrors,
					fmt.Errorf(
						"rate ingestion heartbeat shutdown: %w",
						err,
					),
				)
			}
		case <-timer.C:
			return errors.Join(
				errors.Join(shutdownErrors...),
				errors.New("rate ingestor loops exceeded shutdown timeout"),
			)
		}
	}
	return errors.Join(shutdownErrors...)
}

func closeRateIngestorDatabase(
	closeFunc func(),
	timeout time.Duration,
) error {
	if closeFunc == nil || timeout <= 0 {
		return errors.New("rate ingestor database close contract is invalid")
	}
	closed := make(chan struct{})
	go func() {
		closeFunc()
		close(closed)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-closed:
		return nil
	case <-timer.C:
		return errors.New("rate ingestor database pool exceeded close timeout")
	}
}
