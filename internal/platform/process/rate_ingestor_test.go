package process

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/rateingestor"
	"github.com/w2cpay/w2c-crypto-pay/internal/rateproviders"
)

type rateHTTPDoerFunc func(*http.Request) (*http.Response, error)

func (function rateHTTPDoerFunc) Do(
	request *http.Request,
) (*http.Response, error) {
	return function(request)
}

func TestRateCollectorMapsCoinbaseObservationToSample(t *testing.T) {
	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	collector := newTestRateCollector(t, now, rateHTTPDoerFunc(
		func(request *http.Request) (*http.Response, error) {
			expected := "https://api.exchange.coinbase.com/" +
				"products/USDT-USD/ticker"
			if request.URL.String() != expected {
				t.Fatalf(
					"request URL = %q, want %q",
					request.URL.String(),
					expected,
				)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body: io.NopCloser(strings.NewReader(
					`{"trade_id":42,"price":"1.001200","time":"2026-07-30T09:59:59Z"}`,
				)),
			}, nil
		},
	))

	sample, failure := collector.Collect(
		context.Background(),
		validCoinbaseRateClaim(),
	)
	if failure != nil {
		t.Fatalf("Collect() failure = %+v", failure)
	}
	if sample.Rate != "1.0012" {
		t.Fatalf("sample rate = %q, want 1.0012", sample.Rate)
	}
	if len(sample.ExternalObservationID) != 64 {
		t.Fatalf(
			"external observation id length = %d, want 64",
			len(sample.ExternalObservationID),
		)
	}
	if !sample.ObservedAt.Equal(now.Add(-time.Second)) {
		t.Fatalf("observed at = %v", sample.ObservedAt)
	}
	if !sample.ValidUntil.Equal(now.Add(29 * time.Second)) {
		t.Fatalf("valid until = %v", sample.ValidUntil)
	}
	if len(sample.EvidenceJSON) == 0 ||
		!strings.Contains(
			string(sample.EvidenceJSON),
			`"provider":"COINBASE_EXCHANGE"`,
		) {
		t.Fatalf("unexpected evidence = %s", sample.EvidenceJSON)
	}
}

func TestRateCollectorMapsManualFixedObservation(t *testing.T) {
	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	collector := newTestRateCollector(
		t,
		now,
		rateHTTPDoerFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("manual provider attempted HTTP")
			return nil, nil
		}),
	)
	claim := validCoinbaseRateClaim()
	claim.ProviderCode = "MANUAL_FIXED"
	claim.ProviderType = "MANUAL_FIXED"
	claim.TrustDomain = "manual.operator"
	claim.EndpointCode = "MANUAL_PRIMARY"
	claim.EndpointKind = "INTERNAL_FIXED"
	claim.EndpointURI = nil
	claim.PairMetadata = []byte(`{}`)
	fixed := "1.250000"
	claim.FixedRate = &fixed

	sample, failure := collector.Collect(context.Background(), claim)
	if failure != nil {
		t.Fatalf("Collect() failure = %+v", failure)
	}
	if sample.Rate != "1.25" ||
		!sample.ObservedAt.Equal(now) ||
		!sample.ValidUntil.Equal(now.Add(30*time.Second)) {
		t.Fatalf("unexpected manual sample = %+v", sample)
	}
}

func TestRateCollectorPreservesBoundedHTTPStatusClassification(
	t *testing.T,
) {
	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	collector := newTestRateCollector(t, now, rateHTTPDoerFunc(
		func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Body: io.NopCloser(strings.NewReader(
					"sensitive upstream body must not cross boundary",
				)),
			}, nil
		},
	))

	sample, failure := collector.Collect(
		context.Background(),
		validCoinbaseRateClaim(),
	)
	if sample.ExternalObservationID != "" ||
		sample.Rate != "" ||
		!sample.ObservedAt.IsZero() ||
		!sample.ValidUntil.IsZero() ||
		len(sample.EvidenceJSON) != 0 {
		t.Fatalf("unexpected sample = %+v", sample)
	}
	if failure == nil ||
		failure.Outcome != rateingestor.OutcomeTransientFailure ||
		failure.Code != "HTTP_RATE_LIMITED" ||
		failure.HTTPStatus == nil ||
		*failure.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("unexpected failure = %+v", failure)
	}
}

func TestRateCollectorFailsClosedWithoutReturningEndpoint(t *testing.T) {
	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	collector := newTestRateCollector(
		t,
		now,
		rateHTTPDoerFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("raw dependency detail")
		}),
	)
	claim := validCoinbaseRateClaim()
	untrusted := "https://merchant.example/products"
	claim.EndpointURI = &untrusted

	_, failure := collector.Collect(context.Background(), claim)
	if failure == nil ||
		failure.Outcome != rateingestor.OutcomePermanentFailure ||
		failure.Code != "INVALID_PROVIDER_CONFIG" ||
		failure.HTTPStatus != nil {
		t.Fatalf("unexpected failure = %+v", failure)
	}
	if strings.Contains(failure.Code, "merchant") ||
		strings.Contains(failure.Code, "dependency") {
		t.Fatalf("failure leaked an untrusted detail = %+v", failure)
	}
}

func TestRateCollectorConcurrentCollectionIsRaceFree(t *testing.T) {
	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	collector := newTestRateCollector(t, now, rateHTTPDoerFunc(
		func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body: io.NopCloser(strings.NewReader(
					`{"trade_id":42,"price":"1.01","time":"2026-07-30T09:59:59Z"}`,
				)),
			}, nil
		},
	))
	const parallel = 32
	var waitGroup sync.WaitGroup
	failures := make(chan *rateingestor.Failure, parallel)
	for index := 0; index < parallel; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			sample, failure := collector.Collect(
				context.Background(),
				validCoinbaseRateClaim(),
			)
			if failure == nil && sample.Rate != "1.01" {
				failure = permanentRateFailure("UNEXPECTED_SAMPLE")
			}
			failures <- failure
		}()
	}
	waitGroup.Wait()
	close(failures)
	for failure := range failures {
		if failure != nil {
			t.Fatalf("concurrent Collect() failure = %+v", failure)
		}
	}
}

func TestRateHTTPClientFactoryUsesOnlyCompileTimeHosts(t *testing.T) {
	client, err := newTrustedRateHTTPClient(
		500*time.Millisecond,
		time.Second,
	)
	if err != nil {
		t.Fatalf("newTrustedRateHTTPClient() error = %v", err)
	}
	if client == nil {
		t.Fatal("newTrustedRateHTTPClient() returned nil")
	}
	if coinbaseExchangeRateHost != "api.exchange.coinbase.com" ||
		krakenSpotRateHost != "api.kraken.com" {
		t.Fatal("trusted provider host boundary changed")
	}
}

type rateReadinessRunnerStub struct {
	initial  chan struct{}
	checkErr error
	run      func(context.Context) error
}

func (stub *rateReadinessRunnerStub) Run(ctx context.Context) error {
	if stub.run != nil {
		return stub.run(ctx)
	}
	<-ctx.Done()
	return nil
}

func (stub *rateReadinessRunnerStub) Check(context.Context) error {
	return stub.checkErr
}

func (stub *rateReadinessRunnerStub) InitialDone() <-chan struct{} {
	return stub.initial
}

type rateDatabasePingerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *rateDatabasePingerStub) Ping(context.Context) error {
	stub.calls.Add(1)
	return stub.err
}

type rateMarkerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *rateMarkerStub) MarkSuccess() error {
	stub.calls.Add(1)
	return stub.err
}

func TestRateReadinessWaitsForInitialSuccessfulCycle(t *testing.T) {
	initial := make(chan struct{})
	runner := &rateReadinessRunnerStub{initial: initial}
	database := &rateDatabasePingerStub{}
	marker := &rateMarkerStub{}

	err := checkRateIngestorReadiness(
		context.Background(),
		database,
		runner,
		marker,
	)
	if !errors.Is(err, errRateInitialCyclePending) {
		t.Fatalf("readiness before initial cycle error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("readiness marker was published before initial cycle")
	}

	close(initial)
	if err := checkRateIngestorReadiness(
		context.Background(),
		database,
		runner,
		marker,
	); err != nil {
		t.Fatalf("readiness after initial cycle error = %v", err)
	}
	if database.calls.Load() != 2 || marker.calls.Load() != 1 {
		t.Fatalf(
			"database calls=%d marker calls=%d",
			database.calls.Load(),
			marker.calls.Load(),
		)
	}
}

func TestRateReadinessDoesNotMarkUnhealthyRunner(t *testing.T) {
	initial := make(chan struct{})
	close(initial)
	runnerErr := errors.New("stale scheduler")
	runner := &rateReadinessRunnerStub{
		initial:  initial,
		checkErr: runnerErr,
	}
	marker := &rateMarkerStub{}
	err := checkRateIngestorReadiness(
		context.Background(),
		&rateDatabasePingerStub{},
		runner,
		marker,
	)
	if !errors.Is(err, runnerErr) {
		t.Fatalf("readiness error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("unhealthy runner published readiness marker")
	}
}

func TestRateIngestorLoopsRunConcurrentlyAndStopGracefully(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	runnerStarted := make(chan struct{})
	heartbeatStarted := make(chan struct{})
	runner := &rateReadinessRunnerStub{
		initial: make(chan struct{}),
		run: func(ctx context.Context) error {
			close(runnerStarted)
			<-ctx.Done()
			return nil
		},
	}
	go func() {
		<-runnerStarted
		<-heartbeatStarted
		cancel()
	}()
	err := runRateIngestorLoops(
		parent,
		runner,
		func(ctx context.Context) error {
			close(heartbeatStarted)
			<-ctx.Done()
			return nil
		},
		time.Second,
	)
	if err != nil {
		t.Fatalf("runRateIngestorLoops() error = %v", err)
	}
}

func TestRateIngestorLoopsTreatUnexpectedExitAsFailure(t *testing.T) {
	initial := make(chan struct{})
	close(initial)
	runner := &rateReadinessRunnerStub{
		initial: initial,
		run: func(context.Context) error {
			return nil
		},
	}
	err := runRateIngestorLoops(
		context.Background(),
		runner,
		func(ctx context.Context) error {
			<-ctx.Done()
			return nil
		},
		time.Second,
	)
	if !errors.Is(err, errRateRunnerStopped) {
		t.Fatalf("runRateIngestorLoops() error = %v", err)
	}
}

func newTestRateCollector(
	t *testing.T,
	now time.Time,
	doer rateproviders.HTTPDoer,
) *rateCollector {
	t.Helper()
	collector, err := newRateCollector(
		func() time.Time { return now },
		func(
			time.Duration,
			time.Duration,
		) (rateproviders.HTTPDoer, error) {
			return doer, nil
		},
	)
	if err != nil {
		t.Fatalf("newRateCollector() error = %v", err)
	}
	return collector
}

func validCoinbaseRateClaim() rateingestor.Claim {
	endpoint := "https://api.exchange.coinbase.com/products"
	return rateingestor.Claim{
		ProviderPairConfigID:      "018f47d2-4c5e-4a4b-8c6d-123456789101",
		ProviderPairConfigVersion: 1,
		ProviderID:                "018f47d2-4c5e-4a4b-8c6d-123456789102",
		ProviderConfigVersion:     1,
		ProviderCode:              "COINBASE_EXCHANGE",
		ProviderType:              "MARKET_API",
		TrustDomain:               "coinbase.com",
		ProviderMetadata:          []byte(`{}`),
		EndpointID:                "018f47d2-4c5e-4a4b-8c6d-123456789103",
		EndpointConfigVersion:     1,
		EndpointCode:              "COINBASE_PRIMARY",
		EndpointKind:              "HTTPS_JSON",
		EndpointURI:               &endpoint,
		AuthScheme:                "NONE",
		EndpointMetadata:          []byte(`{}`),
		RatePairID:                "018f47d2-4c5e-4a4b-8c6d-123456789104",
		RatePairConfigVersion:     1,
		PricingCurrencyCode:       "USD",
		PricingCurrencyKind:       "FIAT",
		PaymentNetwork:            "TRON",
		PaymentChainID:            "mainnet",
		PaymentAsset:              "USDT",
		PaymentTokenStandard:      "TRC20",
		PaymentContractAddress:    rateingestor.OfficialTRONUSDTContract,
		PaymentAssetDecimals:      6,
		Direction:                 "PRICING_UNITS_PER_PAYMENT_UNIT",
		SourceName:                "COINBASE_USDT_USD",
		PairMetadata: []byte(
			`{"product_id":"USDT-USD"}`,
		),
		PollInterval:      5 * time.Second,
		ConnectTimeout:    500 * time.Millisecond,
		RequestTimeout:    time.Second,
		MaxResponseBytes:  64 << 10,
		MaxRedirects:      0,
		MaxObservationAge: 2 * time.Minute,
		MaxFutureSkew:     30 * time.Second,
		MaxValidity:       30 * time.Second,
		LeaseOwner:        "018f47d2-4c5e-4a4b-8c6d-123456789105",
		LeaseGeneration:   1,
		LeaseExpiresAt: time.Date(
			2026,
			7,
			30,
			10,
			1,
			0,
			0,
			time.UTC,
		),
	}
}
