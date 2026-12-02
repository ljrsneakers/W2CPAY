package rates

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type registryTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *registryTestClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *registryTestClock) Add(duration time.Duration) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.now = clock.now.Add(duration)
}

func newRegistryTestClock() *registryTestClock {
	return &registryTestClock{
		now: time.Date(2026, time.July, 30, 12, 0, 0, 0, time.UTC),
	}
}

func registryTestScope(t *testing.T) PairScope {
	t.Helper()
	pair, err := NewPair("USDT", "USD")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := NewPairScope("tron:usdt/usd", 1, pair)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func registryTestResponse(now time.Time, rate string) FetchResponse {
	return FetchResponse{
		ExternalEventID: fmt.Sprintf(
			"event-%d-%s",
			now.Add(-time.Second).UnixNano(),
			rate,
		),
		Rate:             rate,
		ObservedAt:       now.Add(-time.Second),
		SourceValidUntil: now.Add(time.Minute),
		EvidenceJSON: []byte(
			`{"provider_product":"USDT-USD","sequence":"42"}`,
		),
	}
}

func registryTestBackend(
	id string,
	priority int,
	provider Provider,
) Backend {
	return Backend{
		ID:               id,
		Priority:         priority,
		AttemptTimeout:   100 * time.Millisecond,
		FailureThreshold: 2,
		Cooldown:         time.Minute,
		Provider:         provider,
	}
}

func registryTestSource(
	name string,
	trustDomain string,
	kind SourceKind,
	scope PairScope,
	backends ...Backend,
) Source {
	return Source{
		Name:             name,
		TrustDomain:      trustDomain,
		Kind:             kind,
		Scopes:           []PairScope{scope},
		MaxAge:           5 * time.Minute,
		HealthStaleAfter: 2 * time.Minute,
		Backends:         backends,
	}
}

func newRegistryForTest(
	t *testing.T,
	clock *registryTestClock,
) *Registry {
	t.Helper()
	registry, err := NewRegistry(RegistryOptions{
		MaxFutureSkew: time.Second,
		Now:           clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func TestRegistryUsesPriorityFailoverWithinOneTrustedSource(
	t *testing.T,
) {
	clock := newRegistryTestClock()
	scope := registryTestScope(t)
	registry := newRegistryForTest(t, clock)

	var mu sync.Mutex
	order := make([]string, 0, 2)
	provider := func(id string, fail bool) ProviderFunc {
		return func(
			ctx context.Context,
			request FetchRequest,
		) (FetchResponse, error) {
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				t.Error("provider attempt has no deadline")
			}
			if request.Pair() != scope.Pair() ||
				request.PaymentUnit() != "USDT" ||
				request.PricingUnit() != "USD" {
				t.Errorf("unexpected fetch request: %#v", request)
			}
			mu.Lock()
			order = append(order, id)
			mu.Unlock()
			if fail {
				return FetchResponse{}, errors.New("dependency detail")
			}
			return registryTestResponse(clock.Now(), "1.0001"), nil
		}
	}
	// Register in reverse order to prove priority, not slice order, controls
	// failover.
	err := registry.Register(registryTestSource(
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		scope,
		registryTestBackend(
			"COINBASE_BACKUP",
			20,
			provider("backup", false),
		),
		registryTestBackend(
			"COINBASE_PRIMARY",
			10,
			provider("primary", true),
		),
	))
	if err != nil {
		t.Fatal(err)
	}

	observation, err := registry.Fetch(
		context.Background(),
		scope,
		"COINBASE",
	)
	if err != nil ||
		!observation.Valid() ||
		observation.BackendID() != "COINBASE_BACKUP" ||
		observation.SourceName() != "COINBASE" ||
		observation.TrustDomain() != "coinbase.com" ||
		observation.Rate().String() != "1.0001" {
		t.Fatalf("observation = %#v, %v", observation, err)
	}
	mu.Lock()
	actualOrder := append([]string(nil), order...)
	mu.Unlock()
	if len(actualOrder) != 2 ||
		actualOrder[0] != "primary" ||
		actualOrder[1] != "backup" {
		t.Fatalf("attempt order = %#v", actualOrder)
	}
	health := registry.Health()
	if len(health) != 2 ||
		health[0].BackendID != "COINBASE_PRIMARY" ||
		health[0].Status != HealthUnavailable ||
		health[0].ConsecutiveFailures != 1 ||
		health[1].BackendID != "COINBASE_BACKUP" ||
		health[1].Status != HealthHealthy {
		t.Fatalf("health = %#v", health)
	}
	if err := registry.Check(
		scope,
		[]string{"COINBASE"},
		1,
	); err != nil {
		t.Fatalf("backup-backed source check = %v", err)
	}
}

func TestRegistryAttemptTimeoutFailsOverAndCallerCancelDoesNotTripBreaker(
	t *testing.T,
) {
	t.Run("attempt timeout", func(t *testing.T) {
		clock := newRegistryTestClock()
		scope := registryTestScope(t)
		registry := newRegistryForTest(t, clock)
		blocking := ProviderFunc(func(
			ctx context.Context,
			_ FetchRequest,
		) (FetchResponse, error) {
			<-ctx.Done()
			return FetchResponse{}, ctx.Err()
		})
		primary := registryTestBackend(
			"COINBASE_PRIMARY",
			1,
			blocking,
		)
		primary.AttemptTimeout = 10 * time.Millisecond
		primary.FailureThreshold = 1
		backup := registryTestBackend(
			"COINBASE_BACKUP",
			2,
			ProviderFunc(func(
				context.Context,
				FetchRequest,
			) (FetchResponse, error) {
				return registryTestResponse(clock.Now(), "1"), nil
			}),
		)
		if err := registry.Register(registryTestSource(
			"COINBASE",
			"coinbase.com",
			SourceMarket,
			scope,
			primary,
			backup,
		)); err != nil {
			t.Fatal(err)
		}
		observation, err := registry.Fetch(
			context.Background(),
			scope,
			"COINBASE",
		)
		if err != nil || observation.BackendID() != "COINBASE_BACKUP" {
			t.Fatalf("timeout failover = %#v, %v", observation, err)
		}
		health := registry.Health()
		if health[0].Circuit != CircuitOpen ||
			health[0].ConsecutiveFailures != 1 ||
			health[1].Status != HealthHealthy {
			t.Fatalf("timeout health = %#v", health)
		}
	})

	t.Run("caller cancellation", func(t *testing.T) {
		clock := newRegistryTestClock()
		scope := registryTestScope(t)
		registry := newRegistryForTest(t, clock)
		started := make(chan struct{})
		var backupCalls atomic.Int32
		primary := registryTestBackend(
			"COINBASE_PRIMARY",
			1,
			ProviderFunc(func(
				ctx context.Context,
				_ FetchRequest,
			) (FetchResponse, error) {
				close(started)
				<-ctx.Done()
				return FetchResponse{}, ctx.Err()
			}),
		)
		primary.FailureThreshold = 1
		backup := registryTestBackend(
			"COINBASE_BACKUP",
			2,
			ProviderFunc(func(
				context.Context,
				FetchRequest,
			) (FetchResponse, error) {
				backupCalls.Add(1)
				return registryTestResponse(clock.Now(), "1"), nil
			}),
		)
		if err := registry.Register(registryTestSource(
			"COINBASE",
			"coinbase.com",
			SourceMarket,
			scope,
			primary,
			backup,
		)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() {
			_, fetchErr := registry.Fetch(ctx, scope, "COINBASE")
			result <- fetchErr
		}()
		<-started
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("caller cancellation = %v", err)
		}
		health := registry.Health()
		if health[0].Circuit != CircuitClosed ||
			health[0].ConsecutiveFailures != 0 ||
			backupCalls.Load() != 0 {
			t.Fatalf(
				"cancellation changed breaker: health=%#v backup=%d",
				health,
				backupCalls.Load(),
			)
		}
	})
}

func TestRegistryHalfOpenAllowsOneProbeAndNeedsProbeForRecovery(
	t *testing.T,
) {
	clock := newRegistryTestClock()
	scope := registryTestScope(t)
	registry := newRegistryForTest(t, clock)
	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})
	var calls atomic.Int32
	provider := ProviderFunc(func(
		context.Context,
		FetchRequest,
	) (FetchResponse, error) {
		call := calls.Add(1)
		if call == 1 {
			return FetchResponse{}, errors.New("initial outage")
		}
		if call == 2 {
			close(probeStarted)
			<-releaseProbe
		}
		return registryTestResponse(clock.Now(), "1"), nil
	})
	backend := registryTestBackend(
		"COINBASE_PRIMARY",
		1,
		provider,
	)
	backend.FailureThreshold = 1
	backend.Cooldown = time.Minute
	if err := registry.Register(registryTestSource(
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		scope,
		backend,
	)); err != nil {
		t.Fatal(err)
	}

	if _, err := registry.Fetch(
		context.Background(),
		scope,
		"COINBASE",
	); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first fetch = %v", err)
	}
	if _, err := registry.Fetch(
		context.Background(),
		scope,
		"COINBASE",
	); !errors.Is(err, ErrUnavailable) ||
		calls.Load() != 1 {
		t.Fatalf("open-circuit fetch = %v, calls=%d", err, calls.Load())
	}
	clock.Add(time.Minute)
	if health := registry.Health(); len(health) != 1 ||
		health[0].Circuit != CircuitHalfOpen ||
		health[0].Status == HealthHealthy {
		t.Fatalf("unprobed cooldown health = %#v", health)
	}
	if err := registry.Check(
		scope,
		[]string{"COINBASE"},
		1,
	); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unprobed cooldown check = %v", err)
	}

	const concurrent = 12
	start := make(chan struct{})
	results := make(chan error, concurrent)
	for range concurrent {
		go func() {
			<-start
			_, fetchErr := registry.Fetch(
				context.Background(),
				scope,
				"COINBASE",
			)
			results <- fetchErr
		}()
	}
	close(start)
	select {
	case <-probeStarted:
	case <-time.After(time.Second):
		t.Fatal("half-open probe did not start")
	}
	for range concurrent - 1 {
		select {
		case err := <-results:
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("non-probe fetch = %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("more than one half-open probe blocked")
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("half-open provider calls = %d", calls.Load())
	}
	close(releaseProbe)
	select {
	case err := <-results:
		if err != nil {
			t.Fatalf("half-open probe = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("half-open probe did not finish")
	}
	health := registry.Health()
	if len(health) != 1 ||
		health[0].Circuit != CircuitClosed ||
		health[0].Status != HealthHealthy ||
		health[0].ConsecutiveFailures != 0 {
		t.Fatalf("recovered health = %#v", health)
	}
}

func TestRegistryCollectCountsOnlyIndependentHomogeneousSources(
	t *testing.T,
) {
	clock := newRegistryTestClock()
	scope := registryTestScope(t)
	registry := newRegistryForTest(t, clock)
	success := func(rate string) ProviderFunc {
		return func(
			context.Context,
			FetchRequest,
		) (FetchResponse, error) {
			return registryTestResponse(clock.Now(), rate), nil
		}
	}
	for _, source := range []Source{
		registryTestSource(
			"COINBASE",
			"coinbase.com",
			SourceMarket,
			scope,
			registryTestBackend("COINBASE_PRIMARY", 1, success("1.01")),
		),
		registryTestSource(
			"KRAKEN",
			"kraken.com",
			SourceMarket,
			scope,
			registryTestBackend("KRAKEN_PRIMARY", 1, success("1.02")),
		),
		registryTestSource(
			"COINBASE_MIRROR",
			"coinbase.com",
			SourceMarket,
			scope,
			registryTestBackend("COINBASE_MIRROR_BACKEND", 1, success("1.01")),
		),
		registryTestSource(
			"MANUAL",
			"config.internal",
			SourceManualFixed,
			scope,
			registryTestBackend("MANUAL_FIXED", 1, success("1")),
		),
		registryTestSource(
			"BROKEN",
			"broken.example",
			SourceMarket,
			scope,
			registryTestBackend(
				"BROKEN_PRIMARY",
				1,
				ProviderFunc(func(
					context.Context,
					FetchRequest,
				) (FetchResponse, error) {
					return FetchResponse{}, errors.New("unavailable")
				}),
			),
		),
	} {
		if err := registry.Register(source); err != nil {
			t.Fatalf("register %s: %v", source.Name, err)
		}
	}

	observations, err := registry.Collect(
		context.Background(),
		scope,
		[]string{"COINBASE", "KRAKEN"},
		2,
	)
	if err != nil ||
		len(observations) != 2 ||
		observations[0].SourceName() != "COINBASE" ||
		observations[1].SourceName() != "KRAKEN" {
		t.Fatalf("independent collection = %#v, %v", observations, err)
	}
	for _, test := range []struct {
		name    string
		sources []string
		minimum int
		want    error
	}{
		{
			name:    "same trust domain",
			sources: []string{"COINBASE", "COINBASE_MIRROR"},
			minimum: 2,
			want:    ErrInvalidConfiguration,
		},
		{
			name:    "market manual mix",
			sources: []string{"COINBASE", "MANUAL"},
			minimum: 2,
			want:    ErrInvalidConfiguration,
		},
		{
			name:    "quorum unavailable",
			sources: []string{"COINBASE", "BROKEN"},
			minimum: 2,
			want:    ErrUnavailable,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, collectErr := registry.Collect(
				context.Background(),
				scope,
				test.sources,
				test.minimum,
			)
			if result != nil || !errors.Is(collectErr, test.want) {
				t.Fatalf("Collect() = %#v, %v", result, collectErr)
			}
		})
	}
}

func TestRegistryValidatesRegistrationAndProviderOutput(
	t *testing.T,
) {
	clock := newRegistryTestClock()
	scope := registryTestScope(t)
	registry := newRegistryForTest(t, clock)
	var typedNil *registryNilProvider
	invalidManual := registryTestSource(
		"MANUAL",
		"config.internal",
		SourceManualFixed,
		scope,
		registryTestBackend("MANUAL_ONE", 1, ProviderFunc(
			func(context.Context, FetchRequest) (FetchResponse, error) {
				return registryTestResponse(clock.Now(), "1"), nil
			},
		)),
		registryTestBackend("MANUAL_TWO", 2, ProviderFunc(
			func(context.Context, FetchRequest) (FetchResponse, error) {
				return registryTestResponse(clock.Now(), "1"), nil
			},
		)),
	)
	typedNilSource := registryTestSource(
		"TYPED_NIL",
		"nil.example",
		SourceMarket,
		scope,
		registryTestBackend("TYPED_NIL_BACKEND", 1, typedNil),
	)
	for _, source := range []Source{invalidManual, typedNilSource} {
		if err := registry.Register(source); !errors.Is(
			err,
			ErrInvalidConfiguration,
		) {
			t.Fatalf("invalid registration %s = %v", source.Name, err)
		}
	}

	var calls atomic.Int32
	invalidThenPanicThenGood := registryTestSource(
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		scope,
		registryTestBackend(
			"COINBASE_INVALID",
			1,
			ProviderFunc(func(
				context.Context,
				FetchRequest,
			) (FetchResponse, error) {
				calls.Add(1)
				response := registryTestResponse(clock.Now(), "NaN")
				return response, nil
			}),
		),
		registryTestBackend(
			"COINBASE_PANIC",
			2,
			ProviderFunc(func(
				context.Context,
				FetchRequest,
			) (FetchResponse, error) {
				calls.Add(1)
				panic("credential-like secret must not escape")
			}),
		),
		registryTestBackend(
			"COINBASE_GOOD",
			3,
			ProviderFunc(func(
				context.Context,
				FetchRequest,
			) (FetchResponse, error) {
				calls.Add(1)
				return registryTestResponse(clock.Now(), "1"), nil
			}),
		),
	)
	if err := registry.Register(invalidThenPanicThenGood); err != nil {
		t.Fatal(err)
	}
	observation, err := registry.Fetch(
		context.Background(),
		scope,
		"COINBASE",
	)
	if err != nil ||
		observation.BackendID() != "COINBASE_GOOD" ||
		calls.Load() != 3 {
		t.Fatalf("validated fallback = %#v, %v, calls=%d", observation, err, calls.Load())
	}
	if err := registry.Register(invalidThenPanicThenGood); !errors.Is(
		err,
		ErrDuplicateProvider,
	) {
		t.Fatalf("duplicate source registration = %v", err)
	}
}

func TestRegistryFetchAndHealthAreRaceSafe(t *testing.T) {
	clock := newRegistryTestClock()
	scope := registryTestScope(t)
	registry := newRegistryForTest(t, clock)
	if err := registry.Register(registryTestSource(
		"COINBASE",
		"coinbase.com",
		SourceMarket,
		scope,
		registryTestBackend(
			"COINBASE_PRIMARY",
			1,
			ProviderFunc(func(
				context.Context,
				FetchRequest,
			) (FetchResponse, error) {
				return registryTestResponse(clock.Now(), "1"), nil
			}),
		),
	)); err != nil {
		t.Fatal(err)
	}

	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			for range 50 {
				observation, err := registry.Fetch(
					context.Background(),
					scope,
					"COINBASE",
				)
				if err != nil || !observation.Valid() {
					t.Errorf("concurrent fetch = %#v, %v", observation, err)
					return
				}
				_ = registry.Health()
				_ = registry.Check(scope, []string{"COINBASE"}, 1)
			}
		})
	}
	group.Wait()
}

type registryNilProvider struct{}

func (*registryNilProvider) Fetch(
	context.Context,
	FetchRequest,
) (FetchResponse, error) {
	return FetchResponse{}, nil
}
