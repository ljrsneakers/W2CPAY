package rates

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"time"
)

const (
	DefaultMaxFutureSkew = 30 * time.Second
	maxFutureSkew        = 5 * time.Minute
	maxAttemptTimeout    = 30 * time.Second
	maxObservationAge    = 24 * time.Hour
	maxHealthStaleAfter  = 24 * time.Hour
	maxCircuitCooldown   = 30 * time.Minute
	maxBackendPriority   = 10000
	maxFailureThreshold  = 100
	maxRegisteredScopes  = 100
	maxSourceBackends    = 16
)

type RegistryOptions struct {
	MaxFutureSkew time.Duration
	Now           func() time.Time
}

// Source is an independently trusted economic source. Failover occurs only
// among Backends within this Source; different Sources are collected
// independently for quorum and deviation checks.
type Source struct {
	Name             string
	TrustDomain      string
	Kind             SourceKind
	Scopes           []PairScope
	MaxAge           time.Duration
	HealthStaleAfter time.Duration
	Backends         []Backend
}

// Backend contains only non-secret execution policy. HTTP credentials belong
// inside the concrete Provider created at the composition boundary.
type Backend struct {
	ID               string
	Priority         int
	AttemptTimeout   time.Duration
	FailureThreshold int
	Cooldown         time.Duration
	Provider         Provider
}

type CircuitState string

const (
	CircuitClosed   CircuitState = "CLOSED"
	CircuitOpen     CircuitState = "OPEN"
	CircuitHalfOpen CircuitState = "HALF_OPEN"
)

type HealthStatus string

const (
	HealthUnknown     HealthStatus = "UNKNOWN"
	HealthHealthy     HealthStatus = "HEALTHY"
	HealthDegraded    HealthStatus = "DEGRADED"
	HealthUnavailable HealthStatus = "UNAVAILABLE"
)

// BackendHealth intentionally excludes dependency errors and configuration
// secrets. Lower Priority values are attempted first.
type BackendHealth struct {
	BackendID             string
	SourceName            string
	TrustDomain           string
	Priority              int
	Status                HealthStatus
	Circuit               CircuitState
	ConsecutiveFailures   int
	ProbeInFlight         bool
	OpenUntil             time.Time
	LastAttempt           time.Time
	LastSuccess           time.Time
	LastFailure           time.Time
	ObservationValidUntil time.Time
}

type Registry struct {
	maxFutureSkew time.Duration
	now           func() time.Time

	mu         sync.RWMutex
	sources    map[string]*sourceEntry
	backendIDs map[string]struct{}
}

type sourceEntry struct {
	name             string
	trustDomain      string
	kind             SourceKind
	scopes           map[PairScope]struct{}
	maxAge           time.Duration
	healthStaleAfter time.Duration
	backends         []*backendEntry
}

type backendEntry struct {
	id               string
	source           *sourceEntry
	priority         int
	attemptTimeout   time.Duration
	failureThreshold int
	cooldown         time.Duration
	provider         Provider

	mu                    sync.Mutex
	consecutiveFailures   int
	probeInFlight         bool
	openUntil             time.Time
	lastAttempt           time.Time
	lastSuccess           time.Time
	lastFailure           time.Time
	observationValidUntil time.Time
}

func NewRegistry(options RegistryOptions) (*Registry, error) {
	if options.MaxFutureSkew == 0 {
		options.MaxFutureSkew = DefaultMaxFutureSkew
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.MaxFutureSkew < 0 ||
		options.MaxFutureSkew > maxFutureSkew {
		return nil, ErrInvalidConfiguration
	}
	return &Registry{
		maxFutureSkew: options.MaxFutureSkew,
		now:           options.Now,
		sources:       make(map[string]*sourceEntry),
		backendIDs:    make(map[string]struct{}),
	}, nil
}

func (registry *Registry) Register(source Source) error {
	if registry == nil ||
		registry.now == nil ||
		!validSource(source) {
		return ErrInvalidConfiguration
	}

	scopes := make(map[PairScope]struct{}, len(source.Scopes))
	for _, scope := range source.Scopes {
		if !scope.Valid() {
			return ErrInvalidConfiguration
		}
		if _, duplicate := scopes[scope]; duplicate {
			return ErrInvalidConfiguration
		}
		scopes[scope] = struct{}{}
	}
	entry := &sourceEntry{
		name:             source.Name,
		trustDomain:      source.TrustDomain,
		kind:             source.Kind,
		scopes:           scopes,
		maxAge:           source.MaxAge,
		healthStaleAfter: source.HealthStaleAfter,
	}
	backendIDs := make(map[string]struct{}, len(source.Backends))
	for _, backend := range source.Backends {
		if !validBackend(backend) {
			return ErrInvalidConfiguration
		}
		if _, duplicate := backendIDs[backend.ID]; duplicate {
			return ErrInvalidConfiguration
		}
		backendIDs[backend.ID] = struct{}{}
		entry.backends = append(entry.backends, &backendEntry{
			id:               backend.ID,
			source:           entry,
			priority:         backend.Priority,
			attemptTimeout:   backend.AttemptTimeout,
			failureThreshold: backend.FailureThreshold,
			cooldown:         backend.Cooldown,
			provider:         backend.Provider,
		})
	}
	slices.SortFunc(
		entry.backends,
		func(left, right *backendEntry) int {
			switch {
			case left.priority < right.priority:
				return -1
			case left.priority > right.priority:
				return 1
			case left.id < right.id:
				return -1
			case left.id > right.id:
				return 1
			default:
				return 0
			}
		},
	)

	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, duplicate := registry.sources[entry.name]; duplicate {
		return ErrDuplicateProvider
	}
	for backendID := range backendIDs {
		if _, duplicate := registry.backendIDs[backendID]; duplicate {
			return ErrDuplicateProvider
		}
	}
	registry.sources[entry.name] = entry
	for backendID := range backendIDs {
		registry.backendIDs[backendID] = struct{}{}
	}
	return nil
}

// Fetch acquires one observation from an explicitly named independent Source.
// Priority failover is restricted to that Source's Backends.
func (registry *Registry) Fetch(
	ctx context.Context,
	scope PairScope,
	sourceName string,
) (Observation, error) {
	if registry == nil || registry.now == nil {
		return Observation{}, ErrInvalidConfiguration
	}
	if ctx == nil {
		return Observation{}, ErrInvalidConfiguration
	}
	if !scope.Valid() {
		return Observation{}, ErrInvalidPair
	}
	if !validSourceName(sourceName) {
		return Observation{}, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return Observation{}, err
	}

	source := registry.sourceFor(scope, sourceName)
	if source == nil {
		return Observation{}, ErrNoProvider
	}
	return registry.fetchSource(ctx, scope, source)
}

// Collect acquires at most one observation per independently trusted Source.
// It rejects duplicate trust domains and MARKET/MANUAL_FIXED mixing so backup
// endpoints can never be miscounted as independent quorum members.
func (registry *Registry) Collect(
	ctx context.Context,
	scope PairScope,
	sourceNames []string,
	minimumSources int,
) ([]Observation, error) {
	if registry == nil || registry.now == nil || ctx == nil {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sources, err := registry.sourcesForCollection(
		scope,
		sourceNames,
		minimumSources,
	)
	if err != nil {
		return nil, err
	}

	type result struct {
		index       int
		observation Observation
		err         error
	}
	results := make(chan result, len(sources))
	for index, source := range sources {
		go func() {
			observation, fetchErr := registry.fetchSource(
				ctx,
				scope,
				source,
			)
			results <- result{
				index:       index,
				observation: observation,
				err:         fetchErr,
			}
		}()
	}

	ordered := make([]Observation, len(sources))
	successful := make([]bool, len(sources))
	successCount := 0
	for range sources {
		result := <-results
		if result.err == nil {
			ordered[result.index] = result.observation
			successful[result.index] = true
			successCount++
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if successCount < minimumSources {
		return nil, ErrUnavailable
	}
	observations := make([]Observation, 0, successCount)
	for index, observation := range ordered {
		if successful[index] {
			observations = append(observations, observation)
		}
	}
	return observations, nil
}

// Check reports whether the requested independent-source quorum has fresh
// successful evidence. Cooldown expiry alone never makes an unprobed backend
// healthy.
func (registry *Registry) Check(
	scope PairScope,
	sourceNames []string,
	minimumSources int,
) error {
	if registry == nil || registry.now == nil {
		return ErrInvalidConfiguration
	}
	sources, err := registry.sourcesForCollection(
		scope,
		sourceNames,
		minimumSources,
	)
	if err != nil {
		return err
	}
	now := registry.now().UTC().Round(0)
	available := 0
	for _, source := range sources {
		status := source.healthStatus(now)
		if status == HealthHealthy || status == HealthDegraded {
			available++
		}
	}
	if available < minimumSources {
		return ErrUnavailable
	}
	return nil
}

func (registry *Registry) Health() []BackendHealth {
	if registry == nil || registry.now == nil {
		return nil
	}
	registry.mu.RLock()
	sources := make([]*sourceEntry, 0, len(registry.sources))
	for _, source := range registry.sources {
		sources = append(sources, source)
	}
	registry.mu.RUnlock()
	slices.SortFunc(sources, func(left, right *sourceEntry) int {
		switch {
		case left.name < right.name:
			return -1
		case left.name > right.name:
			return 1
		default:
			return 0
		}
	})

	now := registry.now().UTC().Round(0)
	result := make([]BackendHealth, 0)
	for _, source := range sources {
		for _, backend := range source.backends {
			result = append(result, backend.health(now))
		}
	}
	return result
}

func (registry *Registry) fetchSource(
	ctx context.Context,
	scope PairScope,
	source *sourceEntry,
) (Observation, error) {
	for _, backend := range source.backends {
		if err := ctx.Err(); err != nil {
			return Observation{}, err
		}
		startedAt := registry.now().UTC().Round(0)
		if !backend.beginAttempt(startedAt) {
			continue
		}

		attemptCtx, cancel := context.WithTimeout(
			ctx,
			backend.attemptTimeout,
		)
		response, providerErr := invokeProvider(
			attemptCtx,
			backend.provider,
			FetchRequest{pair: scope.pair},
		)
		attemptErr := attemptCtx.Err()
		cancel()
		finishedAt := registry.now().UTC().Round(0)

		if callerErr := ctx.Err(); callerErr != nil {
			backend.abortAttempt()
			return Observation{}, callerErr
		}
		if providerErr != nil || attemptErr != nil {
			backend.recordFailure(finishedAt)
			continue
		}
		observation, err := registry.validateResponse(
			backend,
			scope,
			response,
			finishedAt,
		)
		if err != nil {
			backend.recordFailure(finishedAt)
			continue
		}
		backend.recordSuccess(
			finishedAt,
			observation.sourceValidUntil,
		)
		return observation, nil
	}
	return Observation{}, ErrUnavailable
}

func (registry *Registry) validateResponse(
	backend *backendEntry,
	scope PairScope,
	response FetchResponse,
	now time.Time,
) (Observation, error) {
	rate, err := ParsePositiveDecimal(response.Rate)
	if err != nil {
		return Observation{}, ErrInvalidSample
	}
	evidence, err := NewEvidence(response.EvidenceJSON)
	if err != nil {
		return Observation{}, ErrInvalidSample
	}
	observedAt := response.ObservedAt.UTC().Round(0)
	validUntil := response.SourceValidUntil.UTC().Round(0)
	if observedAt.IsZero() ||
		!validExternalEventID(response.ExternalEventID) ||
		validUntil.IsZero() ||
		!validUntil.After(observedAt) ||
		observedAt.After(now.Add(registry.maxFutureSkew)) ||
		observedAt.Before(now.Add(-backend.source.maxAge)) ||
		validUntil.After(observedAt.Add(backend.source.maxAge)) ||
		!validUntil.After(now) {
		return Observation{}, ErrInvalidSample
	}
	observation := newObservation(
		backend.id,
		backend.source.name,
		backend.source.trustDomain,
		backend.source.kind,
		scope,
		response.ExternalEventID,
		rate,
		observedAt,
		validUntil,
		evidence,
	)
	if !observation.Valid() {
		return Observation{}, ErrInvalidSample
	}
	return observation, nil
}

func (registry *Registry) sourceFor(
	scope PairScope,
	sourceName string,
) *sourceEntry {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	source := registry.sources[sourceName]
	if source == nil {
		return nil
	}
	if _, supported := source.scopes[scope]; !supported {
		return nil
	}
	return source
}

func (registry *Registry) sourcesForCollection(
	scope PairScope,
	sourceNames []string,
	minimumSources int,
) ([]*sourceEntry, error) {
	if !scope.Valid() ||
		len(sourceNames) == 0 ||
		minimumSources < 1 ||
		minimumSources > len(sourceNames) {
		return nil, ErrInvalidConfiguration
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	seenNames := make(map[string]struct{}, len(sourceNames))
	seenTrustDomains := make(map[string]struct{}, len(sourceNames))
	sources := make([]*sourceEntry, 0, len(sourceNames))
	var kind SourceKind
	for _, sourceName := range sourceNames {
		if !validSourceName(sourceName) {
			return nil, ErrInvalidConfiguration
		}
		if _, duplicate := seenNames[sourceName]; duplicate {
			return nil, ErrInvalidConfiguration
		}
		seenNames[sourceName] = struct{}{}
		source := registry.sources[sourceName]
		if source == nil {
			return nil, ErrNoProvider
		}
		if _, supported := source.scopes[scope]; !supported {
			return nil, ErrNoProvider
		}
		if _, duplicate := seenTrustDomains[source.trustDomain]; duplicate {
			return nil, ErrInvalidConfiguration
		}
		seenTrustDomains[source.trustDomain] = struct{}{}
		if len(sources) == 0 {
			kind = source.kind
		} else if source.kind != kind {
			return nil, ErrInvalidConfiguration
		}
		sources = append(sources, source)
	}
	if kind == SourceManualFixed && len(sources) != 1 {
		return nil, ErrInvalidConfiguration
	}
	return sources, nil
}

func validSource(source Source) bool {
	return validSourceName(source.Name) &&
		validTrustDomain(source.TrustDomain) &&
		source.Kind.valid() &&
		len(source.Scopes) >= 1 &&
		len(source.Scopes) <= maxRegisteredScopes &&
		source.MaxAge > 0 &&
		source.MaxAge <= maxObservationAge &&
		source.HealthStaleAfter > 0 &&
		source.HealthStaleAfter <= maxHealthStaleAfter &&
		len(source.Backends) >= 1 &&
		len(source.Backends) <= maxSourceBackends &&
		(source.Kind != SourceManualFixed || len(source.Backends) == 1)
}

func validBackend(backend Backend) bool {
	return validBackendID(backend.ID) &&
		backend.Priority >= 0 &&
		backend.Priority <= maxBackendPriority &&
		backend.AttemptTimeout > 0 &&
		backend.AttemptTimeout <= maxAttemptTimeout &&
		backend.FailureThreshold >= 1 &&
		backend.FailureThreshold <= maxFailureThreshold &&
		backend.Cooldown > 0 &&
		backend.Cooldown <= maxCircuitCooldown &&
		!isNilProvider(backend.Provider)
}

func isNilProvider(provider Provider) bool {
	if provider == nil {
		return true
	}
	value := reflect.ValueOf(provider)
	switch value.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

var errProviderPanicked = errors.New("rate provider panicked")

func invokeProvider(
	ctx context.Context,
	provider Provider,
	request FetchRequest,
) (
	response FetchResponse,
	err error,
) {
	defer func() {
		if recover() != nil {
			response = FetchResponse{}
			err = errProviderPanicked
		}
	}()
	return provider.Fetch(ctx, request)
}

func (backend *backendEntry) beginAttempt(now time.Time) bool {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.openUntil.IsZero() {
		backend.lastAttempt = now
		return true
	}
	if now.Before(backend.openUntil) || backend.probeInFlight {
		return false
	}
	backend.probeInFlight = true
	backend.lastAttempt = now
	return true
}

func (backend *backendEntry) abortAttempt() {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.probeInFlight = false
}

func (backend *backendEntry) recordSuccess(
	now time.Time,
	validUntil time.Time,
) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.consecutiveFailures = 0
	backend.probeInFlight = false
	backend.openUntil = time.Time{}
	backend.lastSuccess = now
	backend.observationValidUntil = validUntil
}

func (backend *backendEntry) recordFailure(now time.Time) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.consecutiveFailures++
	backend.lastFailure = now
	if backend.probeInFlight ||
		backend.consecutiveFailures >= backend.failureThreshold {
		backend.openUntil = now.Add(backend.cooldown)
	}
	backend.probeInFlight = false
}

func (backend *backendEntry) health(now time.Time) BackendHealth {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	circuit := CircuitClosed
	if !backend.openUntil.IsZero() {
		if now.Before(backend.openUntil) {
			circuit = CircuitOpen
		} else {
			circuit = CircuitHalfOpen
		}
	}
	status := HealthUnknown
	switch {
	case backend.lastSuccess.IsZero() &&
		!backend.lastAttempt.IsZero():
		status = HealthUnavailable
	case !backend.lastSuccess.IsZero() &&
		(!backend.observationValidUntil.After(now) ||
			now.Sub(backend.lastSuccess) >
				backend.source.healthStaleAfter):
		status = HealthUnavailable
	case circuit == CircuitOpen:
		status = HealthUnavailable
	case !backend.lastSuccess.IsZero() &&
		(circuit == CircuitHalfOpen ||
			backend.consecutiveFailures > 0):
		status = HealthDegraded
	case !backend.lastSuccess.IsZero():
		status = HealthHealthy
	}
	return BackendHealth{
		BackendID:             backend.id,
		SourceName:            backend.source.name,
		TrustDomain:           backend.source.trustDomain,
		Priority:              backend.priority,
		Status:                status,
		Circuit:               circuit,
		ConsecutiveFailures:   backend.consecutiveFailures,
		ProbeInFlight:         backend.probeInFlight,
		OpenUntil:             backend.openUntil,
		LastAttempt:           backend.lastAttempt,
		LastSuccess:           backend.lastSuccess,
		LastFailure:           backend.lastFailure,
		ObservationValidUntil: backend.observationValidUntil,
	}
}

func (source *sourceEntry) healthStatus(now time.Time) HealthStatus {
	status := HealthUnavailable
	allUnknown := true
	for index, backend := range source.backends {
		health := backend.health(now)
		switch health.Status {
		case HealthHealthy:
			allUnknown = false
			if index == 0 {
				return HealthHealthy
			}
			status = HealthDegraded
		case HealthDegraded:
			allUnknown = false
			status = HealthDegraded
		case HealthUnavailable:
			allUnknown = false
		case HealthUnknown:
		}
	}
	if allUnknown {
		return HealthUnknown
	}
	return status
}
