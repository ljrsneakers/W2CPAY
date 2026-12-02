package finalityanchorwitnessdispatchv2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessclientv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type wireResultV2 struct {
	recordRaw  []byte
	completion finalityanchorwitnessclientv2.CompletionV2
}

type dispatchClientV2 interface {
	dispatch(context.Context, string, []byte) (wireResultV2, error)
}

type clientBuilderV2 func(finalityanchorwitnessclientv2.ConfigV2) (dispatchClientV2, error)

type concreteClientV2 struct {
	client rawWitnessClientV2
}

type rawWitnessClientV2 interface {
	Prepare(context.Context, []byte) (finalityanchorwitnessclientv2.ResultV2, error)
	Finalize(context.Context, []byte) (finalityanchorwitnessclientv2.ResultV2, error)
	Shutdown(context.Context) error
}

func NewDispatcherV2(store CurrentEndpointStoreV2) (*DispatcherV2, error) {
	if store == nil {
		return nil, ErrDispatchInvalidV2
	}
	return &DispatcherV2{
		store: store, buildClient: buildConcreteClientV2,
		dispatchBudget: DispatchBudgetV2,
		limit:          make(chan struct{}, DispatchMaxInFlightV2), accepting: true, drained: make(chan struct{}),
	}, nil
}

func buildConcreteClientV2(config finalityanchorwitnessclientv2.ConfigV2) (dispatchClientV2, error) {
	client, err := finalityanchorwitnessclientv2.NewClientV2(config)
	if err != nil {
		return nil, err
	}
	return &concreteClientV2{client: client}, nil
}

func (client *concreteClientV2) dispatch(ctx context.Context, operation string, requestRaw []byte) (wireResultV2, error) {
	if client == nil || client.client == nil {
		return wireResultV2{}, ErrEndpointInvariantV2
	}
	var (
		result finalityanchorwitnessclientv2.ResultV2
		err    error
	)
	switch operation {
	case finalityanchorexactresultv2.OperationPrepare:
		result, err = client.client.Prepare(ctx, requestRaw)
	case finalityanchorexactresultv2.OperationFinalize:
		result, err = client.client.Finalize(ctx, requestRaw)
	default:
		err = ErrDispatchInvalidV2
	}
	if err != nil {
		if shutdownErr := client.shutdownV2(ctx); shutdownErr != nil {
			return wireResultV2{}, ErrDispatchUnknownV2
		}
		return wireResultV2{}, err
	}
	raw, err := result.CanonicalCopyV2()
	if err != nil {
		if client.shutdownV2(ctx) != nil {
			return wireResultV2{}, ErrDispatchUnknownV2
		}
		return wireResultV2{}, err
	}
	completion, err := result.CompletionV2()
	if err != nil {
		if client.shutdownV2(ctx) != nil {
			return wireResultV2{}, ErrDispatchUnknownV2
		}
		return wireResultV2{}, err
	}
	if err = client.shutdownV2(ctx); err != nil {
		return wireResultV2{}, ErrDispatchUnknownV2
	}
	return wireResultV2{recordRaw: raw, completion: completion}, nil
}

func (client *concreteClientV2) shutdownV2(ctx context.Context) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ClientShutdownMarginV2)
	defer cancel()
	return client.client.Shutdown(cleanupCtx)
}

// Dispatch consumes the known-new permit before invoking Store or client code.
// Every failure after that point permanently burns the permit. Store holds the
// exact current endpoint locks throughout the sole mutation and its bounded
// Resolve recovery. The method never calls explicit Resolve and never retries
// Prepare or Finalize.
func (dispatcher *DispatcherV2) Dispatch(
	ctx context.Context,
	creation finalityanchorwitnessintentv2.CreationResultV2,
) (DispatchObservationV2, error) {
	if dispatcher == nil || dispatcher.store == nil || dispatcher.buildClient == nil || ctx == nil || ctx.Err() != nil {
		return DispatchObservationV2{}, ErrDispatchInvalidV2
	}
	finish, err := dispatcher.beginV2(ctx)
	if err != nil {
		return DispatchObservationV2{}, err
	}
	defer finish()
	status, err := creation.StatusV2()
	if err != nil || status != finalityanchorwitnessintentv2.CreationKnownNewDispatchPermitV2 {
		return DispatchObservationV2{}, ErrDispatchInvalidV2
	}
	intent, err := creation.IntentV2()
	if err != nil {
		return DispatchObservationV2{}, ErrDispatchInvalidV2
	}
	intentFields, err := intent.FieldsV2()
	if err != nil {
		return DispatchObservationV2{}, ErrDispatchInvalidV2
	}
	intentSHA, err := intent.SHA256V2()
	if err != nil {
		return DispatchObservationV2{}, ErrDispatchInvalidV2
	}
	permit, err := creation.DispatchPermitV2()
	if err != nil {
		return DispatchObservationV2{}, ErrDispatchPermitV2
	}
	// This CAS is deliberately before the first call through either boundary.
	if err = permit.ConsumeV2(); err != nil {
		return DispatchObservationV2{}, ErrDispatchPermitV2
	}
	// Caller cancellation after the CAS cannot release protected current-policy
	// locks or abort the client's detached bounded recovery obligation.
	dispatchBudget := dispatcher.dispatchBudget
	if dispatchBudget <= 0 || dispatchBudget > DispatchBudgetV2 {
		dispatchBudget = DispatchBudgetV2
	}
	dispatchCtx, cancelDispatch := context.WithTimeout(context.WithoutCancel(ctx), dispatchBudget)
	defer cancelDispatch()
	selector := CurrentEndpointSelectorV2{
		DurableIntentSHA256: intentSHA, IntentID: intentFields.IntentID, EffectID: intentFields.EffectID,
		PrincipalID: intentFields.PrincipalID, WitnessNamespace: intentFields.StateNamespace,
		Operation: intentFields.Operation, IdempotencyKey: intentFields.IdempotencyKey,
		MutationRequestSHA256:         intentFields.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: intentFields.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         intentFields.WitnessPolicyRevision,
	}
	gate := newCallbackGateV2()
	var (
		observation    DispatchObservationV2
		callbackErr    error
		callbackReturn *callbackReturnV2
		wireAttempted  bool
	)
	callback := func(endpoint ProtectedCurrentEndpointV2) error {
		innerErr, claimed := gate.invokeV2(func() error {
			deadline, deadlineOK := dispatchCtx.Deadline()
			if !deadlineOK || time.Until(deadline) < MinimumCallbackBudgetV2 {
				callbackErr = ErrDispatchTerminalV2
				callbackReturn = &callbackReturnV2{token: 1}
				return callbackReturn
			}
			snapshot, snapshotErr := endpoint.snapshotV2()
			if snapshotErr != nil || snapshot.policyRevision != intentFields.WitnessPolicyRevision ||
				!constantStringV2(snapshot.manifestSHA256, intentFields.WitnessEndpointManifestSHA256) ||
				snapshot.manifestFields.ClientPrincipalID != intentFields.PrincipalID ||
				snapshot.manifestFields.WitnessNamespace != intentFields.StateNamespace ||
				!constantStringV2(snapshot.policySHA256, snapshot.manifestFields.WitnessPolicySHA256) {
				callbackErr = ErrEndpointInvariantV2
				callbackReturn = &callbackReturnV2{token: 1}
				return callbackReturn
			}
			client, buildErr := dispatcher.buildClient(snapshot.clientConfigV2())
			if buildErr != nil || client == nil {
				callbackErr = ErrCurrentEndpointV2
				callbackReturn = &callbackReturnV2{token: 1}
				return callbackReturn
			}
			wireAttempted = true
			mutationDeadline := deadline.Add(-(ClientResolveBudgetV2 + ClientShutdownMarginV2 + StoreCompletionMarginV2))
			clientCtx, cancelClient := context.WithDeadline(dispatchCtx, mutationDeadline)
			wireResult, dispatchErr := client.dispatch(clientCtx, intentFields.Operation, intentFields.CanonicalRequestRaw)
			cancelClient()
			if dispatchErr != nil {
				callbackErr = dispatchErr
				callbackReturn = &callbackReturnV2{token: 1}
				return callbackReturn
			}
			observation, callbackErr = newDispatchObservationV2(intentFields, intentSHA, wireResult)
			if callbackErr != nil {
				callbackReturn = &callbackReturnV2{token: 1}
				return callbackReturn
			}
			return nil
		})
		if !claimed {
			return &callbackReturnV2{token: 1}
		}
		return innerErr
	}
	sourceErr := dispatcher.store.WithCurrentEndpointForDispatch(dispatchCtx, selector, callback)
	gateResult := gate.closeV2()
	if dispatcher.afterGateClosed != nil {
		dispatcher.afterGateClosed()
	}
	gateResult = gate.waitV2(gateResult)
	// A durable Store may have committed ARMED even when it invokes no callback.
	// Preserve that ambiguity before inspecting the outer deadline; otherwise a
	// simultaneous deadline would incorrectly downgrade commit-unknown to a
	// terminal zero-wire failure.
	if gateResult.attempts == 0 && !wireAttempted && sourceErr != nil &&
		(errors.Is(sourceErr, ErrStoreFencePendingV2) || errors.Is(sourceErr, ErrStoreCommitUnknownV2)) {
		return DispatchObservationV2{}, ErrDispatchUnknownV2
	}
	// Exceeding the outer lease after a wire attempt means Store completion is
	// no longer known, even when it eventually reports callback success.
	if dispatchCtx.Err() != nil {
		if wireAttempted {
			return DispatchObservationV2{}, ErrDispatchUnknownV2
		}
		return DispatchObservationV2{}, ErrDispatchTerminalV2
	}
	if gateResult.attempts == 0 {
		if sourceErr != nil {
			return DispatchObservationV2{}, ErrCurrentEndpointV2
		}
		return DispatchObservationV2{}, ErrSourceInvariantV2
	}
	if gateResult.attempts != 1 || !gateResult.claimed || gateResult.violation || gateResult.escaped {
		if wireAttempted {
			return DispatchObservationV2{}, ErrDispatchUnknownV2
		}
		return DispatchObservationV2{}, ErrSourceInvariantV2
	}
	if callbackErr != nil {
		if callbackReturn == nil || sourceErr != callbackReturn {
			if wireAttempted {
				return DispatchObservationV2{}, ErrDispatchUnknownV2
			}
			return DispatchObservationV2{}, ErrDispatchTerminalV2
		}
		return DispatchObservationV2{}, terminalDispatchErrorV2(callbackErr, wireAttempted)
	}
	if sourceErr != nil {
		if wireAttempted {
			return DispatchObservationV2{}, ErrDispatchUnknownV2
		}
		return DispatchObservationV2{}, ErrDispatchTerminalV2
	}
	if _, err = observation.CanonicalCopyV2(); err != nil {
		return DispatchObservationV2{}, ErrObservationInvariantV2
	}
	return observation, nil
}

type callbackReturnV2 struct{ token byte }

func (value *callbackReturnV2) Error() string {
	return "witness dispatch v2 callback return"
}

func (*callbackReturnV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-callback-return>")
}

func terminalDispatchErrorV2(err error, wireAttempted bool) error {
	if !wireAttempted {
		return ErrDispatchTerminalV2
	}
	if err == ErrDispatchUnknownV2 {
		return ErrDispatchUnknownV2
	}
	switch finalityanchorwitnessclientv2.ClassOfV2(err) {
	case finalityanchorwitnessclientv2.FailureConflictV2:
		return ErrDispatchConflictV2
	case finalityanchorwitnessclientv2.FailureGoneV2:
		return ErrDispatchGoneV2
	case finalityanchorwitnessclientv2.FailureUnknownCommitV2:
		return ErrDispatchUnknownV2
	default:
		return ErrDispatchTerminalV2
	}
}

func (dispatcher *DispatcherV2) beginV2(ctx context.Context) (func(), error) {
	if dispatcher == nil || ctx == nil || dispatcher.limit == nil || dispatcher.drained == nil {
		return nil, ErrDispatchInvalidV2
	}
	dispatcher.mu.Lock()
	accepting := dispatcher.accepting
	dispatcher.mu.Unlock()
	if !accepting {
		return nil, ErrDispatchInvalidV2
	}
	select {
	case dispatcher.limit <- struct{}{}:
	default:
		return nil, ErrCurrentEndpointV2
	}
	dispatcher.mu.Lock()
	if !dispatcher.accepting {
		dispatcher.mu.Unlock()
		<-dispatcher.limit
		return nil, ErrDispatchInvalidV2
	}
	dispatcher.active++
	dispatcher.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			<-dispatcher.limit
			dispatcher.mu.Lock()
			dispatcher.active--
			if !dispatcher.accepting && dispatcher.active == 0 {
				close(dispatcher.drained)
			}
			dispatcher.mu.Unlock()
		})
	}, nil
}

// Shutdown stops new dispatch admission and waits for every already admitted
// detached Store/client callback. A waiting-context timeout never cancels an
// in-flight dispatch.
func (dispatcher *DispatcherV2) Shutdown(ctx context.Context) error {
	if dispatcher == nil || ctx == nil || dispatcher.drained == nil {
		return ErrDispatchInvalidV2
	}
	dispatcher.mu.Lock()
	if dispatcher.accepting {
		dispatcher.accepting = false
		if dispatcher.active == 0 {
			close(dispatcher.drained)
		}
	}
	drained := dispatcher.drained
	dispatcher.mu.Unlock()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ErrCurrentEndpointV2
	}
}

type callbackGateV2 struct {
	mu        sync.Mutex
	ready     *sync.Cond
	open      bool
	claimed   bool
	attempts  uint32
	inFlight  uint32
	violation bool
}

func newCallbackGateV2() *callbackGateV2 {
	gate := &callbackGateV2{open: true}
	gate.ready = sync.NewCond(&gate.mu)
	return gate
}

func (gate *callbackGateV2) invokeV2(fn func() error) (err error, claimed bool) {
	gate.mu.Lock()
	gate.attempts++
	if !gate.open || gate.claimed {
		gate.violation = true
		gate.mu.Unlock()
		return ErrSourceInvariantV2, false
	}
	gate.claimed = true
	gate.inFlight++
	gate.mu.Unlock()
	defer func() {
		panicValue := recover()
		gate.mu.Lock()
		gate.inFlight--
		if panicValue != nil {
			gate.violation = true
		}
		gate.ready.Broadcast()
		gate.mu.Unlock()
		if panicValue != nil {
			panic(panicValue)
		}
	}()
	return fn(), true
}

type callbackGateResultV2 struct {
	attempts  uint32
	claimed   bool
	violation bool
	escaped   bool
}

func (gate *callbackGateV2) closeV2() callbackGateResultV2 {
	gate.mu.Lock()
	escaped := gate.inFlight != 0
	if escaped {
		gate.violation = true
	}
	gate.open = false
	result := callbackGateResultV2{escaped: escaped}
	gate.mu.Unlock()
	return result
}

func (gate *callbackGateV2) waitV2(result callbackGateResultV2) callbackGateResultV2 {
	gate.mu.Lock()
	for gate.inFlight != 0 {
		gate.ready.Wait()
	}
	result.attempts = gate.attempts
	result.claimed = gate.claimed
	result.violation = gate.violation
	gate.mu.Unlock()
	return result
}
