package finalityanchorwitnesshsmbrokerv3

import (
	"context"
	"errors"
	"sync"

	dispatch "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

var ErrBrokerInvariantV3 = errors.New("witness HSM broker invariant")

type StatusV3 string

const (
	StatusDispatchedV3     StatusV3 = "DISPATCHED_OBSERVED"
	StatusResolveOnlyV3    StatusV3 = "RESOLVE_ONLY"
	StatusUnknownV3        StatusV3 = "UNKNOWN"
	StatusUnavailableV3    StatusV3 = "UNAVAILABLE"
	StatusConflictManualV3 StatusV3 = "CONFLICT_MANUAL"
)

// ResultV3 is operational status only. It is not Record, admission,
// consumption, Workflow, payment, retry, or mutation authority.
type ResultV3 struct{ status StatusV3 }

func (result ResultV3) StatusV3() (StatusV3, error) {
	switch result.status {
	case StatusDispatchedV3, StatusResolveOnlyV3, StatusUnknownV3, StatusUnavailableV3, StatusConflictManualV3:
		return result.status, nil
	default:
		return "", ErrBrokerInvariantV3
	}
}

type dispatchGrantV3 struct{ creation intent.CreationResultV2 }

type pipelineV3 interface {
	CreateV3(context.Context, intent.IntentSpecV2) (intent.CreationStatusV2, dispatchGrantV3, error)
	DispatchV3(context.Context, dispatchGrantV3) error
	ShutdownV3(context.Context) error
}

type concretePipelineV3 struct {
	creator    *intent.CreatorV2
	dispatcher *dispatch.DispatcherV2
}

func (pipeline *concretePipelineV3) CreateV3(ctx context.Context, spec intent.IntentSpecV2) (intent.CreationStatusV2, dispatchGrantV3, error) {
	if pipeline == nil || pipeline.creator == nil {
		return "", dispatchGrantV3{}, ErrBrokerInvariantV3
	}
	creation := pipeline.creator.Create(ctx, spec)
	status, err := creation.StatusV2()
	if err != nil {
		return "", dispatchGrantV3{}, ErrBrokerInvariantV3
	}
	grant := dispatchGrantV3{}
	if status == intent.CreationKnownNewDispatchPermitV2 {
		grant.creation = creation
	}
	return status, grant, nil
}

func (pipeline *concretePipelineV3) DispatchV3(ctx context.Context, grant dispatchGrantV3) error {
	if pipeline == nil || pipeline.dispatcher == nil {
		return ErrBrokerInvariantV3
	}
	_, err := pipeline.dispatcher.Dispatch(ctx, grant.creation)
	return err
}

func (pipeline *concretePipelineV3) ShutdownV3(ctx context.Context) error {
	if pipeline == nil || pipeline.dispatcher == nil {
		return ErrBrokerInvariantV3
	}
	return pipeline.dispatcher.Shutdown(ctx)
}

type BrokerV3 struct {
	mu         sync.Mutex
	shutdownMu sync.Mutex
	pipeline   pipelineV3
	closing    bool
	closed     bool
}

// NewV3 is intentionally concrete: the trusted broker owns both the creator
// and dispatcher, so a caller cannot inject an implementation that manufactures
// permits or bypasses fenced dispatch.
func NewV3(creator *intent.CreatorV2, dispatcher *dispatch.DispatcherV2) (*BrokerV3, error) {
	if creator == nil || dispatcher == nil {
		return nil, ErrBrokerInvariantV3
	}
	return newBrokerV3(&concretePipelineV3{creator: creator, dispatcher: dispatcher})
}

func newBrokerV3(pipeline pipelineV3) (*BrokerV3, error) {
	if pipeline == nil {
		return nil, ErrBrokerInvariantV3
	}
	return &BrokerV3{pipeline: pipeline}, nil
}

// SubmitV3 is the only mutation entry. The caller supplies a sealed,
// comparator-only IntentSpecV2. CreationResultV2 and its permit remain inside
// the broker and are passed directly to DispatcherV2 exactly once.
func (broker *BrokerV3) SubmitV3(ctx context.Context, spec intent.IntentSpecV2) ResultV3 {
	if broker == nil || ctx == nil || ctx.Err() != nil {
		return ResultV3{status: StatusUnavailableV3}
	}
	broker.mu.Lock()
	if broker.closing || broker.closed || broker.pipeline == nil {
		broker.mu.Unlock()
		return ResultV3{status: StatusUnavailableV3}
	}
	pipeline := broker.pipeline
	broker.mu.Unlock()

	creationStatus, grant, err := pipeline.CreateV3(ctx, spec)
	if err != nil {
		return ResultV3{status: StatusConflictManualV3}
	}
	switch creationStatus {
	case intent.CreationKnownNewDispatchPermitV2:
		if err = pipeline.DispatchV3(ctx, grant); err == nil {
			return ResultV3{status: StatusDispatchedV3}
		}
		if errors.Is(err, dispatch.ErrDispatchUnknownV2) ||
			errors.Is(err, dispatch.ErrStoreFencePendingV2) ||
			errors.Is(err, dispatch.ErrStoreCommitUnknownV2) {
			return ResultV3{status: StatusUnknownV3}
		}
		// The creation permit is already consumed or permanently burned. No
		// dispatch error can authorize SubmitV3 to send the mutation again.
		return ResultV3{status: StatusResolveOnlyV3}
	case intent.CreationExistingResolveOnlyV2:
		return ResultV3{status: StatusResolveOnlyV3}
	case intent.CreationUnknownV2:
		return ResultV3{status: StatusUnknownV3}
	case intent.CreationUnavailableV2:
		return ResultV3{status: StatusUnavailableV3}
	case intent.CreationConflictManualV2:
		return ResultV3{status: StatusConflictManualV3}
	default:
		return ResultV3{status: StatusConflictManualV3}
	}
}

// ShutdownV3 rejects new Submit calls before draining Dispatcher. A failed
// drain remains retryable and never reports a later false success. Production
// must call this successfully before releasing the external startup fence or
// HSM provider.
func (broker *BrokerV3) ShutdownV3(ctx context.Context) error {
	if broker == nil || ctx == nil {
		return ErrBrokerInvariantV3
	}
	broker.shutdownMu.Lock()
	defer broker.shutdownMu.Unlock()
	broker.mu.Lock()
	if broker.closed {
		broker.mu.Unlock()
		return nil
	}
	broker.closing = true
	pipeline := broker.pipeline
	broker.mu.Unlock()
	if pipeline == nil {
		return ErrBrokerInvariantV3
	}
	if err := pipeline.ShutdownV3(ctx); err != nil {
		return err
	}
	broker.mu.Lock()
	broker.closed = true
	broker.pipeline = nil
	broker.mu.Unlock()
	return nil
}
