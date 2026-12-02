package finalityanchorwitnesshsmbrokerv3

import (
	"context"
	"errors"
	"sync"
	"testing"

	dispatch "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type pipelineFixtureV3 struct {
	mu             sync.Mutex
	creationStatus intent.CreationStatusV2
	creationErr    error
	dispatchErr    error
	shutdownErr    error
	createCalls    int
	dispatchCalls  int
	shutdownCalls  int
}

func (pipeline *pipelineFixtureV3) CreateV3(context.Context, intent.IntentSpecV2) (intent.CreationStatusV2, dispatchGrantV3, error) {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	pipeline.createCalls++
	return pipeline.creationStatus, dispatchGrantV3{}, pipeline.creationErr
}

func (pipeline *pipelineFixtureV3) DispatchV3(context.Context, dispatchGrantV3) error {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	pipeline.dispatchCalls++
	return pipeline.dispatchErr
}

func (pipeline *pipelineFixtureV3) ShutdownV3(context.Context) error {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	pipeline.shutdownCalls++
	return pipeline.shutdownErr
}

func (pipeline *pipelineFixtureV3) countsV3() (int, int, int) {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	return pipeline.createCalls, pipeline.dispatchCalls, pipeline.shutdownCalls
}

func TestSubmitKeepsPermitInsideSingleDispatchV3(t *testing.T) {
	pipeline := &pipelineFixtureV3{creationStatus: intent.CreationKnownNewDispatchPermitV2}
	broker, err := newBrokerV3(pipeline)
	if err != nil {
		t.Fatal(err)
	}
	result := broker.SubmitV3(context.Background(), intent.IntentSpecV2{})
	status, err := result.StatusV3()
	if err != nil || status != StatusDispatchedV3 {
		t.Fatalf("status=%s error=%v", status, err)
	}
	createCalls, dispatchCalls, _ := pipeline.countsV3()
	if createCalls != 1 || dispatchCalls != 1 {
		t.Fatalf("create=%d dispatch=%d", createCalls, dispatchCalls)
	}
}

func TestSubmitNeverRedispatchesNonNewOrFailedCreationV3(t *testing.T) {
	tests := []struct {
		name   string
		status intent.CreationStatusV2
		err    error
		want   StatusV3
	}{
		{name: "existing", status: intent.CreationExistingResolveOnlyV2, want: StatusResolveOnlyV3},
		{name: "unknown", status: intent.CreationUnknownV2, want: StatusUnknownV3},
		{name: "unavailable", status: intent.CreationUnavailableV2, want: StatusUnavailableV3},
		{name: "conflict", status: intent.CreationConflictManualV2, want: StatusConflictManualV3},
		{name: "driver failure", status: intent.CreationKnownNewDispatchPermitV2, err: errors.New("invalid store result"), want: StatusConflictManualV3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pipeline := &pipelineFixtureV3{creationStatus: test.status, creationErr: test.err}
			broker, _ := newBrokerV3(pipeline)
			status, err := broker.SubmitV3(context.Background(), intent.IntentSpecV2{}).StatusV3()
			if err != nil || status != test.want {
				t.Fatalf("status=%s error=%v", status, err)
			}
			_, dispatchCalls, _ := pipeline.countsV3()
			if dispatchCalls != 0 {
				t.Fatalf("dispatch calls = %d", dispatchCalls)
			}
		})
	}
}

func TestDispatchFailureAlwaysBurnsToResolveOrUnknownV3(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want StatusV3
	}{
		{name: "unknown", err: dispatch.ErrDispatchUnknownV2, want: StatusUnknownV3},
		{name: "fence pending", err: dispatch.ErrStoreFencePendingV2, want: StatusUnknownV3},
		{name: "commit unknown", err: dispatch.ErrStoreCommitUnknownV2, want: StatusUnknownV3},
		{name: "terminal conflict", err: dispatch.ErrDispatchConflictV2, want: StatusResolveOnlyV3},
		{name: "invalid", err: dispatch.ErrDispatchInvalidV2, want: StatusResolveOnlyV3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pipeline := &pipelineFixtureV3{creationStatus: intent.CreationKnownNewDispatchPermitV2, dispatchErr: test.err}
			broker, _ := newBrokerV3(pipeline)
			status, err := broker.SubmitV3(context.Background(), intent.IntentSpecV2{}).StatusV3()
			if err != nil || status != test.want {
				t.Fatalf("status=%s error=%v", status, err)
			}
			createCalls, dispatchCalls, _ := pipeline.countsV3()
			if createCalls != 1 || dispatchCalls != 1 {
				t.Fatalf("create=%d dispatch=%d", createCalls, dispatchCalls)
			}
		})
	}
}

func TestShutdownRejectsNewWorkAndIsIdempotentV3(t *testing.T) {
	pipeline := &pipelineFixtureV3{creationStatus: intent.CreationKnownNewDispatchPermitV2}
	broker, _ := newBrokerV3(pipeline)
	if err := broker.ShutdownV3(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := broker.ShutdownV3(context.Background()); err != nil {
		t.Fatal(err)
	}
	status, err := broker.SubmitV3(context.Background(), intent.IntentSpecV2{}).StatusV3()
	if err != nil || status != StatusUnavailableV3 {
		t.Fatalf("status=%s error=%v", status, err)
	}
	createCalls, dispatchCalls, shutdownCalls := pipeline.countsV3()
	if createCalls != 0 || dispatchCalls != 0 || shutdownCalls != 1 {
		t.Fatalf("create=%d dispatch=%d shutdown=%d", createCalls, dispatchCalls, shutdownCalls)
	}
}

func TestShutdownFailureRejectsWorkAndRetriesDrainV3(t *testing.T) {
	shutdownErr := errors.New("dispatcher still draining")
	pipeline := &pipelineFixtureV3{creationStatus: intent.CreationKnownNewDispatchPermitV2, shutdownErr: shutdownErr}
	broker, _ := newBrokerV3(pipeline)
	if err := broker.ShutdownV3(context.Background()); !errors.Is(err, shutdownErr) {
		t.Fatalf("first shutdown error = %v", err)
	}
	status, err := broker.SubmitV3(context.Background(), intent.IntentSpecV2{}).StatusV3()
	if err != nil || status != StatusUnavailableV3 {
		t.Fatalf("status=%s error=%v", status, err)
	}
	pipeline.mu.Lock()
	pipeline.shutdownErr = nil
	pipeline.mu.Unlock()
	if err := broker.ShutdownV3(context.Background()); err != nil {
		t.Fatalf("retry shutdown error = %v", err)
	}
	if err := broker.ShutdownV3(context.Background()); err != nil {
		t.Fatalf("idempotent shutdown error = %v", err)
	}
	createCalls, dispatchCalls, shutdownCalls := pipeline.countsV3()
	if createCalls != 0 || dispatchCalls != 0 || shutdownCalls != 2 {
		t.Fatalf("create=%d dispatch=%d shutdown=%d", createCalls, dispatchCalls, shutdownCalls)
	}
}

func TestInvalidBrokerInputsFailClosedV3(t *testing.T) {
	if _, err := NewV3(nil, nil); !errors.Is(err, ErrBrokerInvariantV3) {
		t.Fatalf("NewV3 error = %v", err)
	}
	if _, err := newBrokerV3(nil); !errors.Is(err, ErrBrokerInvariantV3) {
		t.Fatalf("newBrokerV3 error = %v", err)
	}
	var nilBroker *BrokerV3
	if status, err := nilBroker.SubmitV3(context.Background(), intent.IntentSpecV2{}).StatusV3(); err != nil || status != StatusUnavailableV3 {
		t.Fatalf("status=%s error=%v", status, err)
	}
	if err := nilBroker.ShutdownV3(context.Background()); !errors.Is(err, ErrBrokerInvariantV3) {
		t.Fatalf("ShutdownV3 error = %v", err)
	}
	if _, err := (ResultV3{}).StatusV3(); !errors.Is(err, ErrBrokerInvariantV3) {
		t.Fatalf("zero result error = %v", err)
	}
}
