package migration

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type chainWatcherQuiescenceStoreStub struct {
	disableLoginFunc      func(context.Context) error
	terminateBackendsFunc func(context.Context) error
	readStateFunc         func(context.Context) (
		chainWatcherQuiescenceState,
		error,
	)
	calls []string
}

func (store *chainWatcherQuiescenceStoreStub) disableLogin(
	ctx context.Context,
) error {
	store.calls = append(store.calls, "disable")
	return store.disableLoginFunc(ctx)
}

func (store *chainWatcherQuiescenceStoreStub) terminateBackends(
	ctx context.Context,
) error {
	store.calls = append(store.calls, "terminate")
	return store.terminateBackendsFunc(ctx)
}

func (store *chainWatcherQuiescenceStoreStub) readState(
	ctx context.Context,
) (chainWatcherQuiescenceState, error) {
	store.calls = append(store.calls, "state")
	return store.readStateFunc(ctx)
}

func TestQuiesceChainWatcherFencesBeforeTerminateAndRetriesUntilZero(
	t *testing.T,
) {
	states := []chainWatcherQuiescenceState{
		{roleExists: true, loginDisabled: true, activeBackends: 2},
		{roleExists: true, loginDisabled: true, activeBackends: 1},
		{roleExists: true, loginDisabled: true, activeBackends: 0},
	}
	var operationDeadlinePresent bool
	store := &chainWatcherQuiescenceStoreStub{
		disableLoginFunc: func(ctx context.Context) error {
			_, operationDeadlinePresent = ctx.Deadline()
			return nil
		},
		terminateBackendsFunc: func(context.Context) error {
			return nil
		},
		readStateFunc: func(
			context.Context,
		) (chainWatcherQuiescenceState, error) {
			if len(states) == 0 {
				t.Fatal("unexpected state read")
			}
			state := states[0]
			states = states[1:]
			return state, nil
		},
	}

	if err := quiesceChainWatcher(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	if !operationDeadlinePresent {
		t.Fatal("operation context does not have a bounded deadline")
	}

	wantCalls := []string{
		"disable",
		"state",
		"terminate",
		"state",
		"terminate",
		"state",
	}
	if strings.Join(store.calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("calls = %v; want %v", store.calls, wantCalls)
	}
}

func TestQuiesceChainWatcherIsIdempotent(t *testing.T) {
	store := &chainWatcherQuiescenceStoreStub{
		disableLoginFunc: func(context.Context) error {
			return nil
		},
		terminateBackendsFunc: func(context.Context) error {
			return nil
		},
		readStateFunc: func(
			context.Context,
		) (chainWatcherQuiescenceState, error) {
			return chainWatcherQuiescenceState{
				roleExists:     true,
				loginDisabled:  true,
				activeBackends: 0,
			}, nil
		},
	}

	for range 2 {
		if err := quiesceChainWatcher(
			context.Background(),
			store,
		); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(store.calls, ","); got !=
		"disable,state,terminate,state,disable,state,terminate,state" {
		t.Fatalf("calls = %s", got)
	}
}

func TestQuiesceChainWatcherFailureUsesFreshBoundedFailClosedContext(
	t *testing.T,
) {
	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	terminateAttempts := 0
	var failClosedContextFresh bool
	var failClosedDeadlinePresent bool
	store := &chainWatcherQuiescenceStoreStub{
		disableLoginFunc: func(ctx context.Context) error {
			if terminateAttempts > 0 {
				failClosedContextFresh = ctx.Err() == nil
				_, failClosedDeadlinePresent = ctx.Deadline()
			}
			return nil
		},
		terminateBackendsFunc: func(context.Context) error {
			terminateAttempts++
			if terminateAttempts == 1 {
				cancelParent()
				return errors.New(
					"postgres://operator:do-not-log-this@database/w2cpay",
				)
			}
			return nil
		},
		readStateFunc: func(
			context.Context,
		) (chainWatcherQuiescenceState, error) {
			return chainWatcherQuiescenceState{
				roleExists:     true,
				loginDisabled:  true,
				activeBackends: 0,
			}, nil
		},
	}

	err := quiesceChainWatcher(parent, store)
	if !errors.Is(err, ErrChainWatcherQuiescence) {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "do-not-log-this") {
		t.Fatalf("database error leaked through boundary: %v", err)
	}
	if terminateAttempts != 2 ||
		!failClosedContextFresh ||
		!failClosedDeadlinePresent {
		t.Fatalf(
			"attempts=%d fresh=%t deadline=%t",
			terminateAttempts,
			failClosedContextFresh,
			failClosedDeadlinePresent,
		)
	}
}

func TestQuiesceChainWatcherRejectsMissingRole(t *testing.T) {
	store := &chainWatcherQuiescenceStoreStub{
		disableLoginFunc: func(context.Context) error {
			return nil
		},
		terminateBackendsFunc: func(context.Context) error {
			return nil
		},
		readStateFunc: func(
			context.Context,
		) (chainWatcherQuiescenceState, error) {
			return chainWatcherQuiescenceState{}, nil
		},
	}

	err := quiesceChainWatcher(context.Background(), store)
	if !errors.Is(err, ErrChainWatcherQuiescence) {
		t.Fatalf("error = %v", err)
	}
}

func TestRunnerQuiesceChainWatcherRejectsInvalidState(t *testing.T) {
	var runner *Runner
	if err := runner.QuiesceChainWatcher(context.Background()); !errors.Is(
		err,
		ErrInvalidChainWatcherQuiescence,
	) {
		t.Fatalf("nil runner error = %v", err)
	}
	if err := (&Runner{}).QuiesceChainWatcher(nil); !errors.Is(
		err,
		ErrInvalidChainWatcherQuiescence,
	) {
		t.Fatalf("nil context error = %v", err)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	store := &chainWatcherQuiescenceStoreStub{
		disableLoginFunc: func(context.Context) error {
			t.Fatal("cancelled context reached store")
			return nil
		},
		terminateBackendsFunc: func(context.Context) error {
			return nil
		},
		readStateFunc: func(
			context.Context,
		) (chainWatcherQuiescenceState, error) {
			return chainWatcherQuiescenceState{}, nil
		},
	}
	if err := quiesceChainWatcher(cancelled, store); !errors.Is(
		err,
		ErrInvalidChainWatcherQuiescence,
	) {
		t.Fatalf("cancelled context error = %v", err)
	}
}

func TestWaitForChainWatcherRetryHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitForChainWatcherRetry(ctx) {
		t.Fatal("cancelled retry unexpectedly continued")
	}
}
