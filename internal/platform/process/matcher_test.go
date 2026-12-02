package process

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type matcherRunnerStub struct {
	initial  chan struct{}
	checkErr error
	run      func(context.Context) error
}

func (stub *matcherRunnerStub) Run(ctx context.Context) error {
	if stub.run != nil {
		return stub.run(ctx)
	}
	<-ctx.Done()
	return nil
}

func (stub *matcherRunnerStub) Check(context.Context) error {
	return stub.checkErr
}

func (stub *matcherRunnerStub) InitialDone() <-chan struct{} {
	return stub.initial
}

type matcherDatabasePingerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *matcherDatabasePingerStub) Ping(context.Context) error {
	stub.calls.Add(1)
	return stub.err
}

type matcherMarkerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *matcherMarkerStub) MarkSuccess() error {
	stub.calls.Add(1)
	return stub.err
}

func TestMatcherReadinessWaitsForSuccessfulInitialCycle(
	t *testing.T,
) {
	t.Parallel()

	initial := make(chan struct{})
	runner := &matcherRunnerStub{initial: initial}
	database := &matcherDatabasePingerStub{}
	marker := &matcherMarkerStub{}

	err := checkMatcherReadiness(
		context.Background(),
		database,
		runner,
		marker,
	)
	if !errors.Is(err, errMatcherInitialCyclePending) {
		t.Fatalf("readiness before initial cycle error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("readiness marker published before initial cycle")
	}

	close(initial)
	if err := checkMatcherReadiness(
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

func TestMatcherReadinessFailsClosedAndRedactsDatabaseError(
	t *testing.T,
) {
	t.Parallel()

	sensitiveDatabaseError := errors.New(
		"postgres://identity:password@secret.internal/w2cpay",
	)
	database := &matcherDatabasePingerStub{
		err: sensitiveDatabaseError,
	}
	marker := &matcherMarkerStub{}
	initial := make(chan struct{})
	close(initial)

	err := checkMatcherReadiness(
		context.Background(),
		database,
		&matcherRunnerStub{initial: initial},
		marker,
	)
	if err == nil ||
		!strings.Contains(err.Error(), "database is unavailable") {
		t.Fatalf("database readiness error = %v", err)
	}
	if strings.Contains(err.Error(), "password") ||
		errors.Is(err, sensitiveDatabaseError) {
		t.Fatalf("database readiness leaked dependency detail: %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("failed database readiness published marker")
	}

	runnerErr := errors.New("no successful matcher cycle")
	err = checkMatcherReadiness(
		context.Background(),
		&matcherDatabasePingerStub{},
		&matcherRunnerStub{
			initial:  initial,
			checkErr: runnerErr,
		},
		marker,
	)
	if !errors.Is(err, runnerErr) {
		t.Fatalf("runner readiness error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("failed runner readiness published marker")
	}
}

func TestMatcherReadinessValidatesDependenciesAndMarker(
	t *testing.T,
) {
	t.Parallel()

	if err := checkMatcherReadiness(nil, nil, nil, nil); err == nil {
		t.Fatal("nil readiness dependencies accepted")
	}
	err := checkMatcherReadiness(
		context.Background(),
		&matcherDatabasePingerStub{},
		&matcherRunnerStub{},
		&matcherMarkerStub{},
	)
	if err == nil ||
		!strings.Contains(err.Error(), "signal is unavailable") {
		t.Fatalf("nil initial-cycle signal error = %v", err)
	}

	initial := make(chan struct{})
	close(initial)
	markerErr := errors.New("marker write failed")
	err = checkMatcherReadiness(
		context.Background(),
		&matcherDatabasePingerStub{},
		&matcherRunnerStub{initial: initial},
		&matcherMarkerStub{err: markerErr},
	)
	if !errors.Is(err, markerErr) {
		t.Fatalf("marker readiness error = %v", err)
	}
}

func TestMatcherLoopsRunConcurrentlyAndStopGracefully(
	t *testing.T,
) {
	t.Parallel()

	parent, cancel := context.WithCancel(context.Background())
	runnerStarted := make(chan struct{})
	heartbeatStarted := make(chan struct{})
	runner := &matcherRunnerStub{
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

	err := runMatcherLoops(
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
		t.Fatalf("runMatcherLoops() error = %v", err)
	}
}

func TestMatcherLoopsTreatUnexpectedExitsAsFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		runnerRun func(context.Context) error
		heartbeat func(context.Context) error
		want      error
	}{
		{
			name: "runner",
			runnerRun: func(context.Context) error {
				return nil
			},
			heartbeat: func(ctx context.Context) error {
				<-ctx.Done()
				return nil
			},
			want: errMatcherRunnerStopped,
		},
		{
			name: "heartbeat",
			runnerRun: func(ctx context.Context) error {
				<-ctx.Done()
				return nil
			},
			heartbeat: func(context.Context) error {
				return nil
			},
			want: errMatcherHeartbeatStopped,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := runMatcherLoops(
				context.Background(),
				&matcherRunnerStub{
					initial: make(chan struct{}),
					run:     test.runnerRun,
				},
				test.heartbeat,
				time.Second,
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("runMatcherLoops() error = %v", err)
			}
		})
	}
}

func TestMatcherLoopsPreserveRuntimeAndShutdownFailures(
	t *testing.T,
) {
	t.Parallel()

	runnerErr := errors.New("runner failed")
	heartbeatErr := errors.New("heartbeat shutdown failed")
	err := runMatcherLoops(
		context.Background(),
		&matcherRunnerStub{
			initial: make(chan struct{}),
			run: func(context.Context) error {
				return runnerErr
			},
		},
		func(ctx context.Context) error {
			<-ctx.Done()
			return heartbeatErr
		},
		time.Second,
	)
	if !errors.Is(err, runnerErr) ||
		!errors.Is(err, heartbeatErr) {
		t.Fatalf("joined loop error = %v", err)
	}
}

func TestMatcherLoopsEnforceShutdownTimeout(t *testing.T) {
	t.Parallel()

	releaseRunner := make(chan struct{})
	err := runMatcherLoops(
		context.Background(),
		&matcherRunnerStub{
			initial: make(chan struct{}),
			run: func(context.Context) error {
				<-releaseRunner
				return nil
			},
		},
		func(context.Context) error {
			return nil
		},
		20*time.Millisecond,
	)
	close(releaseRunner)
	if err == nil ||
		!strings.Contains(err.Error(), "exceeded shutdown timeout") {
		t.Fatalf("shutdown timeout error = %v", err)
	}
}

func TestMatcherLoopsValidateContract(t *testing.T) {
	t.Parallel()

	if err := runMatcherLoops(
		nil,
		nil,
		nil,
		time.Second,
	); err == nil {
		t.Fatal("nil loop contract accepted")
	}
	if err := runMatcherLoops(
		context.Background(),
		&matcherRunnerStub{initial: make(chan struct{})},
		func(context.Context) error { return nil },
		0,
	); err == nil {
		t.Fatal("non-positive shutdown timeout accepted")
	}
}

func TestCloseMatcherDatabase(t *testing.T) {
	t.Parallel()

	var closed atomic.Bool
	if err := closeMatcherDatabase(
		func() {
			closed.Store(true)
		},
		time.Second,
	); err != nil {
		t.Fatalf("closeMatcherDatabase() error = %v", err)
	}
	if !closed.Load() {
		t.Fatal("database close function was not called")
	}

	if err := closeMatcherDatabase(nil, time.Second); err == nil {
		t.Fatal("nil close contract accepted")
	}

	releaseClose := make(chan struct{})
	err := closeMatcherDatabase(
		func() {
			<-releaseClose
		},
		20*time.Millisecond,
	)
	close(releaseClose)
	if err == nil ||
		!strings.Contains(err.Error(), "exceeded close timeout") {
		t.Fatalf("close timeout error = %v", err)
	}
}
