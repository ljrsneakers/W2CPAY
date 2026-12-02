package process

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type finalityAttestorRunnerStub struct {
	initial  chan struct{}
	checkErr error
	run      func(context.Context) error
}

func (stub *finalityAttestorRunnerStub) Run(ctx context.Context) error {
	if stub.run != nil {
		return stub.run(ctx)
	}
	<-ctx.Done()
	return nil
}

func (stub *finalityAttestorRunnerStub) Check(context.Context) error {
	return stub.checkErr
}

func (stub *finalityAttestorRunnerStub) InitialDone() <-chan struct{} {
	return stub.initial
}

type finalityAttestorDatabasePingerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *finalityAttestorDatabasePingerStub) Ping(
	context.Context,
) error {
	stub.calls.Add(1)
	return stub.err
}

type finalityAttestorMarkerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *finalityAttestorMarkerStub) MarkSuccess() error {
	stub.calls.Add(1)
	return stub.err
}

func TestFinalityAttestorReadinessWaitsForSuccessfulInitialCycle(
	t *testing.T,
) {
	initial := make(chan struct{})
	runner := &finalityAttestorRunnerStub{initial: initial}
	database := &finalityAttestorDatabasePingerStub{}
	marker := &finalityAttestorMarkerStub{}

	err := checkFinalityAttestorReadiness(
		context.Background(),
		database,
		runner,
		marker,
	)
	if !errors.Is(err, errFinalityAttestorInitialCyclePending) {
		t.Fatalf("readiness before initial cycle error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("readiness marker was published before initial cycle")
	}

	close(initial)
	if err := checkFinalityAttestorReadiness(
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

func TestFinalityAttestorReadinessFailsClosed(t *testing.T) {
	sensitiveDatabaseError := errors.New(
		"postgres://identity:password@secret.internal/w2cpay",
	)
	database := &finalityAttestorDatabasePingerStub{
		err: sensitiveDatabaseError,
	}
	marker := &finalityAttestorMarkerStub{}
	initial := make(chan struct{})
	close(initial)

	err := checkFinalityAttestorReadiness(
		context.Background(),
		database,
		&finalityAttestorRunnerStub{initial: initial},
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

	runnerErr := errors.New("no successful independent observation")
	err = checkFinalityAttestorReadiness(
		context.Background(),
		&finalityAttestorDatabasePingerStub{},
		&finalityAttestorRunnerStub{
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

func TestFinalityAttestorReadinessValidatesDependencies(t *testing.T) {
	if err := checkFinalityAttestorReadiness(
		nil,
		nil,
		nil,
		nil,
	); err == nil {
		t.Fatal("nil readiness dependencies accepted")
	}

	err := checkFinalityAttestorReadiness(
		context.Background(),
		&finalityAttestorDatabasePingerStub{},
		&finalityAttestorRunnerStub{},
		&finalityAttestorMarkerStub{},
	)
	if err == nil ||
		!strings.Contains(err.Error(), "signal is unavailable") {
		t.Fatalf("nil initial-cycle signal error = %v", err)
	}
}

func TestFinalityAttestorReadinessReturnsMarkerFailure(t *testing.T) {
	initial := make(chan struct{})
	close(initial)
	markerErr := errors.New("marker write failed")
	err := checkFinalityAttestorReadiness(
		context.Background(),
		&finalityAttestorDatabasePingerStub{},
		&finalityAttestorRunnerStub{initial: initial},
		&finalityAttestorMarkerStub{err: markerErr},
	)
	if !errors.Is(err, markerErr) {
		t.Fatalf("marker readiness error = %v", err)
	}
}

func TestFinalityAttestorLoopsRunConcurrentlyAndStopGracefully(
	t *testing.T,
) {
	parent, cancel := context.WithCancel(context.Background())
	runnerStarted := make(chan struct{})
	heartbeatStarted := make(chan struct{})
	runner := &finalityAttestorRunnerStub{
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

	err := runFinalityAttestorLoops(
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
		t.Fatalf("runFinalityAttestorLoops() error = %v", err)
	}
}

func TestFinalityAttestorLoopsTreatUnexpectedExitsAsFailures(
	t *testing.T,
) {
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
			want: errFinalityAttestorRunnerStopped,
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
			want: errFinalityAttestorHeartbeatStopped,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			err := runFinalityAttestorLoops(
				context.Background(),
				&finalityAttestorRunnerStub{
					initial: make(chan struct{}),
					run:     testCase.runnerRun,
				},
				testCase.heartbeat,
				time.Second,
			)
			if !errors.Is(err, testCase.want) {
				t.Fatalf("runFinalityAttestorLoops() error = %v", err)
			}
		})
	}
}

func TestFinalityAttestorLoopsPreserveRuntimeAndShutdownFailures(
	t *testing.T,
) {
	runnerErr := errors.New("runner failed")
	heartbeatErr := errors.New("heartbeat shutdown failed")
	err := runFinalityAttestorLoops(
		context.Background(),
		&finalityAttestorRunnerStub{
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

func TestFinalityAttestorLoopsEnforceShutdownTimeout(t *testing.T) {
	releaseRunner := make(chan struct{})
	err := runFinalityAttestorLoops(
		context.Background(),
		&finalityAttestorRunnerStub{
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

func TestFinalityAttestorLoopsValidateContract(t *testing.T) {
	if err := runFinalityAttestorLoops(
		nil,
		nil,
		nil,
		time.Second,
	); err == nil {
		t.Fatal("nil loop contract accepted")
	}
	if err := runFinalityAttestorLoops(
		context.Background(),
		&finalityAttestorRunnerStub{
			initial: make(chan struct{}),
		},
		func(context.Context) error { return nil },
		0,
	); err == nil {
		t.Fatal("non-positive shutdown timeout accepted")
	}
}

func TestCloseFinalityAttestorDatabase(t *testing.T) {
	var closed atomic.Bool
	if err := closeFinalityAttestorDatabase(
		func() { closed.Store(true) },
		time.Second,
	); err != nil {
		t.Fatalf("closeFinalityAttestorDatabase() error = %v", err)
	}
	if !closed.Load() {
		t.Fatal("database close function was not called")
	}

	if err := closeFinalityAttestorDatabase(nil, time.Second); err == nil {
		t.Fatal("nil close contract accepted")
	}

	releaseClose := make(chan struct{})
	err := closeFinalityAttestorDatabase(
		func() { <-releaseClose },
		20*time.Millisecond,
	)
	close(releaseClose)
	if err == nil ||
		!strings.Contains(err.Error(), "exceeded close timeout") {
		t.Fatalf("close timeout error = %v", err)
	}
}
