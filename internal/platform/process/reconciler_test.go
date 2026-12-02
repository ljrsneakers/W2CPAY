package process

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type reconcilerRunnerStub struct {
	initial  chan struct{}
	checkErr error
	run      func(context.Context) error
}

func (stub *reconcilerRunnerStub) Run(ctx context.Context) error {
	if stub.run != nil {
		return stub.run(ctx)
	}
	<-ctx.Done()
	return nil
}

func (stub *reconcilerRunnerStub) Check(context.Context) error {
	return stub.checkErr
}

func (stub *reconcilerRunnerStub) InitialDone() <-chan struct{} {
	return stub.initial
}

type reconcilerDatabasePingerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *reconcilerDatabasePingerStub) Ping(context.Context) error {
	stub.calls.Add(1)
	return stub.err
}

type reconcilerMarkerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *reconcilerMarkerStub) MarkSuccess() error {
	stub.calls.Add(1)
	return stub.err
}

func TestReconcilerReadinessWaitsForSuccessfulInitialCycle(
	t *testing.T,
) {
	t.Parallel()

	initial := make(chan struct{})
	runner := &reconcilerRunnerStub{initial: initial}
	database := &reconcilerDatabasePingerStub{}
	marker := &reconcilerMarkerStub{}

	err := checkReconcilerReadiness(
		context.Background(),
		database,
		runner,
		marker,
	)
	if !errors.Is(err, errReconcilerInitialCyclePending) {
		t.Fatalf("readiness before initial cycle error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("readiness marker published before initial cycle")
	}

	close(initial)
	if err := checkReconcilerReadiness(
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

func TestReconcilerReadinessFailsClosedWithoutSuccessfulCycle(
	t *testing.T,
) {
	t.Parallel()

	initial := make(chan struct{})
	close(initial)
	contractErr := errors.New("database contract unavailable")
	marker := &reconcilerMarkerStub{}
	err := checkReconcilerReadiness(
		context.Background(),
		&reconcilerDatabasePingerStub{},
		&reconcilerRunnerStub{
			initial:  initial,
			checkErr: contractErr,
		},
		marker,
	)
	if !errors.Is(err, contractErr) {
		t.Fatalf("readiness error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("unavailable contract published readiness marker")
	}
}

func TestReconcilerReadinessRedactsDatabaseFailure(t *testing.T) {
	t.Parallel()

	initial := make(chan struct{})
	close(initial)
	sensitive := errors.New(
		"postgres://identity:password@secret.internal/w2cpay",
	)
	err := checkReconcilerReadiness(
		context.Background(),
		&reconcilerDatabasePingerStub{err: sensitive},
		&reconcilerRunnerStub{initial: initial},
		&reconcilerMarkerStub{},
	)
	if err == nil ||
		!strings.Contains(err.Error(), "database is unavailable") ||
		strings.Contains(err.Error(), "password") ||
		errors.Is(err, sensitive) {
		t.Fatalf("database readiness error = %v", err)
	}
}

func TestReconcilerLoopsRunConcurrentlyAndStopGracefully(
	t *testing.T,
) {
	t.Parallel()

	parent, cancel := context.WithCancel(context.Background())
	runnerStarted := make(chan struct{})
	heartbeatStarted := make(chan struct{})
	runner := &reconcilerRunnerStub{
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

	err := runReconcilerLoops(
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
		t.Fatalf("runReconcilerLoops() error = %v", err)
	}
}

func TestReconcilerLoopsPreserveFatalRunnerFailure(t *testing.T) {
	t.Parallel()

	runnerErr := errors.New("reconciliation contract unavailable")
	err := runReconcilerLoops(
		context.Background(),
		&reconcilerRunnerStub{
			initial: make(chan struct{}),
			run: func(context.Context) error {
				return runnerErr
			},
		},
		func(ctx context.Context) error {
			<-ctx.Done()
			return nil
		},
		time.Second,
	)
	if !errors.Is(err, runnerErr) {
		t.Fatalf("runReconcilerLoops() error = %v", err)
	}
}

func TestReconcilerLoopsValidateContractAndCloseDatabase(
	t *testing.T,
) {
	t.Parallel()

	if err := runReconcilerLoops(
		nil,
		nil,
		nil,
		time.Second,
	); err == nil {
		t.Fatal("nil loop contract accepted")
	}
	if err := runReconcilerLoops(
		context.Background(),
		&reconcilerRunnerStub{initial: make(chan struct{})},
		func(context.Context) error { return nil },
		0,
	); err == nil {
		t.Fatal("non-positive shutdown timeout accepted")
	}

	var closed atomic.Bool
	if err := closeReconcilerDatabase(
		func() { closed.Store(true) },
		time.Second,
	); err != nil {
		t.Fatalf("closeReconcilerDatabase() error = %v", err)
	}
	if !closed.Load() {
		t.Fatal("database close function was not called")
	}
	if err := closeReconcilerDatabase(nil, time.Second); err == nil {
		t.Fatal("nil close contract accepted")
	}
}
