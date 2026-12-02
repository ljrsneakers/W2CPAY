package process

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type watcherIdentityRowStub struct {
	values []string
	err    error
}

func (row watcherIdentityRowStub) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	for index := range destinations {
		*(destinations[index].(*string)) = row.values[index]
	}
	return nil
}

type watcherIdentityQueryerStub struct {
	rows  []watcherIdentityRowStub
	calls atomic.Int32
}

func (stub *watcherIdentityQueryerStub) QueryRow(
	context.Context, string, ...any,
) pgx.Row {
	index := int(stub.calls.Add(1) - 1)
	return stub.rows[index]
}

func TestDiscoveryDatabaseIdentityAndSlotAreBothFenced(t *testing.T) {
	const login = "w2cpay_discovery_trongrid_login"
	databaseURL := "postgres://" + login + ":secret@postgres:5432/w2cpay"
	valid := &watcherIdentityQueryerStub{rows: []watcherIdentityRowStub{
		{values: []string{login, login}},
		{values: []string{login, "A"}},
	}}
	if err := verifyDiscoveryDatabaseIdentity(
		context.Background(), valid, databaseURL, "production", "A",
	); err != nil {
		t.Fatalf("valid identity rejected: %v", err)
	}

	wrongSlot := &watcherIdentityQueryerStub{rows: []watcherIdentityRowStub{
		{values: []string{login, login}},
		{values: []string{login, "B"}},
	}}
	if err := verifyDiscoveryDatabaseIdentity(
		context.Background(), wrongSlot, databaseURL, "production", "A",
	); err == nil || !strings.Contains(err.Error(), "slot") {
		t.Fatalf("slot mismatch error = %v", err)
	}

	setRole := &watcherIdentityQueryerStub{rows: []watcherIdentityRowStub{
		{values: []string{login, "w2cpay_table_owner"}},
	}}
	if err := verifyDiscoveryDatabaseIdentity(
		context.Background(), setRole, databaseURL, "production", "A",
	); err == nil || !strings.Contains(err.Error(), "session identity") {
		t.Fatalf("SET ROLE mismatch error = %v", err)
	}
}

type watcherRunnerStub struct {
	initial  chan struct{}
	checkErr error
	run      func(context.Context) error
}

func (stub *watcherRunnerStub) Run(ctx context.Context) error {
	if stub.run != nil {
		return stub.run(ctx)
	}
	<-ctx.Done()
	return nil
}

func (stub *watcherRunnerStub) Check(context.Context) error {
	return stub.checkErr
}

func (stub *watcherRunnerStub) InitialDone() <-chan struct{} {
	return stub.initial
}

type watcherDatabasePingerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *watcherDatabasePingerStub) Ping(context.Context) error {
	stub.calls.Add(1)
	return stub.err
}

type watcherMarkerStub struct {
	err   error
	calls atomic.Int32
}

func (stub *watcherMarkerStub) MarkSuccess() error {
	stub.calls.Add(1)
	return stub.err
}

func TestWatcherReadinessRequiresACompleteCommittedWindow(t *testing.T) {
	initial := make(chan struct{})
	runner := &watcherRunnerStub{initial: initial}
	database := &watcherDatabasePingerStub{}
	marker := &watcherMarkerStub{}

	err := checkWatcherReadiness(
		context.Background(),
		database,
		runner,
		marker,
	)
	if !errors.Is(err, errWatcherInitialCyclePending) {
		t.Fatalf("readiness before initial cycle error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("watcher published health before its initial cycle")
	}

	close(initial)
	runner.checkErr = errors.New("no complete window committed")
	err = checkWatcherReadiness(
		context.Background(),
		database,
		runner,
		marker,
	)
	if !errors.Is(err, runner.checkErr) {
		t.Fatalf("uncommitted-window readiness error = %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("watcher published health without a complete window")
	}

	runner.checkErr = nil
	if err := checkWatcherReadiness(
		context.Background(),
		database,
		runner,
		marker,
	); err != nil {
		t.Fatalf("healthy watcher readiness error = %v", err)
	}
	if marker.calls.Load() != 1 {
		t.Fatalf("marker calls = %d", marker.calls.Load())
	}
}

func TestWatcherReadinessRedactsDatabaseFailure(t *testing.T) {
	initial := make(chan struct{})
	close(initial)
	sensitive := errors.New(
		"postgres://watcher:password@secret.internal/w2cpay",
	)
	marker := &watcherMarkerStub{}
	err := checkWatcherReadiness(
		context.Background(),
		&watcherDatabasePingerStub{err: sensitive},
		&watcherRunnerStub{initial: initial},
		marker,
	)
	if err == nil ||
		!strings.Contains(err.Error(), "database is unavailable") {
		t.Fatalf("database readiness error = %v", err)
	}
	if errors.Is(err, sensitive) ||
		strings.Contains(err.Error(), "password") {
		t.Fatalf("database readiness leaked dependency detail: %v", err)
	}
	if marker.calls.Load() != 0 {
		t.Fatal("failed database readiness published marker")
	}
}

func TestWatcherLoopsRunConcurrentlyAndStopGracefully(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	runnerStarted := make(chan struct{})
	heartbeatStarted := make(chan struct{})
	runner := &watcherRunnerStub{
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

	err := runWatcherLoops(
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
		t.Fatalf("runWatcherLoops() error = %v", err)
	}
}

func TestWatcherLoopsTreatUnexpectedExitAsFailure(t *testing.T) {
	err := runWatcherLoops(
		context.Background(),
		&watcherRunnerStub{
			initial: make(chan struct{}),
			run: func(context.Context) error {
				return nil
			},
		},
		func(ctx context.Context) error {
			<-ctx.Done()
			return nil
		},
		time.Second,
	)
	if !errors.Is(err, errWatcherRunnerStopped) {
		t.Fatalf("unexpected runner exit error = %v", err)
	}
}

func TestWatcherProcessHelpersValidateContracts(t *testing.T) {
	if err := checkWatcherReadiness(nil, nil, nil, nil); err == nil {
		t.Fatal("nil watcher readiness contract accepted")
	}
	if err := runWatcherLoops(nil, nil, nil, time.Second); err == nil {
		t.Fatal("nil watcher loop contract accepted")
	}
	if err := runWatcherLoops(
		context.Background(),
		&watcherRunnerStub{initial: make(chan struct{})},
		func(context.Context) error { return nil },
		0,
	); err == nil {
		t.Fatal("non-positive watcher shutdown timeout accepted")
	}
	if err := closeWatcherDatabase(nil, time.Second); err == nil {
		t.Fatal("nil watcher database close contract accepted")
	}
}
