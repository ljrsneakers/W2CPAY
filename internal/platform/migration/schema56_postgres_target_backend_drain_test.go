package migration

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSchema56PostgresTargetBackendDrainRequiresTwoFreshZeroRoundsAfterSignals(
	t *testing.T,
) {
	t.Parallel()
	input := schema56PostgresTargetBackendDrainValidInput(t)
	executor := &schema56PostgresTargetBackendDrainExecutorFake{
		input: input,
		observations: []schema56PostgresTargetBackendDrainObservation{
			schema56PostgresTargetBackendDrainValidObservation(input, 2),
			schema56PostgresTargetBackendDrainValidObservation(input, 0),
			schema56PostgresTargetBackendDrainValidObservation(input, 0),
		},
	}
	type contextKey struct{}
	parent, cancel := context.WithCancel(context.WithValue(
		context.Background(),
		contextKey{},
		"retained",
	))
	cancel()

	receipt, err := schema56PostgresTargetBackendDrainApply(
		parent,
		input,
		executor,
	)
	if err != nil {
		t.Fatalf("schema56PostgresTargetBackendDrainApply() error = %v", err)
	}
	if err := schema56PostgresTargetBackendDrainValidateReceipt(receipt); err != nil {
		t.Fatalf("receipt validation error = %v", err)
	}
	if executor.liveCalls != 6 || executor.executeCalls != 3 || executor.waitCalls != 2 {
		t.Fatalf(
			"calls live=%d execute=%d wait=%d; want 6/3/2",
			executor.liveCalls,
			executor.executeCalls,
			executor.waitCalls,
		)
	}
	for _, contextErr := range executor.contextErrorsAtCall {
		if contextErr != nil {
			t.Fatalf("internal context inherited caller cancellation: %v", contextErr)
		}
	}
	for _, observedContext := range executor.contexts {
		if observedContext.Value(contextKey{}) != "retained" {
			t.Fatal("internal context did not retain caller values")
		}
		deadline, ok := observedContext.Deadline()
		if !ok || time.Until(deadline) <= 0 ||
			time.Until(deadline) > schema56PostgresTargetBackendDrainTotalTimeout {
			t.Fatalf("internal deadline = %v, %v", deadline, ok)
		}
	}
	if len(executor.waitDurations) != 2 ||
		executor.waitDurations[0] != schema56PostgresTargetBackendDrainPollInterval ||
		executor.waitDurations[1] != schema56PostgresTargetBackendDrainPollInterval {
		t.Fatalf("wait durations = %#v", executor.waitDurations)
	}
}

func TestSchema56PostgresTargetBackendDrainSQLAndArgumentsAreExact(t *testing.T) {
	t.Parallel()
	for _, required := range []string{
		"pg_catalog.pg_stat_clear_snapshot()",
		"current_setting('max_parallel_workers_per_gather')::integer = 0",
		"e.backend_start = a.backend_start",
		"e.application_name = a.application_name",
		"e.role_name = a.usename",
		"e.database_oid = a.datid",
		"e.database_name = a.datname",
		"a.backend_type = 'client backend'",
		"pg_catalog.pg_prepared_xacts",
		"pg_catalog.pg_replication_slots",
		"slot.datoid = $1::oid",
		"slot.database = $2::name",
		"pg_catalog.pg_subscription",
		"lower(a.backend_type) LIKE '%logical%'",
		"pg_catalog.pg_terminate_backend",
		"bool_and(NOT datallowconn)",
		"outer_operation_lock",
		"migration_driver",
		"preflight_control_a",
		"preflight_control_b",
	} {
		if !strings.Contains(schema56PostgresTargetBackendDrainSQL, required) {
			t.Errorf("drain SQL missing %q", required)
		}
	}
	upper := strings.ToUpper(schema56PostgresTargetBackendDrainSQL)
	if strings.Contains(upper, "ALTER DATABASE") ||
		strings.Contains(upper, "ALLOW_CONNECTIONS TRUE") {
		t.Fatal("drain SQL contains a database re-admission path")
	}
	if strings.Contains(schema56PostgresTargetBackendDrainSQL, "slot.database = $1::oid") {
		t.Fatal("drain SQL compares replication-slot database name to target OID")
	}

	input := schema56PostgresTargetBackendDrainValidInput(t)
	arguments := schema56PostgresTargetBackendDrainArguments(input)
	want := []any{
		int64(input.TargetDatabaseOID),
		input.TargetDatabaseName,
		input.ClusterSystemIdentifier,
		input.ConnectionFenceReceipt.targetDatabaseOwner,
	}
	for _, identity := range []postgresControlSessionIdentity{
		input.OuterOperationLock,
		input.MigrationDriver,
		input.PreflightControlA,
		input.PreflightControlB,
	} {
		want = append(
			want,
			identity.PID,
			identity.BackendStart.UTC(),
			identity.ApplicationName,
			identity.SessionUser,
			int64(identity.DatabaseOID),
			identity.DatabaseName,
		)
	}
	if !reflect.DeepEqual(arguments, want) || len(arguments) != 28 {
		t.Fatalf("arguments = %#v; want %#v", arguments, want)
	}
}

func TestSchema56PostgresTargetBackendDrainRejectsInvalidInputBeforeExecution(
	t *testing.T,
) {
	t.Parallel()
	tests := []struct {
		name    string
		mutate  func(*schema56PostgresTargetBackendDrainInput)
		wantErr error
	}{
		{name: "forged fence receipt", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.ConnectionFenceReceipt.factsSHA256[0] ^= 0xff
		}, wantErr: ErrSchema56PostgresTargetBackendDrainInput},
		{name: "missing fence receipt", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.ConnectionFenceReceipt = schema56DatabaseConnectionFenceReceipt{}
		}, wantErr: ErrSchema56PostgresTargetBackendDrainInput},
		{name: "target oid", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.TargetDatabaseOID++
		}, wantErr: ErrSchema56PostgresTargetBackendDrainFailStopped},
		{name: "target name", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.TargetDatabaseName = "other"
		}, wantErr: ErrSchema56PostgresTargetBackendDrainFailStopped},
		{name: "system identifier", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.ClusterSystemIdentifier = "999"
		}, wantErr: ErrSchema56PostgresTargetBackendDrainFailStopped},
		{name: "C1 differs from receipt", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.PreflightControlA.PID++
		}, wantErr: ErrSchema56PostgresTargetBackendDrainFailStopped},
		{name: "C2 differs from receipt", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.PreflightControlB.BackendStart = input.PreflightControlB.BackendStart.Add(time.Second)
		}, wantErr: ErrSchema56PostgresTargetBackendDrainFailStopped},
		{name: "outer wrong logical identity", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.OuterOperationLock.Name = postgresControlSessionMigrationDriver
		}, wantErr: ErrSchema56PostgresTargetBackendDrainFailStopped},
		{name: "migration wrong target", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.MigrationDriver.DatabaseOID++
		}, wantErr: ErrSchema56PostgresTargetBackendDrainFailStopped},
		{name: "outer collides with K", mutate: func(input *schema56PostgresTargetBackendDrainInput) {
			input.OuterOperationLock.PID = input.ConnectionFenceReceipt.clusterControlIdentity.PID
		}, wantErr: ErrSchema56PostgresTargetBackendDrainFailStopped},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresTargetBackendDrainValidInput(t)
			test.mutate(&input)
			executor := &schema56PostgresTargetBackendDrainExecutorFake{
				input: input,
				observations: []schema56PostgresTargetBackendDrainObservation{
					schema56PostgresTargetBackendDrainValidObservation(input, 0),
				},
			}
			_, err := schema56PostgresTargetBackendDrainApply(
				context.Background(),
				input,
				executor,
			)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v", err)
			}
			if executor.liveCalls != 0 || executor.executeCalls != 0 ||
				executor.waitCalls != 0 {
				t.Fatalf("invalid input invoked executor: %#v", executor)
			}
		})
	}

	input := schema56PostgresTargetBackendDrainValidInput(t)
	var typedNil *schema56PostgresTargetBackendDrainExecutorFake
	if _, err := schema56PostgresTargetBackendDrainApply(
		context.Background(), input, typedNil,
	); !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) {
		t.Fatalf("typed-nil executor error = %v", err)
	}
	if _, err := schema56PostgresTargetBackendDrainApply(
		nil, input, &schema56PostgresTargetBackendDrainExecutorFake{},
	); !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) {
		t.Fatalf("nil context error = %v", err)
	}
}

func TestSchema56PostgresTargetBackendDrainRejectsIsolationHazards(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresTargetBackendDrainObservation)
	}{
		{name: "prepared transaction", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.PreparedTransactions = 1 }},
		{name: "target replication slot", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.TargetReplicationSlots = 1 }},
		{name: "subscription", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.Subscriptions = 1 }},
		{name: "logical apply backend", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.LogicalApplyBackends = 1 }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresTargetBackendDrainValidInput(t)
			observation := schema56PostgresTargetBackendDrainValidObservation(input, 0)
			test.mutate(&observation)
			executor := &schema56PostgresTargetBackendDrainExecutorFake{
				input:        input,
				observations: []schema56PostgresTargetBackendDrainObservation{observation},
			}
			_, err := schema56PostgresTargetBackendDrainApply(
				context.Background(), input, executor,
			)
			if !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) {
				t.Fatalf("error = %v", err)
			}
			if executor.executeCalls != 1 || executor.waitCalls != 0 {
				t.Fatalf("calls execute=%d wait=%d", executor.executeCalls, executor.waitCalls)
			}
		})
	}
}

func TestSchema56PostgresTargetBackendDrainRejectsAllowlistIdentityDrift(
	t *testing.T,
) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresTargetBackendDrainSessionObservation)
	}{
		{name: "pid", mutate: func(value *schema56PostgresTargetBackendDrainSessionObservation) { value.PID++ }},
		{name: "backend start", mutate: func(value *schema56PostgresTargetBackendDrainSessionObservation) {
			value.BackendStart = value.BackendStart.Add(time.Second)
		}},
		{name: "application", mutate: func(value *schema56PostgresTargetBackendDrainSessionObservation) { value.ApplicationName += "-drift" }},
		{name: "role", mutate: func(value *schema56PostgresTargetBackendDrainSessionObservation) { value.RoleName = "other" }},
		{name: "database oid", mutate: func(value *schema56PostgresTargetBackendDrainSessionObservation) { value.DatabaseOID++ }},
		{name: "database name", mutate: func(value *schema56PostgresTargetBackendDrainSessionObservation) { value.DatabaseName = "other" }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresTargetBackendDrainValidInput(t)
			observation := schema56PostgresTargetBackendDrainValidObservation(input, 0)
			test.mutate(&observation.AllowlistedSessions[0])
			observation.AllowlistExact = false
			executor := &schema56PostgresTargetBackendDrainExecutorFake{
				input:        input,
				observations: []schema56PostgresTargetBackendDrainObservation{observation},
			}
			_, err := schema56PostgresTargetBackendDrainApply(
				context.Background(), input, executor,
			)
			if !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresTargetBackendDrainRejectsTargetOrSignalDrift(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresTargetBackendDrainObservation)
	}{
		{name: "duplicate target row", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.TargetRowCount = 2 }},
		{name: "connections no longer fenced", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.TargetConnectionsFenced = false }},
		{name: "template", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.TargetIsTemplate = true }},
		{name: "drain parallelism enabled", mutate: func(value *schema56PostgresTargetBackendDrainObservation) {
			value.DrainSessionParallelismDisabled = false
		}},
		{name: "target owner", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.TargetDatabaseOwner = "other" }},
		{name: "system identifier", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.ClusterSystemIdentifier = "999" }},
		{name: "missing termination attempt", mutate: func(value *schema56PostgresTargetBackendDrainObservation) {
			value.NonAllowlistedBackends = 1
			value.TerminationAttempts = 0
		}},
		{name: "failed termination", mutate: func(value *schema56PostgresTargetBackendDrainObservation) {
			value.NonAllowlistedBackends = 1
			value.TerminationAttempts = 1
			value.TerminationFailures = 1
		}},
		{name: "signal on zero", mutate: func(value *schema56PostgresTargetBackendDrainObservation) { value.TerminationAttempts = 1 }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresTargetBackendDrainValidInput(t)
			observation := schema56PostgresTargetBackendDrainValidObservation(input, 0)
			test.mutate(&observation)
			executor := &schema56PostgresTargetBackendDrainExecutorFake{
				input:        input,
				observations: []schema56PostgresTargetBackendDrainObservation{observation},
			}
			_, err := schema56PostgresTargetBackendDrainApply(
				context.Background(), input, executor,
			)
			if !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresTargetBackendDrainRejectsPinnedSessionIdentityDrift(
	t *testing.T,
) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresTargetBackendDrainLiveSession)
	}{
		{name: "set role current user", mutate: func(value *schema56PostgresTargetBackendDrainLiveSession) {
			value.Identity.CurrentUser = "unexpected_role"
		}},
		{name: "session user", mutate: func(value *schema56PostgresTargetBackendDrainLiveSession) {
			value.Identity.SessionUser = "unexpected_role"
		}},
		{name: "pid", mutate: func(value *schema56PostgresTargetBackendDrainLiveSession) { value.Identity.PID++ }},
		{name: "backend start", mutate: func(value *schema56PostgresTargetBackendDrainLiveSession) {
			value.Identity.BackendStart = value.Identity.BackendStart.Add(time.Second)
		}},
		{name: "application", mutate: func(value *schema56PostgresTargetBackendDrainLiveSession) { value.Identity.ApplicationName += "-drift" }},
		{name: "database", mutate: func(value *schema56PostgresTargetBackendDrainLiveSession) { value.Identity.DatabaseOID++ }},
		{name: "cluster", mutate: func(value *schema56PostgresTargetBackendDrainLiveSession) {
			value.Identity.ClusterSystemIdentifier = "999"
		}},
		{name: "parallel workers enabled", mutate: func(value *schema56PostgresTargetBackendDrainLiveSession) { value.MaxParallelWorkersPerGather = 1 }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresTargetBackendDrainValidInput(t)
			live := schema56PostgresTargetBackendDrainValidLiveSessions(input)
			test.mutate(&live[0])
			executor := &schema56PostgresTargetBackendDrainExecutorFake{
				input:        input,
				liveSessions: [][]schema56PostgresTargetBackendDrainLiveSession{live},
			}

			_, err := schema56PostgresTargetBackendDrainApply(
				context.Background(),
				input,
				executor,
			)
			if !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) {
				t.Fatalf("error = %v", err)
			}
			if executor.liveCalls != 1 || executor.executeCalls != 0 {
				t.Fatalf(
					"calls live=%d execute=%d; want 1/0",
					executor.liveCalls,
					executor.executeCalls,
				)
			}
		})
	}
}

func TestSchema56PostgresTargetBackendDrainRejectsPostSignalSetRoleDrift(
	t *testing.T,
) {
	t.Parallel()
	input := schema56PostgresTargetBackendDrainValidInput(t)
	before := schema56PostgresTargetBackendDrainValidLiveSessions(input)
	after := schema56PostgresTargetBackendDrainValidLiveSessions(input)
	after[1].Identity.CurrentUser = "unexpected_role"
	executor := &schema56PostgresTargetBackendDrainExecutorFake{
		input: input,
		liveSessions: [][]schema56PostgresTargetBackendDrainLiveSession{
			before,
			after,
		},
		observations: []schema56PostgresTargetBackendDrainObservation{
			schema56PostgresTargetBackendDrainValidObservation(input, 0),
		},
	}

	_, err := schema56PostgresTargetBackendDrainApply(
		context.Background(),
		input,
		executor,
	)
	if !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) {
		t.Fatalf("error = %v", err)
	}
	if executor.liveCalls != 2 || executor.executeCalls != 1 ||
		executor.waitCalls != 0 {
		t.Fatalf(
			"calls live=%d execute=%d wait=%d; want 2/1/0",
			executor.liveCalls,
			executor.executeCalls,
			executor.waitCalls,
		)
	}
}

func TestSchema56PostgresTargetBackendDrainZeroStreakMustBeConsecutive(t *testing.T) {
	t.Parallel()
	input := schema56PostgresTargetBackendDrainValidInput(t)
	executor := &schema56PostgresTargetBackendDrainExecutorFake{
		input: input,
		observations: []schema56PostgresTargetBackendDrainObservation{
			schema56PostgresTargetBackendDrainValidObservation(input, 0),
			schema56PostgresTargetBackendDrainValidObservation(input, 1),
			schema56PostgresTargetBackendDrainValidObservation(input, 0),
			schema56PostgresTargetBackendDrainValidObservation(input, 0),
		},
	}
	if _, err := schema56PostgresTargetBackendDrainApply(
		context.Background(), input, executor,
	); err != nil {
		t.Fatalf("error = %v", err)
	}
	if executor.executeCalls != 4 || executor.waitCalls != 3 {
		t.Fatalf("calls execute=%d wait=%d", executor.executeCalls, executor.waitCalls)
	}
}

func TestSchema56PostgresTargetBackendDrainRedactsExecutorFailures(t *testing.T) {
	t.Parallel()
	secret := errors.New("postgres://owner:secret@target/private")
	input := schema56PostgresTargetBackendDrainValidInput(t)
	for _, executor := range []*schema56PostgresTargetBackendDrainExecutorFake{
		{input: input, liveErrors: []error{secret}},
		{input: input, executeErr: secret},
		{
			input: input,
			observations: []schema56PostgresTargetBackendDrainObservation{
				schema56PostgresTargetBackendDrainValidObservation(input, 0),
			},
			liveErrors: []error{nil, secret},
		},
		{
			input: input,
			observations: []schema56PostgresTargetBackendDrainObservation{
				schema56PostgresTargetBackendDrainValidObservation(input, 1),
			},
			waitErr: secret,
		},
	} {
		_, err := schema56PostgresTargetBackendDrainApply(
			context.Background(), input, executor,
		)
		if !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) ||
			errors.Is(err, secret) ||
			strings.Contains(err.Error(), "secret") ||
			strings.Contains(err.Error(), "target/private") {
			t.Fatalf("unredacted or wrong error = %v", err)
		}
	}
}

func TestSchema56PostgresTargetBackendDrainReadsLiveIdentitiesAfterExecuteError(
	t *testing.T,
) {
	t.Parallel()
	input := schema56PostgresTargetBackendDrainValidInput(t)
	executor := &schema56PostgresTargetBackendDrainExecutorFake{
		input:      input,
		executeErr: errors.New("unknown execute outcome"),
	}

	_, err := schema56PostgresTargetBackendDrainApply(
		context.Background(),
		input,
		executor,
	)
	if !errors.Is(err, ErrSchema56PostgresTargetBackendDrainFailStopped) {
		t.Fatalf("error = %v", err)
	}
	if executor.liveCalls != 2 || executor.executeCalls != 1 {
		t.Fatalf(
			"calls live=%d execute=%d; want 2/1",
			executor.liveCalls,
			executor.executeCalls,
		)
	}
}

func TestSchema56PostgresTargetBackendDrainReceiptRejectsForgery(t *testing.T) {
	t.Parallel()
	input := schema56PostgresTargetBackendDrainValidInput(t)
	receipt := schema56PostgresTargetBackendDrainNewReceipt(input)
	if err := schema56PostgresTargetBackendDrainValidateReceipt(receipt); err != nil {
		t.Fatalf("valid receipt error = %v", err)
	}

	for _, mutate := range []func(*schema56PostgresTargetBackendDrainReceipt){
		func(value *schema56PostgresTargetBackendDrainReceipt) { value.factsSHA256[0] ^= 0xff },
		func(value *schema56PostgresTargetBackendDrainReceipt) {
			value.confirmedFreshZeroRounds = 1
			value.factsSHA256 = schema56PostgresTargetBackendDrainReceiptHash(*value)
		},
		func(value *schema56PostgresTargetBackendDrainReceipt) {
			value.connectionFenceReceipt.factsSHA256[0] ^= 0xff
			value.factsSHA256 = schema56PostgresTargetBackendDrainReceiptHash(*value)
		},
		func(value *schema56PostgresTargetBackendDrainReceipt) {
			value.preflightControlA.PID++
			value.factsSHA256 = schema56PostgresTargetBackendDrainReceiptHash(*value)
		},
		func(value *schema56PostgresTargetBackendDrainReceipt) {
			value.outerOperationLock.PID =
				value.connectionFenceReceipt.clusterControlIdentity.PID
			value.factsSHA256 = schema56PostgresTargetBackendDrainReceiptHash(*value)
		},
	} {
		forged := receipt
		mutate(&forged)
		if err := schema56PostgresTargetBackendDrainValidateReceipt(forged); !errors.Is(err, ErrSchema56PostgresTargetBackendDrainReceipt) {
			t.Fatalf("forged receipt error = %v", err)
		}
	}
}

type schema56PostgresTargetBackendDrainExecutorFake struct {
	input               schema56PostgresTargetBackendDrainInput
	liveSessions        [][]schema56PostgresTargetBackendDrainLiveSession
	liveErrors          []error
	observations        []schema56PostgresTargetBackendDrainObservation
	executeErr          error
	waitErr             error
	liveCalls           int
	executeCalls        int
	waitCalls           int
	contexts            []context.Context
	contextErrorsAtCall []error
	waitDurations       []time.Duration
}

var _ schema56PostgresTargetBackendDrainExecutor = (*schema56PostgresTargetBackendDrainExecutorFake)(nil)

func (fake *schema56PostgresTargetBackendDrainExecutorFake) recordContext(
	ctx context.Context,
) {
	fake.contexts = append(fake.contexts, ctx)
	fake.contextErrorsAtCall = append(fake.contextErrorsAtCall, ctx.Err())
}

func (fake *schema56PostgresTargetBackendDrainExecutorFake) ReadFreshAllowlistedSessions(
	ctx context.Context,
) ([]schema56PostgresTargetBackendDrainLiveSession, error) {
	fake.liveCalls++
	fake.recordContext(ctx)
	index := fake.liveCalls - 1
	if index >= 0 && index < len(fake.liveErrors) && fake.liveErrors[index] != nil {
		return nil, fake.liveErrors[index]
	}
	if index >= 0 && index < len(fake.liveSessions) {
		return append(
			[]schema56PostgresTargetBackendDrainLiveSession(nil),
			fake.liveSessions[index]...,
		), nil
	}
	return schema56PostgresTargetBackendDrainValidLiveSessions(fake.input), nil
}

func (fake *schema56PostgresTargetBackendDrainExecutorFake) ExecuteFreshDrainRound(
	ctx context.Context,
	statement string,
	arguments ...any,
) (schema56PostgresTargetBackendDrainObservation, error) {
	fake.executeCalls++
	fake.recordContext(ctx)
	if statement != schema56PostgresTargetBackendDrainSQL || len(arguments) != 28 {
		return schema56PostgresTargetBackendDrainObservation{},
			errors.New("unexpected drain execution contract")
	}
	if fake.executeErr != nil {
		return schema56PostgresTargetBackendDrainObservation{}, fake.executeErr
	}
	index := fake.executeCalls - 1
	if index < 0 || index >= len(fake.observations) {
		return schema56PostgresTargetBackendDrainObservation{},
			errors.New("missing observation")
	}
	return fake.observations[index], nil
}

func (fake *schema56PostgresTargetBackendDrainExecutorFake) WaitForNextDrainRound(
	ctx context.Context,
	duration time.Duration,
) error {
	fake.waitCalls++
	fake.recordContext(ctx)
	fake.waitDurations = append(fake.waitDurations, duration)
	return fake.waitErr
}

func schema56PostgresTargetBackendDrainValidInput(
	t *testing.T,
) schema56PostgresTargetBackendDrainInput {
	t.Helper()
	const (
		targetOID  = uint32(16384)
		targetName = "w2cpay"
		owner      = "w2cpay_owner"
		systemID   = "7468743022005081141"
	)
	started := time.Date(2026, time.August, 3, 1, 2, 3, 0, time.UTC)
	identity := func(
		name postgresControlSessionName,
		pid int32,
		databaseOID uint32,
		databaseName string,
	) postgresControlSessionIdentity {
		application, err := postgresControlSessionApplicationName(name)
		if err != nil {
			t.Fatalf("application name: %v", err)
		}
		return postgresControlSessionIdentity{
			Name:                    name,
			PID:                     pid,
			BackendStart:            started.Add(time.Duration(pid) * time.Millisecond),
			ApplicationName:         application,
			SessionUser:             owner,
			CurrentUser:             owner,
			DatabaseOID:             databaseOID,
			DatabaseName:            databaseName,
			ClusterSystemIdentifier: systemID,
		}
	}
	outer := identity(postgresControlSessionOuterOperationLock, 101, targetOID, targetName)
	migration := identity(postgresControlSessionMigrationDriver, 102, targetOID, targetName)
	controlA := identity(postgresControlSessionPreflightControlA, 103, targetOID, targetName)
	controlB := identity(postgresControlSessionPreflightControlB, 104, targetOID, targetName)
	cluster := identity(postgresControlSessionClusterControl, 105, 5, "postgres")
	fenceInput := schema56DatabaseConnectionFenceInput{
		TargetDatabaseName:      targetName,
		TargetDatabaseOID:       targetOID,
		TargetDatabaseOwner:     owner,
		ClusterSystemIdentifier: systemID,
		PreflightControlA:       controlA,
		PreflightControlB:       controlB,
		ClusterControlIdentity:  cluster,
	}
	return schema56PostgresTargetBackendDrainInput{
		ConnectionFenceReceipt: schema56DatabaseConnectionFenceValidReceiptForTest(
			fenceInput,
			schema56DatabaseConnectionFenceExecutionReportedSuccess,
		),
		TargetDatabaseOID:       targetOID,
		TargetDatabaseName:      targetName,
		ClusterSystemIdentifier: systemID,
		OuterOperationLock:      outer,
		MigrationDriver:         migration,
		PreflightControlA:       controlA,
		PreflightControlB:       controlB,
	}
}

func schema56PostgresTargetBackendDrainValidObservation(
	input schema56PostgresTargetBackendDrainInput,
	nonAllowlisted int64,
) schema56PostgresTargetBackendDrainObservation {
	observed := make([]schema56PostgresTargetBackendDrainSessionObservation, 0, 4)
	for _, identity := range []postgresControlSessionIdentity{
		input.OuterOperationLock,
		input.MigrationDriver,
		input.PreflightControlA,
		input.PreflightControlB,
	} {
		observed = append(observed, schema56PostgresTargetBackendDrainSessionObservation{
			Name:            identity.Name,
			PID:             identity.PID,
			BackendStart:    identity.BackendStart,
			ApplicationName: identity.ApplicationName,
			RoleName:        identity.SessionUser,
			DatabaseOID:     identity.DatabaseOID,
			DatabaseName:    identity.DatabaseName,
		})
	}
	return schema56PostgresTargetBackendDrainObservation{
		TargetRowCount:                  1,
		TargetDatabaseOID:               input.TargetDatabaseOID,
		TargetDatabaseName:              input.TargetDatabaseName,
		TargetDatabaseOwner:             input.ConnectionFenceReceipt.targetDatabaseOwner,
		ClusterSystemIdentifier:         input.ClusterSystemIdentifier,
		TargetConnectionsFenced:         true,
		TargetIsTemplate:                false,
		AllowlistedSessions:             observed,
		AllowlistRowCount:               4,
		AllowlistExact:                  true,
		DrainSessionParallelismDisabled: true,
		NonAllowlistedBackends:          nonAllowlisted,
		TerminationAttempts:             nonAllowlisted,
	}
}

func schema56PostgresTargetBackendDrainValidLiveSessions(
	input schema56PostgresTargetBackendDrainInput,
) []schema56PostgresTargetBackendDrainLiveSession {
	identities := []postgresControlSessionIdentity{
		input.OuterOperationLock,
		input.MigrationDriver,
		input.PreflightControlA,
		input.PreflightControlB,
	}
	result := make([]schema56PostgresTargetBackendDrainLiveSession, 0, len(identities))
	for _, identity := range identities {
		result = append(result, schema56PostgresTargetBackendDrainLiveSession{
			Identity:                    identity,
			MaxParallelWorkersPerGather: 0,
		})
	}
	return result
}
