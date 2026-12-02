package migration

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchema56DatabaseConnectionFenceExecOutcomeAlwaysCrossChecksDurableTruth(
	t *testing.T,
) {
	t.Parallel()

	executionOutcomes := []struct {
		name string
		err  error
	}{
		{name: "success"},
		{name: "timeout", err: context.DeadlineExceeded},
		{name: "cancel", err: context.Canceled},
		{name: "transport", err: errors.New("connection reset")},
	}
	for _, test := range executionOutcomes {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56DatabaseConnectionFenceValidInput()
			var resolveACalls atomic.Int32
			var resolveBCalls atomic.Int32
			executor := schema56DatabaseConnectionFenceValidExecutor(input, test.err)
			resolverA := schema56DatabaseConnectionFenceValidResolver(
				t,
				input,
				input.PreflightControlA,
				&resolveACalls,
			)
			resolverB := schema56DatabaseConnectionFenceValidResolver(
				t,
				input,
				input.PreflightControlB,
				&resolveBCalls,
			)

			receipt, err := schema56DatabaseConnectionFenceApply(
				context.Background(), input, executor, resolverA, resolverB,
			)
			if err != nil {
				t.Fatalf("apply fence after %s: %v", test.name, err)
			}
			if resolveACalls.Load() != 1 || resolveBCalls.Load() != 1 {
				t.Fatalf(
					"resolver calls A=%d B=%d, want 1 each",
					resolveACalls.Load(),
					resolveBCalls.Load(),
				)
			}
			if outcome, err := receipt.outcome(); err != nil ||
				outcome != schema56DatabaseConnectionFenceKnownCommitted {
				t.Fatalf("receipt outcome = %v, %v", outcome, err)
			}
			var zero [32]byte
			if receipt.factsSHA256 == zero {
				t.Fatal("known-committed receipt has zero facts hash")
			}
		})
	}
}

func TestSchema56DatabaseConnectionFenceUnknownCommitTruthMatrix(t *testing.T) {
	t.Parallel()

	input := schema56DatabaseConnectionFenceValidInput()
	exact := schema56DatabaseConnectionFenceExactTruth(input)[0]
	queryFailure := errors.New("fresh truth unavailable secret=query-token")
	executionFailure := errors.New("exec response lost secret=connection-string")
	tests := []struct {
		name         string
		mutateA      func(*schema56DatabaseConnectionFenceTruthObservation)
		mutateB      func(*schema56DatabaseConnectionFenceTruthObservation)
		resolverAErr error
		resolverBErr error
	}{
		{name: "truth remains true", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Rows[0].AllowConnections = true
		}},
		{name: "target became template", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Rows[0].IsTemplate = true
		}},
		{name: "C1 C2 disagree", mutateB: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Rows[0].AllowConnections = true
		}},
		{name: "missing target", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) { observation.Rows = nil }},
		{name: "duplicate or ABA", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Rows = []schema56DatabaseConnectionFenceTruthRow{exact, exact}
		}},
		{name: "target OID drift", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) { observation.Rows[0].DatabaseOID++ }},
		{name: "target name drift", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Rows[0].DatabaseName = "renamed_target"
		}},
		{name: "target owner drift", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Rows[0].DatabaseOwner = "other_owner"
		}},
		{name: "cluster identity drift", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Rows[0].ClusterSystemIdentifier = "7632001999"
		}},
		{name: "C1 live identity drift", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) { observation.ControlIdentity.PID++ }},
		{name: "C2 live identity drift", mutateB: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.ControlIdentity.BackendStart = observation.ControlIdentity.BackendStart.Add(time.Second)
		}},
		{name: "C1 repeatable read", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Readiness.TransactionIsolation = "repeatable read"
		}},
		{name: "C2 serializable", mutateB: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Readiness.TransactionIsolation = "serializable"
		}},
		{name: "C1 read only", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Readiness.TransactionReadOnly = true
		}},
		{name: "C2 async commit", mutateB: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Readiness.SynchronousCommit = "off"
		}},
		{name: "C1 PostgreSQL 15", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Readiness.ServerVersionNumber = 150014
		}},
		{name: "C2 PostgreSQL 17", mutateB: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Readiness.ServerVersionNumber = 170001
		}},
		{name: "C1 standby", mutateA: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.Readiness.InRecovery = true
		}},
		{name: "C2 missing observation time", mutateB: func(observation *schema56DatabaseConnectionFenceTruthObservation) {
			observation.ObservedAt = time.Time{}
		}},
		{name: "C1 query failure", resolverAErr: queryFailure},
		{name: "C2 query failure", resolverBErr: queryFailure},
		{name: "both query failures", resolverAErr: queryFailure, resolverBErr: queryFailure},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			observationA := schema56DatabaseConnectionFenceExactObservation(
				input,
				input.PreflightControlA,
			)
			observationB := schema56DatabaseConnectionFenceExactObservation(
				input,
				input.PreflightControlB,
			)
			if test.mutateA != nil {
				test.mutateA(&observationA)
			}
			if test.mutateB != nil {
				test.mutateB(&observationB)
			}
			var callsA atomic.Int32
			var callsB atomic.Int32
			resolverA := &schema56DatabaseConnectionFenceResolverFake{
				resolve: func(context.Context, string, ...any) (schema56DatabaseConnectionFenceTruthObservation, error) {
					callsA.Add(1)
					return observationA, test.resolverAErr
				},
			}
			resolverB := &schema56DatabaseConnectionFenceResolverFake{
				resolve: func(context.Context, string, ...any) (schema56DatabaseConnectionFenceTruthObservation, error) {
					callsB.Add(1)
					return observationB, test.resolverBErr
				},
			}
			receipt, err := schema56DatabaseConnectionFenceApply(
				context.Background(),
				input,
				schema56DatabaseConnectionFenceValidExecutor(input, executionFailure),
				resolverA,
				resolverB,
			)
			if !errors.Is(err, ErrSchema56DatabaseConnectionFenceOutcomeUnresolved) {
				t.Fatalf("error = %v, want unresolved", err)
			}
			if errors.Is(err, ErrSchema56DatabaseConnectionFencePreMutationRefused) {
				t.Fatalf("may-commit error classified pre-mutation: %v", err)
			}
			if errors.Is(err, executionFailure) || errors.Is(err, queryFailure) ||
				strings.Contains(err.Error(), "secret=") {
				t.Fatalf("raw dependency error leaked: %v", err)
			}
			failure := new(schema56DatabaseConnectionFenceError)
			if !errors.As(err, &failure) ||
				failure.executionReported != schema56DatabaseConnectionFenceExecutionReportedError {
				t.Fatalf("redacted execution category missing: %#v", failure)
			}
			if receipt != (schema56DatabaseConnectionFenceReceipt{}) {
				t.Fatalf("unresolved outcome returned receipt %#v", receipt)
			}
			if callsA.Load() != 1 || callsB.Load() != 1 {
				t.Fatalf("cross-check calls A=%d B=%d", callsA.Load(), callsB.Load())
			}
		})
	}
}

func TestSchema56DatabaseConnectionFenceCancelledCallerGetsTwoInternalBudgets(
	t *testing.T,
) {
	t.Parallel()

	input := schema56DatabaseConnectionFenceValidInput()
	callerCtx, cancelCaller := context.WithCancel(context.Background())
	executor := schema56DatabaseConnectionFenceValidExecutor(input, context.Canceled)
	executor.execute = func(context.Context, string) error {
		cancelCaller()
		return context.Canceled
	}
	makeResolver := func(identity postgresControlSessionIdentity) *schema56DatabaseConnectionFenceResolverFake {
		return &schema56DatabaseConnectionFenceResolverFake{
			resolve: func(ctx context.Context, _ string, _ ...any) (schema56DatabaseConnectionFenceTruthObservation, error) {
				if err := ctx.Err(); err != nil {
					t.Fatalf("resolver inherited caller cancellation: %v", err)
				}
				deadline, ok := ctx.Deadline()
				if !ok {
					t.Fatal("resolver has no internal deadline")
				}
				remaining := time.Until(deadline)
				if remaining <= 0 || remaining > schema56DatabaseConnectionFenceResolverTimeout {
					t.Fatalf("resolver budget = %s", remaining)
				}
				return schema56DatabaseConnectionFenceExactObservation(input, identity), nil
			},
		}
	}

	receipt, err := schema56DatabaseConnectionFenceApply(
		callerCtx,
		input,
		executor,
		makeResolver(input.PreflightControlA),
		makeResolver(input.PreflightControlB),
	)
	if err != nil {
		t.Fatal(err)
	}
	if callerCtx.Err() != context.Canceled {
		t.Fatalf("caller error = %v", callerCtx.Err())
	}
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56DatabaseConnectionFenceRedactsPreMutationIdentityFailure(
	t *testing.T,
) {
	t.Parallel()

	input := schema56DatabaseConnectionFenceValidInput()
	var executeCalls atomic.Int32
	var resolveCalls atomic.Int32
	executor := schema56DatabaseConnectionFenceValidExecutor(input, nil)
	executor.identityErr = errors.New("secret=cluster-control-dsn")
	executor.execute = func(context.Context, string) error {
		executeCalls.Add(1)
		return nil
	}
	resolver := &schema56DatabaseConnectionFenceResolverFake{
		resolve: func(context.Context, string, ...any) (schema56DatabaseConnectionFenceTruthObservation, error) {
			resolveCalls.Add(1)
			return schema56DatabaseConnectionFenceTruthObservation{}, nil
		},
	}
	_, err := schema56DatabaseConnectionFenceApply(
		context.Background(), input, executor, resolver, resolver,
	)
	if !errors.Is(err, ErrSchema56DatabaseConnectionFencePreMutationRefused) {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "secret=") || errors.Is(err, executor.identityErr) {
		t.Fatalf("raw identity failure leaked: %v", err)
	}
	if executeCalls.Load() != 0 || resolveCalls.Load() != 0 {
		t.Fatal("identity read failure reached mutation/resolution")
	}
}

func TestSchema56DatabaseConnectionFenceRefusesBeforeMutation(t *testing.T) {
	t.Parallel()

	base := schema56DatabaseConnectionFenceValidInput()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name         string
		ctx          context.Context
		mutate       func(*schema56DatabaseConnectionFenceInput)
		nilExecutor  bool
		nilResolverA bool
		nilResolverB bool
	}{
		{name: "nil context"},
		{name: "cancelled context", ctx: cancelled},
		{name: "zero target OID", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) { input.TargetDatabaseOID = 0 }},
		{name: "database SQL injection", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) {
			input.TargetDatabaseName = `w2cpay" ALLOW_CONNECTIONS true;--`
		}},
		{name: "unsafe owner", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) { input.TargetDatabaseOwner = "owner;DROP ROLE x" }},
		{name: "owner differs from exact migration role", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) { input.TargetDatabaseOwner = "other_owner" }},
		{name: "noncanonical cluster ID", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) { input.ClusterSystemIdentifier = "07632001001" }},
		{name: "wrong K logical identity", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) {
			input.ClusterControlIdentity.Name = postgresControlSessionPreflightControlA
		}},
		{name: "C1 wrong target", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) { input.PreflightControlA.DatabaseOID++ }},
		{name: "C2 wrong target", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) {
			input.PreflightControlB.DatabaseName = "other_target"
		}},
		{name: "K connected to target", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) {
			input.ClusterControlIdentity.DatabaseOID = input.TargetDatabaseOID
		}},
		{name: "duplicate physical control", ctx: context.Background(), mutate: func(input *schema56DatabaseConnectionFenceInput) {
			input.PreflightControlB.PID = input.PreflightControlA.PID
		}},
		{name: "nil executor", ctx: context.Background(), nilExecutor: true},
		{name: "nil resolver A", ctx: context.Background(), nilResolverA: true},
		{name: "nil resolver B", ctx: context.Background(), nilResolverB: true},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := base
			if test.mutate != nil {
				test.mutate(&input)
			}
			var executeCalls atomic.Int32
			var resolveCalls atomic.Int32
			var executor schema56DatabaseConnectionFenceExecutor = schema56DatabaseConnectionFenceValidExecutor(input, nil)
			executor.(*schema56DatabaseConnectionFenceExecutorFake).execute = func(context.Context, string) error {
				executeCalls.Add(1)
				return nil
			}
			resolver := &schema56DatabaseConnectionFenceResolverFake{
				resolve: func(context.Context, string, ...any) (schema56DatabaseConnectionFenceTruthObservation, error) {
					resolveCalls.Add(1)
					return schema56DatabaseConnectionFenceExactObservation(input, input.PreflightControlA), nil
				},
			}
			var resolverA schema56DatabaseConnectionFenceFreshTruthResolver = resolver
			var resolverB schema56DatabaseConnectionFenceFreshTruthResolver = resolver
			if test.nilExecutor {
				executor = nil
			}
			if test.nilResolverA {
				resolverA = nil
			}
			if test.nilResolverB {
				resolverB = nil
			}
			_, err := schema56DatabaseConnectionFenceApply(
				test.ctx, input, executor, resolverA, resolverB,
			)
			if !errors.Is(err, ErrSchema56DatabaseConnectionFencePreMutationRefused) {
				t.Fatalf("error = %v, want pre-mutation refusal", err)
			}
			if errors.Is(err, ErrSchema56DatabaseConnectionFenceOutcomeUnresolved) {
				t.Fatalf("pre-mutation error classified unresolved: %v", err)
			}
			if executeCalls.Load() != 0 || resolveCalls.Load() != 0 {
				t.Fatalf("calls after refusal execute=%d resolve=%d", executeCalls.Load(), resolveCalls.Load())
			}
		})
	}
}

func TestSchema56DatabaseConnectionFenceRejectsLiveKIdentityDrift(t *testing.T) {
	t.Parallel()

	input := schema56DatabaseConnectionFenceValidInput()
	tests := []struct {
		name   string
		mutate func(*postgresControlSessionIdentity)
	}{
		{name: "PID", mutate: func(identity *postgresControlSessionIdentity) { identity.PID++ }},
		{name: "backend start", mutate: func(identity *postgresControlSessionIdentity) {
			identity.BackendStart = identity.BackendStart.Add(time.Second)
		}},
		{name: "application", mutate: func(identity *postgresControlSessionIdentity) { identity.ApplicationName += "-drift" }},
		{name: "session user", mutate: func(identity *postgresControlSessionIdentity) { identity.SessionUser = "other_owner" }},
		{name: "current user", mutate: func(identity *postgresControlSessionIdentity) { identity.CurrentUser = "other_owner" }},
		{name: "database OID", mutate: func(identity *postgresControlSessionIdentity) { identity.DatabaseOID++ }},
		{name: "database name", mutate: func(identity *postgresControlSessionIdentity) { identity.DatabaseName = "template1" }},
		{name: "cluster", mutate: func(identity *postgresControlSessionIdentity) { identity.ClusterSystemIdentifier = "7632001999" }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			observed := input.ClusterControlIdentity
			test.mutate(&observed)
			var executeCalls atomic.Int32
			var resolveCalls atomic.Int32
			executor := &schema56DatabaseConnectionFenceExecutorFake{
				identity:   observed,
				readiness:  schema56DatabaseConnectionFenceValidReadiness(),
				observedAt: time.Date(2026, 8, 3, 16, 0, 1, 0, time.UTC),
				execute: func(context.Context, string) error {
					executeCalls.Add(1)
					return nil
				},
			}
			resolver := &schema56DatabaseConnectionFenceResolverFake{
				resolve: func(context.Context, string, ...any) (schema56DatabaseConnectionFenceTruthObservation, error) {
					resolveCalls.Add(1)
					return schema56DatabaseConnectionFenceExactObservation(input, input.PreflightControlA), nil
				},
			}
			_, err := schema56DatabaseConnectionFenceApply(
				context.Background(), input, executor, resolver, resolver,
			)
			if !errors.Is(err, ErrSchema56DatabaseConnectionFencePreMutationRefused) {
				t.Fatalf("error = %v, want pre-mutation refusal", err)
			}
			if executeCalls.Load() != 0 || resolveCalls.Load() != 0 {
				t.Fatal("identity drift reached mutation/resolution")
			}
		})
	}
}

func TestSchema56DatabaseConnectionFenceRefusesUnsafeKReadinessBeforeMutation(
	t *testing.T,
) {
	t.Parallel()

	input := schema56DatabaseConnectionFenceValidInput()
	tests := []struct {
		name   string
		mutate func(*schema56DatabaseConnectionFenceControlObservation)
	}{
		{name: "PostgreSQL 15", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.ServerVersionNumber = 150014
		}},
		{name: "PostgreSQL 17", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.ServerVersionNumber = 170001
		}},
		{name: "standby", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.InRecovery = true
		}},
		{name: "repeatable read", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.TransactionIsolation = "repeatable read"
		}},
		{name: "serializable", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.TransactionIsolation = "serializable"
		}},
		{name: "read only", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.TransactionReadOnly = true
		}},
		{name: "async commit", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.SynchronousCommit = "off"
		}},
		{name: "local commit", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.Readiness.SynchronousCommit = "local"
		}},
		{name: "missing observation time", mutate: func(observation *schema56DatabaseConnectionFenceControlObservation) {
			observation.ObservedAt = time.Time{}
		}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			executor := schema56DatabaseConnectionFenceValidExecutor(input, nil)
			observation := schema56DatabaseConnectionFenceControlObservation{
				Identity:   executor.identity,
				Readiness:  executor.readiness,
				ObservedAt: executor.observedAt,
			}
			test.mutate(&observation)
			var executeCalls atomic.Int32
			var resolverCalls atomic.Int32
			executor.observe = func(
				_ context.Context,
				query string,
			) (schema56DatabaseConnectionFenceControlObservation, error) {
				for _, fragment := range []string{
					"pg_catalog.pg_stat_clear_snapshot()",
					"current_setting('server_version_num')",
					"pg_catalog.pg_is_in_recovery()",
					"current_setting('transaction_isolation')",
					"current_setting('transaction_read_only')",
					"current_setting('synchronous_commit')",
					"pg_catalog.clock_timestamp()",
				} {
					if !strings.Contains(query, fragment) {
						t.Fatalf("K readiness query missing %q", fragment)
					}
				}
				return observation, nil
			}
			executor.execute = func(context.Context, string) error {
				executeCalls.Add(1)
				return nil
			}
			resolver := &schema56DatabaseConnectionFenceResolverFake{
				resolve: func(context.Context, string, ...any) (schema56DatabaseConnectionFenceTruthObservation, error) {
					resolverCalls.Add(1)
					return schema56DatabaseConnectionFenceTruthObservation{}, nil
				},
			}
			_, err := schema56DatabaseConnectionFenceApply(
				context.Background(), input, executor, resolver, resolver,
			)
			if !errors.Is(err, ErrSchema56DatabaseConnectionFencePreMutationRefused) {
				t.Fatalf("error = %v, want pre-mutation refusal", err)
			}
			if executeCalls.Load() != 0 || resolverCalls.Load() != 0 {
				t.Fatalf(
					"unsafe K reached mutation/resolution exec=%d resolve=%d",
					executeCalls.Load(),
					resolverCalls.Load(),
				)
			}
		})
	}
}

func TestSchema56DatabaseConnectionFenceRepeatedCallsAreIdempotentAndNeverEnable(
	t *testing.T,
) {
	t.Parallel()

	input := schema56DatabaseConnectionFenceValidInput()
	var statementsMu sync.Mutex
	statements := make([]string, 0, 2)
	var executeCalls atomic.Int32
	executor := schema56DatabaseConnectionFenceValidExecutor(input, nil)
	executor.execute = func(_ context.Context, statement string) error {
		statementsMu.Lock()
		statements = append(statements, statement)
		statementsMu.Unlock()
		executeCalls.Add(1)
		return nil
	}
	resolverA := schema56DatabaseConnectionFenceValidResolver(t, input, input.PreflightControlA, nil)
	resolverB := schema56DatabaseConnectionFenceValidResolver(t, input, input.PreflightControlB, nil)

	first, err := schema56DatabaseConnectionFenceApply(
		context.Background(), input, executor, resolverA, resolverB,
	)
	if err != nil {
		t.Fatal(err)
	}
	second, err := schema56DatabaseConnectionFenceApply(
		context.Background(), input, executor, resolverA, resolverB,
	)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("idempotent receipts differ")
	}
	statementsMu.Lock()
	defer statementsMu.Unlock()
	if len(statements) != 2 {
		t.Fatalf("statements = %d, want 2", len(statements))
	}
	for _, statement := range statements {
		lower := strings.ToLower(statement)
		if statement != `ALTER DATABASE "w2cpay_fence" ALLOW_CONNECTIONS false` ||
			strings.Contains(lower, "allow_connections true") ||
			!strings.Contains(lower, "allow_connections false") {
			t.Fatalf("unsafe connection-fence SQL %q", statement)
		}
	}
}

func TestSchema56DatabaseConnectionFenceReceiptBindsRedactedExecutionPath(
	t *testing.T,
) {
	t.Parallel()

	input := schema56DatabaseConnectionFenceValidInput()
	resolverA := schema56DatabaseConnectionFenceValidResolver(t, input, input.PreflightControlA, nil)
	resolverB := schema56DatabaseConnectionFenceValidResolver(t, input, input.PreflightControlB, nil)
	successReceipt, err := schema56DatabaseConnectionFenceApply(
		context.Background(),
		input,
		schema56DatabaseConnectionFenceValidExecutor(input, nil),
		resolverA,
		resolverB,
	)
	if err != nil {
		t.Fatal(err)
	}
	unknownResolvedReceipt, err := schema56DatabaseConnectionFenceApply(
		context.Background(),
		input,
		schema56DatabaseConnectionFenceValidExecutor(
			input,
			errors.New("secret=raw-transport-detail"),
		),
		resolverA,
		resolverB,
	)
	if err != nil {
		t.Fatal(err)
	}
	if successReceipt.executionReport != schema56DatabaseConnectionFenceExecutionReportedSuccess ||
		unknownResolvedReceipt.executionReport != schema56DatabaseConnectionFenceExecutionReportedError {
		t.Fatalf(
			"execution reports success=%d unknown-resolved=%d",
			successReceipt.executionReport,
			unknownResolvedReceipt.executionReport,
		)
	}
	if successReceipt.factsSHA256 == unknownResolvedReceipt.factsSHA256 {
		t.Fatal("execution evidence paths produced the same receipt hash")
	}
}

func TestSchema56DatabaseConnectionFenceReceiptRejectsForgery(t *testing.T) {
	t.Parallel()

	if _, err := (schema56DatabaseConnectionFenceReceipt{}).outcome(); !errors.Is(err, ErrSchema56DatabaseConnectionFenceReceiptInvalid) {
		t.Fatalf("zero receipt error = %v", err)
	}
	input := schema56DatabaseConnectionFenceValidInput()
	receipt := schema56DatabaseConnectionFenceValidReceiptForTest(
		input,
		schema56DatabaseConnectionFenceExecutionReportedSuccess,
	)
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	receipt.preflightControlB.PID = receipt.preflightControlA.PID
	receipt.factsSHA256 = schema56DatabaseConnectionFenceReceiptHash(receipt)
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); !errors.Is(err, ErrSchema56DatabaseConnectionFenceReceiptInvalid) {
		t.Fatalf("modified receipt error = %v", err)
	}
	receipt = schema56DatabaseConnectionFenceValidReceiptForTest(
		input,
		schema56DatabaseConnectionFenceExecutionReportedSuccess,
	)
	receipt.preflightControlB.SessionUser = "other_owner"
	receipt.preflightControlB.CurrentUser = "other_owner"
	receipt.factsSHA256 = schema56DatabaseConnectionFenceReceiptHash(receipt)
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); !errors.Is(err, ErrSchema56DatabaseConnectionFenceReceiptInvalid) {
		t.Fatalf("role-mismatched receipt error = %v", err)
	}
	receipt = schema56DatabaseConnectionFenceValidReceiptForTest(
		input,
		schema56DatabaseConnectionFenceExecutionReportedSuccess,
	)
	receipt.preflightAReadiness.TransactionIsolation = "repeatable read"
	// Recomputing only the outer facts hash must not conceal a changed actual
	// observation summary.
	receipt.factsSHA256 = schema56DatabaseConnectionFenceReceiptHash(receipt)
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); !errors.Is(err, ErrSchema56DatabaseConnectionFenceReceiptInvalid) {
		t.Fatalf("readiness-tampered receipt error = %v", err)
	}
	receipt = schema56DatabaseConnectionFenceValidReceiptForTest(
		input,
		schema56DatabaseConnectionFenceExecutionReportedSuccess,
	)
	receipt.evidenceSequenceHash[0] ^= 0xff
	receipt.factsSHA256 = schema56DatabaseConnectionFenceReceiptHash(receipt)
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); !errors.Is(err, ErrSchema56DatabaseConnectionFenceReceiptInvalid) {
		t.Fatalf("sequence-tampered receipt error = %v", err)
	}
}

func TestSchema56DatabaseConnectionFenceReceiptBindsActualObservationSummaries(
	t *testing.T,
) {
	t.Parallel()

	receipt := schema56DatabaseConnectionFenceValidReceiptForTest(
		schema56DatabaseConnectionFenceValidInput(),
		schema56DatabaseConnectionFenceExecutionReportedSuccess,
	)
	var zero [32]byte
	for label, digest := range map[string][32]byte{
		"K":        receipt.clusterObservationHash,
		"C1":       receipt.preflightAObservationHash,
		"C2":       receipt.preflightBObservationHash,
		"sequence": receipt.evidenceSequenceHash,
		"facts":    receipt.factsSHA256,
	} {
		if digest == zero {
			t.Fatalf("%s observation digest is zero", label)
		}
	}
	if receipt.clusterObservationHash == receipt.preflightAObservationHash ||
		receipt.preflightAObservationHash == receipt.preflightBObservationHash {
		t.Fatal("distinct evidence phases have the same digest")
	}
	if receipt.clusterControlObserved.IsZero() ||
		receipt.preflightAObserved.IsZero() ||
		receipt.preflightBObserved.IsZero() {
		t.Fatal("receipt omitted non-sensitive observation time")
	}
	if err := schema56DatabaseConnectionFenceValidateReceipt(receipt); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56DatabaseConnectionFenceNewReceiptHasOneProductionCaller(
	t *testing.T,
) {
	t.Parallel()

	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test source path")
	}
	productionFile := filepath.Join(
		filepath.Dir(currentFile),
		"schema56_postgres_database_connection_fence.go",
	)
	parsed, err := parser.ParseFile(
		token.NewFileSet(),
		productionFile,
		nil,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	callers := make([]string, 0, 1)
	for _, declaration := range parsed.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Body == nil {
			continue
		}
		ast.Inspect(function.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			identifier, ok := call.Fun.(*ast.Ident)
			if ok && identifier.Name == "schema56DatabaseConnectionFenceNewReceipt" {
				callers = append(callers, function.Name.Name)
			}
			return true
		})
	}
	if !reflect.DeepEqual(
		callers,
		[]string{"schema56DatabaseConnectionFenceApply"},
	) {
		t.Fatalf("production NewReceipt callers = %#v", callers)
	}
}

func TestSchema56DatabaseConnectionFenceRemainsUnregisteredAndNonAuthorizing(
	t *testing.T,
) {
	t.Parallel()

	if ReleaseSchemaMax != 54 {
		t.Fatalf("release schema max = %d, want 54", ReleaseSchemaMax)
	}
	if _, exists := compiledCandidateTargetDescriptors()[schema56PreflightTarget]; exists {
		t.Fatal("Schema56 was registered by connection-fence-only evidence")
	}
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test source path")
	}
	matches, err := filepath.Glob(filepath.Join(
		filepath.Dir(currentFile),
		"..",
		"..",
		"..",
		"migrations",
		"000056*",
	))
	if err != nil {
		t.Fatal(err)
	}
	assertApprovedSchema56FoundationMigrations(t, matches)
	receiptType := reflect.TypeOf(schema56DatabaseConnectionFenceReceipt{})
	for _, forbidden := range []string{
		"outer",
		"driver",
		"clean",
		"marker",
		"catalog",
		"business",
	} {
		for index := 0; index < receiptType.NumField(); index++ {
			if strings.Contains(
				strings.ToLower(receiptType.Field(index).Name),
				forbidden,
			) {
				t.Fatalf(
					"connection-fence receipt unexpectedly binds %q via %s",
					forbidden,
					receiptType.Field(index).Name,
				)
			}
		}
	}
}

func TestSchema56DatabaseConnectionFenceConcurrentCallsAreRaceSafe(t *testing.T) {
	t.Parallel()

	input := schema56DatabaseConnectionFenceValidInput()
	var executeCalls atomic.Int32
	var resolveACalls atomic.Int32
	var resolveBCalls atomic.Int32
	executor := schema56DatabaseConnectionFenceValidExecutor(input, nil)
	executor.execute = func(context.Context, string) error {
		executeCalls.Add(1)
		return nil
	}
	resolverA := schema56DatabaseConnectionFenceValidResolver(t, input, input.PreflightControlA, &resolveACalls)
	resolverB := schema56DatabaseConnectionFenceValidResolver(t, input, input.PreflightControlB, &resolveBCalls)

	const calls = 64
	receipts := make(chan schema56DatabaseConnectionFenceReceipt, calls)
	errorsSeen := make(chan error, calls)
	var group sync.WaitGroup
	group.Add(calls)
	for range calls {
		go func() {
			defer group.Done()
			receipt, err := schema56DatabaseConnectionFenceApply(
				context.Background(), input, executor, resolverA, resolverB,
			)
			if err != nil {
				errorsSeen <- err
				return
			}
			receipts <- receipt
		}()
	}
	group.Wait()
	close(receipts)
	close(errorsSeen)
	for err := range errorsSeen {
		t.Fatal(err)
	}
	var first schema56DatabaseConnectionFenceReceipt
	for receipt := range receipts {
		if first == (schema56DatabaseConnectionFenceReceipt{}) {
			first = receipt
			continue
		}
		if receipt != first {
			t.Fatal("concurrent receipt differs")
		}
	}
	if executeCalls.Load() != calls || resolveACalls.Load() != calls ||
		resolveBCalls.Load() != calls {
		t.Fatalf(
			"calls exec=%d A=%d B=%d, want %d",
			executeCalls.Load(),
			resolveACalls.Load(),
			resolveBCalls.Load(),
			calls,
		)
	}
}

type schema56DatabaseConnectionFenceExecutorFake struct {
	identity    postgresControlSessionIdentity
	readiness   schema56DatabaseConnectionFenceSessionReadiness
	observedAt  time.Time
	identityErr error
	observe     func(
		context.Context,
		string,
	) (schema56DatabaseConnectionFenceControlObservation, error)
	execute func(context.Context, string) error
}

func (fake *schema56DatabaseConnectionFenceExecutorFake) ObserveClusterControlReadiness(
	ctx context.Context,
	query string,
) (schema56DatabaseConnectionFenceControlObservation, error) {
	if fake.observe != nil {
		return fake.observe(ctx, query)
	}
	return schema56DatabaseConnectionFenceControlObservation{
		Identity:   fake.identity,
		Readiness:  fake.readiness,
		ObservedAt: fake.observedAt,
	}, fake.identityErr
}

func (fake *schema56DatabaseConnectionFenceExecutorFake) ExecuteDatabaseConnectionFence(
	ctx context.Context,
	statement string,
) error {
	if fake.execute == nil {
		return nil
	}
	return fake.execute(ctx, statement)
}

type schema56DatabaseConnectionFenceResolverFake struct {
	resolve func(
		context.Context,
		string,
		...any,
	) (schema56DatabaseConnectionFenceTruthObservation, error)
}

func (fake *schema56DatabaseConnectionFenceResolverFake) ResolveFreshDatabaseConnectionTruth(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56DatabaseConnectionFenceTruthObservation, error) {
	if fake.resolve == nil {
		return schema56DatabaseConnectionFenceTruthObservation{},
			errors.New("resolver not implemented")
	}
	return fake.resolve(ctx, query, arguments...)
}

func schema56DatabaseConnectionFenceValidInput() schema56DatabaseConnectionFenceInput {
	controlA := validPostgresControlSessionIdentity(
		postgresControlSessionPreflightControlA, 9003, 21477, "w2cpay_fence",
	)
	controlB := validPostgresControlSessionIdentity(
		postgresControlSessionPreflightControlB, 9004, 21477, "w2cpay_fence",
	)
	clusterControl := validPostgresControlSessionIdentity(
		postgresControlSessionClusterControl, 9005, 5, "postgres",
	)
	return schema56DatabaseConnectionFenceInput{
		TargetDatabaseName:      "w2cpay_fence",
		TargetDatabaseOID:       21477,
		TargetDatabaseOwner:     "w2cpay_owner",
		ClusterSystemIdentifier: clusterControl.ClusterSystemIdentifier,
		PreflightControlA:       controlA,
		PreflightControlB:       controlB,
		ClusterControlIdentity:  clusterControl,
	}
}

func schema56DatabaseConnectionFenceValidExecutor(
	input schema56DatabaseConnectionFenceInput,
	executionErr error,
) *schema56DatabaseConnectionFenceExecutorFake {
	return &schema56DatabaseConnectionFenceExecutorFake{
		identity:   input.ClusterControlIdentity,
		readiness:  schema56DatabaseConnectionFenceValidReadiness(),
		observedAt: time.Date(2026, 8, 3, 16, 0, 1, 0, time.UTC),
		execute: func(context.Context, string) error {
			return executionErr
		},
	}
}

func schema56DatabaseConnectionFenceValidReceiptForTest(
	input schema56DatabaseConnectionFenceInput,
	executionReport schema56DatabaseConnectionFenceExecutionReport,
) schema56DatabaseConnectionFenceReceipt {
	return schema56DatabaseConnectionFenceNewReceipt(
		input,
		schema56DatabaseConnectionFenceControlObservation{
			Identity:   input.ClusterControlIdentity,
			Readiness:  schema56DatabaseConnectionFenceValidReadiness(),
			ObservedAt: time.Date(2026, 8, 3, 16, 0, 1, 0, time.UTC),
		},
		schema56DatabaseConnectionFenceExactObservation(
			input,
			input.PreflightControlA,
		),
		schema56DatabaseConnectionFenceExactObservation(
			input,
			input.PreflightControlB,
		),
		executionReport,
	)
}

func schema56DatabaseConnectionFenceValidResolver(
	t *testing.T,
	input schema56DatabaseConnectionFenceInput,
	identity postgresControlSessionIdentity,
	calls *atomic.Int32,
) *schema56DatabaseConnectionFenceResolverFake {
	t.Helper()
	return &schema56DatabaseConnectionFenceResolverFake{
		resolve: func(
			ctx context.Context,
			query string,
			arguments ...any,
		) (schema56DatabaseConnectionFenceTruthObservation, error) {
			if calls != nil {
				calls.Add(1)
			}
			schema56DatabaseConnectionFenceAssertResolverCall(
				t, ctx, query, arguments, input,
			)
			return schema56DatabaseConnectionFenceExactObservation(input, identity), nil
		},
	}
}

func schema56DatabaseConnectionFenceExactObservation(
	input schema56DatabaseConnectionFenceInput,
	identity postgresControlSessionIdentity,
) schema56DatabaseConnectionFenceTruthObservation {
	return schema56DatabaseConnectionFenceTruthObservation{
		ControlIdentity: identity,
		Readiness:       schema56DatabaseConnectionFenceValidReadiness(),
		ObservedAt:      time.Date(2026, 8, 3, 16, 0, int(identity.PID%60), 0, time.UTC),
		Rows:            schema56DatabaseConnectionFenceExactTruth(input),
	}
}

func schema56DatabaseConnectionFenceValidReadiness() schema56DatabaseConnectionFenceSessionReadiness {
	return schema56DatabaseConnectionFenceSessionReadiness{
		ServerVersionNumber:  160014,
		InRecovery:           false,
		TransactionIsolation: "read committed",
		TransactionReadOnly:  false,
		SynchronousCommit:    "on",
	}
}

func schema56DatabaseConnectionFenceExactTruth(
	input schema56DatabaseConnectionFenceInput,
) []schema56DatabaseConnectionFenceTruthRow {
	return []schema56DatabaseConnectionFenceTruthRow{{
		DatabaseOID:             input.TargetDatabaseOID,
		DatabaseName:            input.TargetDatabaseName,
		DatabaseOwner:           input.TargetDatabaseOwner,
		AllowConnections:        false,
		IsTemplate:              false,
		ClusterSystemIdentifier: input.ClusterSystemIdentifier,
	}}
}

func schema56DatabaseConnectionFenceAssertResolverCall(
	t *testing.T,
	ctx context.Context,
	query string,
	arguments []any,
	input schema56DatabaseConnectionFenceInput,
) {
	t.Helper()
	if err := ctx.Err(); err != nil {
		t.Fatalf("resolver context error = %v", err)
	}
	for _, fragment := range []string{
		"pg_catalog.pg_control_system()",
		"pg_catalog.pg_stat_clear_snapshot()",
		"pg_catalog.pg_backend_pid()",
		"session_user::text",
		"current_user::text",
		"database.oid = $1::oid OR database.datname = $2::text",
		"target.datallowconn",
		"target.datistemplate",
	} {
		if !strings.Contains(query, fragment) {
			t.Fatalf("truth query missing %q: %s", fragment, query)
		}
	}
	if strings.Count(query, "CROSS JOIN snapshot") < 2 {
		t.Fatalf("snapshot clear is not ordered before self and target reads: %s", query)
	}
	if len(arguments) != 2 || arguments[0] != int64(input.TargetDatabaseOID) ||
		arguments[1] != input.TargetDatabaseName {
		t.Fatalf("truth arguments = %#v", arguments)
	}
}
