package migration

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchema56PostgresClusterAdmissionFenceExecutionAlwaysUsesFreshTruth(
	t *testing.T,
) {
	t.Parallel()

	tests := []struct {
		name    string
		execErr error
		report  schema56PostgresClusterAdmissionFenceExecutionReport
	}{
		{
			name:   "executor reports success",
			report: schema56PostgresClusterAdmissionFenceExecutionReportedSuccess,
		},
		{
			name:    "executor reports unknown commit error",
			execErr: errors.New("synthetic post-commit transport failure"),
			report:  schema56PostgresClusterAdmissionFenceExecutionReportedError,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			input := schema56PostgresClusterAdmissionFenceUnitInput()
			var executeCalls atomic.Int32
			var resolveACalls atomic.Int32
			var resolveKCalls atomic.Int32
			executor := schema56PostgresClusterAdmissionFenceUnitExecutor(
				input,
				test.execErr,
				&executeCalls,
			)
			resolverA := schema56PostgresClusterAdmissionFenceUnitResolver(
				input,
				input.TargetConnectionFenceReceipt.preflightControlA,
				&resolveACalls,
			)
			resolverK := schema56PostgresClusterAdmissionFenceUnitResolver(
				input,
				input.TargetConnectionFenceReceipt.clusterControlIdentity,
				&resolveKCalls,
			)

			receipt, err := schema56PostgresClusterAdmissionFenceApply(
				context.Background(),
				input,
				executor,
				resolverA,
				resolverK,
			)
			if err != nil {
				t.Fatal(err)
			}
			if executeCalls.Load() != 1 || resolveACalls.Load() != 1 ||
				resolveKCalls.Load() != 1 {
				t.Fatalf(
					"calls execute=%d C1=%d K=%d, want 1 each",
					executeCalls.Load(),
					resolveACalls.Load(),
					resolveKCalls.Load(),
				)
			}
			if receipt.executionReport != test.report {
				t.Fatalf("execution report = %d, want %d", receipt.executionReport, test.report)
			}
			outcome, outcomeErr := receipt.outcome()
			if outcomeErr != nil || outcome != schema56PostgresClusterAdmissionFenceKnownCommitted {
				t.Fatalf("outcome = %d, %v", outcome, outcomeErr)
			}
			if err := schema56PostgresClusterAdmissionFenceValidateReceipt(receipt); err != nil {
				t.Fatalf("validate receipt: %v", err)
			}
		})
	}
}

func TestSchema56PostgresClusterAdmissionFenceMutationIsExactAndHashBound(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresClusterAdmissionFenceUnitInput()
	var captured schema56PostgresClusterAdmissionFenceAtomicMutation
	executor := schema56PostgresClusterAdmissionFenceUnitExecutor(input, nil, nil)
	executor.execute = func(
		_ context.Context,
		mutation schema56PostgresClusterAdmissionFenceAtomicMutation,
	) error {
		captured = mutation
		return nil
	}
	resolverA := schema56PostgresClusterAdmissionFenceUnitResolver(
		input,
		input.TargetConnectionFenceReceipt.preflightControlA,
		nil,
	)
	resolverK := schema56PostgresClusterAdmissionFenceUnitResolver(
		input,
		input.TargetConnectionFenceReceipt.clusterControlIdentity,
		nil,
	)

	receipt, err := schema56PostgresClusterAdmissionFenceApply(
		context.Background(), input, executor, resolverA, resolverK,
	)
	if err != nil {
		t.Fatal(err)
	}
	wantStatements := []string{
		`ALTER DATABASE "postgres" ALLOW_CONNECTIONS false`,
		`ALTER DATABASE "template0" ALLOW_CONNECTIONS false`,
		`ALTER DATABASE "template1" ALLOW_CONNECTIONS false`,
	}
	if !reflect.DeepEqual(captured.statements, wantStatements) {
		t.Fatalf("statements = %#v", captured.statements)
	}
	if !captured.requireSingleTransaction || !captured.requireSynchronousCommit {
		t.Fatalf(
			"atomic requirements single_tx=%t synchronous=%t",
			captured.requireSingleTransaction,
			captured.requireSynchronousCommit,
		)
	}
	for _, statement := range captured.statements {
		lower := strings.ToLower(statement)
		if strings.Contains(lower, "allow_connections true") ||
			!strings.HasSuffix(lower, "allow_connections false") {
			t.Fatalf("unsafe admission mutation %q", statement)
		}
	}
	var zero [32]byte
	for name, digest := range map[string][32]byte{
		"mutation":         captured.factsSHA256,
		"receipt mutation": receipt.mutationPlanSHA256,
		"truth":            receipt.truthPlanSHA256,
		"pre evidence":     receipt.preMutationEvidenceHash,
		"C1 evidence":      receipt.preflightAEvidenceHash,
		"K evidence":       receipt.clusterEvidenceHash,
		"sequence":         receipt.evidenceSequenceSHA256,
		"receipt":          receipt.factsSHA256,
	} {
		if digest == zero {
			t.Fatalf("%s digest is zero", name)
		}
	}
	if captured.factsSHA256 != receipt.mutationPlanSHA256 {
		t.Fatal("receipt does not bind the executed mutation plan")
	}
}

func TestSchema56PostgresClusterAdmissionFenceResolversIgnoreCallerCancellationAndStartConcurrently(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresClusterAdmissionFenceUnitInput()
	ctx, cancel := context.WithCancel(context.Background())
	executor := schema56PostgresClusterAdmissionFenceUnitExecutor(input, nil, nil)
	executor.execute = func(
		_ context.Context,
		_ schema56PostgresClusterAdmissionFenceAtomicMutation,
	) error {
		cancel()
		return context.Canceled
	}

	started := make(chan string, 2)
	release := make(chan struct{})
	resolverErrors := make(chan error, 2)
	newResolver := func(
		label string,
		identity postgresControlSessionIdentity,
	) *schema56PostgresClusterAdmissionFenceResolverFake {
		return &schema56PostgresClusterAdmissionFenceResolverFake{
			resolve: func(
				resolverCtx context.Context,
				_ schema56PostgresClusterAdmissionFenceTruthPlan,
			) (schema56PostgresClusterAdmissionFenceObservation, error) {
				if resolverCtx.Err() != nil {
					resolverErrors <- errors.New(label + " inherited caller cancellation")
				}
				deadline, hasDeadline := resolverCtx.Deadline()
				if !hasDeadline || time.Until(deadline) <= 0 ||
					time.Until(deadline) > schema56PostgresClusterAdmissionFenceResolverTimeout {
					resolverErrors <- errors.New(label + " has no bounded internal deadline")
				}
				started <- label
				<-release
				return schema56PostgresClusterAdmissionFenceUnitPostObservation(input, identity), nil
			},
		}
	}

	result := make(chan error, 1)
	go func() {
		_, err := schema56PostgresClusterAdmissionFenceApply(
			ctx,
			input,
			executor,
			newResolver("C1", input.TargetConnectionFenceReceipt.preflightControlA),
			newResolver("K", input.TargetConnectionFenceReceipt.clusterControlIdentity),
		)
		result <- err
	}()

	seen := make(map[string]bool, 2)
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for len(seen) < 2 {
		select {
		case label := <-started:
			seen[label] = true
		case <-deadline.C:
			close(release)
			t.Fatalf("fresh resolvers did not both start: %#v", seen)
		}
	}
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	close(resolverErrors)
	for err := range resolverErrors {
		t.Error(err)
	}
}

func TestSchema56PostgresClusterAdmissionFenceRejectsResolverResultsCompletedAtDeadline(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresClusterAdmissionFenceUnitInput()
	executor := schema56PostgresClusterAdmissionFenceUnitExecutor(input, nil, nil)
	newLateResolver := func(
		identity postgresControlSessionIdentity,
	) *schema56PostgresClusterAdmissionFenceResolverFake {
		return &schema56PostgresClusterAdmissionFenceResolverFake{
			resolve: func(
				resolverCtx context.Context,
				_ schema56PostgresClusterAdmissionFenceTruthPlan,
			) (schema56PostgresClusterAdmissionFenceObservation, error) {
				<-resolverCtx.Done()
				// A dependency must not turn its own expired deadline into valid
				// durable truth by discarding ctx.Err().
				return schema56PostgresClusterAdmissionFenceUnitPostObservation(
					input,
					identity,
				), nil
			},
		}
	}

	startedAt := time.Now()
	receipt, err := schema56PostgresClusterAdmissionFenceApply(
		context.Background(),
		input,
		executor,
		newLateResolver(input.TargetConnectionFenceReceipt.preflightControlA),
		newLateResolver(input.TargetConnectionFenceReceipt.clusterControlIdentity),
	)
	if !errors.Is(err, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved) {
		t.Fatalf("error = %v, want unresolved", err)
	}
	if !reflect.DeepEqual(receipt, schema56PostgresClusterAdmissionFenceReceipt{}) {
		t.Fatalf("deadline-expired resolvers returned receipt %#v", receipt)
	}
	if elapsed := time.Since(startedAt); elapsed <
		schema56PostgresClusterAdmissionFenceResolverTimeout-time.Second {
		t.Fatalf("resolver deadline returned too early after %s", elapsed)
	}
}

func TestSchema56PostgresClusterAdmissionFencePreMutationRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*schema56PostgresClusterAdmissionFenceObservation)
	}{
		{
			name: "extra database",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.Rows = append(observation.Rows, schema56PostgresClusterAdmissionFenceDatabaseRow{
					DatabaseOID: 30000, DatabaseName: "z_extra", DatabaseOwner: "w2cpay_owner",
				})
			},
		},
		{
			name: "missing database",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.Rows = observation.Rows[:len(observation.Rows)-1]
			},
		},
		{
			name: "wrong owner",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				schema56PostgresClusterAdmissionFenceUnitRow(observation.Rows, "postgres").DatabaseOwner = "other_owner"
			},
		},
		{
			name: "wrong template flag",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				schema56PostgresClusterAdmissionFenceUnitRow(observation.Rows, "template1").IsTemplate = false
			},
		},
		{
			name: "target still admits connections",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				schema56PostgresClusterAdmissionFenceUnitRow(
					observation.Rows,
					"w2cpay_fence",
				).AllowConnections = true
			},
		},
		{
			name: "template0 still admits connections",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				schema56PostgresClusterAdmissionFenceUnitRow(observation.Rows, "template0").AllowConnections = true
			},
		},
		{
			name: "wrong C2 identity",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.ControlIdentity.PID++
			},
		},
		{
			name: "unsafe readiness",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.Readiness.SynchronousCommit = "off"
			},
		},
		{
			name: "system identifier drift",
			mutate: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.ClusterSystemIdentifier = "different-cluster"
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			input := schema56PostgresClusterAdmissionFenceUnitInput()
			observation := schema56PostgresClusterAdmissionFenceUnitPreObservation(input)
			test.mutate(&observation)
			var executeCalls atomic.Int32
			var resolverCalls atomic.Int32
			executor := schema56PostgresClusterAdmissionFenceUnitExecutor(input, nil, &executeCalls)
			executor.observe = func(
				context.Context,
				string,
			) (schema56PostgresClusterAdmissionFenceObservation, error) {
				return observation, nil
			}
			resolver := &schema56PostgresClusterAdmissionFenceResolverFake{
				resolve: func(
					context.Context,
					schema56PostgresClusterAdmissionFenceTruthPlan,
				) (schema56PostgresClusterAdmissionFenceObservation, error) {
					resolverCalls.Add(1)
					return schema56PostgresClusterAdmissionFenceObservation{}, nil
				},
			}
			_, err := schema56PostgresClusterAdmissionFenceApply(
				context.Background(), input, executor, resolver, resolver,
			)
			if !errors.Is(err, ErrSchema56PostgresClusterAdmissionFencePreMutationRefused) {
				t.Fatalf("error = %v, want pre-mutation refusal", err)
			}
			if executeCalls.Load() != 0 || resolverCalls.Load() != 0 {
				t.Fatalf(
					"unsafe preflight reached mutation/resolution execute=%d resolve=%d",
					executeCalls.Load(),
					resolverCalls.Load(),
				)
			}
		})
	}
}

func TestSchema56PostgresClusterAdmissionFenceRejectsTypedNilDependencies(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresClusterAdmissionFenceUnitInput()
	validExecutor := schema56PostgresClusterAdmissionFenceUnitExecutor(input, nil, nil)
	validResolverA := schema56PostgresClusterAdmissionFenceUnitResolver(
		input,
		input.TargetConnectionFenceReceipt.preflightControlA,
		nil,
	)
	validResolverK := schema56PostgresClusterAdmissionFenceUnitResolver(
		input,
		input.TargetConnectionFenceReceipt.clusterControlIdentity,
		nil,
	)
	var nilExecutor *schema56PostgresClusterAdmissionFenceExecutorFake
	var nilResolver *schema56PostgresClusterAdmissionFenceResolverFake
	tests := []struct {
		name      string
		executor  schema56PostgresClusterAdmissionFenceExecutor
		resolverA schema56PostgresClusterAdmissionFenceFreshTruthResolver
		resolverK schema56PostgresClusterAdmissionFenceFreshTruthResolver
	}{
		{"executor", nilExecutor, validResolverA, validResolverK},
		{"resolver C1", validExecutor, nilResolver, validResolverK},
		{"resolver K", validExecutor, validResolverA, nilResolver},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			_, err := schema56PostgresClusterAdmissionFenceApply(
				context.Background(), input, test.executor, test.resolverA, test.resolverK,
			)
			if !errors.Is(err, ErrSchema56PostgresClusterAdmissionFencePreMutationRefused) {
				t.Fatalf("error = %v, want typed-nil pre-mutation refusal", err)
			}
		})
	}
}

func TestSchema56PostgresClusterAdmissionFencePostMutationTruthFailuresAreUnresolved(
	t *testing.T,
) {
	t.Parallel()

	tests := []struct {
		name    string
		errA    error
		errK    error
		mutateA func(*schema56PostgresClusterAdmissionFenceObservation)
		mutateK func(*schema56PostgresClusterAdmissionFenceObservation)
	}{
		{name: "C1 resolver error", errA: errors.New("C1 unavailable")},
		{name: "K resolver error", errK: errors.New("K unavailable")},
		{
			name: "allow connections true",
			mutateA: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				schema56PostgresClusterAdmissionFenceUnitRow(observation.Rows, "postgres").AllowConnections = true
			},
		},
		{
			name: "database OID drift",
			mutateK: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				schema56PostgresClusterAdmissionFenceUnitRow(observation.Rows, "template1").DatabaseOID = 12345
			},
		},
		{
			name: "database owner drift",
			mutateA: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				schema56PostgresClusterAdmissionFenceUnitRow(observation.Rows, "template0").DatabaseOwner = "other_owner"
			},
		},
		{
			name: "C1 identity drift",
			mutateA: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.ControlIdentity.PID++
			},
		},
		{
			name: "K identity drift",
			mutateK: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.ControlIdentity.BackendStart = observation.ControlIdentity.BackendStart.Add(time.Second)
			},
		},
		{
			name: "cluster system identifier drift",
			mutateK: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.ClusterSystemIdentifier = "different-cluster"
			},
		},
		{
			name: "readiness drift",
			mutateA: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.Readiness.TransactionReadOnly = true
			},
		},
		{
			name: "observation time moves backwards",
			mutateK: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				observation.ObservedAt = schema56PostgresClusterAdmissionFenceUnitPreObservedAt().Add(-time.Nanosecond)
			},
		},
		{
			name: "independent C1 and K truth disagreement",
			mutateK: func(observation *schema56PostgresClusterAdmissionFenceObservation) {
				schema56PostgresClusterAdmissionFenceUnitRow(observation.Rows, "template1").AllowConnections = true
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			input := schema56PostgresClusterAdmissionFenceUnitInput()
			observationA := schema56PostgresClusterAdmissionFenceUnitPostObservation(
				input,
				input.TargetConnectionFenceReceipt.preflightControlA,
			)
			observationK := schema56PostgresClusterAdmissionFenceUnitPostObservation(
				input,
				input.TargetConnectionFenceReceipt.clusterControlIdentity,
			)
			if test.mutateA != nil {
				test.mutateA(&observationA)
			}
			if test.mutateK != nil {
				test.mutateK(&observationK)
			}
			var executeCalls atomic.Int32
			var resolveACalls atomic.Int32
			var resolveKCalls atomic.Int32
			executor := schema56PostgresClusterAdmissionFenceUnitExecutor(input, nil, &executeCalls)
			resolverA := &schema56PostgresClusterAdmissionFenceResolverFake{
				resolve: func(
					context.Context,
					schema56PostgresClusterAdmissionFenceTruthPlan,
				) (schema56PostgresClusterAdmissionFenceObservation, error) {
					resolveACalls.Add(1)
					return observationA, test.errA
				},
			}
			resolverK := &schema56PostgresClusterAdmissionFenceResolverFake{
				resolve: func(
					context.Context,
					schema56PostgresClusterAdmissionFenceTruthPlan,
				) (schema56PostgresClusterAdmissionFenceObservation, error) {
					resolveKCalls.Add(1)
					return observationK, test.errK
				},
			}

			_, err := schema56PostgresClusterAdmissionFenceApply(
				context.Background(), input, executor, resolverA, resolverK,
			)
			if !errors.Is(err, ErrSchema56PostgresClusterAdmissionFenceOutcomeUnresolved) {
				t.Fatalf("error = %v, want unresolved", err)
			}
			if executeCalls.Load() != 1 || resolveACalls.Load() != 1 ||
				resolveKCalls.Load() != 1 {
				t.Fatalf(
					"calls execute=%d C1=%d K=%d, want 1 each",
					executeCalls.Load(),
					resolveACalls.Load(),
					resolveKCalls.Load(),
				)
			}
		})
	}
}

func TestSchema56PostgresClusterAdmissionFenceReceiptRejectsTampering(t *testing.T) {
	t.Parallel()

	if _, err := (schema56PostgresClusterAdmissionFenceReceipt{}).outcome(); !errors.Is(err, ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid) {
		t.Fatalf("zero receipt error = %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*schema56PostgresClusterAdmissionFenceReceipt)
	}{
		{
			name: "target receipt",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.targetConnectionFenceReceipt.factsSHA256[0] ^= 0xff
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "pre roster",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.preMutationRoster[0].DatabaseOwner = "other_owner"
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "final roster",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.finalRoster[0].AllowConnections = true
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "identity",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.preflightControlA.PID++
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "readiness",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.clusterReadiness.SynchronousCommit = "off"
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "mutation plan hash",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.mutationPlanSHA256[0] ^= 0xff
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "truth plan hash",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.truthPlanSHA256[0] ^= 0xff
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "observation evidence hash",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.preflightAEvidenceHash[0] ^= 0xff
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "evidence sequence hash",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.evidenceSequenceSHA256[0] ^= 0xff
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "execution report",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.executionReport = schema56PostgresClusterAdmissionFenceExecutionNotAttempted
				receipt.factsSHA256 = schema56PostgresClusterAdmissionFenceReceiptHash(*receipt)
			},
		},
		{
			name: "outer facts hash",
			mutate: func(receipt *schema56PostgresClusterAdmissionFenceReceipt) {
				receipt.factsSHA256[0] ^= 0xff
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			receipt := schema56PostgresClusterAdmissionFenceUnitValidReceipt(t)
			test.mutate(&receipt)
			if err := schema56PostgresClusterAdmissionFenceValidateReceipt(receipt); !errors.Is(err, ErrSchema56PostgresClusterAdmissionFenceReceiptInvalid) {
				t.Fatalf("tampered receipt error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresClusterAdmissionFenceRemainsPrivateAndUnregistered(
	t *testing.T,
) {
	t.Parallel()

	if ReleaseSchemaMax != 54 {
		t.Fatalf("release schema max = %d, want 54", ReleaseSchemaMax)
	}
	if _, exists := compiledCandidateTargetDescriptors()[schema56PreflightTarget]; exists {
		t.Fatal("Schema56 was registered by cluster-admission-fence-only evidence")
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
	receiptType := reflect.TypeOf(schema56PostgresClusterAdmissionFenceReceipt{})
	for index := 0; index < receiptType.NumField(); index++ {
		field := receiptType.Field(index)
		if field.PkgPath == "" {
			t.Fatalf("receipt field %s is exported", field.Name)
		}
	}
	for _, forbidden := range []string{
		"outer", "driver", "clean", "marker", "catalog", "business",
		"forward", "drain", "role", "acl", "readmission",
	} {
		for index := 0; index < receiptType.NumField(); index++ {
			if strings.Contains(strings.ToLower(receiptType.Field(index).Name), forbidden) {
				t.Fatalf(
					"admission-only receipt unexpectedly binds %q via %s",
					forbidden,
					receiptType.Field(index).Name,
				)
			}
		}
	}
}

type schema56PostgresClusterAdmissionFenceExecutorFake struct {
	observe func(
		context.Context,
		string,
	) (schema56PostgresClusterAdmissionFenceObservation, error)
	execute func(
		context.Context,
		schema56PostgresClusterAdmissionFenceAtomicMutation,
	) error
}

func (fake *schema56PostgresClusterAdmissionFenceExecutorFake) ObserveClusterAdmissionFenceReadiness(
	ctx context.Context,
	query string,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	if fake.observe == nil {
		return schema56PostgresClusterAdmissionFenceObservation{}, errors.New("observe not implemented")
	}
	return fake.observe(ctx, query)
}

func (fake *schema56PostgresClusterAdmissionFenceExecutorFake) ExecuteAtomicClusterAdmissionFence(
	ctx context.Context,
	mutation schema56PostgresClusterAdmissionFenceAtomicMutation,
) error {
	if fake.execute == nil {
		return errors.New("execute not implemented")
	}
	return fake.execute(ctx, mutation)
}

type schema56PostgresClusterAdmissionFenceResolverFake struct {
	resolve func(
		context.Context,
		schema56PostgresClusterAdmissionFenceTruthPlan,
	) (schema56PostgresClusterAdmissionFenceObservation, error)
}

func (fake *schema56PostgresClusterAdmissionFenceResolverFake) ResolveFreshClusterAdmissionFenceTruth(
	ctx context.Context,
	plan schema56PostgresClusterAdmissionFenceTruthPlan,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	if fake.resolve == nil {
		return schema56PostgresClusterAdmissionFenceObservation{}, errors.New("resolve not implemented")
	}
	return fake.resolve(ctx, plan)
}

func schema56PostgresClusterAdmissionFenceUnitInput() schema56PostgresClusterAdmissionFenceInput {
	targetInput := schema56DatabaseConnectionFenceValidInput()
	return schema56PostgresClusterAdmissionFenceInput{
		TargetConnectionFenceReceipt: schema56DatabaseConnectionFenceValidReceiptForTest(
			targetInput,
			schema56DatabaseConnectionFenceExecutionReportedSuccess,
		),
	}
}

func schema56PostgresClusterAdmissionFenceUnitPreObservedAt() time.Time {
	return time.Date(2026, 8, 3, 17, 0, 0, 0, time.UTC)
}

func schema56PostgresClusterAdmissionFenceUnitPreObservation(
	input schema56PostgresClusterAdmissionFenceInput,
) schema56PostgresClusterAdmissionFenceObservation {
	receipt := input.TargetConnectionFenceReceipt
	return schema56PostgresClusterAdmissionFenceObservation{
		ControlIdentity:         receipt.preflightControlB,
		Readiness:               schema56DatabaseConnectionFenceValidReadiness(),
		ObservedAt:              schema56PostgresClusterAdmissionFenceUnitPreObservedAt(),
		ClusterSystemIdentifier: receipt.clusterSystemIdentifier,
		Rows:                    schema56PostgresClusterAdmissionFenceUnitPreRoster(receipt),
	}
}

func schema56PostgresClusterAdmissionFenceUnitPostObservation(
	input schema56PostgresClusterAdmissionFenceInput,
	identity postgresControlSessionIdentity,
) schema56PostgresClusterAdmissionFenceObservation {
	receipt := input.TargetConnectionFenceReceipt
	rows := schema56PostgresClusterAdmissionFenceUnitPreRoster(receipt)
	for index := range rows {
		rows[index].AllowConnections = false
	}
	return schema56PostgresClusterAdmissionFenceObservation{
		ControlIdentity:         identity,
		Readiness:               schema56DatabaseConnectionFenceValidReadiness(),
		ObservedAt:              schema56PostgresClusterAdmissionFenceUnitPreObservedAt().Add(time.Second),
		ClusterSystemIdentifier: receipt.clusterSystemIdentifier,
		Rows:                    rows,
	}
}

func schema56PostgresClusterAdmissionFenceUnitPreRoster(
	receipt schema56DatabaseConnectionFenceReceipt,
) []schema56PostgresClusterAdmissionFenceDatabaseRow {
	return []schema56PostgresClusterAdmissionFenceDatabaseRow{
		{
			DatabaseOID:      receipt.clusterControlIdentity.DatabaseOID,
			DatabaseName:     "postgres",
			DatabaseOwner:    receipt.targetDatabaseOwner,
			AllowConnections: true,
			IsTemplate:       false,
		},
		{
			DatabaseOID:      4,
			DatabaseName:     "template0",
			DatabaseOwner:    receipt.targetDatabaseOwner,
			AllowConnections: false,
			IsTemplate:       true,
		},
		{
			DatabaseOID:      1,
			DatabaseName:     "template1",
			DatabaseOwner:    receipt.targetDatabaseOwner,
			AllowConnections: true,
			IsTemplate:       true,
		},
		{
			DatabaseOID:      receipt.targetDatabaseOID,
			DatabaseName:     receipt.targetDatabaseName,
			DatabaseOwner:    receipt.targetDatabaseOwner,
			AllowConnections: false,
			IsTemplate:       false,
		},
	}
}

func schema56PostgresClusterAdmissionFenceUnitRow(
	rows []schema56PostgresClusterAdmissionFenceDatabaseRow,
	name string,
) *schema56PostgresClusterAdmissionFenceDatabaseRow {
	for index := range rows {
		if rows[index].DatabaseName == name {
			return &rows[index]
		}
	}
	panic("missing unit-test database row " + name)
}

func schema56PostgresClusterAdmissionFenceUnitExecutor(
	input schema56PostgresClusterAdmissionFenceInput,
	executionErr error,
	executeCalls *atomic.Int32,
) *schema56PostgresClusterAdmissionFenceExecutorFake {
	return &schema56PostgresClusterAdmissionFenceExecutorFake{
		observe: func(
			ctx context.Context,
			query string,
		) (schema56PostgresClusterAdmissionFenceObservation, error) {
			if err := ctx.Err(); err != nil {
				return schema56PostgresClusterAdmissionFenceObservation{}, err
			}
			if query != schema56PostgresClusterAdmissionFenceRosterSQL {
				return schema56PostgresClusterAdmissionFenceObservation{}, errors.New("unexpected roster query")
			}
			return schema56PostgresClusterAdmissionFenceUnitPreObservation(input), nil
		},
		execute: func(
			_ context.Context,
			_ schema56PostgresClusterAdmissionFenceAtomicMutation,
		) error {
			if executeCalls != nil {
				executeCalls.Add(1)
			}
			return executionErr
		},
	}
}

func schema56PostgresClusterAdmissionFenceUnitResolver(
	input schema56PostgresClusterAdmissionFenceInput,
	identity postgresControlSessionIdentity,
	calls *atomic.Int32,
) *schema56PostgresClusterAdmissionFenceResolverFake {
	return &schema56PostgresClusterAdmissionFenceResolverFake{
		resolve: func(
			ctx context.Context,
			plan schema56PostgresClusterAdmissionFenceTruthPlan,
		) (schema56PostgresClusterAdmissionFenceObservation, error) {
			if calls != nil {
				calls.Add(1)
			}
			if err := ctx.Err(); err != nil {
				return schema56PostgresClusterAdmissionFenceObservation{}, err
			}
			if plan.query != schema56PostgresClusterAdmissionFenceRosterSQL ||
				len(plan.expected) != 4 || plan.factsSHA256 == ([32]byte{}) {
				return schema56PostgresClusterAdmissionFenceObservation{}, errors.New("invalid durable truth plan")
			}
			for _, row := range plan.expected {
				if row.AllowConnections {
					return schema56PostgresClusterAdmissionFenceObservation{}, errors.New("truth plan still allows connections")
				}
			}
			return schema56PostgresClusterAdmissionFenceUnitPostObservation(input, identity), nil
		},
	}
}

func schema56PostgresClusterAdmissionFenceUnitValidReceipt(
	t *testing.T,
) schema56PostgresClusterAdmissionFenceReceipt {
	t.Helper()
	input := schema56PostgresClusterAdmissionFenceUnitInput()
	receipt, err := schema56PostgresClusterAdmissionFenceApply(
		context.Background(),
		input,
		schema56PostgresClusterAdmissionFenceUnitExecutor(input, nil, nil),
		schema56PostgresClusterAdmissionFenceUnitResolver(
			input,
			input.TargetConnectionFenceReceipt.preflightControlA,
			nil,
		),
		schema56PostgresClusterAdmissionFenceUnitResolver(
			input,
			input.TargetConnectionFenceReceipt.clusterControlIdentity,
			nil,
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}
