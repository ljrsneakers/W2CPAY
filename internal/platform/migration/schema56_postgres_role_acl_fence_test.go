package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchema56PostgresRoleACLFenceAlwaysResolvesExecOutcomeFromTwoTruthSources(
	t *testing.T,
) {
	t.Parallel()

	for _, test := range []struct {
		name string
		err  error
	}{
		{name: "success"},
		{name: "timeout", err: context.DeadlineExceeded},
		{name: "cancel", err: context.Canceled},
		{name: "transport", err: errors.New("postgres://user:secret@db/target")},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresRoleACLFenceValidInput(t)
			var executeCalls atomic.Int32
			var resolveACalls atomic.Int32
			var resolveBCalls atomic.Int32
			executor := schema56PostgresRoleACLFenceValidExecutor(input, test.err)
			executor.execute = func(
				_ context.Context,
				mutation schema56PostgresRoleACLFenceAtomicMutation,
			) error {
				executeCalls.Add(1)
				if !mutation.requireSingleTransaction ||
					!mutation.requireSynchronousCommit ||
					len(mutation.statements) == 0 ||
					mutation.factsSHA256 == ([sha256.Size]byte{}) {
					t.Fatal("executor received an unbound mutation")
				}
				return test.err
			}
			resolverA := schema56PostgresRoleACLFenceValidResolver(
				t, input, input.PreflightControlA, &resolveACalls,
			)
			resolverB := schema56PostgresRoleACLFenceValidResolver(
				t, input, input.PreflightControlB, &resolveBCalls,
			)

			receipt, err := schema56PostgresRoleACLFenceApply(
				context.Background(), input, executor, resolverA, resolverB,
			)
			if err != nil {
				t.Fatalf("apply after %s: %v", test.name, err)
			}
			if executeCalls.Load() != 1 || resolveACalls.Load() != 1 ||
				resolveBCalls.Load() != 1 {
				t.Fatalf(
					"calls execute=%d A=%d B=%d",
					executeCalls.Load(), resolveACalls.Load(), resolveBCalls.Load(),
				)
			}
			outcome, err := receipt.outcome()
			if err != nil || outcome != schema56PostgresRoleACLFenceKnownCommitted {
				t.Fatalf("outcome=%v err=%v", outcome, err)
			}
			wantReport := schema56PostgresRoleACLFenceExecutionReportedSuccess
			if test.err != nil {
				wantReport = schema56PostgresRoleACLFenceExecutionReportedError
			}
			if receipt.executionReport != wantReport {
				t.Fatalf("execution report=%v want=%v", receipt.executionReport, wantReport)
			}
		})
	}
}

func TestSchema56PostgresRoleACLFenceCallerCancelGetsIndependentResolverBudgets(
	t *testing.T,
) {
	t.Parallel()

	input := schema56PostgresRoleACLFenceValidInput(t)
	callerCtx, cancelCaller := context.WithCancel(context.Background())
	executor := schema56PostgresRoleACLFenceValidExecutor(input, context.Canceled)
	executor.execute = func(context.Context, schema56PostgresRoleACLFenceAtomicMutation) error {
		cancelCaller()
		return context.Canceled
	}
	deadlines := make(chan time.Time, 2)
	makeResolver := func(identity postgresControlSessionIdentity) schema56PostgresRoleACLFenceFreshTruthResolver {
		return &schema56PostgresRoleACLFenceResolverFake{resolve: func(
			ctx context.Context,
			_ schema56PostgresRoleACLFenceTruthPlan,
		) (schema56PostgresRoleACLFenceTruthObservation, error) {
			if err := ctx.Err(); err != nil {
				t.Fatalf("resolver inherited caller cancellation: %v", err)
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) <= 0 ||
				time.Until(deadline) > schema56PostgresRoleACLFenceResolverTimeout {
				t.Fatalf("invalid internal resolver deadline %v %t", deadline, ok)
			}
			deadlines <- deadline
			return schema56PostgresRoleACLFenceExactObservation(input, identity), nil
		}}
	}
	receipt, err := schema56PostgresRoleACLFenceApply(
		callerCtx,
		input,
		executor,
		makeResolver(input.PreflightControlA),
		makeResolver(input.PreflightControlB),
	)
	if err != nil {
		t.Fatal(err)
	}
	if callerCtx.Err() != context.Canceled || len(deadlines) != 2 {
		t.Fatalf("caller=%v resolver deadlines=%d", callerCtx.Err(), len(deadlines))
	}
	if err := schema56PostgresRoleACLFenceValidateReceipt(receipt); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresRoleACLFenceStartsBothResolversBeforeWaiting(t *testing.T) {
	t.Parallel()

	input := schema56PostgresRoleACLFenceValidInput(t)
	resolverBStarted := make(chan struct{})
	resolverA := &schema56PostgresRoleACLFenceResolverFake{resolve: func(
		ctx context.Context,
		_ schema56PostgresRoleACLFenceTruthPlan,
	) (schema56PostgresRoleACLFenceTruthObservation, error) {
		select {
		case <-resolverBStarted:
			return schema56PostgresRoleACLFenceExactObservation(
				input,
				input.PreflightControlA,
			), nil
		case <-time.After(250 * time.Millisecond):
			return schema56PostgresRoleACLFenceTruthObservation{},
				errors.New("resolver B was suppressed by resolver A")
		case <-ctx.Done():
			return schema56PostgresRoleACLFenceTruthObservation{}, ctx.Err()
		}
	}}
	resolverB := &schema56PostgresRoleACLFenceResolverFake{resolve: func(
		context.Context,
		schema56PostgresRoleACLFenceTruthPlan,
	) (schema56PostgresRoleACLFenceTruthObservation, error) {
		close(resolverBStarted)
		return schema56PostgresRoleACLFenceExactObservation(
			input,
			input.PreflightControlB,
		), nil
	}}

	receipt, err := schema56PostgresRoleACLFenceApply(
		context.Background(),
		input,
		schema56PostgresRoleACLFenceValidExecutor(input, nil),
		resolverA,
		resolverB,
	)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, outcomeErr := receipt.outcome(); outcomeErr != nil ||
		outcome != schema56PostgresRoleACLFenceKnownCommitted {
		t.Fatalf("outcome=%v err=%v", outcome, outcomeErr)
	}
}

func TestSchema56PostgresRoleACLFenceRefusesInvalidInputBeforeC2Mutation(t *testing.T) {
	t.Parallel()

	base := schema56PostgresRoleACLFenceValidInput(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name    string
		ctx     context.Context
		mutate  func(*schema56PostgresRoleACLFenceInput)
		nilExec bool
		nilA    bool
		nilB    bool
	}{
		{name: "nil context"},
		{name: "cancelled context", ctx: cancelled},
		{name: "zero classifier", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) { input.ClassifierManifestSHA256 = [sha256.Size]byte{} }},
		{name: "zero graph rows", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) { input.ExpectedStoppedAuthorizationGraphRows = 0 }},
		{name: "zero graph digest", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) {
			input.ExpectedStoppedAuthorizationGraphSHA256 = [sha256.Size]byte{}
		}},
		{name: "missing object owner", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) {
			input.IsolatedObjectOwners = input.IsolatedObjectOwners[:1]
		}},
		{name: "missing fixed LOGIN", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) { input.WriterLogins = input.WriterLogins[1:] }},
		{name: "capability OID ABA collision", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) {
			input.WriterCapabilities[1].OID = input.WriterCapabilities[0].OID
		}},
		{name: "outer duplicates C1", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) {
			input.OuterOperationLock.PID = input.PreflightControlA.PID
		}},
		{name: "cluster control differs from fence receipt", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) { input.ClusterControl.PID++ }},
		{name: "unsafe direct grantee", ctx: context.Background(), mutate: func(input *schema56PostgresRoleACLFenceInput) { input.DirectACLGrantees[0].Name = `role";GRANT ALL` }},
		{name: "nil executor", ctx: context.Background(), nilExec: true},
		{name: "nil resolver A", ctx: context.Background(), nilA: true},
		{name: "nil resolver B", ctx: context.Background(), nilB: true},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresRoleACLFenceCloneInput(base)
			if test.mutate != nil {
				test.mutate(&input)
			}
			var executeCalls atomic.Int32
			var resolveCalls atomic.Int32
			executor := schema56PostgresRoleACLFenceValidExecutor(input, nil)
			executor.execute = func(context.Context, schema56PostgresRoleACLFenceAtomicMutation) error {
				executeCalls.Add(1)
				return nil
			}
			resolver := &schema56PostgresRoleACLFenceResolverFake{resolve: func(
				context.Context,
				schema56PostgresRoleACLFenceTruthPlan,
			) (schema56PostgresRoleACLFenceTruthObservation, error) {
				resolveCalls.Add(1)
				return schema56PostgresRoleACLFenceTruthObservation{}, nil
			}}
			var execInterface schema56PostgresRoleACLFenceExecutor = executor
			var resolverA schema56PostgresRoleACLFenceFreshTruthResolver = resolver
			var resolverB schema56PostgresRoleACLFenceFreshTruthResolver = resolver
			if test.nilExec {
				execInterface = nil
			}
			if test.nilA {
				resolverA = nil
			}
			if test.nilB {
				resolverB = nil
			}
			_, err := schema56PostgresRoleACLFenceApply(
				test.ctx, input, execInterface, resolverA, resolverB,
			)
			if !errors.Is(err, ErrSchema56PostgresRoleACLFencePreMutationRefused) ||
				errors.Is(err, ErrSchema56PostgresRoleACLFenceOutcomeUnresolved) {
				t.Fatalf("error=%v", err)
			}
			if executeCalls.Load() != 0 || resolveCalls.Load() != 0 {
				t.Fatalf("calls execute=%d resolve=%d", executeCalls.Load(), resolveCalls.Load())
			}
		})
	}
}

func TestSchema56PostgresRoleACLFenceFreshAttestsExactC2BeforeMutation(t *testing.T) {
	t.Parallel()

	base := schema56PostgresRoleACLFenceValidInput(t)
	for _, test := range []struct {
		name   string
		mutate func(*schema56PostgresRoleACLFenceControlObservation)
		err    error
	}{
		{name: "PID drift", mutate: func(observation *schema56PostgresRoleACLFenceControlObservation) { observation.Identity.PID++ }},
		{name: "backend replacement", mutate: func(observation *schema56PostgresRoleACLFenceControlObservation) {
			observation.Identity.BackendStart = observation.Identity.BackendStart.Add(time.Second)
		}},
		{name: "wrong application", mutate: func(observation *schema56PostgresRoleACLFenceControlObservation) {
			observation.Identity.ApplicationName += "-forged"
		}},
		{name: "repeatable read", mutate: func(observation *schema56PostgresRoleACLFenceControlObservation) {
			observation.Readiness.TransactionIsolation = "repeatable read"
		}},
		{name: "async commit", mutate: func(observation *schema56PostgresRoleACLFenceControlObservation) {
			observation.Readiness.SynchronousCommit = "off"
		}},
		{name: "identity query error", err: errors.New("secret=c2-dsn")},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresRoleACLFenceCloneInput(base)
			executor := schema56PostgresRoleACLFenceValidExecutor(input, nil)
			observation := executor.control
			if test.mutate != nil {
				test.mutate(&observation)
			}
			executor.control = observation
			executor.observeErr = test.err
			var executeCalls atomic.Int32
			executor.execute = func(context.Context, schema56PostgresRoleACLFenceAtomicMutation) error {
				executeCalls.Add(1)
				return nil
			}
			resolver := schema56PostgresRoleACLFenceValidResolver(
				t, input, input.PreflightControlA, nil,
			)
			_, err := schema56PostgresRoleACLFenceApply(
				context.Background(), input, executor, resolver, resolver,
			)
			if !errors.Is(err, ErrSchema56PostgresRoleACLFencePreMutationRefused) {
				t.Fatalf("error=%v", err)
			}
			if strings.Contains(err.Error(), "secret=") || executeCalls.Load() != 0 {
				t.Fatalf("unsafe failure=%v execute=%d", err, executeCalls.Load())
			}
		})
	}
}

func TestSchema56PostgresRoleACLFenceTruthMatrixFailsStoppedAndRedacted(t *testing.T) {
	t.Parallel()

	base := schema56PostgresRoleACLFenceValidInput(t)
	secretExecution := errors.New("postgres://owner:password@target")
	secretResolver := errors.New("resolver secret=raw-dsn")
	tests := []struct {
		name       string
		mutateA    func(*schema56PostgresRoleACLFenceTruthObservation)
		mutateB    func(*schema56PostgresRoleACLFenceTruthObservation)
		resolverAE error
		resolverBE error
	}{
		{name: "reported success is not evidence", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.AuthorizationGraphRows++ }},
		{name: "target connection fence lifted", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.TargetRows[0].AllowConnections = true }},
		{name: "role rows not canonical", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.Roles[0], o.Roles[1] = o.Roles[1], o.Roles[0] }},
		{name: "role name OID ABA", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.Roles[0].RoleOID++ }},
		{name: "duplicate role match", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.Roles[0].MatchCount = 2 }},
		{name: "object owner LOGIN", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.Roles[1].CanLogin = true }},
		{name: "capability inheritance", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.Roles[3].Inherit = true }},
		{name: "LOGIN other database setting", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) {
			for index := range o.Roles {
				if o.Roles[index].Class == schema56PostgresRoleACLFenceWriterLogin {
					o.Roles[index].OtherDatabaseSettingCount = 1
					break
				}
			}
		}},
		{name: "membership admin option graph drift", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) {
			o.AuthorizationGraphSHA256 = sha256.Sum256([]byte("admin-option-drift"))
		}},
		{name: "noncanonical graph", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.AuthorizationGraphCanonical = false }},
		{name: "resolver changed snapshot", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.SnapshotAfter += "-changed" }},
		{name: "resolver used torn read-committed snapshots", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) {
			o.Readiness.TransactionIsolation = "read committed"
			o.Readiness.TransactionReadOnly = false
		}},
		{name: "unauthorized cluster sibling session", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) {
			extra := o.MigrationAuthoritySessionsBefore[0]
			extra.SlotName = ""
			extra.Matched = false
			extra.PID = 99999
			o.MigrationAuthoritySessionsBefore = append(o.MigrationAuthoritySessionsBefore, extra)
		}},
		{name: "missing K authority session", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) {
			o.MigrationAuthoritySessionsAfter = o.MigrationAuthoritySessionsAfter[:4]
		}},
		{name: "C1 identity replacement", mutateA: func(o *schema56PostgresRoleACLFenceTruthObservation) { o.ControlIdentity.PID++ }},
		{name: "C2 connection lost", resolverBE: secretResolver},
		{name: "both sources unavailable", resolverAE: secretResolver, resolverBE: secretResolver},
		{name: "independent rows disagree", mutateB: func(o *schema56PostgresRoleACLFenceTruthObservation) {
			for index := range o.Roles {
				if o.Roles[index].Class == schema56PostgresRoleACLFenceDirectACLGrantee {
					o.Roles[index].CanLogin = true
					break
				}
			}
		}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresRoleACLFenceCloneInput(base)
			observationA := schema56PostgresRoleACLFenceExactObservation(input, input.PreflightControlA)
			observationB := schema56PostgresRoleACLFenceExactObservation(input, input.PreflightControlB)
			if test.mutateA != nil {
				test.mutateA(&observationA)
			}
			if test.mutateB != nil {
				test.mutateB(&observationB)
			}
			var callsA atomic.Int32
			var callsB atomic.Int32
			resolverA := &schema56PostgresRoleACLFenceResolverFake{resolve: func(
				context.Context, schema56PostgresRoleACLFenceTruthPlan,
			) (schema56PostgresRoleACLFenceTruthObservation, error) {
				callsA.Add(1)
				return observationA, test.resolverAE
			}}
			resolverB := &schema56PostgresRoleACLFenceResolverFake{resolve: func(
				context.Context, schema56PostgresRoleACLFenceTruthPlan,
			) (schema56PostgresRoleACLFenceTruthObservation, error) {
				callsB.Add(1)
				return observationB, test.resolverBE
			}}
			executionErr := secretExecution
			if test.name == "reported success is not evidence" {
				executionErr = nil
			}
			_, err := schema56PostgresRoleACLFenceApply(
				context.Background(),
				input,
				schema56PostgresRoleACLFenceValidExecutor(input, executionErr),
				resolverA,
				resolverB,
			)
			if !errors.Is(err, ErrSchema56PostgresRoleACLFenceOutcomeUnresolved) ||
				errors.Is(err, ErrSchema56PostgresRoleACLFencePreMutationRefused) {
				t.Fatalf("error=%v", err)
			}
			if strings.Contains(err.Error(), "secret") ||
				strings.Contains(err.Error(), "postgres://") ||
				errors.Is(err, secretExecution) || errors.Is(err, secretResolver) {
				t.Fatalf("raw dependency error leaked: %v", err)
			}
			if callsA.Load() != 1 || callsB.Load() != 1 {
				t.Fatalf("resolver calls A=%d B=%d", callsA.Load(), callsB.Load())
			}
		})
	}
}

func TestSchema56PostgresRoleACLFencePlansBindCompleteStoppedTruth(t *testing.T) {
	t.Parallel()

	input := schema56PostgresRoleACLFenceValidInput(t)
	canonical, err := schema56PostgresRoleACLFenceCanonicalizeInput(input)
	if err != nil {
		t.Fatal(err)
	}
	mutation, err := schema56PostgresRoleACLFenceBuildMutation(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if !mutation.requireSingleTransaction || !mutation.requireSynchronousCommit ||
		mutation.factsSHA256 == ([sha256.Size]byte{}) {
		t.Fatal("mutation transaction contract is unbound")
	}
	if mutation.statements[len(mutation.statements)-1] !=
		`ALTER ROLE "w2cpay_owner" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL 'infinity' PASSWORD NULL` {
		t.Fatalf("final mutation=%q", mutation.statements[len(mutation.statements)-1])
	}
	joined := strings.Join(mutation.statements, "\n")
	for _, required := range []string{
		`ALTER ROLE "w2cpay_owner" RESET ALL`,
		`ALTER ROLE "w2cpay_owner" IN DATABASE "w2cpay_fence" RESET ALL`,
		`ALTER ROLE "w2cpay_state_owner" NOLOGIN NOINHERIT`,
		`ALTER ROLE "w2cpay_table_owner" NOLOGIN NOINHERIT`,
		`ALTER ROLE "w2cpay_api" NOLOGIN NOINHERIT`,
		`ALTER ROLE "w2cpay_api_login" NOLOGIN NOINHERIT`,
		`REVOKE CONNECT ON DATABASE "w2cpay_fence" FROM PUBLIC`,
		"REVOKE EXECUTE ON FUNCTION",
		"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE",
	} {
		if !strings.Contains(joined, required) {
			t.Fatalf("mutation missing %q", required)
		}
	}
	if strings.Contains(joined, "GRANT ") || strings.Contains(joined, "ALLOW_CONNECTIONS true") {
		t.Fatalf("mutation contains a re-admission primitive: %s", joined)
	}

	plan, err := schema56PostgresRoleACLFenceBuildTruthPlan(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if plan.factsSHA256 == ([sha256.Size]byte{}) {
		t.Fatal("truth plan hash is zero")
	}
	for _, required := range []string{
		"pg_catalog.pg_roles",
		"global_setting_count",
		"target_database_setting_count",
		"other_database_setting_count",
		"w2cpay_table_owner",
		"w2cpay_state_owner",
		`expected.expected_name COLLATE "C"`,
	} {
		if !strings.Contains(plan.roleTruthSQL, required) {
			t.Fatalf("role truth plan missing %q", required)
		}
	}
	if strings.Contains(plan.roleTruthSQL, "pg_catalog.pg_authid") {
		t.Fatal("role truth plan regained superuser-only pg_authid access")
	}
	if strings.Contains(plan.roleTruthSQL, "rolpassword") {
		t.Fatal("role truth plan treats the publicly masked password as evidence")
	}
	for _, required := range []string{
		"ROLE_MEMBERSHIP",
		"admin_option",
		"inherit_option",
		"set_option",
		"DATABASE_ACL",
		"SCHEMA_ACL",
		"COLUMN_ACL",
		"SEQUENCE_ACL",
		"DEFAULT_ACL",
		"PUBLIC",
		`COLLATE "C"`,
		"jsonb_build_array",
	} {
		if !strings.Contains(plan.authorizationSQL, required) {
			t.Fatalf("authorization truth plan missing %q", required)
		}
	}
	for _, required := range []string{
		"pg_catalog.pg_stat_activity",
		"activity.backend_type = 'client backend'",
		"COALESCE(expected.slot_name, '')",
		"(expected.slot_name IS NOT NULL) AS matched",
		"cluster_control",
	} {
		if !strings.Contains(plan.authoritySessionSQL, required) {
			t.Fatalf("authority session truth missing %q", required)
		}
	}
	if strings.Contains(plan.authoritySessionSQL, "current_user") {
		t.Fatal("authority query claims it can observe another backend's current_user")
	}
	if strings.Contains(plan.authoritySessionSQL, "pg_auth_members") ||
		strings.Contains(plan.authoritySessionSQL, "JOIN pg_catalog.pg_authid") {
		t.Fatal("authority query filters live sessions through a stale MVCC role closure")
	}

	changedClassifier := canonical
	changedClassifier.ClassifierManifestSHA256 = sha256.Sum256([]byte("other-classifier"))
	changedMutation, err := schema56PostgresRoleACLFenceBuildMutation(changedClassifier)
	if err != nil {
		t.Fatal(err)
	}
	if changedMutation.factsSHA256 == mutation.factsSHA256 {
		t.Fatal("mutation hash did not bind classifier manifest")
	}
	changedGraph := canonical
	changedGraph.ExpectedStoppedAuthorizationGraphSHA256 = sha256.Sum256([]byte("other-graph"))
	changedPlan, err := schema56PostgresRoleACLFenceBuildTruthPlan(changedGraph)
	if err != nil {
		t.Fatal(err)
	}
	if changedPlan.factsSHA256 == plan.factsSHA256 {
		t.Fatal("truth plan did not bind expected stopped graph")
	}
}

func TestSchema56PostgresRoleACLFenceReceiptRejectsEveryBoundFactTamper(t *testing.T) {
	t.Parallel()

	input := schema56PostgresRoleACLFenceValidInput(t)
	receipt, err := schema56PostgresRoleACLFenceApply(
		context.Background(),
		input,
		schema56PostgresRoleACLFenceValidExecutor(input, nil),
		schema56PostgresRoleACLFenceValidResolver(t, input, input.PreflightControlA, nil),
		schema56PostgresRoleACLFenceValidResolver(t, input, input.PreflightControlB, nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*schema56PostgresRoleACLFenceReceipt)
	}{
		{name: "outer identity", mutate: func(r *schema56PostgresRoleACLFenceReceipt) { r.outerOperationLock.PID++ }},
		{name: "isolated owner OID", mutate: func(r *schema56PostgresRoleACLFenceReceipt) { r.isolatedObjectOwners[0].OID++ }},
		{name: "classifier", mutate: func(r *schema56PostgresRoleACLFenceReceipt) { r.classifierManifestSHA256[0] ^= 0xff }},
		{name: "graph rows", mutate: func(r *schema56PostgresRoleACLFenceReceipt) { r.expectedStoppedAuthorizationGraphRows++ }},
		{name: "mutation hash", mutate: func(r *schema56PostgresRoleACLFenceReceipt) { r.mutationPlanSHA256[0] ^= 0xff }},
		{name: "truth hash", mutate: func(r *schema56PostgresRoleACLFenceReceipt) { r.truthPlanSHA256[0] ^= 0xff }},
		{name: "execution category", mutate: func(r *schema56PostgresRoleACLFenceReceipt) {
			r.executionReport = schema56PostgresRoleACLFenceExecutionNotAttempted
		}},
		{name: "facts hash", mutate: func(r *schema56PostgresRoleACLFenceReceipt) { r.factsSHA256 = [sha256.Size]byte{} }},
		{name: "snapshot", mutate: func(r *schema56PostgresRoleACLFenceReceipt) { r.preflightASnapshot += "-forged" }},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			tampered := schema56PostgresRoleACLFenceCloneReceipt(receipt)
			test.mutate(&tampered)
			if err := schema56PostgresRoleACLFenceValidateReceipt(tampered); !errors.Is(err, ErrSchema56PostgresRoleACLFenceReceiptInvalid) {
				t.Fatalf("tamper accepted: %v", err)
			}
		})
	}
}

func TestSchema56PostgresRoleACLFenceRemainsUnregisteredAndNonAuthorizing(t *testing.T) {
	t.Parallel()

	if ReleaseSchemaMax != 54 {
		t.Fatalf("release schema max=%d", ReleaseSchemaMax)
	}
	if _, exists := compiledCandidateTargetDescriptors()[schema56PreflightTarget]; exists {
		t.Fatal("role/ACL fence evidence registered Schema56")
	}
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test path")
	}
	matches, err := filepath.Glob(filepath.Join(
		filepath.Dir(currentFile), "..", "..", "..", "migrations", "000056*",
	))
	if err != nil {
		t.Fatal(err)
	}
	assertApprovedSchema56FoundationMigrations(t, matches)
	receiptType := reflect.TypeOf(schema56PostgresRoleACLFenceReceipt{})
	for _, forbidden := range []string{"stopped55", "dirty56", "clean56", "forwardStop"} {
		for index := 0; index < receiptType.NumField(); index++ {
			if strings.Contains(strings.ToLower(receiptType.Field(index).Name), strings.ToLower(forbidden)) {
				t.Fatalf("receipt claims %q through %s", forbidden, receiptType.Field(index).Name)
			}
		}
	}
}

type schema56PostgresRoleACLFenceExecutorFake struct {
	control    schema56PostgresRoleACLFenceControlObservation
	observeErr error
	execute    func(context.Context, schema56PostgresRoleACLFenceAtomicMutation) error
}

func (fake *schema56PostgresRoleACLFenceExecutorFake) ObserveRoleACLControlReadiness(
	_ context.Context,
	query string,
) (schema56PostgresRoleACLFenceControlObservation, error) {
	if !strings.Contains(query, "pg_catalog.pg_stat_clear_snapshot()") ||
		!strings.Contains(query, "pg_catalog.pg_control_system()") ||
		!strings.Contains(query, "synchronous_commit") {
		return schema56PostgresRoleACLFenceControlObservation{}, errors.New("invalid readiness query")
	}
	return fake.control, fake.observeErr
}

func (fake *schema56PostgresRoleACLFenceExecutorFake) ExecuteAtomicRoleACLFence(
	ctx context.Context,
	mutation schema56PostgresRoleACLFenceAtomicMutation,
) error {
	if fake.execute == nil {
		return nil
	}
	return fake.execute(ctx, mutation)
}

type schema56PostgresRoleACLFenceResolverFake struct {
	resolve func(
		context.Context,
		schema56PostgresRoleACLFenceTruthPlan,
	) (schema56PostgresRoleACLFenceTruthObservation, error)
}

func (fake *schema56PostgresRoleACLFenceResolverFake) ResolveFreshRoleACLFenceTruth(
	ctx context.Context,
	plan schema56PostgresRoleACLFenceTruthPlan,
) (schema56PostgresRoleACLFenceTruthObservation, error) {
	if fake.resolve == nil {
		return schema56PostgresRoleACLFenceTruthObservation{}, errors.New("resolver not implemented")
	}
	return fake.resolve(ctx, plan)
}

func schema56PostgresRoleACLFenceValidInput(t *testing.T) schema56PostgresRoleACLFenceInput {
	t.Helper()
	connectionInput := schema56DatabaseConnectionFenceValidInput()
	connectionReceipt := schema56DatabaseConnectionFenceValidReceiptForTest(
		connectionInput,
		schema56DatabaseConnectionFenceExecutionReportedSuccess,
	)
	capabilities := schema56WriterCapabilitiesInventory()
	capabilityBindings := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(capabilities))
	for index, capability := range capabilities {
		capabilityBindings = append(capabilityBindings, schema56PostgresRoleACLFenceRoleBinding{
			Name: capability.Role,
			OID:  uint32(31000 + index),
		})
	}
	loginBindings := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(schema56FixedWriterLoginInventory()))
	for index, login := range schema56FixedWriterLoginInventory() {
		loginBindings = append(loginBindings, schema56PostgresRoleACLFenceRoleBinding{
			Name: login,
			OID:  uint32(32000 + index),
		})
	}
	input := schema56PostgresRoleACLFenceInput{
		ConnectionFenceReceipt:    connectionReceipt,
		ClusterBackendDrainSHA256: sha256.Sum256([]byte("exact-cluster-backend-drain")),
		TargetDatabaseOID:         connectionInput.TargetDatabaseOID,
		TargetDatabaseName:        connectionInput.TargetDatabaseName,
		TargetDatabaseOwner:       connectionInput.TargetDatabaseOwner,
		ClusterSystemIdentifier:   connectionInput.ClusterSystemIdentifier,
		PreflightControlA:         connectionInput.PreflightControlA,
		PreflightControlB:         connectionInput.PreflightControlB,
		OuterOperationLock: validPostgresControlSessionIdentity(
			postgresControlSessionOuterOperationLock, 9001,
			connectionInput.TargetDatabaseOID, connectionInput.TargetDatabaseName,
		),
		MigrationDriver: validPostgresControlSessionIdentity(
			postgresControlSessionMigrationDriver, 9002,
			connectionInput.TargetDatabaseOID, connectionInput.TargetDatabaseName,
		),
		ClusterControl: connectionInput.ClusterControlIdentity,
		MigrationOwner: schema56PostgresRoleACLFenceRoleBinding{Name: "w2cpay_owner", OID: 30000},
		IsolatedObjectOwners: []schema56PostgresRoleACLFenceRoleBinding{
			{Name: "w2cpay_state_owner", OID: 30001},
			{Name: "w2cpay_table_owner", OID: 30002},
		},
		WriterCapabilities:                      capabilityBindings,
		WriterLogins:                            loginBindings,
		DirectACLGrantees:                       []schema56PostgresRoleACLFenceRoleBinding{{Name: "w2cpay_extra_writer", OID: 33000}},
		ClassifierManifestSHA256:                sha256.Sum256([]byte("reviewed-schema56-classifier-v1")),
		ClassifierReceiptSHA256:                 sha256.Sum256([]byte("sealed-schema56-classifier-receipt-v1")),
		ExpectedStoppedAuthorizationGraphRows:   4096,
		ExpectedStoppedAuthorizationGraphSHA256: sha256.Sum256([]byte("expected-stopped-authorization-graph")),
	}
	canonical, err := schema56PostgresRoleACLFenceCanonicalizeInput(input)
	if err != nil {
		t.Fatalf("canonicalize fixture: %v", err)
	}
	return canonical
}

func schema56PostgresRoleACLFenceValidExecutor(
	input schema56PostgresRoleACLFenceInput,
	executionErr error,
) *schema56PostgresRoleACLFenceExecutorFake {
	return &schema56PostgresRoleACLFenceExecutorFake{
		control: schema56PostgresRoleACLFenceControlObservation{
			Identity:   input.PreflightControlB,
			Readiness:  schema56DatabaseConnectionFenceValidReadiness(),
			ObservedAt: time.Date(2026, 8, 3, 18, 0, 10, 0, time.UTC),
		},
		execute: func(context.Context, schema56PostgresRoleACLFenceAtomicMutation) error {
			return executionErr
		},
	}
}

func schema56PostgresRoleACLFenceValidTruthReadiness() schema56DatabaseConnectionFenceSessionReadiness {
	readiness := schema56DatabaseConnectionFenceValidReadiness()
	readiness.TransactionIsolation = "repeatable read"
	readiness.TransactionReadOnly = true
	return readiness
}

func schema56PostgresRoleACLFenceValidResolver(
	t *testing.T,
	input schema56PostgresRoleACLFenceInput,
	identity postgresControlSessionIdentity,
	calls *atomic.Int32,
) *schema56PostgresRoleACLFenceResolverFake {
	t.Helper()
	return &schema56PostgresRoleACLFenceResolverFake{resolve: func(
		ctx context.Context,
		plan schema56PostgresRoleACLFenceTruthPlan,
	) (schema56PostgresRoleACLFenceTruthObservation, error) {
		if calls != nil {
			calls.Add(1)
		}
		if err := ctx.Err(); err != nil {
			t.Fatalf("resolver context=%v", err)
		}
		if plan.factsSHA256 == ([sha256.Size]byte{}) || plan.snapshotSQL == "" ||
			plan.targetDatabaseOID != input.TargetDatabaseOID ||
			plan.targetDatabaseName != input.TargetDatabaseName ||
			plan.targetTruthSQL == "" || plan.roleTruthSQL == "" ||
			plan.authorizationSQL == "" || plan.authoritySessionSQL == "" {
			t.Fatal("resolver received incomplete truth plan")
		}
		return schema56PostgresRoleACLFenceExactObservation(input, identity), nil
	}}
}

func schema56PostgresRoleACLFenceExactObservation(
	input schema56PostgresRoleACLFenceInput,
	identity postgresControlSessionIdentity,
) schema56PostgresRoleACLFenceTruthObservation {
	roles := schema56PostgresRoleACLFenceExpectedRoles(input)
	for index := range roles {
		roles[index].MatchCount = 1
		roles[index].RoleName = roles[index].ExpectedName
		roles[index].RoleOID = roles[index].ExpectedOID
		roles[index].ConnectionLimit = -1
		roles[index].ValidUntilInfinity = true
	}
	return schema56PostgresRoleACLFenceTruthObservation{
		ControlIdentity: identity,
		Readiness:       schema56PostgresRoleACLFenceValidTruthReadiness(),
		ObservedAt:      time.Date(2026, 8, 3, 18, 0, 20+int(identity.PID%10), 0, time.UTC),
		SnapshotBefore:  "100:100:",
		SnapshotAfter:   "100:100:",
		TargetRows: []schema56DatabaseConnectionFenceTruthRow{{
			DatabaseOID:             input.TargetDatabaseOID,
			DatabaseName:            input.TargetDatabaseName,
			DatabaseOwner:           input.TargetDatabaseOwner,
			AllowConnections:        false,
			IsTemplate:              false,
			ClusterSystemIdentifier: input.ClusterSystemIdentifier,
		}},
		Roles:                            roles,
		MigrationAuthoritySessionsBefore: schema56PostgresRoleACLFenceExpectedAuthoritySessions(input),
		MigrationAuthoritySessionsAfter:  schema56PostgresRoleACLFenceExpectedAuthoritySessions(input),
		AuthorizationGraphCanonical:      true,
		AuthorizationGraphRows:           input.ExpectedStoppedAuthorizationGraphRows,
		AuthorizationGraphSHA256:         input.ExpectedStoppedAuthorizationGraphSHA256,
	}
}

func schema56PostgresRoleACLFenceCloneInput(
	input schema56PostgresRoleACLFenceInput,
) schema56PostgresRoleACLFenceInput {
	clone := input
	clone.IsolatedObjectOwners = append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.IsolatedObjectOwners...)
	clone.WriterCapabilities = append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.WriterCapabilities...)
	clone.WriterLogins = append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.WriterLogins...)
	clone.DirectACLGrantees = append([]schema56PostgresRoleACLFenceRoleBinding(nil), input.DirectACLGrantees...)
	return clone
}

func schema56PostgresRoleACLFenceCloneReceipt(
	receipt schema56PostgresRoleACLFenceReceipt,
) schema56PostgresRoleACLFenceReceipt {
	clone := receipt
	clone.isolatedObjectOwners = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.isolatedObjectOwners...)
	clone.writerCapabilities = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.writerCapabilities...)
	clone.writerLogins = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.writerLogins...)
	clone.directACLGrantees = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.directACLGrantees...)
	clone.roleTruthRows = append([]schema56PostgresRoleACLFenceRoleTruthRow(nil), receipt.roleTruthRows...)
	return clone
}
