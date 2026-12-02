package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/migration"
)

func TestReleaseSchemaCeilingMatchesImageCompatibilityManifest(t *testing.T) {
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("echo 'schema_max_version=54'")
	wantLeaseABI := []byte("echo 'schema_lease_abi=1'")
	if migration.ReleaseSchemaMax != 54 ||
		migration.RepairCandidateSchemaVersion != 55 ||
		migration.ReleaseSchemaLeaseABI != 1 ||
		!bytes.Contains(dockerfile, want) ||
		!bytes.Contains(dockerfile, wantLeaseABI) {
		t.Fatalf(
			"migration ceiling=%d does not match immutable image manifest",
			migration.ReleaseSchemaMax,
		)
	}
}

func TestParseCandidateCommandCannotSelectUncompiledPreflightTarget(
	t *testing.T,
) {
	environment := func(key string) string {
		switch key {
		case "W2CPAY_ALLOW_CANDIDATE_MIGRATION":
			return "true"
		case "W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET":
			return "56"
		default:
			return ""
		}
	}
	if _, err := parseMigrationCommand(
		[]string{"candidate-up-to", "56"},
		environment,
	); err == nil {
		t.Fatal("CLI accepted a target with no compiled stopped-safe preflight")
	}
}

func TestParseMigrationTarget(t *testing.T) {
	tests := []struct {
		raw  string
		want uint
		ok   bool
	}{
		{raw: "54", want: 54, ok: true},
		{raw: "1", want: 1, ok: true},
		{raw: "0"},
		{raw: "054"},
		{raw: "-1"},
		{raw: "+54"},
		{raw: "54.0"},
		{raw: "2147483648"},
		{raw: ""},
	}
	for _, test := range tests {
		t.Run(test.raw, func(t *testing.T) {
			got, err := parseMigrationTarget(test.raw)
			if (err == nil) != test.ok || got != test.want {
				t.Fatalf("target = %d, error = %v", got, err)
			}
		})
	}
}

func TestParseMigrationCommandFailsClosedBeforeDependencies(t *testing.T) {
	noEnvironment := func(string) string { return "" }
	tests := []struct {
		name string
		args []string
	}{
		{name: "empty"},
		{name: "unbounded up removed", args: []string{"up"}},
		{name: "invalid target", args: []string{"up-to", "55.0"}},
		{name: "missing target", args: []string{"up-to"}},
		{name: "release target above ceiling", args: []string{"up-to", "55"}},
		{name: "candidate locked", args: []string{"candidate-up-to", "55"}},
		{name: "candidate missing target", args: []string{"candidate-up-to"}},
		{name: "lease missing target", args: []string{"lease-version"}},
		{name: "lease wrong target", args: []string{"lease-version", "53"}},
		{name: "lease candidate target", args: []string{"lease-version", "55"}},
		{name: "down locked", args: []string{"down", "1"}},
		{name: "invalid down", args: []string{"down", "0"}},
		{name: "version extra", args: []string{"version", "extra"}},
		{name: "unknown", args: []string{"sideways"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseMigrationCommand(test.args, noEnvironment); err == nil {
				t.Fatal("invalid command was accepted")
			}
		})
	}
}

func TestParseMigrationCommandAcceptsExplicitBoundaries(t *testing.T) {
	environment := func(key string) string {
		switch key {
		case "W2CPAY_ALLOW_CANDIDATE_MIGRATION", "W2CPAY_ALLOW_MIGRATION_DOWN":
			return "true"
		case "W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET":
			return "55"
		default:
			return ""
		}
	}
	tests := []struct {
		args []string
		want migrationCommand
	}{
		{args: []string{"up-to", "54"}, want: migrationCommand{name: "up-to", target: 54}},
		{
			args: []string{"candidate-up-to", "55"},
			want: migrationCommand{
				name:           "candidate-up-to",
				target:         55,
				approvedTarget: 55,
			},
		},
		{args: []string{"version"}, want: migrationCommand{name: "version"}},
		{args: []string{"lease-version", "54"}, want: migrationCommand{name: "lease-version", target: 54}},
		{args: []string{"quiesce-admin-auth"}, want: migrationCommand{name: "quiesce-admin-auth"}},
		{args: []string{"quiesce-chain-watcher"}, want: migrationCommand{name: "quiesce-chain-watcher"}},
		{args: []string{"down", "2"}, want: migrationCommand{name: "down", steps: 2}},
	}
	for _, test := range tests {
		got, err := parseMigrationCommand(test.args, environment)
		if err != nil || got != test.want {
			t.Fatalf("args=%v command=%+v error=%v", test.args, got, err)
		}
	}
}

func TestParseCandidateCommandRequiresExactTargetAuthorization(t *testing.T) {
	tests := []struct {
		name      string
		allow     string
		approved  string
		requested string
	}{
		{name: "boolean unlock absent", approved: "55", requested: "55"},
		{name: "boolean unlock not exact", allow: "TRUE", approved: "55", requested: "55"},
		{name: "approved target absent", allow: "true", requested: "55"},
		{name: "approved target differs", allow: "true", approved: "56", requested: "55"},
		{name: "approved target noncanonical", allow: "true", approved: "055", requested: "55"},
		{name: "candidate at release ceiling", allow: "true", approved: "54", requested: "54"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			environment := func(key string) string {
				switch key {
				case "W2CPAY_ALLOW_CANDIDATE_MIGRATION":
					return test.allow
				case "W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET":
					return test.approved
				default:
					return ""
				}
			}
			if _, err := parseMigrationCommand(
				[]string{"candidate-up-to", test.requested},
				environment,
			); err == nil {
				t.Fatal("candidate command was accepted")
			}
		})
	}
}

type adminAuthQuiescenceRunnerStub struct {
	ctx       context.Context
	callCount int
	err       error
}

func (runner *adminAuthQuiescenceRunnerStub) QuiesceAdminAuth(
	ctx context.Context,
) error {
	runner.ctx = ctx
	runner.callCount++
	return runner.err
}

func TestRunAdminAuthQuiescenceUsesMaintenanceTimeout(t *testing.T) {
	runner := &adminAuthQuiescenceRunnerStub{}
	startedAt := time.Now()
	if err := runAdminAuthQuiescence(
		context.Background(),
		20*time.Second,
		runner,
	); err != nil {
		t.Fatal(err)
	}
	if runner.callCount != 1 {
		t.Fatalf("quiescence calls = %d; want 1", runner.callCount)
	}
	deadline, ok := runner.ctx.Deadline()
	if !ok ||
		deadline.Before(startedAt.Add(19*time.Second)) ||
		deadline.After(time.Now().Add(20*time.Second)) {
		t.Fatalf("maintenance deadline = %s, present=%t", deadline, ok)
	}
}

func TestRunAdminAuthQuiescenceRejectsInvalidInputs(t *testing.T) {
	runner := &adminAuthQuiescenceRunnerStub{}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name    string
		ctx     context.Context
		timeout time.Duration
		runner  adminAuthQuiescenceRunner
	}{
		{
			name:    "nil context",
			timeout: 20 * time.Second,
			runner:  runner,
		},
		{
			name:    "cancelled context",
			ctx:     cancelled,
			timeout: 20 * time.Second,
			runner:  runner,
		},
		{
			name:    "short timeout",
			ctx:     context.Background(),
			timeout: time.Second - time.Millisecond,
			runner:  runner,
		},
		{
			name:    "long timeout",
			ctx:     context.Background(),
			timeout: 2*time.Minute + time.Millisecond,
			runner:  runner,
		},
		{
			name:    "nil runner",
			ctx:     context.Background(),
			timeout: 20 * time.Second,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := runAdminAuthQuiescence(
				test.ctx,
				test.timeout,
				test.runner,
			)
			if !errors.Is(
				err,
				migration.ErrInvalidAdminAuthQuiescence,
			) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	if runner.callCount != 0 {
		t.Fatalf("invalid inputs reached runner %d times", runner.callCount)
	}
}

func TestRunAdminAuthQuiescencePropagatesGenericFailure(t *testing.T) {
	runner := &adminAuthQuiescenceRunnerStub{
		err: migration.ErrAdminAuthQuiescence,
	}
	err := runAdminAuthQuiescence(
		context.Background(),
		20*time.Second,
		runner,
	)
	if !errors.Is(err, migration.ErrAdminAuthQuiescence) {
		t.Fatalf("error = %v", err)
	}
}

type chainWatcherQuiescenceRunnerStub struct {
	ctx       context.Context
	callCount int
	err       error
}

func (runner *chainWatcherQuiescenceRunnerStub) QuiesceChainWatcher(
	ctx context.Context,
) error {
	runner.ctx = ctx
	runner.callCount++
	return runner.err
}

func TestRunChainWatcherQuiescenceUsesMaintenanceTimeout(t *testing.T) {
	runner := &chainWatcherQuiescenceRunnerStub{}
	startedAt := time.Now()
	if err := runChainWatcherQuiescence(
		context.Background(),
		20*time.Second,
		runner,
	); err != nil {
		t.Fatal(err)
	}
	if runner.callCount != 1 {
		t.Fatalf("quiescence calls = %d; want 1", runner.callCount)
	}
	deadline, ok := runner.ctx.Deadline()
	if !ok ||
		deadline.Before(startedAt.Add(19*time.Second)) ||
		deadline.After(time.Now().Add(20*time.Second)) {
		t.Fatalf("maintenance deadline = %s, present=%t", deadline, ok)
	}
}

func TestRunChainWatcherQuiescenceRejectsInvalidInputs(t *testing.T) {
	runner := &chainWatcherQuiescenceRunnerStub{}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name    string
		ctx     context.Context
		timeout time.Duration
		runner  chainWatcherQuiescenceRunner
	}{
		{
			name:    "nil context",
			timeout: 20 * time.Second,
			runner:  runner,
		},
		{
			name:    "cancelled context",
			ctx:     cancelled,
			timeout: 20 * time.Second,
			runner:  runner,
		},
		{
			name:    "short timeout",
			ctx:     context.Background(),
			timeout: time.Second - time.Millisecond,
			runner:  runner,
		},
		{
			name:    "long timeout",
			ctx:     context.Background(),
			timeout: 2*time.Minute + time.Millisecond,
			runner:  runner,
		},
		{
			name:    "nil runner",
			ctx:     context.Background(),
			timeout: 20 * time.Second,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := runChainWatcherQuiescence(
				test.ctx,
				test.timeout,
				test.runner,
			)
			if !errors.Is(
				err,
				migration.ErrInvalidChainWatcherQuiescence,
			) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	if runner.callCount != 0 {
		t.Fatalf("invalid inputs reached runner %d times", runner.callCount)
	}
}

func TestRunChainWatcherQuiescencePropagatesGenericFailure(t *testing.T) {
	runner := &chainWatcherQuiescenceRunnerStub{
		err: migration.ErrChainWatcherQuiescence,
	}
	err := runChainWatcherQuiescence(
		context.Background(),
		20*time.Second,
		runner,
	)
	if !errors.Is(err, migration.ErrChainWatcherQuiescence) {
		t.Fatalf("error = %v", err)
	}
}
