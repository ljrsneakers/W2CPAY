//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestSchema56HostAgentCandidateMainRunsWithoutArgumentsAsRoot(t *testing.T) {
	var stderr bytes.Buffer
	runCalled := false
	exitCode := realMainSchema56HostAgentCandidate(
		nil,
		&stderr,
		func() int { return 0 },
		func(ctx context.Context) error {
			runCalled = ctx != nil && ctx.Err() == nil
			return nil
		},
		context.WithCancel,
	)
	if exitCode != 0 || !runCalled || stderr.Len() != 0 {
		t.Fatalf("exit=%d run=%v stderr=%q", exitCode, runCalled, stderr.String())
	}
}

func TestSchema56HostAgentCandidateMainRefusesArgumentsAndNonRoot(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		uid  int
	}{
		{name: "argument", args: []string{"--socket=/tmp/other.sock"}, uid: 0},
		{name: "non-root", uid: 10001},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stderr bytes.Buffer
			runCalled := false
			exitCode := realMainSchema56HostAgentCandidate(
				test.args,
				&stderr,
				func() int { return test.uid },
				func(context.Context) error { runCalled = true; return nil },
				context.WithCancel,
			)
			if exitCode != 1 || runCalled || strings.TrimSpace(stderr.String()) != schema56HostAgentCandidateRefusal {
				t.Fatalf("exit=%d run=%v stderr=%q", exitCode, runCalled, stderr.String())
			}
		})
	}
}

func TestSchema56HostAgentCandidateMainRedactsRunError(t *testing.T) {
	var stderr bytes.Buffer
	secret := "postgres://administrator:do-not-print@database/w2cpay"
	exitCode := realMainSchema56HostAgentCandidate(
		nil,
		&stderr,
		func() int { return 0 },
		func(context.Context) error { return errors.New(secret) },
		context.WithCancel,
	)
	if exitCode != 1 || strings.TrimSpace(stderr.String()) != schema56HostAgentCandidateRefusal ||
		strings.Contains(stderr.String(), secret) {
		t.Fatalf("exit=%d stderr=%q", exitCode, stderr.String())
	}
}

func TestSchema56HostAgentCandidateDeploymentContractRemainsNonActivating(t *testing.T) {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate command package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", ".."))
	read := func(relative string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relative)))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	socketUnit := read("deploy/systemd/w2cpay-schema56-host-agent-candidate.socket.example")
	for _, required := range []string{
		"ListenStream=/run/w2cpay/schema56-controller-host-agent.sock",
		"FileDescriptorName=schema56-host-agent",
		"SocketUser=root",
		"SocketGroup=w2cpay-schema56-controller",
		"SocketMode=0660",
		"RemoveOnStop=yes",
		"This unit has no install section and is not enabled",
	} {
		if !strings.Contains(socketUnit, required) {
			t.Fatalf("socket unit lacks %q", required)
		}
	}
	normalizedSocketUnit := strings.ReplaceAll(socketUnit, "\r\n", "\n")
	if strings.Contains(normalizedSocketUnit, "\n[Install]\n") ||
		strings.Contains(normalizedSocketUnit, "WantedBy=") {
		t.Fatal("candidate host-agent socket became installable")
	}
	serviceUnit := read("deploy/systemd/w2cpay-schema56-host-agent-candidate.service.example")
	for _, required := range []string{
		"User=root",
		"Group=root",
		"ExecStart=/usr/local/libexec/w2cpay-schema56-host-agent-candidate\n",
		"NoNewPrivileges=yes",
		"ReadOnlyPaths=/run/secrets",
		"ReadWritePaths=/var/lib/postgresql",
		"This unit is not installed or enabled automatically.",
		"grants no Schema 56 production authority",
	} {
		if !strings.Contains(serviceUnit, required) {
			t.Fatalf("service unit lacks %q", required)
		}
	}
	migrationSource := read("internal/platform/migration/migration.go")
	if !regexp.MustCompile(`(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$`).MatchString(migrationSource) {
		t.Fatal("ordinary release ceiling is not exactly Schema 54")
	}
	forwardSource := read("internal/platform/migration/forward_preflight.go")
	if !strings.Contains(forwardSource, "Schema56 is deliberately absent") ||
		strings.Contains(forwardSource, "Target:       56") {
		t.Fatal("Schema 56 candidate descriptor is activated")
	}
}
