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

func TestSchema56ControllerCandidateMainRunsWithoutArgumentsAsNonRoot(t *testing.T) {
	var stderr bytes.Buffer
	runCalled := false
	exitCode := realMainSchema56ControllerCandidate(
		nil,
		&stderr,
		func() int { return 10001 },
		func(ctx context.Context) error {
			runCalled = ctx != nil && ctx.Err() == nil
			return nil
		},
	)
	if exitCode != 0 || !runCalled || stderr.Len() != 0 {
		t.Fatalf("exit=%d run=%v stderr=%q", exitCode, runCalled, stderr.String())
	}
}

func TestSchema56ControllerCandidateMainRefusesArgumentsAndRoot(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		uid  int
	}{
		{name: "argument", args: []string{"--listen=:9443"}, uid: 10001},
		{name: "root", uid: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stderr bytes.Buffer
			runCalled := false
			exitCode := realMainSchema56ControllerCandidate(
				test.args,
				&stderr,
				func() int { return test.uid },
				func(context.Context) error { runCalled = true; return nil },
			)
			if exitCode != 1 || runCalled || strings.TrimSpace(stderr.String()) != schema56ControllerCandidateRefusal {
				t.Fatalf("exit=%d run=%v stderr=%q", exitCode, runCalled, stderr.String())
			}
		})
	}
}

func TestSchema56ControllerCandidateMainRedactsRunError(t *testing.T) {
	var stderr bytes.Buffer
	secret := "postgres://runtime:do-not-print@database/controller"
	exitCode := realMainSchema56ControllerCandidate(
		nil,
		&stderr,
		func() int { return 10001 },
		func(context.Context) error { return errors.New(secret) },
	)
	if exitCode != 1 || strings.TrimSpace(stderr.String()) != schema56ControllerCandidateRefusal ||
		strings.Contains(stderr.String(), secret) {
		t.Fatalf("exit=%d stderr=%q", exitCode, stderr.String())
	}
}

func TestSchema56ControllerCandidateDeploymentContractRemainsNonActivating(t *testing.T) {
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
	unit := read("deploy/systemd/w2cpay-schema56-controller-candidate.service.example")
	for _, required := range []string{
		"User=w2cpay-schema56-controller",
		"Group=w2cpay-schema56-controller",
		"ExecStart=/usr/local/libexec/w2cpay-schema56-controller-candidate\n",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ReadOnlyPaths=/run/secrets",
		"W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest",
		"This unit is not installed or enabled automatically.",
		"grants no Schema 56 production authority",
	} {
		if !strings.Contains(unit, required) {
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
