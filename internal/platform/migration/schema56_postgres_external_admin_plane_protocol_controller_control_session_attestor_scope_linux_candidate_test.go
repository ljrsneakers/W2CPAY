//go:build linux

package migration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeLifecycleTestCandidate struct {
	mu          sync.Mutex
	ready       chan struct{}
	done        chan struct{}
	serveErr    error
	shutdownErr error
	trace       []string
}

func (lifecycle *schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeLifecycleTestCandidate) serve() error {
	lifecycle.mu.Lock()
	lifecycle.trace = append(lifecycle.trace, "serve")
	lifecycle.mu.Unlock()
	close(lifecycle.ready)
	<-lifecycle.done
	return lifecycle.serveErr
}

func (lifecycle *schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeLifecycleTestCandidate) shutdown(
	context.Context,
) error {
	lifecycle.mu.Lock()
	lifecycle.trace = append(lifecycle.trace, "shutdown")
	lifecycle.mu.Unlock()
	select {
	case <-lifecycle.done:
	default:
		close(lifecycle.done)
	}
	return lifecycle.shutdownErr
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorScopeCandidate(
	t *testing.T,
) {
	lifecycle := schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeTestLifecycleCandidate()
	err := runSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeCandidate(
		context.Background(),
		lifecycle,
		func(context.Context) error {
			select {
			case <-lifecycle.ready:
			case <-time.After(5 * time.Second):
				t.Fatal("attestor service did not start before scoped operation")
			}
			lifecycle.mu.Lock()
			lifecycle.trace = append(lifecycle.trace, "operation")
			lifecycle.mu.Unlock()
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle.mu.Lock()
	defer lifecycle.mu.Unlock()
	if len(lifecycle.trace) != 3 || lifecycle.trace[0] != "serve" ||
		lifecycle.trace[1] != "operation" || lifecycle.trace[2] != "shutdown" {
		t.Fatalf("attestor scope trace = %v", lifecycle.trace)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorScopeFailsClosedCandidate(
	t *testing.T,
) {
	for name, test := range map[string]struct {
		configure func(*schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeLifecycleTestCandidate)
		operation schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorOperationCandidate
	}{
		"operation error": {
			operation: func(context.Context) error { return errors.New("operation") },
		},
		"operation panic": {
			operation: func(context.Context) error { panic("operation") },
		},
		"serve error": {
			configure: func(lifecycle *schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeLifecycleTestCandidate) {
				lifecycle.serveErr = errors.New("serve")
			},
			operation: func(context.Context) error { return nil },
		},
		"shutdown error": {
			configure: func(lifecycle *schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeLifecycleTestCandidate) {
				lifecycle.shutdownErr = errors.New("shutdown")
			},
			operation: func(context.Context) error { return nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			lifecycle := schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeTestLifecycleCandidate()
			if test.configure != nil {
				test.configure(lifecycle)
			}
			err := runSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeCandidate(
				context.Background(), lifecycle, test.operation,
			)
			if !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
				t.Fatalf("scope error = %v", err)
			}
			select {
			case <-lifecycle.done:
			default:
				t.Fatal("failed scope did not shut down service")
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorScopeHasOnlyLazyUnregisteredCallerCandidate(
	t *testing.T,
) {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate attestor scope test source")
	}
	directory := filepath.Dir(currentFile)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	definition := "withCurrentControlSessionAttestorCandidate("
	allowedCaller := "schema56_postgres_admin_plane_lazy_preflight_linux_candidate.go"
	allowedCalls := 0
	currentConstructor := "newSchema56PostgresAdminPlaneCurrentLazyPreflightCandidate("
	allowedCurrentCaller := "schema56_postgres_admin_plane_current_runner_candidate.go"
	currentCalls := 0
	currentRunnerConstructor := "newSchema56PostgresAdminPlaneCurrentRunnerCandidate("
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") ||
			strings.HasSuffix(entry.Name(), "_test.go") || entry.Name() ==
			"schema56_postgres_external_admin_plane_protocol_controller_control_session_attestor_scope_linux_candidate.go" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		source := string(raw)
		calls := strings.Count(source, definition)
		if entry.Name() == allowedCaller {
			allowedCalls += calls
		} else if calls != 0 {
			t.Fatalf("unapproved production file %q activates the attestor scope", entry.Name())
		}
		lazyCalls := strings.Count(source, currentConstructor)
		if entry.Name() == allowedCurrentCaller {
			currentCalls += lazyCalls
		} else if entry.Name() != "schema56_postgres_admin_plane_lazy_preflight_linux_candidate.go" &&
			entry.Name() != "schema56_postgres_admin_plane_lazy_preflight_unsupported_candidate.go" &&
			lazyCalls != 0 {
			t.Fatalf("production file %q invokes the unregistered current lazy preflight", entry.Name())
		}
		if entry.Name() != allowedCurrentCaller &&
			strings.Contains(source, currentRunnerConstructor) {
			t.Fatalf("production file %q invokes the unregistered current Runner", entry.Name())
		}
	}
	if allowedCalls != 1 || currentCalls != 1 || ReleaseSchemaMax != 54 ||
		IsCompiledCandidateTarget(56) {
		t.Fatalf(
			"lazy attestor/current calls/release max/compiled target = %d/%d/%d/%v",
			allowedCalls,
			currentCalls,
			ReleaseSchemaMax,
			IsCompiledCandidateTarget(56),
		)
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeTestLifecycleCandidate() *schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeLifecycleTestCandidate {
	return &schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorScopeLifecycleTestCandidate{
		ready: make(chan struct{}),
		done:  make(chan struct{}),
	}
}
