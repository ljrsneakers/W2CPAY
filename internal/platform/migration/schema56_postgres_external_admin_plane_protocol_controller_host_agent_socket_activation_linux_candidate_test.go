//go:build linux

package migration

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdSocketActivationCandidate(
	t *testing.T,
) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned socket activation invariant requires UID 0")
	}
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketActivationTestListener(t)
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	environment := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketActivationTestEnvironment(
		os.Getpid(),
	)
	claimed, err := claimSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdListenerCandidate(
		file, path, os.Geteuid(), os.Getpid(),
		func(name string) (string, bool) { value, ok := environment[name]; return value, ok },
		func(name string) error { delete(environment, name); return nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	defer claimed.Close()
	if len(environment) != 0 {
		t.Fatalf("activation environment was not consumed: %v", environment)
	}
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := claimed.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	_ = accepted.Close()
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdSocketActivationRejectsDriftCandidate(
	t *testing.T,
) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned socket activation invariant requires UID 0")
	}
	for name, mutate := range map[string]func(
		map[string]string,
		string,
	) (string, int, int, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate){
		"listen pid": func(environment map[string]string, path string) (string, int, int, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate) {
			environment["LISTEN_PID"] = strconv.Itoa(os.Getpid() + 1)
			return path, 0, os.Getpid(), func(name string) error { delete(environment, name); return nil }
		},
		"listen fds": func(environment map[string]string, path string) (string, int, int, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate) {
			environment["LISTEN_FDS"] = "2"
			return path, 0, os.Getpid(), func(name string) error { delete(environment, name); return nil }
		},
		"descriptor name": func(environment map[string]string, path string) (string, int, int, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate) {
			environment["LISTEN_FDNAMES"] = "other"
			return path, 0, os.Getpid(), func(name string) error { delete(environment, name); return nil }
		},
		"effective uid": func(environment map[string]string, path string) (string, int, int, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate) {
			return path, 1, os.Getpid(), func(name string) error { delete(environment, name); return nil }
		},
		"socket path": func(environment map[string]string, path string) (string, int, int, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate) {
			return filepath.Join(filepath.Dir(path), "other.sock"), 0, os.Getpid(), func(name string) error { delete(environment, name); return nil }
		},
		"unset failure": func(environment map[string]string, path string) (string, int, int, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEnvironmentUnsetCandidate) {
			return path, 0, os.Getpid(), func(string) error { return errors.New("unset") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			listener, path := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketActivationTestListener(t)
			defer listener.Close()
			file, err := listener.File()
			if err != nil {
				t.Fatal(err)
			}
			environment := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketActivationTestEnvironment(
				os.Getpid(),
			)
			expectedPath, effectiveUID, processID, unset := mutate(environment, path)
			claimed, err := claimSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdListenerCandidate(
				file, expectedPath, effectiveUID, processID,
				func(name string) (string, bool) { value, ok := environment[name]; return value, ok },
				unset,
			)
			if claimed != nil {
				_ = claimed.Close()
				t.Fatal("drift returned a listener")
			}
			if !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
				t.Fatalf("drift error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdSocketActivationRejectsModeCandidate(
	t *testing.T,
) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned socket activation invariant requires UID 0")
	}
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketActivationTestListener(t)
	defer listener.Close()
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	environment := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketActivationTestEnvironment(
		os.Getpid(),
	)
	claimed, err := claimSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdListenerCandidate(
		file, path, 0, os.Getpid(),
		func(name string) (string, bool) { value, ok := environment[name]; return value, ok },
		func(name string) error { delete(environment, name); return nil },
	)
	if claimed != nil {
		_ = claimed.Close()
		t.Fatal("world-accessible socket returned a listener")
	}
	if !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("mode drift error = %v", err)
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketActivationTestListener(
	t *testing.T,
) (*net.UnixListener, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "host-agent.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0o660); err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	return listener, path
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketActivationTestEnvironment(
	processID int,
) map[string]string {
	return map[string]string{
		"LISTEN_PID":     strconv.Itoa(processID),
		"LISTEN_FDS":     "1",
		"LISTEN_FDNAMES": schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSystemdNameCandidate,
	}
}
