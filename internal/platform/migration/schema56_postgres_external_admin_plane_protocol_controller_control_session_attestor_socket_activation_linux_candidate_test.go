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

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorSystemdSocketActivationCandidate(
	t *testing.T,
) {
	if os.Geteuid() <= 0 {
		t.Skip("non-root attestor socket ownership requires a non-root test process")
	}
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSocketActivationTestListener(t)
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	environment := schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSocketActivationTestEnvironment(
		os.Getpid(),
	)
	claimed, err := claimSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdListenerCandidate(
		file,
		path,
		os.Geteuid(),
		os.Getpid(),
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

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorSystemdSocketActivationRejectsDriftCandidate(
	t *testing.T,
) {
	if os.Geteuid() <= 0 {
		t.Skip("non-root attestor socket ownership requires a non-root test process")
	}
	for name, mutate := range map[string]func(map[string]string, string) (string, int){
		"root process": func(_ map[string]string, path string) (string, int) { return path, 0 },
		"descriptor name": func(environment map[string]string, path string) (string, int) {
			environment["LISTEN_FDNAMES"] = "other"
			return path, os.Geteuid()
		},
		"descriptor count": func(environment map[string]string, path string) (string, int) {
			environment["LISTEN_FDS"] = "2"
			return path, os.Geteuid()
		},
		"socket path": func(_ map[string]string, path string) (string, int) {
			return filepath.Join(filepath.Dir(path), "other.sock"), os.Geteuid()
		},
	} {
		t.Run(name, func(t *testing.T) {
			listener, path := schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSocketActivationTestListener(t)
			defer listener.Close()
			file, err := listener.File()
			if err != nil {
				t.Fatal(err)
			}
			environment := schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSocketActivationTestEnvironment(
				os.Getpid(),
			)
			expectedPath, effectiveUID := mutate(environment, path)
			claimed, err := claimSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdListenerCandidate(
				file,
				expectedPath,
				effectiveUID,
				os.Getpid(),
				func(name string) (string, bool) { value, ok := environment[name]; return value, ok },
				func(name string) error { delete(environment, name); return nil },
			)
			if claimed != nil {
				_ = claimed.Close()
				t.Fatal("activation drift returned a listener")
			}
			if !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
				t.Fatalf("activation drift error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorSystemdSocketActivationRejectsModeCandidate(
	t *testing.T,
) {
	if os.Geteuid() <= 0 {
		t.Skip("non-root attestor socket ownership requires a non-root test process")
	}
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSocketActivationTestListener(t)
	defer listener.Close()
	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatal(err)
	}
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	environment := schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSocketActivationTestEnvironment(
		os.Getpid(),
	)
	claimed, err := claimSchema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdListenerCandidate(
		file,
		path,
		os.Geteuid(),
		os.Getpid(),
		func(name string) (string, bool) { value, ok := environment[name]; return value, ok },
		func(name string) error { delete(environment, name); return nil },
	)
	if claimed != nil {
		_ = claimed.Close()
		t.Fatal("group-accessible attestor socket returned a listener")
	}
	if !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("mode drift error = %v", err)
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSocketActivationTestListener(
	t *testing.T,
) (*net.UnixListener, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	return listener, path
}

func schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSocketActivationTestEnvironment(
	processID int,
) map[string]string {
	return map[string]string{
		"LISTEN_PID":     strconv.Itoa(processID),
		"LISTEN_FDS":     "1",
		"LISTEN_FDNAMES": schema56PostgresExternalAdminPlaneProtocolControllerControlSessionAttestorSystemdNameCandidate,
	}
}
