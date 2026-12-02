//go:build linux

package migration

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentLinuxPeerUIDCandidate(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "agent.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan *net.UnixConn, 1)
	errors := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.AcceptUnix()
		if acceptErr != nil {
			errors <- acceptErr
			return
		}
		accepted <- connection
	}()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var service *net.UnixConn
	select {
	case service = <-accepted:
	case err := <-errors:
		t.Fatal(err)
	}
	defer service.Close()
	if uid := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPeerUIDCandidate(service); uid != uint32(os.Geteuid()) {
		t.Fatalf("peer UID = %d, want %d", uid, os.Geteuid())
	}
	backend := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake{}
	server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate(backend)
	if err != nil {
		t.Fatal(err)
	}
	expectedUID := uint32(os.Geteuid())
	if expectedUID == 0 {
		expectedUID = 1
	}
	if err := server.serveLinuxConnectionCandidate(context.Background(), service, expectedUID); err == nil {
		t.Fatal("accepted connection without root-agent/non-root-controller split")
	}
	_, constructorErr := newSchema56PostgresExternalAdminPlaneProtocolControllerLinuxHostAgentActuatorCandidate()
	if (os.Geteuid() == 0) != (constructorErr != nil) {
		t.Fatalf("controller constructor root split mismatch: euid=%d err=%v", os.Geteuid(), constructorErr)
	}
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidSocketPathCandidate(path) ||
		!schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidSocketPathCandidate(
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketCandidate,
		) {
		t.Fatal("fixed host-agent socket path gate failed")
	}
}
