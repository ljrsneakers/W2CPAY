//go:build linux

package migration

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelLinuxPeerSplitCandidate(
	t *testing.T,
) {
	directory := t.TempDir()
	path := filepath.Join(directory, "attestor.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan *net.UnixConn, 1)
	go func() {
		connection, acceptErr := listener.AcceptUnix()
		if acceptErr == nil {
			accepted <- connection
		}
	}()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	service := <-accepted
	source := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSourceTestCandidate{}
	server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate(source)
	if err != nil {
		t.Fatal(err)
	}
	expectedControllerUID := uint32(os.Geteuid())
	if expectedControllerUID == 0 {
		expectedControllerUID = 1
	}
	if err := server.serveLinuxConnectionCandidate(
		context.Background(), service, expectedControllerUID,
	); err == nil {
		t.Fatal("accepted channel without non-root-server/root-client split")
	}
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidSocketPathCandidate(path) ||
		!schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidSocketPathCandidate(
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSocketCandidate,
		) {
		t.Fatal("fixed attestor socket path gate failed")
	}
	_, constructorErr := newSchema56PostgresExternalAdminPlaneProtocolControllerLinuxHostAgentControlSessionChannelClientCandidate(
		expectedControllerUID,
	)
	if (os.Geteuid() != 0) != (constructorErr != nil) {
		t.Fatalf("root client constructor split mismatch: euid=%d err=%v", os.Geteuid(), constructorErr)
	}
}
