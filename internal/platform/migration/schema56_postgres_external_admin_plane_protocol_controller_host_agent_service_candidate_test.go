package migration

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceDrainsAndPreservesSocketCandidate(
	t *testing.T,
) {
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceTestListener(t)
	service, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
		listener,
		path,
		func(_ context.Context, connection *net.UnixConn) error {
			var request [1]byte
			if _, err := connection.Read(request[:]); err != nil {
				return err
			}
			_, err := connection.Write([]byte{request[0] + 1})
			return err
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- service.serve() }()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{41}); err != nil {
		t.Fatal(err)
	}
	var response [1]byte
	if _, err := client.Read(response[:]); err != nil || response[0] != 42 {
		t.Fatalf("response = %v, err = %v", response, err)
	}
	_ = client.Close()
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := service.shutdown(shutdownContext); err != nil {
		t.Fatal(err)
	}
	if err := <-serveResult; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("service removed manager-owned socket path: %v", err)
	}
	if err := service.serve(); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate,
	) {
		t.Fatalf("second serve error = %v", err)
	}
	if err := service.shutdown(shutdownContext); err != nil {
		t.Fatalf("idempotent shutdown error = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceShutdownClosesActiveCandidate(
	t *testing.T,
) {
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceTestListener(t)
	entered := make(chan struct{})
	service, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
		listener,
		path,
		func(_ context.Context, connection *net.UnixConn) error {
			close(entered)
			var raw [1]byte
			_, readErr := connection.Read(raw[:])
			return readErr
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- service.serve() }()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	<-entered
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := service.shutdown(shutdownContext); err != nil {
		t.Fatal(err)
	}
	if err := <-serveResult; err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServicePanicsFailStopCandidate(
	t *testing.T,
) {
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceTestListener(t)
	entered := make(chan struct{})
	service, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
		listener,
		path,
		func(context.Context, *net.UnixConn) error {
			close(entered)
			panic("candidate handler panic")
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- service.serve() }()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	<-entered
	if err := <-serveResult; !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate,
	) {
		t.Fatalf("panic serve error = %v", err)
	}
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := service.shutdown(shutdownContext); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceBoundsConnectionsCandidate(
	t *testing.T,
) {
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceTestListener(t)
	entered := make(chan struct{}, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceMaximumConnectionsCandidate)
	service, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
		listener,
		path,
		func(ctx context.Context, _ *net.UnixConn) error {
			entered <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- service.serve() }()
	clients := make([]*net.UnixConn, 0, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceMaximumConnectionsCandidate+1)
	defer func() {
		for _, client := range clients {
			_ = client.Close()
		}
	}()
	for range schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceMaximumConnectionsCandidate {
		client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, client)
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("accepted connection did not enter handler")
		}
	}
	overflow, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	clients = append(clients, overflow)
	_ = overflow.SetReadDeadline(time.Now().Add(5 * time.Second))
	var raw [1]byte
	if _, err := overflow.Read(raw[:]); err == nil {
		t.Fatal("overflow connection was not refused")
	}
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := service.shutdown(shutdownContext); err != nil {
		t.Fatal(err)
	}
	if err := <-serveResult; err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceRejectsListenerDriftCandidate(
	t *testing.T,
) {
	listener, path := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceTestListener(t)
	defer listener.Close()
	handler := func(context.Context, *net.UnixConn) error { return nil }
	if _, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
		listener, filepath.Join(filepath.Dir(path), "other.sock"), handler,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("listener path drift error = %v", err)
	}
	if _, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
		listener, path, nil,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
		t.Fatalf("nil handler error = %v", err)
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceTestListener(
	t *testing.T,
) (*net.UnixListener, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "service.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	return listener, path
}
