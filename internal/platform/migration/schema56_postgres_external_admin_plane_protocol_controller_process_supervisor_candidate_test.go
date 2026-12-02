package migration

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
)

type schema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFake struct {
	mu          sync.Mutex
	serveReady  chan struct{}
	serveDone   chan struct{}
	serveErr    error
	shutdownErr error
	trace       []string
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFake) serve() error {
	fake.mu.Lock()
	fake.trace = append(fake.trace, "serve")
	fake.mu.Unlock()
	close(fake.serveReady)
	<-fake.serveDone
	return fake.serveErr
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFake) shutdown(context.Context) error {
	fake.mu.Lock()
	fake.trace = append(fake.trace, "shutdown")
	fake.mu.Unlock()
	select {
	case <-fake.serveDone:
	default:
		close(fake.serveDone)
	}
	return fake.shutdownErr
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorDrainsOnSignal(t *testing.T) {
	fake := &schema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFake{
		serveReady: make(chan struct{}), serveDone: make(chan struct{}),
	}
	termination := make(chan os.Signal, 1)
	result := make(chan error, 1)
	go func() {
		result <- superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
			context.Background(), fake, termination,
		)
	}()
	<-fake.serveReady
	termination <- os.Interrupt
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.trace) != 2 || fake.trace[0] != "serve" || fake.trace[1] != "shutdown" {
		t.Fatalf("supervisor trace=%v", fake.trace)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFailsClosed(t *testing.T) {
	for name, configure := range map[string]func(*schema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFake){
		"serve error": func(fake *schema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFake) {
			fake.serveErr = errors.New("serve")
			close(fake.serveDone)
		},
		"shutdown error": func(fake *schema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFake) {
			fake.shutdownErr = errors.New("shutdown")
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &schema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorFake{
				serveReady: make(chan struct{}), serveDone: make(chan struct{}),
			}
			configure(fake)
			termination := make(chan os.Signal, 1)
			if name == "shutdown error" {
				termination <- os.Interrupt
			}
			if err := superviseSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
				context.Background(), fake, termination,
			); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate) {
				t.Fatalf("supervisor error=%v", err)
			}
		})
	}
}
