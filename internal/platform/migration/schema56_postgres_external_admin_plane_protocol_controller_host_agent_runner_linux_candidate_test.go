//go:build linux

package migration

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRunnerLifecycleCandidate struct {
	listener *net.UnixListener
	ready    chan struct{}
	done     chan struct{}
}

func (lifecycle *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRunnerLifecycleCandidate) serve() error {
	close(lifecycle.ready)
	<-lifecycle.done
	return nil
}

func (lifecycle *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRunnerLifecycleCandidate) shutdown(
	context.Context,
) error {
	_ = lifecycle.listener.Close()
	select {
	case <-lifecycle.done:
	default:
		close(lifecycle.done)
	}
	return nil
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentRunnerCandidate(t *testing.T) {
	listener, _ := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceTestListener(t)
	lifecycle := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRunnerLifecycleCandidate{
		listener: listener,
		ready:    make(chan struct{}),
		done:     make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- runSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentCandidate(
			ctx,
			0,
			func() (*net.UnixListener, error) { return listener, nil },
			func(actual *net.UnixListener) (schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate, error) {
				if actual != listener {
					return nil, errors.New("listener identity drift")
				}
				return lifecycle, nil
			},
		)
	}()
	select {
	case <-lifecycle.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("candidate service did not start")
	}
	cancel()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentRunnerRejectsAuthorityDriftCandidate(
	t *testing.T,
) {
	for name, test := range map[string]struct {
		ctx context.Context
		uid int
	}{
		"non-root": {ctx: context.Background(), uid: 1},
		"canceled": {ctx: canceledSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentRunnerContextCandidate(), uid: 0},
	} {
		t.Run(name, func(t *testing.T) {
			called := false
			err := runSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAgentCandidate(
				test.ctx,
				test.uid,
				func() (*net.UnixListener, error) { called = true; return nil, errors.New("called") },
				func(*net.UnixListener) (schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate, error) {
					called = true
					return nil, errors.New("called")
				},
			)
			if called || !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate) {
				t.Fatalf("called=%v error=%v", called, err)
			}
		})
	}
}

func canceledSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentRunnerContextCandidate() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
