package migration

import (
	"context"
	"net"
	"path/filepath"
	"sync"
)

const schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceMaximumConnectionsCandidate = 8

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceHandlerCandidate func(
	context.Context,
	*net.UnixConn,
) error

// This lifecycle owns only a listener descriptor and accepted connections.
// The socket path remains owned by the service manager and is explicitly not
// unlinked on Close.
type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate struct {
	listener *net.UnixListener
	handler  schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceHandlerCandidate
	lifetime context.Context
	cancel   context.CancelFunc
	slots    chan struct{}

	mu        sync.Mutex
	active    map[*net.UnixConn]struct{}
	started   bool
	closing   bool
	fatal     bool
	wait      sync.WaitGroup
	closeOnce sync.Once
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerProcessLifecycleCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate(
	listener *net.UnixListener,
	expectedSocketPath string,
	handler schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceHandlerCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate, error) {
	if listener == nil || handler == nil || expectedSocketPath == "" ||
		!filepath.IsAbs(expectedSocketPath) || filepath.Clean(expectedSocketPath) != expectedSocketPath ||
		listener.Addr() == nil || listener.Addr().Network() != "unix" ||
		listener.Addr().String() != expectedSocketPath {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	listener.SetUnlinkOnClose(false)
	lifetime, cancel := context.WithCancel(context.Background())
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate{
		listener: listener,
		handler:  handler,
		lifetime: lifetime,
		cancel:   cancel,
		slots:    make(chan struct{}, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceMaximumConnectionsCandidate),
		active:   make(map[*net.UnixConn]struct{}),
	}, nil
}

func (service *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate) serve() error {
	if service == nil || service.listener == nil || service.handler == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	service.mu.Lock()
	if service.started {
		service.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	service.started = true
	if service.closing {
		fatal := service.fatal
		service.mu.Unlock()
		if fatal {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		return nil
	}
	service.mu.Unlock()

	for {
		connection, err := service.listener.AcceptUnix()
		if err != nil {
			service.mu.Lock()
			closing, fatal := service.closing, service.fatal
			service.mu.Unlock()
			if closing && !fatal {
				return nil
			}
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		service.mu.Lock()
		if service.closing {
			service.mu.Unlock()
			_ = connection.Close()
			continue
		}
		select {
		case service.slots <- struct{}{}:
			service.active[connection] = struct{}{}
			service.wait.Add(1)
			service.mu.Unlock()
			go service.handleConnectionCandidate(connection)
		default:
			service.mu.Unlock()
			_ = connection.Close()
		}
	}
}

func (service *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate) handleConnectionCandidate(
	connection *net.UnixConn,
) {
	defer func() {
		if recover() != nil {
			service.failStopCandidate()
		}
		_ = connection.Close()
		service.mu.Lock()
		delete(service.active, connection)
		service.mu.Unlock()
		<-service.slots
		service.wait.Done()
	}()
	_ = service.handler(service.lifetime, connection)
}

func (service *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate) failStopCandidate() {
	if service == nil {
		return
	}
	service.mu.Lock()
	service.fatal = true
	service.closing = true
	active := make([]*net.UnixConn, 0, len(service.active))
	for connection := range service.active {
		active = append(active, connection)
	}
	service.mu.Unlock()
	service.cancel()
	service.closeOnce.Do(func() { _ = service.listener.Close() })
	for _, connection := range active {
		_ = connection.Close()
	}
}

func (service *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServiceCandidate) shutdown(
	ctx context.Context,
) error {
	if service == nil || ctx == nil || ctx.Err() != nil || service.listener == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	service.mu.Lock()
	service.closing = true
	active := make([]*net.UnixConn, 0, len(service.active))
	for connection := range service.active {
		active = append(active, connection)
	}
	service.mu.Unlock()
	service.cancel()
	service.closeOnce.Do(func() { _ = service.listener.Close() })
	for _, connection := range active {
		_ = connection.Close()
	}
	done := make(chan struct{})
	go func() {
		service.wait.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
}
