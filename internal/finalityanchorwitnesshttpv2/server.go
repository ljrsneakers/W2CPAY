package finalityanchorwitnesshttpv2

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

// ServerV2 wraps a net/http server without http.TimeoutHandler. Handler
// deadlines remain coupled to the Engine call, so a timeout response can never
// race a still-running hidden mutation goroutine.
type ServerV2 struct {
	httpServer *http.Server
	tlsConfig  *tls.Config
}

func NewServerV2(
	handler *HandlerV2,
	tlsConfig *tls.Config,
	config ServerConfigV2,
) (*ServerV2, error) {
	if handler == nil {
		return nil, ErrConfigurationV2
	}
	return newServerV2(handler, handler.config.MutationTimeout, tlsConfig, config)
}

func NewServerV3(
	handler *HandlerV3,
	tlsConfig *tls.Config,
	config ServerConfigV2,
) (*ServerV2, error) {
	if handler == nil || handler.base == nil {
		return nil, ErrConfigurationV2
	}
	return newServerV2(handler, handler.base.config.MutationTimeout, tlsConfig, config)
}

func newServerV2(
	handler http.Handler,
	mutationTimeout time.Duration,
	tlsConfig *tls.Config,
	config ServerConfigV2,
) (*ServerV2, error) {
	if handler == nil || tlsConfig == nil || config.Address == "" ||
		config.ReadHeaderTimeout <= 0 || config.ReadTimeout <= 0 ||
		config.WriteTimeout <= mutationTimeout ||
		config.WriteTimeout-mutationTimeout <= config.ReadTimeout || config.IdleTimeout <= 0 ||
		config.MaxHeaderBytes < 8<<10 || config.MaxHeaderBytes > 64<<10 ||
		!validTLSConfigV2(tlsConfig) {
		return nil, ErrConfigurationV2
	}
	clonedTLS := tlsConfig.Clone()
	server := &http.Server{
		Addr: config.Address, Handler: handler,
		ReadHeaderTimeout: config.ReadHeaderTimeout, ReadTimeout: config.ReadTimeout,
		WriteTimeout: config.WriteTimeout, IdleTimeout: config.IdleTimeout,
		MaxHeaderBytes: config.MaxHeaderBytes, TLSConfig: clonedTLS,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	server.SetKeepAlivesEnabled(false)
	return &ServerV2{httpServer: server, tlsConfig: clonedTLS}, nil
}

func validTLSConfigV2(config *tls.Config) bool {
	return config != nil && config.MinVersion == tls.VersionTLS13 && config.MaxVersion == tls.VersionTLS13 &&
		config.ClientAuth == tls.RequireAndVerifyClientCert && config.ClientCAs != nil &&
		len(config.Certificates) == 1 && len(config.Certificates[0].Certificate) > 0 &&
		config.Certificates[0].PrivateKey != nil && len(config.NextProtos) == 1 &&
		config.NextProtos[0] == "http/1.1" && config.SessionTicketsDisabled &&
		config.Renegotiation == tls.RenegotiateNever && config.VerifyConnection != nil &&
		config.GetConfigForClient == nil && config.GetCertificate == nil && config.VerifyPeerCertificate == nil
}

func (server *ServerV2) Serve(listener net.Listener) error {
	if server == nil || server.httpServer == nil || server.tlsConfig == nil || listener == nil {
		return ErrConfigurationV2
	}
	return server.httpServer.Serve(tls.NewListener(listener, server.tlsConfig.Clone()))
}

func (server *ServerV2) Shutdown(ctx context.Context) error {
	if server == nil || server.httpServer == nil || ctx == nil {
		return ErrConfigurationV2
	}
	return server.httpServer.Shutdown(ctx)
}

func (server *ServerV2) Close() error {
	if server == nil || server.httpServer == nil {
		return ErrConfigurationV2
	}
	return server.httpServer.Close()
}
