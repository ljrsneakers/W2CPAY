// Package finalityanchorwitnesshsmbrokerserverv3 owns the bounded TLS server
// lifecycle for the isolated Witness HSM broker candidate.
package finalityanchorwitnesshsmbrokerserverv3

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"reflect"
	"sync"
	"time"

	brokerhttp "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerhttpv3"
	broker "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerv3"
)

const (
	ReadHeaderTimeoutV3  = 3 * time.Second
	ReadTimeoutV3        = 5 * time.Second
	WriteTimeoutV3       = 85 * time.Second
	IdleTimeoutV3        = 5 * time.Second
	ShutdownBudgetV3     = 90 * time.Second
	MaximumHeaderBytesV3 = 16 << 10
	MaximumServerChainV3 = 8
	MaximumServerCertsV3 = 256 << 10
)

var ErrServerInvariantV3 = errors.New("witness HSM broker server invariant")

type brokerLifecycleV3 interface {
	ShutdownV3(context.Context) error
}

// ServerIdentityLeaseV3 pins the broker listener's protected TLS identity.
// CertificateV3 must return one stable certificate; Close must be idempotent,
// hard-bounded, and return nil only after the private-key handle is unusable.
type ServerIdentityLeaseV3 interface {
	CertificateV3() (tls.Certificate, error)
	Close() error
}

type ServerV3 struct {
	mu            sync.Mutex
	shutdownMu    sync.Mutex
	broker        brokerLifecycleV3
	identity      ServerIdentityLeaseV3
	httpServer    *http.Server
	tlsConfig     *tls.Config
	httpDrained   bool
	brokerDrained bool
	served        bool
	serving       bool
	closing       bool
	closed        bool
}

// NewV3 accepts only the concrete broker and concrete mTLS authority. The
// server certificate must come from the broker process's protected identity
// provider; this package defensively validates and clones its public chain.
func NewV3(
	value *broker.BrokerV3,
	authority *brokerhttp.MTLSPeerAuthorityV3,
	identity ServerIdentityLeaseV3,
) (*ServerV3, error) {
	if value == nil || authority == nil || nilInterfaceV3(identity) {
		return nil, ErrServerInvariantV3
	}
	handler, err := brokerhttp.NewV3(value, authority)
	if err != nil {
		return nil, ErrServerInvariantV3
	}
	tlsConfig, err := authority.ServerTLSConfigV3()
	if err != nil {
		return nil, ErrServerInvariantV3
	}
	return newServerV3(handler, value, tlsConfig, identity)
}

func newServerV3(
	handler http.Handler,
	lifecycle brokerLifecycleV3,
	tlsConfig *tls.Config,
	identity ServerIdentityLeaseV3,
) (*ServerV3, error) {
	if handler == nil || nilInterfaceV3(lifecycle) || nilInterfaceV3(identity) || !validBaseTLSConfigV3(tlsConfig) {
		return nil, ErrServerInvariantV3
	}
	serverCertificate, err := identityCertificateV3(identity)
	if err != nil {
		return nil, err
	}
	certificate, err := cloneServerCertificateV3(serverCertificate)
	if err != nil {
		return nil, err
	}
	clonedTLS := tlsConfig.Clone()
	clonedTLS.Certificates = []tls.Certificate{certificate}
	httpServer := &http.Server{
		Handler: handler, ReadHeaderTimeout: ReadHeaderTimeoutV3,
		ReadTimeout: ReadTimeoutV3, WriteTimeout: WriteTimeoutV3,
		IdleTimeout: IdleTimeoutV3, MaxHeaderBytes: MaximumHeaderBytesV3,
		TLSConfig: clonedTLS, ErrorLog: log.New(io.Discard, "", 0),
	}
	httpServer.SetKeepAlivesEnabled(false)
	return &ServerV3{broker: lifecycle, identity: identity, httpServer: httpServer, tlsConfig: clonedTLS}, nil
}

// Serve is one-shot and accepts only a caller-owned listener. It does not
// resolve addresses, create background goroutines, or weaken the TLS config.
func (server *ServerV3) Serve(listener net.Listener) error {
	if server == nil || listener == nil {
		return ErrServerInvariantV3
	}
	server.mu.Lock()
	if server.served || server.serving || server.closing || server.closed || server.httpServer == nil || server.tlsConfig == nil {
		server.mu.Unlock()
		return ErrServerInvariantV3
	}
	server.served = true
	server.serving = true
	server.mu.Unlock()

	err := server.httpServer.Serve(tls.NewListener(listener, server.tlsConfig.Clone()))
	server.mu.Lock()
	server.serving = false
	server.mu.Unlock()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ShutdownV3 first stops acceptance and drains every HTTP handler, then drains
// the broker/dispatcher. Any failure remains retryable and must keep the
// external startup fence and server identity provider held.
func (server *ServerV3) ShutdownV3(ctx context.Context) error {
	if server == nil || ctx == nil {
		return ErrServerInvariantV3
	}
	server.shutdownMu.Lock()
	defer server.shutdownMu.Unlock()
	server.mu.Lock()
	if server.closed {
		server.mu.Unlock()
		return nil
	}
	server.closing = true
	httpServer := server.httpServer
	lifecycle := server.broker
	identity := server.identity
	httpDrained := server.httpDrained
	brokerDrained := server.brokerDrained
	server.mu.Unlock()
	if httpServer == nil || nilInterfaceV3(lifecycle) || nilInterfaceV3(identity) {
		return ErrServerInvariantV3
	}
	if !httpDrained {
		if err := httpServer.Shutdown(ctx); err != nil {
			return err
		}
		server.mu.Lock()
		server.httpDrained = true
		server.mu.Unlock()
	}
	if !brokerDrained {
		if err := lifecycle.ShutdownV3(ctx); err != nil {
			return err
		}
		server.mu.Lock()
		server.brokerDrained = true
		server.mu.Unlock()
	}
	if err := identity.Close(); err != nil {
		return err
	}
	server.mu.Lock()
	server.closed = true
	server.broker = nil
	server.identity = nil
	server.tlsConfig.Certificates = nil
	server.httpServer.TLSConfig.Certificates = nil
	server.mu.Unlock()
	return nil
}

// Close implements the startup gate RuntimeV3 contract with a detached,
// bounded shutdown. A non-nil result means the gate must retain its fence and
// retry; it never authorizes forced process or HSM teardown.
func (server *ServerV3) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), ShutdownBudgetV3)
	defer cancel()
	return server.ShutdownV3(ctx)
}

func validBaseTLSConfigV3(config *tls.Config) bool {
	return config != nil && config.MinVersion == tls.VersionTLS13 && config.MaxVersion == tls.VersionTLS13 &&
		config.ClientAuth == tls.RequireAndVerifyClientCert && config.ClientCAs != nil &&
		len(config.Certificates) == 0 && len(config.NextProtos) == 1 &&
		config.NextProtos[0] == brokerhttp.BrokerHTTPProtocolV3 && config.SessionTicketsDisabled &&
		config.Renegotiation == tls.RenegotiateNever && config.GetConfigForClient == nil &&
		config.GetCertificate == nil && config.VerifyPeerCertificate == nil
}

func cloneServerCertificateV3(input tls.Certificate) (tls.Certificate, error) {
	if len(input.Certificate) == 0 || len(input.Certificate) > MaximumServerChainV3 || nilInterfaceV3(input.PrivateKey) {
		return tls.Certificate{}, ErrServerInvariantV3
	}
	chain := make([][]byte, len(input.Certificate))
	total := 0
	var leaf *x509.Certificate
	for index, encoded := range input.Certificate {
		total += len(encoded)
		if len(encoded) == 0 || total > MaximumServerCertsV3 {
			return tls.Certificate{}, ErrServerInvariantV3
		}
		chain[index] = append([]byte(nil), encoded...)
		certificate, err := x509.ParseCertificate(chain[index])
		if err != nil || !bytes.Equal(certificate.Raw, chain[index]) {
			return tls.Certificate{}, ErrServerInvariantV3
		}
		if index == 0 {
			leaf = certificate
		}
	}
	if leaf == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !hasServerAuthV3(leaf) {
		return tls.Certificate{}, ErrServerInvariantV3
	}
	signer, ok := input.PrivateKey.(crypto.Signer)
	if !ok || nilInterfaceV3(signer) {
		return tls.Certificate{}, ErrServerInvariantV3
	}
	public, err := signerPublicV3(signer)
	if err != nil {
		return tls.Certificate{}, ErrServerInvariantV3
	}
	publicRaw, err := x509.MarshalPKIXPublicKey(public)
	if err != nil || !bytes.Equal(publicRaw, leaf.RawSubjectPublicKeyInfo) {
		return tls.Certificate{}, ErrServerInvariantV3
	}
	return tls.Certificate{Certificate: chain, PrivateKey: signer, Leaf: leaf}, nil
}

func signerPublicV3(signer crypto.Signer) (public crypto.PublicKey, err error) {
	defer func() {
		if recover() != nil {
			public = nil
			err = ErrServerInvariantV3
		}
	}()
	public = signer.Public()
	if public == nil {
		return nil, ErrServerInvariantV3
	}
	return public, nil
}

func identityCertificateV3(identity ServerIdentityLeaseV3) (certificate tls.Certificate, err error) {
	defer func() {
		if recover() != nil {
			certificate = tls.Certificate{}
			err = ErrServerInvariantV3
		}
	}()
	certificate, err = identity.CertificateV3()
	if err != nil {
		return tls.Certificate{}, ErrServerInvariantV3
	}
	return certificate, nil
}

func hasServerAuthV3(certificate *x509.Certificate) bool {
	for _, usage := range certificate.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func nilInterfaceV3(value any) bool {
	if value == nil {
		return true
	}
	kind := reflect.ValueOf(value).Kind()
	switch kind {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflect.ValueOf(value).IsNil()
	default:
		return false
	}
}
