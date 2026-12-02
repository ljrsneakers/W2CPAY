package migration

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller runtime candidate refused",
)

type schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate struct {
	authority               string
	serverName              string
	externalAuthoritySHA256 [sha256.Size]byte
	clientLeafSPKISHA256    [sha256.Size]byte
	serverCertificate       tls.Certificate
	clientRoots             *x509.CertPool
	mutationTimeout         time.Duration
	resolveTimeout          time.Duration
	readHeaderTimeout       time.Duration
	readTimeout             time.Duration
	writeTimeout            time.Duration
	idleTimeout             time.Duration
	maximumHeaderBytes      int
}

type schema56PostgresExternalAdminPlaneProtocolControllerRuntimeHostAuthorityCandidate interface {
	schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityCandidate
	externalAuthorityIdentitySHA256() [sha256.Size]byte
}

// The runtime owns only its net/http state. The caller retains ownership of
// database, host and the listener supplied to serve. This makes process-level
// shutdown ordering explicit instead of silently closing a shared authority
// or database handle from this candidate package.
type schema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate struct {
	httpServer *http.Server
	tlsConfig  *tls.Config

	mu         sync.Mutex
	shutdownMu sync.Mutex
	served     bool
	serving    bool
	closing    bool
	closed     bool
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate(
	database *sql.DB,
	host schema56PostgresExternalAdminPlaneProtocolControllerRuntimeHostAuthorityCandidate,
	config schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate, error) {
	if database == nil || schema56PostgresExternalAdminPlaneNilInterface(host) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	hostIdentity := host.externalAuthorityIdentitySHA256()
	if hostIdentity == ([sha256.Size]byte{}) || subtle.ConstantTimeCompare(
		hostIdentity[:], config.externalAuthoritySHA256[:],
	) != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	journal, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalCandidate(
		database,
		config.externalAuthoritySHA256,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate(
		database,
		config.externalAuthoritySHA256,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	executor, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorCandidate(store, host)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeFromComponentsCandidate(
		journal,
		executor,
		config,
	)
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeFromComponentsCandidate(
	journal schema56PostgresExternalAdminPlaneProtocolControllerJournalCandidate,
	executor schema56PostgresExternalAdminPlaneProtocolControllerExecutorCandidate,
	config schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate, error) {
	if !schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(config) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	handler, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPServerCandidate(
		journal,
		executor,
		schema56PostgresExternalAdminPlaneProtocolHTTPServerConfigCandidate{
			authority: config.authority, serverName: config.serverName,
			externalAuthoritySHA256: config.externalAuthoritySHA256,
			clientLeafSPKISHA256:    config.clientLeafSPKISHA256,
			mutationTimeout:         config.mutationTimeout,
			resolveTimeout:          config.resolveTimeout,
		},
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	tlsConfig, err := schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTLSConfigCandidate(config)
	if err != nil {
		return nil, err
	}
	httpServer := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: config.readHeaderTimeout,
		ReadTimeout:       config.readTimeout,
		WriteTimeout:      config.writeTimeout,
		IdleTimeout:       config.idleTimeout,
		MaxHeaderBytes:    config.maximumHeaderBytes,
		TLSConfig:         tlsConfig.Clone(),
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	httpServer.SetKeepAlivesEnabled(false)
	return &schema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate{
		httpServer: httpServer,
		tlsConfig:  tlsConfig,
	}, nil
}

// serve is one-shot. It never resolves an address or creates a goroutine, and
// transfers the exact caller-supplied listener to net/http under the immutable
// strict TLS policy constructed above.
func (runtime *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate) serve(
	listener net.Listener,
) error {
	if runtime == nil || schema56PostgresExternalAdminPlaneNilInterface(listener) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	runtime.mu.Lock()
	if runtime.served || runtime.serving || runtime.closing || runtime.closed ||
		runtime.httpServer == nil || runtime.tlsConfig == nil {
		runtime.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	runtime.served = true
	runtime.serving = true
	httpServer := runtime.httpServer
	tlsConfig := runtime.tlsConfig.Clone()
	runtime.mu.Unlock()

	err := httpServer.Serve(tls.NewListener(listener, tlsConfig))
	runtime.mu.Lock()
	runtime.serving = false
	runtime.mu.Unlock()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// shutdown first stops acceptance and then drains in-flight handlers. A
// failed or timed-out drain remains retryable and retains certificate state.
func (runtime *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate) shutdown(
	ctx context.Context,
) error {
	if runtime == nil || ctx == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	runtime.shutdownMu.Lock()
	defer runtime.shutdownMu.Unlock()
	runtime.mu.Lock()
	if runtime.closed {
		runtime.mu.Unlock()
		return nil
	}
	runtime.closing = true
	httpServer := runtime.httpServer
	runtime.mu.Unlock()
	if httpServer == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	if err := httpServer.Shutdown(ctx); err != nil {
		return err
	}
	runtime.mu.Lock()
	runtime.closed = true
	if runtime.tlsConfig != nil {
		runtime.tlsConfig.Certificates = nil
	}
	if runtime.httpServer != nil && runtime.httpServer.TLSConfig != nil {
		runtime.httpServer.TLSConfig.Certificates = nil
	}
	runtime.mu.Unlock()
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(
	config schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate,
) bool {
	return schema56PostgresExternalAdminPlaneProtocolHTTPValidServerName(config.serverName) &&
		schema56PostgresExternalAdminPlaneProtocolHTTPValidAuthority(config.authority, config.serverName) &&
		config.externalAuthoritySHA256 != ([sha256.Size]byte{}) &&
		config.clientLeafSPKISHA256 != ([sha256.Size]byte{}) &&
		config.clientRoots != nil && len(config.clientRoots.Subjects()) != 0 &&
		schema56PostgresExternalAdminPlaneProtocolControllerRuntimeServerCertificateValidCandidate(
			config.serverCertificate,
			config.serverName,
		) &&
		config.mutationTimeout > 0 && config.mutationTimeout <= 30*time.Second &&
		config.resolveTimeout > 0 && config.resolveTimeout <= config.mutationTimeout &&
		config.readHeaderTimeout > 0 && config.readHeaderTimeout <= 10*time.Second &&
		config.readTimeout >= config.readHeaderTimeout && config.readTimeout <= 30*time.Second &&
		config.writeTimeout > config.mutationTimeout &&
		config.writeTimeout-config.mutationTimeout > config.readTimeout &&
		config.writeTimeout <= time.Minute &&
		config.idleTimeout > 0 && config.idleTimeout <= 30*time.Second &&
		config.maximumHeaderBytes >= 8<<10 && config.maximumHeaderBytes <= 64<<10
}

func schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTLSConfigCandidate(
	config schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate,
) (*tls.Config, error) {
	if !schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(config) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
	}
	clientPin := config.clientLeafSPKISHA256
	serverName := config.serverName
	tlsConfig := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{schema56PostgresExternalAdminPlaneProtocolHTTPCloneCertificate(config.serverCertificate)},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              config.clientRoots.Clone(),
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		Renegotiation:          tls.RenegotiateNever,
	}
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || state.DidResume || state.ServerName != serverName ||
			state.NegotiatedProtocol != "http/1.1" || !state.NegotiatedProtocolIsMutual ||
			len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil ||
			len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 ||
			state.VerifiedChains[0][0] == nil {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
		}
		peerPin := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
		verifiedPin := sha256.Sum256(state.VerifiedChains[0][0].RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare(peerPin[:], clientPin[:]) != 1 ||
			subtle.ConstantTimeCompare(verifiedPin[:], clientPin[:]) != 1 {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate
		}
		return nil
	}
	return tlsConfig, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerRuntimeServerCertificateValidCandidate(
	value tls.Certificate,
	serverName string,
) bool {
	if len(value.Certificate) == 0 || value.PrivateKey == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(value.Certificate[0])
	if err != nil || leaf == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) ||
		leaf.VerifyHostname(serverName) != nil {
		return false
	}
	hasServerAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			hasServerAuth = true
		}
	}
	signer, ok := value.PrivateKey.(crypto.Signer)
	if !hasServerAuth || !ok || signer == nil {
		return false
	}
	leafPublic, leafErr := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	signerPublic, signerErr := x509.MarshalPKIXPublicKey(signer.Public())
	return leafErr == nil && signerErr == nil && bytes.Equal(leafPublic, signerPublic)
}
