package finalityanchorwitnesshsmbrokerserverv3

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	brokerhttp "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerhttpv3"
)

type lifecycleFixtureV3 struct {
	mu     sync.Mutex
	err    error
	calls  int
	called chan struct{}
}

type identityLeaseFixtureV3 struct {
	mu             sync.Mutex
	certificate    tls.Certificate
	certificateErr error
	closeErr       error
	closeCalls     int
	order          *[]string
}

func (fixture *identityLeaseFixtureV3) CertificateV3() (tls.Certificate, error) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return fixture.certificate, fixture.certificateErr
}

func (fixture *identityLeaseFixtureV3) Close() error {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	fixture.closeCalls++
	if fixture.order != nil {
		*fixture.order = append(*fixture.order, "identity")
	}
	return fixture.closeErr
}

func (fixture *lifecycleFixtureV3) ShutdownV3(context.Context) error {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	fixture.calls++
	if fixture.called != nil && fixture.calls == 1 {
		close(fixture.called)
	}
	return fixture.err
}

func (fixture *lifecycleFixtureV3) callsV3() int {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return fixture.calls
}

type serverIdentityFixtureV3 struct {
	rootDER []byte
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	server  tls.Certificate
	client  tls.Certificate
}

func identityFixtureV3(t *testing.T) serverIdentityFixtureV3 {
	t.Helper()
	now := time.Now()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "broker-root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	issue := func(serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "broker.local"},
			DNSNames: []string{"broker.local"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, createErr := x509.CreateCertificate(rand.Reader, template, root, &key.PublicKey, rootKey)
		if createErr != nil {
			t.Fatal(createErr)
		}
		leaf, _ := x509.ParseCertificate(der)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}
	return serverIdentityFixtureV3{
		rootDER: rootDER, root: root, rootKey: rootKey,
		server: issue(2, x509.ExtKeyUsageServerAuth), client: issue(3, x509.ExtKeyUsageClientAuth),
	}
}

func baseTLSV3(t *testing.T, fixture serverIdentityFixtureV3) *tls.Config {
	t.Helper()
	authority, err := brokerhttp.NewMTLSPeerAuthorityV3(brokerhttp.MTLSConfigV3{
		ClientRootCertificatesDER: [][]byte{fixture.rootDER},
		PeerBindings: []brokerhttp.PeerBindingV3{{
			ClientSPKISHA256: spkiV3(fixture.client.Leaf), PeerID: "worker.candidate",
			AllowedPrincipalID: "principal.candidate",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	config, err := authority.ServerTLSConfigV3()
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func spkiV3(certificate *x509.Certificate) string {
	digest := sha256SumV3(certificate.RawSubjectPublicKeyInfo)
	return digest
}

func sha256SumV3(raw []byte) string {
	const alphabet = "0123456789abcdef"
	digest := sha256.Sum256(raw)
	encoded := make([]byte, len(digest)*2)
	for index, value := range digest {
		encoded[index*2] = alphabet[value>>4]
		encoded[index*2+1] = alphabet[value&15]
	}
	return string(encoded)
}

func TestServerDrainsHandlerBeforeBrokerAndServesStrictTLSV3(t *testing.T) {
	fixture := identityFixtureV3(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	handler := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		response.WriteHeader(http.StatusNoContent)
	})
	lifecycle := &lifecycleFixtureV3{called: make(chan struct{})}
	identity := &identityLeaseFixtureV3{certificate: fixture.server}
	server, err := newServerV3(handler, lifecycle, baseTLSV3(t, fixture), identity)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(listener) }()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.root)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots,
		ServerName: "broker.local", Certificates: []tls.Certificate{fixture.client},
		NextProtos: []string{brokerhttp.BrokerHTTPProtocolV3},
	}}}
	requestResult := make(chan error, 1)
	go func() {
		response, requestErr := client.Get("https://" + listener.Addr().String())
		if requestErr == nil {
			_ = response.Body.Close()
		}
		requestResult <- requestErr
	}()
	<-entered
	shutdownResult := make(chan error, 1)
	go func() { shutdownResult <- server.Close() }()
	select {
	case <-lifecycle.called:
		t.Fatal("broker shutdown started before handler drained")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-requestResult; err != nil {
		t.Fatal(err)
	}
	if err := <-shutdownResult; err != nil {
		t.Fatal(err)
	}
	if err := <-serveResult; err != nil {
		t.Fatal(err)
	}
	if lifecycle.callsV3() != 1 || identity.closeCalls != 1 {
		t.Fatalf("shutdown calls=%d identity=%d", lifecycle.callsV3(), identity.closeCalls)
	}
}

func TestServerShutdownFailureIsRetryableAndRejectsServeV3(t *testing.T) {
	fixture := identityFixtureV3(t)
	shutdownErr := errors.New("dispatcher drain not proven")
	lifecycle := &lifecycleFixtureV3{err: shutdownErr}
	identity := &identityLeaseFixtureV3{certificate: fixture.server}
	server, err := newServerV3(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), lifecycle, baseTLSV3(t, fixture), identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); !errors.Is(err, shutdownErr) {
		t.Fatalf("first close error = %v", err)
	}
	listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
	if listenErr != nil {
		t.Fatal(listenErr)
	}
	defer listener.Close()
	if err := server.Serve(listener); !errors.Is(err, ErrServerInvariantV3) {
		t.Fatalf("Serve after closing error = %v", err)
	}
	lifecycle.mu.Lock()
	lifecycle.err = nil
	lifecycle.mu.Unlock()
	if err := server.Close(); err != nil {
		t.Fatalf("retry error = %v", err)
	}
	if err := server.Close(); err != nil || lifecycle.callsV3() != 2 || identity.closeCalls != 1 {
		t.Fatalf("idempotent error=%v calls=%d identity=%d", err, lifecycle.callsV3(), identity.closeCalls)
	}
}

func TestServeCannotRestartAfterListenerFailureV3(t *testing.T) {
	fixture := identityFixtureV3(t)
	server, err := newServerV3(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		&lifecycleFixtureV3{}, baseTLSV3(t, fixture),
		&identityLeaseFixtureV3{certificate: fixture.server},
	)
	if err != nil {
		t.Fatal(err)
	}
	failedListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err = failedListener.Close(); err != nil {
		t.Fatal(err)
	}
	if err = server.Serve(failedListener); err == nil || errors.Is(err, ErrServerInvariantV3) {
		t.Fatalf("first Serve error=%v", err)
	}
	secondListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer secondListener.Close()
	if err = server.Serve(secondListener); !errors.Is(err, ErrServerInvariantV3) {
		t.Fatalf("second Serve error=%v", err)
	}
}

func TestIdentityReleaseFailureDoesNotRedrainBrokerAndRetriesV3(t *testing.T) {
	fixture := identityFixtureV3(t)
	identityErr := errors.New("server key still mounted")
	order := []string{}
	lifecycle := &lifecycleFixtureV3{}
	identity := &identityLeaseFixtureV3{certificate: fixture.server, closeErr: identityErr, order: &order}
	server, err := newServerV3(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), lifecycle, baseTLSV3(t, fixture), identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); !errors.Is(err, identityErr) || lifecycle.callsV3() != 1 || identity.closeCalls != 1 {
		t.Fatalf("error=%v broker=%d identity=%d", err, lifecycle.callsV3(), identity.closeCalls)
	}
	identity.mu.Lock()
	identity.closeErr = nil
	identity.mu.Unlock()
	if err := server.Close(); err != nil || lifecycle.callsV3() != 1 || identity.closeCalls != 2 {
		t.Fatalf("retry=%v broker=%d identity=%d", err, lifecycle.callsV3(), identity.closeCalls)
	}
}

func TestServerRejectsInvalidIdentityAndConfigurationV3(t *testing.T) {
	fixture := identityFixtureV3(t)
	lifecycle := &lifecycleFixtureV3{}
	base := baseTLSV3(t, fixture)
	identity := &identityLeaseFixtureV3{certificate: fixture.server}
	if _, err := newServerV3(nil, lifecycle, base, identity); !errors.Is(err, ErrServerInvariantV3) {
		t.Fatal(err)
	}
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrong := fixture.server
	wrong.PrivateKey = wrongKey
	if _, err := newServerV3(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), lifecycle, base, &identityLeaseFixtureV3{certificate: wrong}); !errors.Is(err, ErrServerInvariantV3) {
		t.Fatalf("wrong key error = %v", err)
	}
	clientIdentity := fixture.client
	if _, err := newServerV3(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), lifecycle, base, &identityLeaseFixtureV3{certificate: clientIdentity}); !errors.Is(err, ErrServerInvariantV3) {
		t.Fatalf("client identity error = %v", err)
	}
	var nilServer *ServerV3
	if err := nilServer.Serve(nil); !errors.Is(err, ErrServerInvariantV3) {
		t.Fatalf("nil serve error = %v", err)
	}
	if err := nilServer.Close(); !errors.Is(err, ErrServerInvariantV3) {
		t.Fatalf("nil close error = %v", err)
	}
	valid, err := newServerV3(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), lifecycle, base, identity)
	if err != nil {
		t.Fatal(err)
	}
	if err = valid.Serve(nil); !errors.Is(err, ErrServerInvariantV3) {
		t.Fatalf("nil listener error = %v", err)
	}
}
