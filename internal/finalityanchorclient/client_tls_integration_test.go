package finalityanchorclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

type integrationPKI struct {
	roots     *x509.CertPool
	server    tls.Certificate
	client    tls.Certificate
	serverPin string
}

func TestMutualTLSHandshakeSPKIPinDNSRebindingAndRedirect(t *testing.T) {
	pki := makeIntegrationPKI(t)
	var sawClient atomic.Bool
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.TLS == nil || len(request.TLS.PeerCertificates) == 0 {
			http.Error(writer, "client certificate required", http.StatusUnauthorized)
			return
		}
		sawClient.Store(true)
		if request.URL.Path == "/v1/checkpoint/latest" {
			http.Redirect(writer, request, "/other", http.StatusFound)
			return
		}
		raw, err := io.ReadAll(request.Body)
		if err != nil {
			http.Error(writer, "read", 500)
			return
		}
		parsed, err := parseRequest(raw)
		if err != nil {
			http.Error(writer, "canonical", 400)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, responseRaw(parsed.RequestID))
	})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.roots})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() { _ = server.Close(); <-done }()
	resolverCalls := atomic.Int32{}
	resolver := resolverFunc(func(context.Context, string, string) ([]net.IP, error) {
		call := resolverCalls.Add(1)
		if call == 4 {
			return []net.IP{net.ParseIP("10.0.0.9")}, nil
		}
		return []net.IP{net.ParseIP("8.8.8.8")}, nil
	})
	dialer := dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", listener.Addr().String())
	})
	config := Config{Endpoint: "https://witness.example", ServerName: "witness.example", ServerSPKISHA256: pki.serverPin, RootCAs: pki.roots, ClientCertificate: pki.client, Resolver: resolver, Dialer: dialer, Timeout: 5 * time.Second}
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Prepare(context.Background(), requestRaw(t, "tls.prepare")); err != nil {
		t.Fatalf("mTLS prepare: %v", err)
	}
	if _, err = client.Finalize(context.Background(), requestRaw(t, "tls.finalize")); err != nil {
		t.Fatalf("mTLS finalize: %v", err)
	}
	if !sawClient.Load() {
		t.Fatal("server did not authenticate client certificate")
	}
	if _, err = client.Latest(context.Background(), "tls.latest"); ClassOf(err) != FailureHTTP {
		t.Fatalf("redirect=%v (%s)", err, ClassOf(err))
	}
	if _, err = client.Prepare(context.Background(), requestRaw(t, "tls.rebind")); ClassOf(err) != FailureDNS {
		t.Fatalf("DNS rebinding=%v (%s)", err, ClassOf(err))
	}
}

func TestMutualTLSRejectsWrongSPKIAndUntrustedClient(t *testing.T) {
	pki := makeIntegrationPKI(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.roots})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseRaw("tls.failure"))
	})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() { _ = server.Close(); <-done }()
	dialer := dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", listener.Addr().String())
	})
	resolver := resolverFunc(func(context.Context, string, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil })
	config := Config{Endpoint: "https://witness.example", ServerName: "witness.example", ServerSPKISHA256: digest([]byte("wrong")), RootCAs: pki.roots, ClientCertificate: pki.client, Resolver: resolver, Dialer: dialer, Timeout: 5 * time.Second}
	client, _ := New(config)
	if _, err = client.Latest(context.Background(), "tls.failure"); ClassOf(err) != FailureTLS {
		t.Fatalf("wrong SPKI=%v (%s)", err, ClassOf(err))
	}
	untrusted := makeIntegrationPKI(t).client
	config.ServerSPKISHA256 = pki.serverPin
	config.ClientCertificate = untrusted
	client, _ = New(config)
	if _, err = client.Latest(context.Background(), "tls.failure"); ClassOf(err) != FailureTLS {
		t.Fatalf("untrusted client=%v (%s)", err, ClassOf(err))
	}
}

func makeIntegrationPKI(t *testing.T) integrationPKI {
	t.Helper()
	now := time.Now().UTC()
	rootPublic, rootPrivate, _ := ed25519.GenerateKey(rand.Reader)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "W2CPAY Test Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootPublic, rootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	issue := func(serial int64, common string, dns []string, client bool) tls.Certificate {
		public, private, _ := ed25519.GenerateKey(rand.Reader)
		usage := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if client {
			usage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: common}, DNSNames: dns, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage}
		der, createErr := x509.CreateCertificate(rand.Reader, template, rootCert, public, rootPrivate)
		if createErr != nil {
			t.Fatal(createErr)
		}
		certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		privateDER, marshalErr := x509.MarshalPKCS8PrivateKey(private)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
		pair, pairErr := tls.X509KeyPair(certificatePEM, privatePEM)
		if pairErr != nil {
			t.Fatal(pairErr)
		}
		return pair
	}
	server := issue(2, "witness.example", []string{"witness.example"}, false)
	client := issue(3, "operator.client", nil, true)
	leaf, err := x509.ParseCertificate(server.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return integrationPKI{roots: roots, server: server, client: client, serverPin: hex.EncodeToString(sum[:])}
}
