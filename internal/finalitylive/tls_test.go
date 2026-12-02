package finalitylive

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestDirectTLSProberBindsRemoteSNIAndCertificate(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	dial, roots := tlsPipeDialer(t, "node-a.example.com", now.Add(-time.Hour), now.Add(time.Hour), "8.8.8.8")
	prober := &directTLSProber{dial: dial, now: func() time.Time { return now }, roots: roots}
	observation, err := prober.Probe(context.Background(), "node-a.example.com", "8.8.8.8/32")
	if err != nil {
		t.Fatal(err)
	}
	if observation.RemoteIPPrefix != "8.8.8.8/32" ||
		(observation.TLSVersion != "TLS1.3" && observation.TLSVersion != "TLS1.2") ||
		!validDigest(observation.LeafCertificateSHA256) || !validDigest(observation.LeafSPKISHA256) {
		t.Fatalf("unexpected TLS observation: %+v", observation)
	}
}

func TestDirectTLSProberFailsClosed(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	tests := []struct {
		name            string
		certificateName string
		notBefore       time.Time
		notAfter        time.Time
		remoteIP        string
	}{
		{"wrong hostname", "other-a.example.com", now.Add(-time.Hour), now.Add(time.Hour), "8.8.8.8"},
		{"expired certificate", "node-a.example.com", now.Add(-2 * time.Hour), now.Add(-time.Hour), "8.8.8.8"},
		{"remote mismatch", "node-a.example.com", now.Add(-time.Hour), now.Add(time.Hour), "8.8.4.4"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dial, roots := tlsPipeDialer(t, test.certificateName, test.notBefore, test.notAfter, test.remoteIP)
			prober := &directTLSProber{dial: dial, now: func() time.Time { return now }, roots: roots}
			if _, err := prober.Probe(context.Background(), "node-a.example.com", "8.8.8.8/32"); err == nil {
				t.Fatal("invalid TLS peer accepted")
			}
		})
	}
}

type remoteAddressConn struct {
	net.Conn
	remote net.Addr
}

func (connection *remoteAddressConn) RemoteAddr() net.Addr { return connection.remote }

func tlsPipeDialer(t *testing.T, dnsName string, notBefore, notAfter time.Time, remoteIP string) (contextDialer, *x509.CertPool) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	serverCertificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: privateKey, Leaf: certificate}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			tlsServer := tls.Server(server, &tls.Config{
				Certificates:           []tls.Certificate{serverCertificate},
				MinVersion:             tls.VersionTLS12,
				MaxVersion:             tls.VersionTLS12,
				SessionTicketsDisabled: true,
			})
			_ = tlsServer.HandshakeContext(ctx)
		}()
		return &remoteAddressConn{Conn: client, remote: &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: 443}}, nil
	}
	return dial, roots
}
