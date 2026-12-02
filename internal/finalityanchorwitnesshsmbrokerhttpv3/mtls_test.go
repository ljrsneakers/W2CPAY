package finalityanchorwitnesshsmbrokerhttpv3

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	broker "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerv3"
)

type certificateFixtureV3 struct {
	rootDER    []byte
	client     tls.Certificate
	clientLeaf *x509.Certificate
}

func newCertificateFixtureV3(t *testing.T, serial int64) certificateFixtureV3 {
	t.Helper()
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "broker-root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(serial + 1000), Subject: pkix.Name{CommonName: "broker-worker"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, root, &clientKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	clientLeaf, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	return certificateFixtureV3{
		rootDER: rootDER, client: tls.Certificate{Certificate: [][]byte{clientDER}, PrivateKey: clientKey, Leaf: clientLeaf},
		clientLeaf: clientLeaf,
	}
}

func spkiDigestV3(certificate *x509.Certificate) string {
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(digest[:])
}

func TestMTLSAuthorityAuthenticatesRealHandshakeAndIgnoresHeadersV3(t *testing.T) {
	fixture := newCertificateFixtureV3(t, 1)
	authority, err := NewMTLSPeerAuthorityV3(MTLSConfigV3{
		ClientRootCertificatesDER: [][]byte{fixture.rootDER},
		PeerBindings: []PeerBindingV3{{
			ClientSPKISHA256: spkiDigestV3(fixture.clientLeaf), PeerID: "worker.candidate",
			AllowedPrincipalID: "principal.candidate",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	submitter := &submitterFixtureV3{status: broker.StatusDispatchedV3}
	handler, err := newHandlerV3(submitter, authority)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	serverTLS, err := authority.ServerTLSConfigV3()
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()

	client := server.Client()
	transport := client.Transport.(*http.Transport)
	transport.ForceAttemptHTTP2 = false
	transport.TLSClientConfig.Certificates = []tls.Certificate{fixture.client}
	transport.TLSClientConfig.NextProtos = []string{BrokerHTTPProtocolV3}
	body, _ := validBodyV3(t)
	request, err := http.NewRequest(http.MethodPost, server.URL+SubmitPathV3, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-W2CPay-Broker-Peer", "attacker")
	request.Header.Set("X-W2CPay-Principal", "principal.attacker")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || submitter.calls != 1 || submitter.view.PrincipalID != "principal.candidate" {
		t.Fatalf("status=%d calls=%d principal=%q", response.StatusCode, submitter.calls, submitter.view.PrincipalID)
	}
}

func TestMTLSAuthorityRejectsUnmappedAndUnverifiedStateV3(t *testing.T) {
	fixture := newCertificateFixtureV3(t, 2)
	other := newCertificateFixtureV3(t, 3)
	authority, err := NewMTLSPeerAuthorityV3(MTLSConfigV3{
		ClientRootCertificatesDER: [][]byte{fixture.rootDER},
		PeerBindings: []PeerBindingV3{{
			ClientSPKISHA256: spkiDigestV3(fixture.clientLeaf), PeerID: "worker.candidate",
			AllowedPrincipalID: "principal.candidate",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []*http.Request{
		{},
		{TLS: &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS12}},
		{TLS: &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, DidResume: true,
			NegotiatedProtocol: BrokerHTTPProtocolV3, NegotiatedProtocolIsMutual: true,
			PeerCertificates: []*x509.Certificate{fixture.clientLeaf}, VerifiedChains: [][]*x509.Certificate{{fixture.clientLeaf}}}},
		{TLS: &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
			NegotiatedProtocol: BrokerHTTPProtocolV3, NegotiatedProtocolIsMutual: true,
			PeerCertificates: []*x509.Certificate{other.clientLeaf}, VerifiedChains: [][]*x509.Certificate{{other.clientLeaf}}}},
	} {
		if _, err := authority.CurrentPeerV3(request); err == nil {
			t.Fatal("invalid TLS state authenticated")
		}
	}
}

func TestMTLSConfigurationIsCanonicalAndDefensiveV3(t *testing.T) {
	first := newCertificateFixtureV3(t, 4)
	second := newCertificateFixtureV3(t, 5)
	firstDigest := sha256.Sum256(first.rootDER)
	secondDigest := sha256.Sum256(second.rootDER)
	roots := [][]byte{first.rootDER, second.rootDER}
	if bytes.Compare(firstDigest[:], secondDigest[:]) > 0 {
		roots[0], roots[1] = roots[1], roots[0]
	}
	binding := PeerBindingV3{ClientSPKISHA256: spkiDigestV3(first.clientLeaf), PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}
	authority, err := NewMTLSPeerAuthorityV3(MTLSConfigV3{ClientRootCertificatesDER: roots, PeerBindings: []PeerBindingV3{binding}})
	if err != nil {
		t.Fatal(err)
	}
	config, err := authority.ServerTLSConfigV3()
	if err != nil || config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 ||
		config.ClientAuth != tls.RequireAndVerifyClientCert || !config.SessionTicketsDisabled || len(config.NextProtos) != 1 {
		t.Fatalf("unexpected TLS config: %#v err=%v", config, err)
	}
	config.NextProtos[0] = "h2"
	secondConfig, _ := authority.ServerTLSConfigV3()
	if secondConfig.NextProtos[0] != BrokerHTTPProtocolV3 {
		t.Fatal("TLS config aliases mutable protocol state")
	}

	reversed := [][]byte{roots[1], roots[0]}
	if _, err := NewMTLSPeerAuthorityV3(MTLSConfigV3{ClientRootCertificatesDER: reversed, PeerBindings: []PeerBindingV3{binding}}); err == nil {
		t.Fatal("noncanonical root order accepted")
	}
	if _, err := NewMTLSPeerAuthorityV3(MTLSConfigV3{ClientRootCertificatesDER: roots[:1], PeerBindings: []PeerBindingV3{binding, binding}}); err == nil {
		t.Fatal("duplicate SPKI binding accepted")
	}
}
