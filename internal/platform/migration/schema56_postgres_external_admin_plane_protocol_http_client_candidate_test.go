package migration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const schema56PostgresExternalAdminPlaneProtocolHTTPTestServerName = "controller.schema56.test"

type schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI struct {
	roots      *x509.CertPool
	server     tls.Certificate
	client     tls.Certificate
	serverPin  [sha256.Size]byte
	authority  [sha256.Size]byte
	serverName string
}

type schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer struct {
	address string
	calls   atomic.Uint32
}

func (dialer *schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer) DialContext(
	ctx context.Context,
	network string,
	_ string,
) (net.Conn, error) {
	dialer.calls.Add(1)
	var direct net.Dialer
	return direct.DialContext(ctx, network, dialer.address)
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPClientAuthenticatesAndBindsResponse(t *testing.T) {
	t.Parallel()
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	requestRaw := []byte(`{"request_id":"request-1","schema":"w2cpay.schema56.external-controller.v1"}`)
	responseRaw := []byte(`{"lease_id":"lease-1","schema":"w2cpay.schema56.external-controller.v1"}`)
	server := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestServer(
		t,
		pki,
		func(writer http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodPost ||
				request.URL.Path != schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath ||
				request.ProtoMajor != 1 || request.ProtoMinor != 1 || request.TLS == nil ||
				request.TLS.Version != tls.VersionTLS13 || request.TLS.DidResume ||
				request.TLS.NegotiatedProtocol != "http/1.1" ||
				len(request.TLS.VerifiedChains) == 0 || len(request.TLS.PeerCertificates) == 0 {
				http.Error(writer, "refused", http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(io.LimitReader(
				request.Body,
				schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument+1,
			))
			requestDigest := sha256.Sum256(body)
			if err != nil || !bytes.Equal(body, requestRaw) || request.ContentLength != int64(len(requestRaw)) ||
				request.Header.Get("Accept") != "application/json" ||
				request.Header.Get("Content-Type") != "application/json" ||
				request.Header.Get("User-Agent") != "" ||
				request.Header.Get(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader) !=
					hex.EncodeToString(pki.authority[:]) ||
				request.Header.Get(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader) !=
					hex.EncodeToString(requestDigest[:]) {
				http.Error(writer, "refused", http.StatusBadRequest)
				return
			}
			schema56PostgresExternalAdminPlaneProtocolHTTPWriteTestResponse(
				writer,
				pki.authority,
				requestDigest,
				responseRaw,
			)
		},
	)
	defer server.Close()
	client, dialer := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestClient(t, pki, server, pki.serverPin)
	got, err := client.postCanonical(
		context.Background(),
		schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath,
		requestRaw,
	)
	if err != nil {
		t.Fatalf("%v; %s", err, schema56PostgresExternalAdminPlaneProtocolHTTPProbe(t, client, requestRaw))
	}
	if !bytes.Equal(got, responseRaw) || dialer.calls.Load() != 1 ||
		client.externalAuthorityIdentitySHA256() != pki.authority {
		t.Fatalf("response/calls/identity = %s/%d/%x", got, dialer.calls.Load(), client.externalAuthorityIdentitySHA256())
	}
	if err := client.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.postCanonical(
		context.Background(),
		schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath,
		requestRaw,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) {
		t.Fatalf("closed client error = %v", err)
	}
}

func schema56PostgresExternalAdminPlaneProtocolHTTPProbe(
	t *testing.T,
	client *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate,
	requestRaw []byte,
) string {
	t.Helper()
	requestDigest := sha256.Sum256(requestRaw)
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		client.endpoint.String()+schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath,
		bytes.NewReader(requestRaw),
	)
	if err != nil {
		return "probe request creation failed"
	}
	request.Close = true
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader, client.externalAuthorityHex)
	request.Header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader, hex.EncodeToString(requestDigest[:]))
	request.Header["User-Agent"] = []string{""}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return "probe transport failed"
	}
	defer response.Body.Close()
	_, _ = io.ReadAll(response.Body)
	tlsVersion := uint16(0)
	handshake := false
	didResume := false
	protocol := ""
	mutual := false
	if response.TLS != nil {
		tlsVersion = response.TLS.Version
		handshake = response.TLS.HandshakeComplete
		didResume = response.TLS.DidResume
		protocol = response.TLS.NegotiatedProtocol
		mutual = response.TLS.NegotiatedProtocolIsMutual
	}
	return "status=" + strconv.Itoa(response.StatusCode) +
		" proto=" + response.Proto +
		" tls=" + strconv.Itoa(int(tlsVersion)) +
		" handshake=" + strconv.FormatBool(handshake) +
		" resumed=" + strconv.FormatBool(didResume) +
		" alpn=" + protocol +
		" mutual=" + strconv.FormatBool(mutual) +
		" close=" + strconv.FormatBool(response.Close) +
		" content_length=" + strconv.FormatInt(response.ContentLength, 10) +
		" transfer_count=" + strconv.Itoa(len(response.TransferEncoding)) +
		" header_count=" + strconv.Itoa(len(response.Header))
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPClientRejectsTLSAndProtocolSplicing(t *testing.T) {
	t.Parallel()
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	requestRaw := []byte(`{"schema":"w2cpay.schema56.external-controller.v1"}`)
	tests := []struct {
		name        string
		serverPin   [sha256.Size]byte
		mutate      func(*[sha256.Size]byte, *[sha256.Size]byte, *[]byte)
		wantDial    bool
		requestPath string
		requestRaw  []byte
	}{
		{
			name: "server SPKI", serverPin: sha256.Sum256([]byte("wrong server pin")),
			wantDial: true, requestPath: schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath,
			requestRaw: requestRaw,
		},
		{
			name: "authority response", serverPin: pki.serverPin, wantDial: true,
			requestPath: schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath, requestRaw: requestRaw,
			mutate: func(authority *[sha256.Size]byte, _ *[sha256.Size]byte, _ *[]byte) {
				*authority = sha256.Sum256([]byte("spliced authority"))
			},
		},
		{
			name: "request digest echo", serverPin: pki.serverPin, wantDial: true,
			requestPath: schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath, requestRaw: requestRaw,
			mutate: func(_ *[sha256.Size]byte, requestDigest *[sha256.Size]byte, _ *[]byte) {
				*requestDigest = sha256.Sum256([]byte("spliced request"))
			},
		},
		{
			name: "response digest", serverPin: pki.serverPin, wantDial: true,
			requestPath: schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath, requestRaw: requestRaw,
			mutate: func(_ *[sha256.Size]byte, _ *[sha256.Size]byte, response *[]byte) {
				*response = []byte(`{"schema":"different"}`)
			},
		},
		{
			name: "unknown path", serverPin: pki.serverPin, wantDial: false,
			requestPath: "/v1/schema56/arbitrary", requestRaw: requestRaw,
		},
		{
			name: "noncanonical request", serverPin: pki.serverPin, wantDial: false,
			requestPath: schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath,
			requestRaw:  []byte("{\n\"schema\":\"w2cpay.schema56.external-controller.v1\"}"),
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			responseRaw := []byte(`{"schema":"w2cpay.schema56.external-controller.v1"}`)
			server := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestServer(
				t,
				pki,
				func(writer http.ResponseWriter, request *http.Request) {
					body, _ := io.ReadAll(request.Body)
					requestDigest := sha256.Sum256(body)
					authority := pki.authority
					wireResponse := append([]byte(nil), responseRaw...)
					responseDigestSource := append([]byte(nil), responseRaw...)
					if test.mutate != nil {
						test.mutate(&authority, &requestDigest, &wireResponse)
					}
					responseDigest := sha256.Sum256(responseDigestSource)
					writer.Header().Set("Content-Type", "application/json")
					writer.Header().Set(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader, hex.EncodeToString(authority[:]))
					writer.Header().Set(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader, hex.EncodeToString(requestDigest[:]))
					writer.Header().Set(schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeader, hex.EncodeToString(responseDigest[:]))
					writer.Header().Set("Content-Length", strconv.Itoa(len(wireResponse)))
					_, _ = writer.Write(wireResponse)
				},
			)
			defer server.Close()
			client, dialer := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestClient(t, pki, server, test.serverPin)
			if _, err := client.postCanonical(context.Background(), test.requestPath, test.requestRaw); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) {
				t.Fatalf("spliced result error = %v", err)
			}
			if got := dialer.calls.Load(); (got != 0) != test.wantDial {
				t.Fatalf("dial calls = %d, want dial %v", got, test.wantDial)
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPClientSerializesAndDrains(t *testing.T) {
	t.Parallel()
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	requestRaw := []byte(`{"schema":"w2cpay.schema56.external-controller.v1"}`)
	responseRaw := []byte(`{"status":"OK"}`)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	server := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestServer(
		t,
		pki,
		func(writer http.ResponseWriter, request *http.Request) {
			body, _ := io.ReadAll(request.Body)
			requestDigest := sha256.Sum256(body)
			once.Do(func() { close(entered) })
			<-release
			schema56PostgresExternalAdminPlaneProtocolHTTPWriteTestResponse(writer, pki.authority, requestDigest, responseRaw)
		},
	)
	defer server.Close()
	client, dialer := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestClient(t, pki, server, pki.serverPin)
	firstResult := make(chan error, 1)
	go func() {
		_, err := client.postCanonical(context.Background(), schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath, requestRaw)
		firstResult <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("first authenticated request did not reach controller")
	}
	if _, err := client.postCanonical(
		context.Background(),
		schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath,
		requestRaw,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) {
		t.Fatalf("concurrent request error = %v", err)
	}
	closeResult := make(chan error, 1)
	go func() { closeResult <- client.close(context.Background()) }()
	select {
	case err := <-closeResult:
		t.Fatalf("close completed before request drain: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	close(release)
	if err := <-firstResult; err != nil {
		t.Fatal(err)
	}
	if err := <-closeResult; err != nil {
		t.Fatal(err)
	}
	if dialer.calls.Load() != 1 {
		t.Fatalf("serialized client dial calls = %d", dialer.calls.Load())
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPClientRejectsInvalidConstruction(t *testing.T) {
	t.Parallel()
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	base := schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
		endpoint:                 "https://" + pki.serverName + ":443",
		serverName:               pki.serverName,
		serverLeafSPKISHA256:     pki.serverPin,
		externalAuthoritySHA256:  pki.authority,
		serverRoots:              pki.roots,
		clientCertificate:        pki.client,
		dialTimeout:              time.Second,
		tlsHandshakeTimeout:      time.Second,
		responseHeaderTimeout:    time.Second,
		maximumResponseHeaderRaw: 4096,
	}
	tests := []struct {
		name   string
		mutate func(*schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate)
	}{
		{name: "path", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate) {
			value.endpoint += "/controller"
		}},
		{name: "implicit port", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate) {
			value.endpoint = "https://" + pki.serverName
		}},
		{name: "IP server name", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate) {
			value.endpoint = "https://127.0.0.1:443"
			value.serverName = "127.0.0.1"
		}},
		{name: "zero server pin", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate) {
			value.serverLeafSPKISHA256 = [sha256.Size]byte{}
		}},
		{name: "zero authority", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate) {
			value.externalAuthoritySHA256 = [sha256.Size]byte{}
		}},
		{name: "no roots", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate) {
			value.serverRoots = nil
		}},
		{name: "server certificate as client", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate) {
			value.clientCertificate = pki.server
		}},
		{name: "oversized headers", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate) {
			value.maximumResponseHeaderRaw = schema56PostgresExternalAdminPlaneProtocolHTTPMaximumHeaders + 1
		}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			config := base
			test.mutate(&config)
			if client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(config); client != nil ||
				!errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) {
				t.Fatalf("invalid construction = client %v error %v", client, err)
			}
		})
	}
}

func schema56PostgresExternalAdminPlaneProtocolHTTPNewTestClient(
	t *testing.T,
	pki schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI,
	server *httptest.Server,
	serverPin [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate, *schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer) {
	t.Helper()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dialer := &schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer{address: server.Listener.Addr().String()}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
			endpoint:                 "https://" + net.JoinHostPort(pki.serverName, port),
			serverName:               pki.serverName,
			serverLeafSPKISHA256:     serverPin,
			externalAuthoritySHA256:  pki.authority,
			serverRoots:              pki.roots,
			clientCertificate:        pki.client,
			dialer:                   dialer,
			dialTimeout:              5 * time.Second,
			tlsHandshakeTimeout:      5 * time.Second,
			responseHeaderTimeout:    5 * time.Second,
			maximumResponseHeaderRaw: 4096,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return client, dialer
}

func schema56PostgresExternalAdminPlaneProtocolHTTPNewTestServer(
	t *testing.T,
	pki schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI,
	handler http.HandlerFunc,
) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = false
	server.TLS = &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{pki.server},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              pki.roots.Clone(),
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		Renegotiation:          tls.RenegotiateNever,
	}
	server.StartTLS()
	return server
}

func schema56PostgresExternalAdminPlaneProtocolHTTPWriteTestResponse(
	writer http.ResponseWriter,
	authority [sha256.Size]byte,
	requestDigest [sha256.Size]byte,
	responseRaw []byte,
) {
	responseDigest := sha256.Sum256(responseRaw)
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader, hex.EncodeToString(authority[:]))
	writer.Header().Set(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader, hex.EncodeToString(requestDigest[:]))
	writer.Header().Set(schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeader, hex.EncodeToString(responseDigest[:]))
	writer.Header().Set("Content-Length", strconv.Itoa(len(responseRaw)))
	_, _ = writer.Write(responseRaw)
}

func schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(
	t *testing.T,
) schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Schema56 protocol HTTP test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caRaw, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caRaw)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, name string, usage x509.ExtKeyUsage, dnsNames []string) tls.Certificate {
		key, keyErr := rsa.GenerateKey(rand.Reader, 2048)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			DNSNames:     append([]string(nil), dnsNames...),
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(12 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		raw, issueErr := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if issueErr != nil {
			t.Fatal(issueErr)
		}
		leaf, parseErr := x509.ParseCertificate(raw)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		return tls.Certificate{Certificate: [][]byte{raw, caRaw}, PrivateKey: key, Leaf: leaf}
	}
	server := issue(2, schema56PostgresExternalAdminPlaneProtocolHTTPTestServerName, x509.ExtKeyUsageServerAuth, []string{schema56PostgresExternalAdminPlaneProtocolHTTPTestServerName})
	client := issue(3, "schema56-migration-client", x509.ExtKeyUsageClientAuth, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	serverPin := sha256.Sum256(server.Leaf.RawSubjectPublicKeyInfo)
	return schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI{
		roots:      roots,
		server:     server,
		client:     client,
		serverPin:  serverPin,
		authority:  sha256.Sum256([]byte("schema56 external controller authority")),
		serverName: schema56PostgresExternalAdminPlaneProtocolHTTPTestServerName,
	}
}
