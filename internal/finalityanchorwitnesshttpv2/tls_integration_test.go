package finalityanchorwitnesshttpv2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

type witnessPKIV2 struct {
	roots          *x509.CertPool
	server         tls.Certificate
	mappedClient   tls.Certificate
	mappedLeaf     *x509.Certificate
	unmappedClient tls.Certificate
	wrongClient    tls.Certificate
}

func TestRealMutualTLSAndRawHTTPFramingV2(t *testing.T) {
	pki := makeWitnessPKIV2(t)
	fake := &fakeBackendV2{
		principal:      testPrincipalID,
		executeOutcome: backendOutcomeV2{kind: finalityanchorexactledgerv2.OutcomeUnavailableV2},
	}
	service, err := newPrincipalServiceV2(fake)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewPeerRegistryV2([]PeerBindingV2{{
		ClientLeafSPKISHA256: spkiPinV2(pki.mappedLeaf),
		Permissions:          PermitPrepareV2, Service: service,
	}})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	authority := net.JoinHostPort(testServerName, port)
	handler, err := NewHandlerV2(registry, DefaultHandlerConfigV2(authority, testServerName))
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := NewTLSConfigV2(testServerName, pki.server, pki.roots, registry)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := DefaultServerConfigV2(listener.Addr().String())
	server, err := NewServerV2(handler, tlsConfig, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		select {
		case <-serveDone:
		case <-time.After(3 * time.Second):
			_ = server.Close()
		}
	})

	requestRaw := canonicalPrepareRequestV2(t, "idem.http.real.tls")
	validClient := httpClientForPKIV2(t, listener.Addr().String(), pki.roots, pki.mappedClient, testServerName, tls.VersionTLS13, []string{"http/1.1"})
	response, err := postTLSV2(validClient, "https://"+authority+PreparePathV2, authority, requestRaw, nil)
	if err != nil {
		t.Fatalf("valid mTLS request: %v", err)
	}
	if !response.Close {
		t.Fatal("server did not force the authenticated HTTP/1.1 connection closed")
	}
	assertHTTPResponseV2(t, response, http.StatusServiceUnavailable, true)
	executeCalls, _ := fake.callCountsV2()
	if executeCalls != 1 {
		t.Fatalf("valid backend calls=%d", executeCalls)
	}

	response, err = postTLSV2(validClient, "https://"+authority+PreparePathV2, "other.example:8443", requestRaw, nil)
	if err != nil {
		t.Fatalf("Host mismatch request: %v", err)
	}
	assertHTTPResponseV2(t, response, http.StatusMisdirectedRequest, true)
	executeCalls, _ = fake.callCountsV2()
	if executeCalls != 1 {
		t.Fatalf("Host mismatch reached backend: calls=%d", executeCalls)
	}

	negativeClients := []struct {
		name        string
		certificate tls.Certificate
		serverName  string
		maxVersion  uint16
		nextProtos  []string
	}{
		{name: "no client certificate", serverName: testServerName, maxVersion: tls.VersionTLS13, nextProtos: []string{"http/1.1"}},
		{name: "unmapped client SPKI", certificate: pki.unmappedClient, serverName: testServerName, maxVersion: tls.VersionTLS13, nextProtos: []string{"http/1.1"}},
		{name: "wrong client CA", certificate: pki.wrongClient, serverName: testServerName, maxVersion: tls.VersionTLS13, nextProtos: []string{"http/1.1"}},
		{name: "TLS 1.2", certificate: pki.mappedClient, serverName: testServerName, maxVersion: tls.VersionTLS12, nextProtos: []string{"http/1.1"}},
		{name: "wrong SNI", certificate: pki.mappedClient, serverName: "other.example", maxVersion: tls.VersionTLS13, nextProtos: []string{"http/1.1"}},
		{name: "wrong ALPN", certificate: pki.mappedClient, serverName: testServerName, maxVersion: tls.VersionTLS13, nextProtos: []string{"h2"}},
	}
	for _, test := range negativeClients {
		t.Run(test.name, func(t *testing.T) {
			client := httpClientForPKIV2(t, listener.Addr().String(), pki.roots, test.certificate, test.serverName, test.maxVersion, test.nextProtos)
			response, requestErr := postTLSV2(client, "https://"+authority+PreparePathV2, authority, requestRaw, nil)
			if requestErr == nil {
				response.Body.Close()
				t.Fatal("invalid TLS peer unexpectedly reached HTTP")
			}
		})
	}
	executeCalls, _ = fake.callCountsV2()
	if executeCalls != 1 {
		t.Fatalf("TLS negatives reached backend: calls=%d", executeCalls)
	}

	t.Run("empty ALPN", func(t *testing.T) {
		beforeExecute, beforeResolve := fake.callCountsV2()
		emptyALPNConnection, emptyALPNErr := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			RootCAs: pki.roots, ServerName: testServerName,
			Certificates: []tls.Certificate{pki.mappedClient},
		})
		if emptyALPNErr == nil {
			_ = emptyALPNConnection.SetDeadline(time.Now().Add(2 * time.Second))
			emptyALPNRequest := "POST " + PreparePathV2 + " HTTP/1.1\r\n" +
				"Host: " + authority + "\r\nContent-Type: application/json\r\n" +
				"Content-Length: " + strconv.Itoa(len(requestRaw)) + "\r\n\r\n" + string(requestRaw)
			if _, writeErr := io.WriteString(emptyALPNConnection, emptyALPNRequest); writeErr != nil {
				var timeout net.Error
				if errors.As(writeErr, &timeout) && timeout.Timeout() {
					emptyALPNConnection.Close()
					t.Fatalf("empty-ALPN rejection timed out while writing: %v", writeErr)
				}
			} else {
				unexpected, readErr := http.ReadResponse(bufio.NewReader(emptyALPNConnection), &http.Request{Method: http.MethodPost})
				if readErr == nil {
					unexpected.Body.Close()
					emptyALPNConnection.Close()
					t.Fatalf("empty ALPN reached HTTP: status=%d", unexpected.StatusCode)
				}
				var timeout net.Error
				if errors.As(readErr, &timeout) && timeout.Timeout() {
					emptyALPNConnection.Close()
					t.Fatalf("empty-ALPN rejection timed out while reading: %v", readErr)
				}
			}
			emptyALPNConnection.Close()
		}
		afterExecute, afterResolve := fake.callCountsV2()
		if afterExecute != beforeExecute || afterResolve != beforeResolve {
			t.Fatalf("empty ALPN reached backend: execute=%d resolve=%d",
				afterExecute-beforeExecute, afterResolve-beforeResolve)
		}
	})

	connection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: pki.roots, ServerName: testServerName,
		Certificates: []tls.Certificate{pki.mappedClient}, NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("raw TLS dial: %v", err)
	}
	defer connection.Close()
	rawRequest := "POST " + PreparePathV2 + " HTTP/1.1\r\n" +
		"Host: " + authority + "\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(requestRaw)) + "\r\n\r\n" + string(requestRaw)
	if _, err = io.WriteString(connection, rawRequest); err != nil {
		t.Fatal(err)
	}
	rawResponse, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read raw duplicate-header response: %v", err)
	}
	assertHTTPResponseV2(t, rawResponse, http.StatusBadRequest, true)
	executeCalls, _ = fake.callCountsV2()
	if executeCalls != 1 {
		t.Fatalf("raw duplicate Content-Type reached backend: calls=%d", executeCalls)
	}

	malformedFraming := []struct {
		name    string
		request string
	}{
		{
			name: "content length plus transfer encoding",
			request: "POST " + PreparePathV2 + " HTTP/1.1\r\n" +
				"Host: " + authority + "\r\nContent-Type: application/json\r\n" +
				"Content-Length: " + strconv.Itoa(len(requestRaw)) + "\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n" +
				strconv.FormatInt(int64(len(requestRaw)), 16) + "\r\n" + string(requestRaw) + "\r\n0\r\n\r\n",
		},
		{
			name: "conflicting content lengths",
			request: "POST " + PreparePathV2 + " HTTP/1.1\r\n" +
				"Host: " + authority + "\r\nContent-Type: application/json\r\n" +
				"Content-Length: " + strconv.Itoa(len(requestRaw)) + "\r\n" +
				"Content-Length: " + strconv.Itoa(len(requestRaw)+1) + "\r\n\r\n" + string(requestRaw),
		},
	}
	for _, test := range malformedFraming {
		t.Run(test.name, func(t *testing.T) {
			beforeExecute, beforeResolve := fake.callCountsV2()
			malformedConnection, dialErr := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				RootCAs: pki.roots, ServerName: testServerName,
				Certificates: []tls.Certificate{pki.mappedClient}, NextProtos: []string{"http/1.1"},
			})
			if dialErr != nil {
				t.Fatalf("dial malformed framing case: %v", dialErr)
			}
			_ = malformedConnection.SetDeadline(time.Now().Add(2 * time.Second))
			if _, writeErr := io.WriteString(malformedConnection, test.request); writeErr != nil {
				malformedConnection.Close()
				t.Fatalf("write malformed framing case: %v", writeErr)
			}
			response, readErr := http.ReadResponse(bufio.NewReader(malformedConnection), &http.Request{Method: http.MethodPost})
			if readErr == nil {
				status := response.StatusCode
				response.Body.Close()
				if status < http.StatusBadRequest {
					malformedConnection.Close()
					t.Fatalf("malformed framing returned non-failure status=%d", status)
				}
			} else {
				var timeout net.Error
				if errors.As(readErr, &timeout) && timeout.Timeout() {
					malformedConnection.Close()
					t.Fatalf("malformed framing rejection timed out: %v", readErr)
				}
			}
			malformedConnection.Close()
			afterExecute, afterResolve := fake.callCountsV2()
			if afterExecute != beforeExecute || afterResolve != beforeResolve {
				t.Fatalf("malformed framing reached backend: execute=%d resolve=%d",
					afterExecute-beforeExecute, afterResolve-beforeResolve)
			}
		})
	}

	absoluteConnection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: pki.roots, ServerName: testServerName,
		Certificates: []tls.Certificate{pki.mappedClient}, NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("absolute-target TLS dial: %v", err)
	}
	absoluteRequest := "POST https://" + authority + PreparePathV2 + " HTTP/1.1\r\n" +
		"Host: " + authority + "\r\nContent-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(requestRaw)) + "\r\n\r\n" + string(requestRaw)
	if _, err = io.WriteString(absoluteConnection, absoluteRequest); err != nil {
		t.Fatal(err)
	}
	absoluteResponse, err := http.ReadResponse(bufio.NewReader(absoluteConnection), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read absolute-target response: %v", err)
	}
	assertHTTPResponseV2(t, absoluteResponse, http.StatusBadRequest, true)
	absoluteConnection.Close()
	executeCalls, _ = fake.callCountsV2()
	if executeCalls != 1 {
		t.Fatalf("absolute request target reached backend: calls=%d", executeCalls)
	}

	pipelineConnection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: pki.roots, ServerName: testServerName,
		Certificates: []tls.Certificate{pki.mappedClient}, NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("pipeline TLS dial: %v", err)
	}
	validRawRequest := "POST " + PreparePathV2 + " HTTP/1.1\r\n" +
		"Host: " + authority + "\r\nContent-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(requestRaw)) + "\r\n\r\n" + string(requestRaw)
	if _, err = io.WriteString(pipelineConnection, validRawRequest+validRawRequest); err != nil {
		t.Fatal(err)
	}
	_ = pipelineConnection.SetReadDeadline(time.Now().Add(2 * time.Second))
	pipelineReader := bufio.NewReader(pipelineConnection)
	pipelineResponse, err := http.ReadResponse(pipelineReader, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read first pipeline response: %v", err)
	}
	assertHTTPResponseV2(t, pipelineResponse, http.StatusServiceUnavailable, true)
	if second, secondErr := http.ReadResponse(pipelineReader, &http.Request{Method: http.MethodPost}); secondErr == nil {
		second.Body.Close()
		t.Fatal("server accepted a second pipelined request on the authenticated connection")
	}
	pipelineConnection.Close()
	executeCalls, _ = fake.callCountsV2()
	if executeCalls != 2 {
		t.Fatalf("pipeline backend calls=%d want=2 total (one valid HTTP client and one first pipeline request)", executeCalls)
	}
}

func TestTLSRegistryAndServerConstructorGuardsV2(t *testing.T) {
	pki := makeWitnessPKIV2(t)
	fake := &fakeBackendV2{principal: testPrincipalID}
	service, err := newPrincipalServiceV2(fake)
	if err != nil {
		t.Fatal(err)
	}
	validBinding := PeerBindingV2{
		ClientLeafSPKISHA256: spkiPinV2(pki.mappedLeaf),
		Permissions:          dataPlanePermissionsV2, Service: service,
	}
	registry, err := NewPeerRegistryV2([]PeerBindingV2{validBinding})
	if err != nil {
		t.Fatal(err)
	}
	invalidRegistries := [][]PeerBindingV2{
		nil,
		{{ClientLeafSPKISHA256: "bad", Permissions: PermitPrepareV2, Service: service}},
		{{ClientLeafSPKISHA256: validBinding.ClientLeafSPKISHA256, Service: service}},
		{{ClientLeafSPKISHA256: validBinding.ClientLeafSPKISHA256, Permissions: 0xff, Service: service}},
		{{ClientLeafSPKISHA256: validBinding.ClientLeafSPKISHA256, Permissions: allPermissionsV2, Service: service}},
		{validBinding, validBinding},
	}
	for index, bindings := range invalidRegistries {
		if _, err = NewPeerRegistryV2(bindings); !errors.Is(err, ErrConfigurationV2) {
			t.Fatalf("invalid registry %d error=%v", index, err)
		}
	}

	tlsConfig, err := NewTLSConfigV2(testServerName, pki.server, pki.roots, registry)
	if err != nil {
		t.Fatal(err)
	}
	if !validTLSConfigV2(tlsConfig) {
		t.Fatal("NewTLSConfigV2 returned a weak configuration")
	}
	state := tls.ConnectionState{
		Version: tls.VersionTLS13, ServerName: testServerName, NegotiatedProtocol: "http/1.1",
		VerifiedChains: [][]*x509.Certificate{{pki.mappedLeaf}},
	}
	if err = tlsConfig.VerifyConnection(state); err != nil {
		t.Fatalf("valid synthetic connection: %v", err)
	}
	state.ServerName = "other.example"
	if err = tlsConfig.VerifyConnection(state); !errors.Is(err, ErrPeerV2) {
		t.Fatalf("wrong SNI error=%v", err)
	}
	state.ServerName = testServerName
	state.VerifiedChains = [][]*x509.Certificate{{pki.unmappedClient.Leaf}}
	if err = tlsConfig.VerifyConnection(state); !errors.Is(err, ErrPeerV2) {
		t.Fatalf("unmapped SPKI error=%v", err)
	}
	if _, err = NewTLSConfigV2("invalid", pki.server, pki.roots, registry); !errors.Is(err, ErrConfigurationV2) {
		t.Fatalf("invalid TLS server name error=%v", err)
	}

	handler, leaf := handlerForBackendV2(t, fake, dataPlanePermissionsV2)
	_ = leaf
	serverConfig := DefaultServerConfigV2("127.0.0.1:0")
	if _, err = NewServerV2(handler, tlsConfig, serverConfig); err != nil {
		t.Fatalf("valid server config: %v", err)
	}
	v3Handler, err := NewHandlerV3(handler.registry, &fakeFencedMutationExecutorV3{}, handler.config)
	if err != nil {
		t.Fatalf("valid V3 handler: %v", err)
	}
	if _, err = NewServerV3(v3Handler, tlsConfig, serverConfig); err != nil {
		t.Fatalf("valid V3 server config: %v", err)
	}
	if _, err = NewServerV3(nil, tlsConfig, serverConfig); !errors.Is(err, ErrConfigurationV2) {
		t.Fatalf("nil V3 handler error=%v", err)
	}
	invalidServerConfigs := []ServerConfigV2{
		{},
		func() ServerConfigV2 {
			value := serverConfig
			value.WriteTimeout = handler.config.MutationTimeout
			return value
		}(),
		func() ServerConfigV2 {
			value := serverConfig
			value.ReadTimeout = time.Duration(math.MaxInt64)
			value.WriteTimeout = time.Duration(math.MaxInt64)
			return value
		}(),
		func() ServerConfigV2 { value := serverConfig; value.MaxHeaderBytes = 1024; return value }(),
	}
	for index, value := range invalidServerConfigs {
		if _, err = NewServerV2(handler, tlsConfig, value); !errors.Is(err, ErrConfigurationV2) {
			t.Fatalf("invalid server config %d error=%v", index, err)
		}
	}
	weakTLS := tlsConfig.Clone()
	weakTLS.SessionTicketsDisabled = false
	if _, err = NewServerV2(handler, weakTLS, serverConfig); !errors.Is(err, ErrConfigurationV2) {
		t.Fatalf("weak TLS accepted: %v", err)
	}
}

func postTLSV2(
	client *http.Client,
	url string,
	host string,
	body []byte,
	headers http.Header,
) (*http.Response, error) {
	request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Host = host
	request.Header.Set("Content-Type", "application/json")
	for name, values := range headers {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	return client.Do(request)
}

func assertHTTPResponseV2(t *testing.T, response *http.Response, status int, empty bool) {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != status || empty && len(body) != 0 {
		t.Fatalf("status=%d want=%d body=%q", response.StatusCode, status, body)
	}
}

func httpClientForPKIV2(
	t *testing.T,
	address string,
	roots *x509.CertPool,
	certificate tls.Certificate,
	serverName string,
	maxVersion uint16,
	nextProtos []string,
) *http.Client {
	t.Helper()
	certificates := []tls.Certificate(nil)
	if len(certificate.Certificate) != 0 {
		certificates = []tls.Certificate{certificate}
	}
	transport := &http.Transport{
		Proxy: nil, ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, MaxVersion: maxVersion,
			RootCAs: roots, ServerName: serverName, Certificates: certificates,
			NextProtos: append([]string(nil), nextProtos...),
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, address)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func makeWitnessPKIV2(t *testing.T) witnessPKIV2 {
	t.Helper()
	now := time.Now().UTC()
	caCert, caKey, caDER := issueCertificateV2(t, nil, nil, 1, "candidate-root", nil, true, now)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	server, _ := issueTLSCertificateV2(t, caCert, caKey, 2, testServerName, []string{testServerName}, false, now)
	mapped, mappedLeaf := issueTLSCertificateV2(t, caCert, caKey, 3, "mapped-client", nil, true, now)
	// Same subject name as the mapped certificate, but a different SPKI.
	unmapped, unmappedLeaf := issueTLSCertificateV2(t, caCert, caKey, 4, "mapped-client", nil, true, now)
	unmapped.Leaf = unmappedLeaf
	wrongCA, wrongKey, _ := issueCertificateV2(t, nil, nil, 5, "wrong-root", nil, true, now)
	wrongClient, _ := issueTLSCertificateV2(t, wrongCA, wrongKey, 6, "wrong-client", nil, true, now)
	_ = caDER
	return witnessPKIV2{
		roots: roots, server: server, mappedClient: mapped, mappedLeaf: mappedLeaf,
		unmappedClient: unmapped, wrongClient: wrongClient,
	}
}

func issueTLSCertificateV2(
	t *testing.T,
	issuer *x509.Certificate,
	issuerKey ed25519.PrivateKey,
	serial int64,
	commonName string,
	dnsNames []string,
	client bool,
	now time.Time,
) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: dnsNames,
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if client {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	parent := issuer
	signingKey := issuerKey
	if parent == nil {
		parent = template
		signingKey = privateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	chain := [][]byte{der}
	if issuer != nil {
		chain = append(chain, issuer.Raw)
	}
	return tls.Certificate{Certificate: chain, PrivateKey: privateKey, Leaf: leaf}, leaf
}

func issueCertificateV2(
	t *testing.T,
	issuer *x509.Certificate,
	issuerKey ed25519.PrivateKey,
	serial int64,
	commonName string,
	dnsNames []string,
	isCA bool,
	now time.Time,
) (*x509.Certificate, ed25519.PrivateKey, []byte) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: dnsNames,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	parent := issuer
	signingKey := issuerKey
	if parent == nil {
		parent = template
		signingKey = privateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, privateKey, der
}

func spkiPinV2(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}
