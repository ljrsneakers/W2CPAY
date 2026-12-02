package finalityanchorwitnessclientv2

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
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type clientPKIV2 struct {
	roots      *x509.CertPool
	server     tls.Certificate
	serverLeaf *x509.Certificate
	client     tls.Certificate
}

type testRequestV2 struct {
	path, host string
	body       []byte
}

type testReplyV2 struct {
	status int
	body   []byte
	drop   bool
	wait   <-chan struct{}
}

type rawTLSServerV2 struct {
	listener net.Listener
	config   *tls.Config
	handler  func(testRequestV2) testReplyV2
	wg       sync.WaitGroup
	mu       sync.Mutex
	paths    []string
	errors   []error
	closed   bool
}

func startRawTLSServerV2(t *testing.T, pki clientPKIV2, handler func(testRequestV2) testReplyV2) *rawTLSServerV2 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &rawTLSServerV2{
		listener: listener, handler: handler,
		config: &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{pki.server}, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: pki.roots.Clone(), NextProtos: []string{"http/1.1"},
			SessionTicketsDisabled: true,
		},
	}
	server.wg.Add(1)
	go server.serveV2()
	t.Cleanup(func() {
		server.closeV2()
		server.mu.Lock()
		defer server.mu.Unlock()
		for _, serveErr := range server.errors {
			t.Errorf("raw TLS server: %v", serveErr)
		}
	})
	return server
}

func (server *rawTLSServerV2) serveV2() {
	defer server.wg.Done()
	for {
		connection, err := server.listener.Accept()
		if err != nil {
			server.mu.Lock()
			closed := server.closed
			server.mu.Unlock()
			if !closed {
				server.addErrorV2(err)
			}
			return
		}
		server.wg.Add(1)
		go func() {
			defer server.wg.Done()
			server.handleV2(connection)
		}()
	}
}

func (server *rawTLSServerV2) handleV2(raw net.Conn) {
	server.mu.Lock()
	tlsConfig := server.config.Clone()
	server.mu.Unlock()
	connection := tls.Server(raw, tlsConfig)
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if err := connection.Handshake(); err != nil {
		return
	}
	request, err := readTestRequestV2(bufio.NewReader(connection))
	if err != nil {
		server.addErrorV2(err)
		return
	}
	server.mu.Lock()
	server.paths = append(server.paths, request.path)
	server.mu.Unlock()
	reply := server.handler(request)
	if reply.wait != nil {
		<-reply.wait
	}
	if reply.drop {
		return
	}
	if err = writeTestReplyV2(connection, reply.status, reply.body); err != nil {
		server.addErrorV2(err)
	}
}

func (server *rawTLSServerV2) mutateTLSConfigV2(mutate func(*tls.Config)) {
	server.mu.Lock()
	defer server.mu.Unlock()
	mutate(server.config)
}

func (server *rawTLSServerV2) addErrorV2(err error) {
	server.mu.Lock()
	server.errors = append(server.errors, err)
	server.mu.Unlock()
}

func (server *rawTLSServerV2) closeV2() {
	server.mu.Lock()
	if !server.closed {
		server.closed = true
		_ = server.listener.Close()
	}
	server.mu.Unlock()
	server.wg.Wait()
}

func (server *rawTLSServerV2) pathSnapshotV2() []string {
	server.mu.Lock()
	defer server.mu.Unlock()
	return append([]string(nil), server.paths...)
}

func readTestRequestV2(reader *bufio.Reader) (testRequestV2, error) {
	line, err := reader.ReadString('\n')
	if err != nil || !strings.HasSuffix(line, "\r\n") {
		return testRequestV2{}, errors.New("request line truncated")
	}
	parts := strings.Split(strings.TrimSuffix(line, "\r\n"), " ")
	if len(parts) != 3 || parts[0] != "POST" || parts[2] != "HTTP/1.1" {
		return testRequestV2{}, errors.New("request line invalid")
	}
	headers := map[string]string{}
	for {
		line, err = reader.ReadString('\n')
		if err != nil || !strings.HasSuffix(line, "\r\n") {
			return testRequestV2{}, errors.New("request header truncated")
		}
		line = strings.TrimSuffix(line, "\r\n")
		if line == "" {
			break
		}
		colon := strings.Index(line, ": ")
		if colon <= 0 {
			return testRequestV2{}, errors.New("request header invalid")
		}
		name := strings.ToLower(line[:colon])
		if _, exists := headers[name]; exists {
			return testRequestV2{}, errors.New("duplicate request header")
		}
		headers[name] = line[colon+2:]
	}
	if headers["host"] == "" || headers["content-type"] != "application/json" ||
		headers["accept"] != "application/json" || headers["connection"] != "" || headers["transfer-encoding"] != "" {
		return testRequestV2{}, errors.New("request security headers invalid")
	}
	length, err := strconv.Atoi(headers["content-length"])
	if err != nil || length <= 0 || length > MaximumDocumentV2 {
		return testRequestV2{}, errors.New("request content length invalid")
	}
	body := make([]byte, length)
	if _, err = io.ReadFull(reader, body); err != nil {
		return testRequestV2{}, err
	}
	return testRequestV2{path: parts[1], host: headers["host"], body: body}, nil
}

func writeTestReplyV2(writer io.Writer, status int, body []byte) error {
	reason := map[int]string{200: "OK", 404: "Not Found", 409: "Conflict", 410: "Gone", 500: "Internal Server Error", 503: "Service Unavailable"}[status]
	if reason == "" {
		reason = "Status"
	}
	head := fmt.Sprintf("HTTP/1.1 %d %s\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: %d\r\n", status, reason, len(body))
	if status == 200 {
		head += "Content-Type: application/json\r\n"
	}
	head += "X-Content-Type-Options: nosniff\r\n\r\n"
	if err := writeAllV2(writer, []byte(head)); err != nil {
		return err
	}
	return writeAllV2(writer, body)
}

func clientForRawServerV2(t *testing.T, pki clientPKIV2, server *rawTLSServerV2) *ClientV2 {
	t.Helper()
	config := configForRawServerV2(pki, server)
	client, err := NewClientV2(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Shutdown(context.Background()) })
	return client
}

func configForRawServerV2(pki clientPKIV2, server *rawTLSServerV2) ConfigV2 {
	port := server.listener.Addr().(*net.TCPAddr).Port
	config := DefaultConfigV2(
		fmt.Sprintf("https://witness.example:%d", port), "witness.example",
		spkiDigestClientV2(pki.serverLeaf), testPrincipalIDV2,
	)
	config.RootCAs = pki.roots.Clone()
	config.ClientCertificate = pki.client
	config.ResolveBackoff = time.Millisecond
	config.ResolveAttemptTimeout = time.Second
	config.ResolveBudget = 3 * time.Second
	config.MutationTimeout = 3 * time.Second
	address := server.listener.Addr().String()
	config.Dialer = dialerFuncV2(func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, address)
	})
	return config
}

func TestRawTLSDirectAndExplicitResolveV2(t *testing.T) {
	requestRaw, recordRaw := exactRecordFixtureV2(t)
	pki := makeClientPKIV2(t)
	server := startRawTLSServerV2(t, pki, func(request testRequestV2) testReplyV2 {
		return testReplyV2{status: 200, body: recordRaw}
	})
	client := clientForRawServerV2(t, pki, server)
	result, err := client.Prepare(context.Background(), requestRaw)
	assertResultV2(t, result, err, CompletionDirectV2, recordRaw)
	result, err = client.Resolve(context.Background(), requestRaw)
	assertResultV2(t, result, err, CompletionRecoveredV2, recordRaw)
	paths := server.pathSnapshotV2()
	if len(paths) != 2 || paths[0] != PreparePathV2 || paths[1] != ResolvePathV2 {
		t.Fatalf("paths=%v", paths)
	}
}

func TestMutationEOFRecoversOnceAndCanceledCallerDoesNotStopResolveV2(t *testing.T) {
	requestRaw, recordRaw := exactRecordFixtureV2(t)
	pki := makeClientPKIV2(t)
	mutationRead := make(chan struct{})
	releaseMutation := make(chan struct{})
	var signal sync.Once
	var release sync.Once
	server := startRawTLSServerV2(t, pki, func(request testRequestV2) testReplyV2 {
		if request.path == PreparePathV2 {
			signal.Do(func() { close(mutationRead) })
			return testReplyV2{drop: true, wait: releaseMutation}
		}
		return testReplyV2{status: 200, body: recordRaw}
	})
	t.Cleanup(func() { release.Do(func() { close(releaseMutation) }) })
	client := clientForRawServerV2(t, pki, server)
	ctx, cancel := context.WithCancel(context.Background())
	type resultPairV2 struct {
		result ResultV2
		err    error
	}
	done := make(chan resultPairV2, 1)
	go func() {
		result, err := client.Prepare(ctx, requestRaw)
		done <- resultPairV2{result: result, err: err}
	}()
	select {
	case <-mutationRead:
	case <-time.After(3 * time.Second):
		t.Fatal("mutation was not read")
	}
	cancel()
	release.Do(func() { close(releaseMutation) })
	select {
	case pair := <-done:
		assertResultV2(t, pair.result, pair.err, CompletionRecoveredV2, recordRaw)
	case <-time.After(5 * time.Second):
		t.Fatal("detached Resolve did not finish")
	}
	paths := server.pathSnapshotV2()
	if len(paths) != 2 || paths[0] != PreparePathV2 || paths[1] != ResolvePathV2 {
		t.Fatalf("mutation was retried or Resolve missing: %v", paths)
	}
}

func TestResolveOnlyRetriesAndMutationInvariantFailuresV2(t *testing.T) {
	requestRaw, recordRaw := exactRecordFixtureV2(t)
	pki := makeClientPKIV2(t)
	var mu sync.Mutex
	resolveCalls := 0
	server := startRawTLSServerV2(t, pki, func(request testRequestV2) testReplyV2 {
		if request.path == PreparePathV2 {
			return testReplyV2{status: 503}
		}
		mu.Lock()
		defer mu.Unlock()
		resolveCalls++
		if resolveCalls == 1 {
			return testReplyV2{status: 503}
		}
		return testReplyV2{status: 200, body: recordRaw}
	})
	client := clientForRawServerV2(t, pki, server)
	result, err := client.Prepare(context.Background(), requestRaw)
	assertResultV2(t, result, err, CompletionRecoveredV2, recordRaw)
	paths := server.pathSnapshotV2()
	if strings.Join(paths, ",") != PreparePathV2+","+ResolvePathV2+","+ResolvePathV2 {
		t.Fatalf("paths=%v", paths)
	}

	badServer := startRawTLSServerV2(t, pki, func(testRequestV2) testReplyV2 {
		return testReplyV2{status: 200, body: []byte("{}")}
	})
	badClient := clientForRawServerV2(t, pki, badServer)
	if _, err = badClient.Prepare(context.Background(), requestRaw); ClassOfV2(err) != FailureCanonicalV2 {
		t.Fatalf("noncanonical Record=%v", err)
	}
	if paths = badServer.pathSnapshotV2(); len(paths) != 1 || paths[0] != PreparePathV2 {
		t.Fatalf("bad 200 was concealed by Resolve: %v", paths)
	}
}

func TestRecoveryNotFoundIsNeverTerminalOrMutationRetryV2(t *testing.T) {
	requestRaw, recordRaw := exactRecordFixtureV2(t)
	pki := makeClientPKIV2(t)
	var mu sync.Mutex
	resolveCalls := 0
	server := startRawTLSServerV2(t, pki, func(request testRequestV2) testReplyV2 {
		if request.path == PreparePathV2 {
			return testReplyV2{drop: true}
		}
		mu.Lock()
		defer mu.Unlock()
		resolveCalls++
		if resolveCalls == 1 {
			return testReplyV2{status: 404}
		}
		return testReplyV2{status: 200, body: recordRaw}
	})
	client := clientForRawServerV2(t, pki, server)
	result, err := client.Prepare(context.Background(), requestRaw)
	assertResultV2(t, result, err, CompletionRecoveredV2, recordRaw)
	paths := server.pathSnapshotV2()
	if strings.Join(paths, ",") != PreparePathV2+","+ResolvePathV2+","+ResolvePathV2 {
		t.Fatalf("404 ended recovery or mutation was retried: %v", paths)
	}

	alwaysMissing := startRawTLSServerV2(t, pki, func(request testRequestV2) testReplyV2 {
		if request.path == PreparePathV2 {
			return testReplyV2{drop: true}
		}
		return testReplyV2{status: 404}
	})
	missingClient := clientForRawServerV2(t, pki, alwaysMissing)
	if _, err = missingClient.Prepare(context.Background(), requestRaw); ClassOfV2(err) != FailureUnknownCommitV2 {
		t.Fatalf("recovery 404 class=%s err=%v", ClassOfV2(err), err)
	}
	paths = alwaysMissing.pathSnapshotV2()
	if len(paths) != 1+int(missingClient.config.resolveMaxAttempts) || paths[0] != PreparePathV2 {
		t.Fatalf("recovery 404 attempt paths=%v", paths)
	}
	for _, path := range paths[1:] {
		if path != ResolvePathV2 {
			t.Fatalf("recovery 404 retried mutation: %v", paths)
		}
	}
	if _, err = missingClient.Resolve(context.Background(), requestRaw); ClassOfV2(err) != FailureNotFoundV2 {
		t.Fatalf("explicit Resolve 404 class=%s err=%v", ClassOfV2(err), err)
	}
}

func TestExactStatusClassificationV2(t *testing.T) {
	requestRaw, _ := exactRecordFixtureV2(t)
	pki := makeClientPKIV2(t)
	for _, test := range []struct {
		name   string
		status int
		class  FailureClassV2
	}{
		{name: "conflict", status: 409, class: FailureConflictV2},
		{name: "gone", status: 410, class: FailureGoneV2},
		{name: "unexpected client status", status: 400, class: FailureProtocolV2},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := startRawTLSServerV2(t, pki, func(testRequestV2) testReplyV2 {
				return testReplyV2{status: test.status}
			})
			client := clientForRawServerV2(t, pki, server)
			if _, err := client.Prepare(context.Background(), requestRaw); ClassOfV2(err) != test.class {
				t.Fatalf("class=%s want=%s err=%v", ClassOfV2(err), test.class, err)
			}
			if paths := server.pathSnapshotV2(); len(paths) != 1 || paths[0] != PreparePathV2 {
				t.Fatalf("unexpected recovery: %v", paths)
			}
		})
	}
	for _, test := range []struct {
		name   string
		status int
		class  FailureClassV2
	}{
		{name: "resolve conflict", status: 409, class: FailureConflictV2},
		{name: "resolve gone", status: 410, class: FailureGoneV2},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := startRawTLSServerV2(t, pki, func(request testRequestV2) testReplyV2 {
				if request.path == PreparePathV2 {
					return testReplyV2{status: 500}
				}
				return testReplyV2{status: test.status}
			})
			client := clientForRawServerV2(t, pki, server)
			if _, err := client.Prepare(context.Background(), requestRaw); ClassOfV2(err) != test.class {
				t.Fatalf("class=%s want=%s err=%v", ClassOfV2(err), test.class, err)
			}
			paths := server.pathSnapshotV2()
			if len(paths) != 2 || paths[0] != PreparePathV2 || paths[1] != ResolvePathV2 {
				t.Fatalf("paths=%v", paths)
			}
		})
	}
}

func TestCompleteRecordBindingFailureDoesNotResolveV2(t *testing.T) {
	requestRaw, recordRaw := exactRecordFixtureV2(t)
	pki := makeClientPKIV2(t)
	server := startRawTLSServerV2(t, pki, func(testRequestV2) testReplyV2 {
		return testReplyV2{status: 200, body: recordRaw}
	})
	client := clientForRawServerV2(t, pki, server)
	client.config.principalID = "principal.wrong.v2"
	if _, err := client.Prepare(context.Background(), requestRaw); ClassOfV2(err) != FailureBindingV2 {
		t.Fatalf("binding=%v", err)
	}
	paths := server.pathSnapshotV2()
	if len(paths) != 1 || paths[0] != PreparePathV2 {
		t.Fatalf("binding failure concealed by Resolve: %v", paths)
	}
}

func TestTLSWrongPinFailsBeforeHTTPV2(t *testing.T) {
	requestRaw, _ := exactRecordFixtureV2(t)
	pki := makeClientPKIV2(t)
	server := startRawTLSServerV2(t, pki, func(testRequestV2) testReplyV2 {
		return testReplyV2{status: 500}
	})
	config := configForRawServerV2(pki, server)
	config.ServerLeafSPKISHA256 = testDigestV2([]byte("wrong-server-spki"))
	client, err := NewClientV2(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Prepare(context.Background(), requestRaw); ClassOfV2(err) != FailureTLSV2 {
		t.Fatalf("TLS=%v", err)
	}
	if paths := server.pathSnapshotV2(); len(paths) != 0 {
		t.Fatalf("HTTP reached after pin failure: %v", paths)
	}
}

func TestRealTLSIdentityAndProtocolNegativesV2(t *testing.T) {
	requestRaw, _ := exactRecordFixtureV2(t)
	for _, test := range []struct {
		name   string
		mutate func(*ConfigV2, *rawTLSServerV2)
	}{
		{name: "wrong SNI", mutate: func(config *ConfigV2, server *rawTLSServerV2) {
			port := server.listener.Addr().(*net.TCPAddr).Port
			config.Endpoint = fmt.Sprintf("https://other.example:%d", port)
			config.ServerName = "other.example"
		}},
		{name: "wrong CA", mutate: func(config *ConfigV2, _ *rawTLSServerV2) {
			config.RootCAs = x509.NewCertPool()
		}},
		{name: "h2 ALPN", mutate: func(_ *ConfigV2, server *rawTLSServerV2) {
			server.mutateTLSConfigV2(func(config *tls.Config) { config.NextProtos = []string{"h2"} })
		}},
		{name: "empty ALPN", mutate: func(_ *ConfigV2, server *rawTLSServerV2) {
			server.mutateTLSConfigV2(func(config *tls.Config) { config.NextProtos = nil })
		}},
		{name: "TLS12", mutate: func(_ *ConfigV2, server *rawTLSServerV2) {
			server.mutateTLSConfigV2(func(config *tls.Config) {
				config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			pki := makeClientPKIV2(t)
			server := startRawTLSServerV2(t, pki, func(testRequestV2) testReplyV2 { return testReplyV2{status: 500} })
			config := configForRawServerV2(pki, server)
			test.mutate(&config, server)
			client, err := NewClientV2(config)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = client.Prepare(context.Background(), requestRaw); ClassOfV2(err) != FailureTLSV2 {
				t.Fatalf("TLS class=%s err=%v", ClassOfV2(err), err)
			}
			if paths := server.pathSnapshotV2(); len(paths) != 0 {
				t.Fatalf("HTTP reached after TLS failure: %v", paths)
			}
		})
	}
	t.Run("untrusted client certificate", func(t *testing.T) {
		pki := makeClientPKIV2(t)
		other := makeClientPKIV2(t)
		server := startRawTLSServerV2(t, pki, func(testRequestV2) testReplyV2 { return testReplyV2{status: 500} })
		config := configForRawServerV2(pki, server)
		config.ClientCertificate = other.client
		client, err := NewClientV2(config)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Prepare(context.Background(), requestRaw)
		class := ClassOfV2(err)
		if class != FailureTLSV2 && class != FailureUnknownCommitV2 {
			t.Fatalf("mTLS class=%s err=%v", class, err)
		}
		if paths := server.pathSnapshotV2(); len(paths) != 0 {
			t.Fatalf("untrusted client reached HTTP: %v", paths)
		}
	})
}

func TestRecoveryTLSFailureRemainsUnknownAndMutationStaysOnceV2(t *testing.T) {
	requestRaw, _ := exactRecordFixtureV2(t)
	goodPKI := makeClientPKIV2(t)
	badPKI := makeClientPKIV2(t)
	goodServer := startRawTLSServerV2(t, goodPKI, func(testRequestV2) testReplyV2 {
		return testReplyV2{drop: true}
	})
	badServer := startRawTLSServerV2(t, badPKI, func(testRequestV2) testReplyV2 {
		return testReplyV2{status: 500}
	})
	config := configForRawServerV2(goodPKI, goodServer)
	goodAddress, badAddress := goodServer.listener.Addr().String(), badServer.listener.Addr().String()
	var mu sync.Mutex
	dials := 0
	config.Dialer = dialerFuncV2(func(ctx context.Context, network, _ string) (net.Conn, error) {
		mu.Lock()
		dials++
		current := dials
		mu.Unlock()
		address := badAddress
		if current == 1 {
			address = goodAddress
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, address)
	})
	client, err := NewClientV2(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Prepare(context.Background(), requestRaw); ClassOfV2(err) != FailureUnknownCommitV2 {
		t.Fatalf("recovery TLS class=%s err=%v", ClassOfV2(err), err)
	}
	if paths := goodServer.pathSnapshotV2(); len(paths) != 1 || paths[0] != PreparePathV2 {
		t.Fatalf("mutation count/path=%v", paths)
	}
	if paths := badServer.pathSnapshotV2(); len(paths) != 0 {
		t.Fatalf("bad TLS reached HTTP: %v", paths)
	}
}

func TestLimiterAndShutdownCoverInFlightRecoveryV2(t *testing.T) {
	requestRaw, recordRaw := exactRecordFixtureV2(t)
	pki := makeClientPKIV2(t)
	resolveRead := make(chan struct{})
	releaseResolve := make(chan struct{})
	var once sync.Once
	var release sync.Once
	server := startRawTLSServerV2(t, pki, func(request testRequestV2) testReplyV2 {
		if request.path == PreparePathV2 {
			return testReplyV2{drop: true}
		}
		once.Do(func() { close(resolveRead) })
		return testReplyV2{status: 200, body: recordRaw, wait: releaseResolve}
	})
	t.Cleanup(func() { release.Do(func() { close(releaseResolve) }) })
	config := configForRawServerV2(pki, server)
	config.MaxInFlight = 1
	client, err := NewClientV2(config)
	if err != nil {
		t.Fatal(err)
	}
	type resultPairV2 struct {
		result ResultV2
		err    error
	}
	done := make(chan resultPairV2, 1)
	go func() {
		result, callErr := client.Prepare(context.Background(), requestRaw)
		done <- resultPairV2{result: result, err: callErr}
	}()
	select {
	case <-resolveRead:
	case <-time.After(3 * time.Second):
		t.Fatal("Resolve did not start")
	}
	if _, err = client.Resolve(context.Background(), requestRaw); ClassOfV2(err) != FailureLimitedV2 {
		t.Fatalf("recovery did not retain permit: %v", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	if err = client.Shutdown(shutdownCtx); ClassOfV2(err) != FailureUnavailableV2 {
		t.Fatalf("Shutdown did not wait: %v", err)
	}
	cancel()
	release.Do(func() { close(releaseResolve) })
	pair := <-done
	assertResultV2(t, pair.result, pair.err, CompletionRecoveredV2, recordRaw)
	if err = client.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func assertResultV2(t *testing.T, result ResultV2, err error, completion CompletionV2, raw []byte) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	gotCompletion, err := result.CompletionV2()
	if err != nil || gotCompletion != completion {
		t.Fatalf("completion=%s err=%v", gotCompletion, err)
	}
	got, err := result.CanonicalCopyV2()
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("raw exact=%t err=%v", bytes.Equal(got, raw), err)
	}
	if _, err = result.RecordV2(); err != nil {
		t.Fatal(err)
	}
}

func makeClientPKIV2(t *testing.T) clientPKIV2 {
	t.Helper()
	now := time.Now().UTC()
	ca, caKey := issueClientCertificateV2(t, nil, nil, 1, "client-test-ca", nil, true, false, now)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	server, serverLeaf := issueClientTLSCertificateV2(t, ca, caKey, 2, "witness.example", []string{"witness.example"}, false, now)
	client, _ := issueClientTLSCertificateV2(t, ca, caKey, 3, "client", nil, true, now)
	return clientPKIV2{roots: roots, server: server, serverLeaf: serverLeaf, client: client}
}

func issueClientTLSCertificateV2(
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
	certificate, privateKey := issueClientCertificateV2(t, issuer, issuerKey, serial, commonName, dnsNames, false, client, now)
	chain := [][]byte{certificate.Raw}
	if issuer != nil {
		chain = append(chain, issuer.Raw)
	}
	return tls.Certificate{Certificate: chain, PrivateKey: privateKey, Leaf: certificate}, certificate
}

func issueClientCertificateV2(
	t *testing.T,
	issuer *x509.Certificate,
	issuerKey ed25519.PrivateKey,
	serial int64,
	commonName string,
	dnsNames []string,
	isCA bool,
	client bool,
	now time.Time,
) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: dnsNames,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	} else if client {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	parent, signingKey := issuer, issuerKey
	if parent == nil {
		parent, signingKey = template, privateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, privateKey
}

func spkiDigestClientV2(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}
