package finalityanchorwitnessdispatchv2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessclientv2"
)

type wireServerModeV2 string

const (
	wireDirectV2  wireServerModeV2 = "DIRECT"
	wireRecoverV2 wireServerModeV2 = "RECOVER"
)

type fixedWireDialerV2 struct {
	address string
}

func (dialer *fixedWireDialerV2) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var direct net.Dialer
	return direct.DialContext(ctx, network, dialer.address)
}

type wireServerFixtureV2 struct {
	listener        net.Listener
	config          *tls.Config
	mode            wireServerModeV2
	requestRaw      []byte
	resolveQueryRaw []byte
	recordRaw       []byte
	authority       string

	mu            sync.Mutex
	mutationCount int
	resolveCount  int
	errors        []error
	closed        bool
	wg            sync.WaitGroup
	mutationSeen  chan struct{}
	mutationOnce  sync.Once
}

func startWireServerFixtureV2(
	t *testing.T,
	listener net.Listener,
	fixture dispatchFixtureV2,
	mode wireServerModeV2,
) *wireServerFixtureV2 {
	t.Helper()
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(fixture.pki.ca)
	manifestFields, err := fixture.manifest.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	queryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.record.requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	server := &wireServerFixtureV2{
		listener: listener, mode: mode, requestRaw: fixture.record.requestRaw,
		resolveQueryRaw: queryRaw,
		recordRaw:       fixture.record.recordRaw, authority: manifestFields.HTTPSAuthority,
		mutationSeen: make(chan struct{}),
		config: &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{fixture.pki.server}, NextProtos: []string{"http/1.1"},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots,
		},
	}
	server.wg.Add(1)
	go func() {
		defer server.wg.Done()
		for {
			raw, err := listener.Accept()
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
			go server.handleV2(raw)
		}
	}()
	return server
}

func (server *wireServerFixtureV2) handleV2(raw net.Conn) {
	defer server.wg.Done()
	defer raw.Close()
	connection := tls.Server(raw, server.config.Clone())
	request, err := readWireRequestV2(bufio.NewReader(connection))
	if err != nil {
		server.addErrorV2(err)
		return
	}
	if request.host != server.authority {
		server.addErrorV2(fmt.Errorf("host=%q expected=%q", request.host, server.authority))
		return
	}
	switch request.path {
	case finalityanchorwitnessclientv2.PreparePathV2:
		server.mu.Lock()
		server.mutationCount++
		server.mu.Unlock()
		server.mutationOnce.Do(func() { close(server.mutationSeen) })
		if !bytes.Equal(request.body, server.requestRaw) {
			server.addErrorV2(errors.New("mutation body mismatch"))
			return
		}
		if server.mode == wireRecoverV2 {
			return
		}
		if err = writeWireReplyV2(connection, 200, server.recordRaw); err != nil {
			server.addErrorV2(err)
		}
	case finalityanchorwitnessclientv2.ResolvePathV2:
		server.mu.Lock()
		server.resolveCount++
		server.mu.Unlock()
		if server.mode != wireRecoverV2 {
			server.addErrorV2(errors.New("unexpected Resolve"))
			return
		}
		if !bytes.Equal(request.body, server.resolveQueryRaw) {
			server.addErrorV2(errors.New("Resolve query body mismatch"))
			return
		}
		if err = writeWireReplyV2(connection, 200, server.recordRaw); err != nil {
			server.addErrorV2(err)
		}
	default:
		server.addErrorV2(fmt.Errorf("unexpected path %q", request.path))
	}
}

func (server *wireServerFixtureV2) addErrorV2(err error) {
	server.mu.Lock()
	server.errors = append(server.errors, err)
	server.mu.Unlock()
}

func (server *wireServerFixtureV2) closeV2() {
	server.mu.Lock()
	server.closed = true
	server.mu.Unlock()
	_ = server.listener.Close()
	server.wg.Wait()
}

type wireRequestV2 struct {
	path string
	host string
	body []byte
}

func readWireRequestV2(reader *bufio.Reader) (wireRequestV2, error) {
	line, err := reader.ReadString('\n')
	if err != nil || !strings.HasSuffix(line, "\r\n") {
		return wireRequestV2{}, errors.New("request line truncated")
	}
	parts := strings.Split(strings.TrimSuffix(line, "\r\n"), " ")
	if len(parts) != 3 || parts[0] != "POST" || parts[2] != "HTTP/1.1" {
		return wireRequestV2{}, errors.New("request line invalid")
	}
	headers := map[string]string{}
	for {
		line, err = reader.ReadString('\n')
		if err != nil || !strings.HasSuffix(line, "\r\n") {
			return wireRequestV2{}, errors.New("request header truncated")
		}
		line = strings.TrimSuffix(line, "\r\n")
		if line == "" {
			break
		}
		colon := strings.Index(line, ": ")
		if colon <= 0 {
			return wireRequestV2{}, errors.New("request header invalid")
		}
		name := strings.ToLower(line[:colon])
		if _, exists := headers[name]; exists {
			return wireRequestV2{}, errors.New("duplicate request header")
		}
		headers[name] = line[colon+2:]
	}
	if headers["host"] == "" || headers["content-type"] != "application/json" ||
		headers["accept"] != "application/json" || headers["connection"] != "" || headers["transfer-encoding"] != "" {
		return wireRequestV2{}, errors.New("request security headers invalid")
	}
	length, err := strconv.Atoi(headers["content-length"])
	if err != nil || length <= 0 || length > finalityanchorwitnessclientv2.MaximumDocumentV2 {
		return wireRequestV2{}, errors.New("request content length invalid")
	}
	body := make([]byte, length)
	if _, err = io.ReadFull(reader, body); err != nil {
		return wireRequestV2{}, err
	}
	return wireRequestV2{path: parts[1], host: headers["host"], body: body}, nil
}

func writeWireReplyV2(writer io.Writer, status int, body []byte) error {
	reason := map[int]string{200: "OK", 404: "Not Found"}[status]
	head := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: %d\r\n",
		status, reason, len(body),
	)
	if status == 200 {
		head += "Content-Type: application/json\r\n"
	}
	head += "X-Content-Type-Options: nosniff\r\n\r\n"
	if _, err := io.WriteString(writer, head); err != nil {
		return err
	}
	_, err := writer.Write(body)
	return err
}

func TestConcreteBridgeMakesOneMutationWireAndBoundedResolveRecoveryV2(t *testing.T) {
	for _, test := range []struct {
		name           string
		mode           wireServerModeV2
		wantCompletion finalityanchorwitnessclientv2.CompletionV2
		wantResolve    int
	}{
		{"direct", wireDirectV2, finalityanchorwitnessclientv2.CompletionDirectV2, 0},
		{"recover EOF", wireRecoverV2, finalityanchorwitnessclientv2.CompletionRecoveredV2, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			authority := net.JoinHostPort("witness.test", strconv.Itoa(port))
			fixture := newDispatchFixtureV2(t, "witness.test", authority)
			server := startWireServerFixtureV2(t, listener, fixture, test.mode)
			t.Cleanup(server.closeV2)
			source := &sourceFixtureV2{endpoint: fixture.endpoint}
			dispatcher, err := NewDispatcherV2(source)
			if err != nil {
				t.Fatal(err)
			}
			var captured *concreteClientV2
			dispatcher.buildClient = func(config finalityanchorwitnessclientv2.ConfigV2) (dispatchClientV2, error) {
				config.Dialer = &fixedWireDialerV2{address: listener.Addr().String()}
				built, buildErr := buildConcreteClientV2(config)
				if buildErr == nil {
					captured, _ = built.(*concreteClientV2)
				}
				return built, buildErr
			}
			callerCtx, cancelCaller := context.WithCancel(context.Background())
			if test.mode != wireRecoverV2 {
				defer cancelCaller()
			}
			type dispatchResultV2 struct {
				observation DispatchObservationV2
				err         error
			}
			resultChannel := make(chan dispatchResultV2, 1)
			go func() {
				observation, dispatchErr := dispatcher.Dispatch(callerCtx, fixture.creation)
				resultChannel <- dispatchResultV2{observation: observation, err: dispatchErr}
			}()
			if test.mode == wireRecoverV2 {
				<-server.mutationSeen
				cancelCaller()
			}
			result := <-resultChannel
			observation, err := result.observation, result.err
			if err != nil {
				t.Fatal(err)
			}
			fields, err := observation.FieldsV2()
			if err != nil || fields.Completion != string(test.wantCompletion) {
				t.Fatalf("completion=%q err=%v", fields.Completion, err)
			}
			if captured == nil {
				t.Fatal("concrete client was not captured")
			}
			if _, closedErr := captured.client.Prepare(context.Background(), fixture.record.requestRaw); finalityanchorwitnessclientv2.ClassOfV2(closedErr) != finalityanchorwitnessclientv2.FailureClosedV2 {
				t.Fatalf("concrete client remained open: %v", closedErr)
			}
			server.closeV2()
			server.mu.Lock()
			mutationCount, resolveCount := server.mutationCount, server.resolveCount
			serverErrors := append([]error(nil), server.errors...)
			server.mu.Unlock()
			if mutationCount != 1 || resolveCount != test.wantResolve || len(serverErrors) != 0 {
				t.Fatalf("mutation=%d resolve=%d errors=%v", mutationCount, resolveCount, serverErrors)
			}
		})
	}
}
