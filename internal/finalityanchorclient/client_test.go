package finalityanchorclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

type resolverFunc func(context.Context, string, string) ([]net.IP, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, n, h string) ([]net.IP, error) {
	return f(ctx, n, h)
}

type dialerFunc func(context.Context, string, string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	return f(ctx, n, a)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testConfig() Config {
	return Config{Endpoint: "https://witness.example", ServerName: "witness.example", ServerSPKISHA256: digest([]byte("spki")), RootCAs: x509.NewCertPool(), ClientCertificate: tls.Certificate{Certificate: [][]byte{{1}}, PrivateKey: struct{}{}}, Resolver: resolverFunc(func(context.Context, string, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil }), Dialer: dialerFunc(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }), Timeout: 5 * time.Second}
}
func evidence() []byte { return []byte(`{"epoch":2}`) }
func requestRaw(t *testing.T, id string) []byte {
	t.Helper()
	e := evidence()
	raw, err := CanonicalRequestV1(RequestV1{Schema: RequestSchemaV1, RequestID: id, IdempotencyKey: "idem.primary", ExpectedCheckpointSHA256: digest([]byte("checkpoint")), EvidenceSHA256: digest(e), Evidence: e})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func responseRaw(id string) string {
	e := evidence()
	return `{"schema":"` + ResponseSchemaV1 + `","request_id":"` + id + `","status":"OK","evidence_sha256":"` + digest(e) + `","evidence":` + string(e) + `}`
}
func mockClient(handler roundTripFunc) *Client {
	endpoint, _ := url.Parse("https://witness.example:443")
	return &Client{endpoint: endpoint, http: &http.Client{Transport: handler, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fail(FailureHTTP) }}}
}

func TestNewConfigurationAndIPv4Policy(t *testing.T) {
	client, err := New(testConfig())
	if err != nil || client == nil {
		t.Fatal(err)
	}
	bad := testConfig()
	bad.Endpoint = "http://witness.example"
	if _, err = New(bad); ClassOf(err) != FailureConfig {
		t.Fatal("http accepted")
	}
	bad = testConfig()
	bad.Endpoint = "https://127.0.0.1"
	bad.ServerName = "127.0.0.1"
	if _, err = New(bad); ClassOf(err) != FailureConfig {
		t.Fatal("ip hostname accepted")
	}
	bad = testConfig()
	bad.Timeout = 31 * time.Second
	if _, err = New(bad); ClassOf(err) != FailureConfig {
		t.Fatal("timeout accepted")
	}
	allowed := []string{"8.8.8.8", "1.1.1.1"}
	for _, value := range allowed {
		if !publicIPv4(netip.MustParseAddr(value)) {
			t.Fatalf("public rejected %s", value)
		}
	}
	blocked := []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.1.1", "192.0.2.1", "198.18.0.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "::1", "2001:4860:4860::8888"}
	for _, value := range blocked {
		if publicIPv4(netip.MustParseAddr(value)) {
			t.Fatalf("unsafe accepted %s", value)
		}
	}
}
func TestPrepareFinalizeLatestStrictResponses(t *testing.T) {
	calls := 0
	client := mockClient(func(request *http.Request) (*http.Response, error) {
		calls++
		id := "request.primary"
		if request.Method == http.MethodGet {
			id = "latest.primary"
		} else {
			raw, _ := io.ReadAll(request.Body)
			parsed, err := parseRequest(raw)
			if err != nil {
				t.Fatal(err)
			}
			id = parsed.RequestID
			if request.Header.Get("Content-Type") != "application/json" {
				t.Fatal("missing content type")
			}
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(responseRaw(id)))}, nil
	})
	ctx := context.Background()
	if value, err := client.Prepare(ctx, requestRaw(t, "request.primary")); err != nil || value.RequestID != "request.primary" {
		t.Fatalf("prepare %v", err)
	}
	if _, err := client.Finalize(ctx, requestRaw(t, "request.primary")); err != nil {
		t.Fatal(err)
	}
	if value, err := client.Latest(ctx, "latest.primary"); err != nil || value.RequestID != "latest.primary" {
		t.Fatalf("latest %v", err)
	}
	if calls != 3 {
		t.Fatalf("calls=%d", calls)
	}
}
func TestHTTPAndCanonicalFailures(t *testing.T) {
	for _, tc := range []struct {
		name          string
		status        int
		content, body string
		class         FailureClass
	}{{"status", 409, "application/json", responseRaw("request.primary"), FailureHTTP}, {"content", 200, "text/plain", responseRaw("request.primary"), FailureHTTP}, {"binding", 200, "application/json", responseRaw("other.primary"), FailureBinding}, {"canonical", 200, "application/json", responseRaw("request.primary") + "\n", FailureCanonical}, {"empty", 200, "application/json", "", FailureHTTP}} {
		t.Run(tc.name, func(t *testing.T) {
			client := mockClient(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": []string{tc.content}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			_, err := client.Prepare(context.Background(), requestRaw(t, "request.primary"))
			if ClassOf(err) != tc.class {
				t.Fatalf("got %v (%s)", err, ClassOf(err))
			}
		})
	}
	client := mockClient(func(*http.Request) (*http.Response, error) { return nil, errors.New("network down") })
	if _, err := client.Latest(context.Background(), "latest.primary"); ClassOf(err) != FailureUnavailable {
		t.Fatal(err)
	}
	if _, err := client.Prepare(context.Background(), append(requestRaw(t, "request.primary"), '\n')); ClassOf(err) != FailureCanonical {
		t.Fatal("noncanonical request accepted")
	}
}
func TestRequestEvidenceAndHelpers(t *testing.T) {
	raw := requestRaw(t, "request.primary")
	if _, err := parseRequest(raw); err != nil {
		t.Fatal(err)
	}
	var request RequestV1
	_, _ = parseCanonical[RequestV1](raw)
	request = RequestV1{Schema: RequestSchemaV1, RequestID: "BAD", IdempotencyKey: "idem.primary", ExpectedCheckpointSHA256: digest([]byte("a")), EvidenceSHA256: digest(evidence()), Evidence: evidence()}
	if _, err := CanonicalRequestV1(request); ClassOf(err) != FailureCanonical {
		t.Fatal("bad id accepted")
	}
	if canonicalEvidence([]byte(`{"x":1,"x":1}`)) {
		t.Fatal("duplicate evidence accepted")
	}
	if mediaType(" Application/JSON ; charset=utf-8") != "application/json" {
		t.Fatal("media type")
	}
	if ClassOf(nil) != FailureUnavailable {
		t.Fatal("nil class")
	}
}

func TestPinnedTransportDNSDialTLSAndRedirect(t *testing.T) {
	config := testConfig()
	config.Resolver = resolverFunc(func(context.Context, string, string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.0.0.1")}, nil })
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.http.Transport.(*http.Transport)
	if _, err = transport.DialContext(context.Background(), "tcp", "ignored"); ClassOf(err) != FailureDNS {
		t.Fatalf("private DNS=%v", err)
	}
	config = testConfig()
	config.Resolver = resolverFunc(func(context.Context, string, string) ([]net.IP, error) { return nil, errors.New("dns down") })
	client, _ = New(config)
	transport = client.http.Transport.(*http.Transport)
	if _, err = transport.DialContext(context.Background(), "tcp", "ignored"); ClassOf(err) != FailureDNS {
		t.Fatalf("dns error=%v", err)
	}
	captured := ""
	config = testConfig()
	config.Resolver = resolverFunc(func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("9.9.9.9"), net.ParseIP("8.8.8.8")}, nil
	})
	config.Dialer = dialerFunc(func(_ context.Context, network, address string) (net.Conn, error) {
		captured = network + "|" + address
		return nil, errors.New("stop")
	})
	client, _ = New(config)
	transport = client.http.Transport.(*http.Transport)
	_, _ = transport.DialContext(context.Background(), "tcp", "ignored")
	if captured != "tcp|8.8.8.8:443" {
		t.Fatalf("dial=%s", captured)
	}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{{RawSubjectPublicKeyInfo: []byte("spki")}}}
	if err = transport.TLSClientConfig.VerifyConnection(state); err != nil {
		t.Fatal(err)
	}
	state.PeerCertificates[0].RawSubjectPublicKeyInfo = []byte("wrong")
	if err = transport.TLSClientConfig.VerifyConnection(state); ClassOf(err) != FailureTLS {
		t.Fatalf("spki=%v", err)
	}
	if err = transport.TLSClientConfig.VerifyConnection(tls.ConnectionState{}); ClassOf(err) != FailureTLS {
		t.Fatal("empty peer accepted")
	}
	if err = client.http.CheckRedirect(nil, nil); ClassOf(err) != FailureHTTP {
		t.Fatal("redirect accepted")
	}
	if ClassOf(classifyTransport(x509.UnknownAuthorityError{})) != FailureTLS {
		t.Fatal("unknown CA classification")
	}
	if _, err = client.Latest(nil, "latest.primary"); ClassOf(err) != FailureConfig {
		t.Fatal("nil context accepted")
	}
}
