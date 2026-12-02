package webhooktransport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

type resolverStub struct {
	addresses []netip.Addr
	err       error
	host      string
	lookups   int
}

func (stub *resolverStub) LookupNetIP(
	_ context.Context,
	_ string,
	host string,
) ([]netip.Addr, error) {
	stub.host = host
	stub.lookups++
	return append([]netip.Addr(nil), stub.addresses...), stub.err
}

type dialerStub struct {
	addresses []string
	remoteIP  netip.Addr
	err       error
}

func (stub *dialerStub) DialContext(
	_ context.Context,
	_ string,
	address string,
) (net.Conn, error) {
	stub.addresses = append(stub.addresses, address)
	if stub.err != nil {
		return nil, stub.err
	}
	remote := stub.remoteIP
	if !remote.IsValid() {
		host, _, _ := net.SplitHostPort(address)
		remote, _ = netip.ParseAddr(strings.Trim(host, "[]"))
	}
	return &connectionStub{remote: &net.TCPAddr{IP: net.IP(remote.AsSlice()), Port: 443}}, nil
}

type connectionStub struct {
	remote net.Addr
	closed bool
}

func (*connectionStub) Read([]byte) (int, error)         { return 0, io.EOF }
func (*connectionStub) Write(value []byte) (int, error)  { return len(value), nil }
func (stub *connectionStub) Close() error                { stub.closed = true; return nil }
func (*connectionStub) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (stub *connectionStub) RemoteAddr() net.Addr        { return stub.remote }
func (*connectionStub) SetDeadline(time.Time) error      { return nil }
func (*connectionStub) SetReadDeadline(time.Time) error  { return nil }
func (*connectionStub) SetWriteDeadline(time.Time) error { return nil }

type doerFunc func(*http.Request) (*http.Response, error)

func (function doerFunc) Do(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestNormalizeWebhookURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "canonical", raw: "https://Hooks.Example.com/callback?q=1", want: "https://hooks.example.com/callback?q=1"},
		{name: "explicit 443", raw: "https://hooks.example.com:443", want: "https://hooks.example.com/"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			actual, err := normalizeWebhookURL(test.raw)
			if err != nil || actual.String() != test.want {
				t.Fatalf("normalize = %v, %v; want %q", actual, err, test.want)
			}
		})
	}
}

func TestNormalizeWebhookURLRejectsUnsafeForms(t *testing.T) {
	t.Parallel()
	values := []string{
		"http://hooks.example.com/callback",
		"https://user:secret@hooks.example.com/callback",
		"https://hooks.example.com:8443/callback",
		"https://hooks.example.com/callback#fragment",
		"https://127.0.0.1/callback",
		"https://[::1]/callback",
		"https://localhost/callback",
		"https://例子.example/callback",
		" https://hooks.example.com/callback",
		"https://hooks.example.com/callback\n",
		"https://hooks.example.com,evil.test/callback",
	}
	for _, value := range values {
		if _, err := normalizeWebhookURL(value); !errors.Is(err, ErrUnsafeDestination) {
			t.Errorf("normalize %q error = %v; want unsafe destination", value, err)
		}
	}
}

func TestPublicWebhookIPMatrix(t *testing.T) {
	t.Parallel()
	tests := map[string]bool{
		"8.8.8.8":              true,
		"2606:4700:4700::1111": true,
		"127.0.0.1":            false,
		"10.0.0.1":             false,
		"172.16.0.1":           false,
		"192.168.0.1":          false,
		"169.254.169.254":      false,
		"168.63.129.16":        false,
		"100.100.100.200":      false,
		"198.18.0.1":           false,
		"203.0.113.1":          false,
		"::1":                  false,
		"fe80::1":              false,
		"fd00:ec2::254":        false,
		"::ffff:10.0.0.1":      false,
	}
	for raw, want := range tests {
		if actual := publicWebhookIP(netip.MustParseAddr(raw)); actual != want {
			t.Errorf("publicWebhookIP(%s) = %t; want %t", raw, actual, want)
		}
	}
}

func TestRestrictedDialPinsValidatedAddress(t *testing.T) {
	t.Parallel()
	resolver := &resolverStub{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	dialer := &dialerStub{}
	connection, err := restrictedDialContext(resolver, dialer)(
		context.Background(), "tcp", "hooks.example.com:443",
	)
	if err != nil {
		t.Fatalf("dial error = %v", err)
	}
	_ = connection.Close()
	if resolver.host != "hooks.example.com" || resolver.lookups != 1 {
		t.Fatalf("resolver = %q/%d", resolver.host, resolver.lookups)
	}
	if len(dialer.addresses) != 1 || dialer.addresses[0] != "8.8.8.8:443" {
		t.Fatalf("dialed addresses = %v", dialer.addresses)
	}
}

func TestRestrictedDialRejectsWholeMixedDNSAnswer(t *testing.T) {
	t.Parallel()
	resolver := &resolverStub{addresses: []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("169.254.169.254"),
	}}
	dialer := &dialerStub{}
	_, err := restrictedDialContext(resolver, dialer)(
		context.Background(), "tcp", "hooks.example.com:443",
	)
	if !errors.Is(err, ErrUnsafeDestination) || len(dialer.addresses) != 0 {
		t.Fatalf("dial = %v, %v; want fail-closed before dialing", dialer.addresses, err)
	}
}

func TestRestrictedDialRejectsRemoteAddressMismatch(t *testing.T) {
	t.Parallel()
	resolver := &resolverStub{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	dialer := &dialerStub{remoteIP: netip.MustParseAddr("1.1.1.1")}
	_, err := restrictedDialContext(resolver, dialer)(
		context.Background(), "tcp", "hooks.example.com:443",
	)
	if !errors.Is(err, ErrConnect) {
		t.Fatalf("dial error = %v; want connection failure", err)
	}
}

func TestSenderSignsExactRawPayloadAndReturnsAuditEvidence(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 28, 15, 20, 0, 123, time.UTC)
	payload := []byte("{\n  \"status\": \"PAID\"\n}")
	secret := []byte("0123456789abcdef0123456789abcdef")
	var captured *http.Request
	sender := &Sender{
		client: doerFunc(func(request *http.Request) (*http.Response, error) {
			captured = request
			trace := httptrace.ContextClientTrace(request.Context())
			trace.GotConn(httptrace.GotConnInfo{Conn: &connectionStub{
				remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 443},
			}})
			body, err := io.ReadAll(request.Body)
			if err != nil || string(body) != string(payload) {
				t.Fatalf("raw request body = %q, %v", body, err)
			}
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Body: io.NopCloser(strings.NewReader(
					`{"accepted":true,"webhook_secret":"0123456789abcdef0123456789abcdef"}`,
				)),
			}, nil
		}),
		requestTimeout:   10 * time.Second,
		maxResponseBytes: 1024,
		now:              func() time.Time { return now },
	}
	result, err := sender.Send(context.Background(), Delivery{
		URL:            "https://hooks.example.com/w2c",
		Event:          "payment.paid",
		DeliveryID:     "dlv_01KTEST",
		WebhookVersion: "2026-07-28",
		SecretVersion:  3,
		Timestamp:      now.Unix(),
		Secret:         secret,
		Payload:        payload,
	})
	if err != nil || !result.Success || result.Category != ErrorNone ||
		result.StatusCode != http.StatusNoContent ||
		string(result.ResponseBody) != `{"accepted":true,"webhook_secret":"[REDACTED]"}` ||
		result.Timestamp != now.Unix() || result.ResolvedIP != "8.8.8.8" ||
		result.RemoteIP != "8.8.8.8" {
		t.Fatalf("result = %+v, %v", result, err)
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(strconv.FormatInt(now.Unix(), 10) + "."))
	_, _ = mac.Write(payload)
	wantSignature := "v1=" + hex.EncodeToString(mac.Sum(nil))
	wantHeaders := map[string]string{
		"Content-Type":             "application/json",
		"X-W2cpay-Event":           "payment.paid",
		"X-W2cpay-Delivery":        "dlv_01KTEST",
		"X-W2cpay-Timestamp":       strconv.FormatInt(now.Unix(), 10),
		"X-W2cpay-Signature":       wantSignature,
		"X-W2cpay-Webhook-Version": "2026-07-28",
		"X-W2cpay-Secret-Version":  "3",
	}
	for key, want := range wantHeaders {
		if actual := captured.Header.Get(key); actual != want {
			t.Errorf("header %s = %q; want %q", key, actual, want)
		}
	}
}

func TestSenderBoundsResponseAndClassifiesStatus(t *testing.T) {
	t.Parallel()
	sender := testSender(doerFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Body:       io.NopCloser(strings.NewReader("retry later")),
		}, nil
	}), 1024)
	result, err := sender.Send(context.Background(), validDelivery())
	if err != nil || result.Success || result.Category != ErrorHTTPStatus ||
		result.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status result = %+v, %v", result, err)
	}

	sender = testSender(doerFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", 1025))),
		}, nil
	}), 1024)
	result, err = sender.Send(context.Background(), validDelivery())
	if !errors.Is(err, ErrResponseTooLarge) || result.Category != ErrorResponseTooLarge ||
		string(result.ResponseBody) != "[RESPONSE_TOO_LARGE]" || result.Success {
		t.Fatalf("oversize result = %+v, %v", result, err)
	}
}

func TestSanitizeResponseBodyRedactsNestedJSONAndTextCredentials(t *testing.T) {
	t.Parallel()
	jsonBody := sanitizeResponseBody(
		[]byte(`{"ok":true,"nested":{"access_token":"secret","items":[{"signature":"sig"}]}}`),
		1024,
	)
	if string(jsonBody) != `{"nested":{"access_token":"[REDACTED]","items":[{"signature":"[REDACTED]"}]},"ok":true}` {
		t.Fatalf("sanitized JSON = %s", jsonBody)
	}
	textBody := sanitizeResponseBody(
		[]byte("failure\x00 Authorization: Bearer abc.def.ghi password=hunter2 token=opaque"),
		1024,
	)
	text := string(textBody)
	if strings.Contains(text, "hunter2") || strings.Contains(text, "opaque") ||
		strings.Contains(text, "abc.def.ghi") || strings.ContainsRune(text, '\x00') {
		t.Fatalf("sanitized text leaked credential/control data: %q", text)
	}
}

func TestRedirectPolicyRevalidatesEveryHop(t *testing.T) {
	t.Parallel()
	policy := redirectPolicy(1)
	previous, _ := http.NewRequest(http.MethodPost, "https://hooks.example.com/a", strings.NewReader("{}"))
	request, _ := http.NewRequest(http.MethodPost, "https://next.example.com/b", strings.NewReader("{}"))
	request.Response = &http.Response{StatusCode: http.StatusTemporaryRedirect}
	if err := policy(request, []*http.Request{previous}); err != nil {
		t.Fatalf("safe redirect error = %v", err)
	}

	unsafe, _ := http.NewRequest(http.MethodPost, "http://169.254.169.254/latest", strings.NewReader("{}"))
	unsafe.Response = &http.Response{StatusCode: http.StatusTemporaryRedirect}
	if err := policy(unsafe, []*http.Request{previous}); !errors.Is(err, ErrRedirect) {
		t.Fatalf("unsafe redirect error = %v", err)
	}

	mutated, _ := http.NewRequest(http.MethodGet, "https://next.example.com/b", nil)
	mutated.Response = &http.Response{StatusCode: http.StatusFound}
	if err := policy(mutated, []*http.Request{previous}); !errors.Is(err, ErrRedirect) {
		t.Fatalf("method-mutating redirect error = %v", err)
	}

	second, _ := http.NewRequest(http.MethodPost, "https://third.example.com/c", strings.NewReader("{}"))
	second.Response = &http.Response{StatusCode: http.StatusTemporaryRedirect}
	if err := policy(second, []*http.Request{previous, request}); !errors.Is(err, ErrRedirect) {
		t.Fatalf("redirect limit error = %v", err)
	}
}

func TestNewUsesSecurityHardenedTransport(t *testing.T) {
	t.Parallel()
	sender, err := New(Options{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	client, ok := sender.client.(*http.Client)
	if !ok || client.Timeout != defaultRequestTimeout || client.CheckRedirect == nil {
		t.Fatalf("client = %#v", sender.client)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || transport.DialContext == nil ||
		!transport.DisableKeepAlives || !transport.DisableCompression ||
		transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("transport security controls missing: %#v", client.Transport)
	}
}

func validDelivery() Delivery {
	return Delivery{
		URL:            "https://hooks.example.com/w2c",
		Event:          "payment.paid",
		DeliveryID:     "dlv_01KTEST",
		WebhookVersion: "2026-07-28",
		SecretVersion:  1,
		Timestamp:      1785252000,
		Secret:         []byte("0123456789abcdef0123456789abcdef"),
		Payload:        []byte(`{"status":"PAID"}`),
	}
}

func testSender(doer httpDoer, maxResponseBytes int64) *Sender {
	now := time.Date(2026, 7, 28, 15, 20, 0, 0, time.UTC)
	return &Sender{
		client:           doer,
		requestTimeout:   10 * time.Second,
		maxResponseBytes: maxResponseBytes,
		now:              func() time.Time { return now },
	}
}
