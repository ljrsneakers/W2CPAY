package webhookverifier

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type addr string

func (a addr) Network() string { return "tcp" }
func (a addr) String() string  { return string(a) }

type fakeConn struct{ remote net.Addr }

func (*fakeConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (*fakeConn) Write(p []byte) (int, error)      { return len(p), nil }
func (*fakeConn) Close() error                     { return nil }
func (*fakeConn) LocalAddr() net.Addr              { return addr("192.0.2.1:1") }
func (c *fakeConn) RemoteAddr() net.Addr           { return c.remote }
func (*fakeConn) SetDeadline(time.Time) error      { return nil }
func (*fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (*fakeConn) SetWriteDeadline(time.Time) error { return nil }

func TestVerifyRequiresExactChallengeAndConnectionEvidence(t *testing.T) {
	challenge := []byte("a-long-random-challenge")
	a := Attempt{ID: "attempt", EndpointID: "endpoint", LeaseOwner: "owner", LeaseGeneration: 1, EndpointConfigVersion: 1, URL: "https://merchant.example/hook", Challenge: append([]byte(nil), challenge...)}
	a.URLDigest = sha([]byte(a.URL))
	a.ChallengeDigest = sha(challenge)
	v := &Verifier{timeout: time.Second}
	v.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(r.Context())
		ip := netip.MustParseAddr("8.8.8.8")
		trace.GotConn(httptrace.GotConnInfo{Conn: &auditedConn{Conn: &fakeConn{remote: addr("8.8.8.8:443")}, resolved: ip}})
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"attempt_id":"attempt","challenge":"YS1sb25nLXJhbmRvbS1jaGFsbGVuZ2U"}`))}, nil
	})}
	e, err := v.Verify(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if e.ResolvedIP.String() != "8.8.8.8" || e.RemoteIP != e.ResolvedIP {
		t.Fatalf("bad evidence: %+v", e)
	}
}

func TestVerifyRejectsWrongProof(t *testing.T) {
	challenge := []byte("a-long-random-challenge")
	a := Attempt{ID: "attempt", EndpointID: "endpoint", LeaseOwner: "owner", LeaseGeneration: 1, EndpointConfigVersion: 1, URL: "https://merchant.example/hook", Challenge: challenge}
	a.URLDigest = sha([]byte(a.URL))
	a.ChallengeDigest = sha(challenge)
	v := &Verifier{timeout: time.Second, client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"attempt_id":"attempt","challenge":"wrong"}`))}, nil
	})}}
	if _, err := v.Verify(context.Background(), a); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestSafeURLAndPublicIPPolicy(t *testing.T) {
	for _, raw := range []string{"http://example.com", "https://127.0.0.1/x", "https://169.254.169.254/latest", "https://example.com:8443/x", "https://user@example.com/x"} {
		if _, err := safeURL(raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, raw := range []string{"10.0.0.1", "100.64.0.1", "192.0.2.1", "2001:db8::1", "::ffff:127.0.0.1"} {
		if isPublic(netip.MustParseAddr(raw)) {
			t.Fatalf("public: %s", raw)
		}
	}
	if !isPublic(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public address rejected")
	}
}

func sha(b []byte) [32]byte { return sha256.Sum256(b) }
