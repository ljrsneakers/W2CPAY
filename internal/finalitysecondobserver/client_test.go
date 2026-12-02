package finalitysecondobserver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestHTTPObserverConfigurationFailsClosed(t *testing.T) {
	config := Config{RoutinatorInstanceID: "r-a", RoutinatorBuildSHA256: shaHex([]byte("build")), RoutinatorTALSetSHA256: shaHex([]byte("tal")), RoutinatorSPKISHA256: shaHex([]byte("spki"))}
	status := staticSync{value: RoutinatorSyncStatus{InstanceID: "r-a"}}
	for _, origin := range []string{"http://routinator.example", "https://user@routinator.example", "https://routinator.example/path", "https://routinator.example?query=1"} {
		if _, err := NewHTTPObserver(config, HTTPObserverConfig{RoutinatorOrigin: origin, RequestTimeout: 5 * time.Second}, status); ClassOf(err) != FailureTrustPin {
			t.Fatalf("accepted %s: %v", origin, err)
		}
	}
	if _, err := NewHTTPObserver(config, HTTPObserverConfig{RoutinatorOrigin: "https://routinator.example", RequestTimeout: 5 * time.Second}, status); err != nil {
		t.Fatal(err)
	}
}

func TestAllowedDialAddressPolicy(t *testing.T) {
	tests := []struct {
		address  string
		loopback bool
		allowed  bool
	}{{"8.8.8.8", false, true}, {"127.0.0.1", false, false}, {"127.0.0.1", true, true}, {"10.0.0.1", true, false}, {"169.254.169.254", true, false}, {"::1", true, true}, {"fe80::1", true, false}, {"4000::1", false, false}}
	for _, test := range tests {
		address := netip.MustParseAddr(test.address)
		if got := allowedDialAddress(address, test.loopback); got != test.allowed {
			t.Fatalf("%s loopback=%v got=%v", test.address, test.loopback, got)
		}
	}
}

func TestFetchJSONBoundsStatusAndContentType(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/ok":
			writer.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = writer.Write([]byte(`{"ok":true}`))
		case "/large":
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(strings.Repeat("x", maximumAPIResponseSize+1)))
		case "/redirect":
			http.Redirect(writer, request, "/ok", http.StatusFound)
		default:
			writer.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if raw, err := fetchJSON(context.Background(), client, server.URL+"/ok"); err != nil || string(raw) != `{"ok":true}` {
		t.Fatalf("ok: %q %v", raw, err)
	}
	for _, path := range []string{"/large", "/redirect", "/missing"} {
		if _, err := fetchJSON(context.Background(), client, server.URL+path); err == nil {
			t.Fatalf("accepted %s", path)
		}
	}
}

func TestValidatedDialRejectsPrivateDNSAndRemoteRebinding(t *testing.T) {
	privateResolver := fakeResolver{addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}
	if _, err := validatedDial(fakeDialer{}, privateResolver, false)(context.Background(), "tcp", "example.com:443"); err == nil {
		t.Fatal("private DNS accepted")
	}
	connection := &fakeConn{remote: &net.TCPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}}
	resolver := fakeResolver{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	if _, err := validatedDial(fakeDialer{connection: connection}, resolver, false)(context.Background(), "tcp", "example.com:443"); err == nil || !connection.closed {
		t.Fatal("remote rebinding accepted or connection leaked")
	}
}

func TestSPKIPinVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	certificate := server.Certificate()
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	pin := hex.EncodeToString(digest[:])
	transport := secureTransport("example.com", pin, fakeResolver{}, false)
	if err := transport.TLSClientConfig.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}); err != nil {
		t.Fatal(err)
	}
	transport = secureTransport("example.com", strings.Repeat("a", 64), fakeResolver{}, false)
	if err := transport.TLSClientConfig.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}); err == nil {
		t.Fatal("wrong SPKI pin accepted")
	}
}

type staticSync struct {
	value RoutinatorSyncStatus
	err   error
}

type fakeResolver struct {
	addresses []netip.Addr
	err       error
}

func (resolver fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return resolver.addresses, resolver.err
}

type fakeDialer struct {
	connection net.Conn
	err        error
}

func (dialer fakeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	if dialer.err != nil {
		return nil, dialer.err
	}
	if dialer.connection == nil {
		return nil, errors.New("dial disabled")
	}
	return dialer.connection, nil
}

type fakeConn struct {
	remote net.Addr
	closed bool
}

func (connection *fakeConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (connection *fakeConn) Write(value []byte) (int, error)  { return len(value), nil }
func (connection *fakeConn) Close() error                     { connection.closed = true; return nil }
func (connection *fakeConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.ParseIP("127.0.0.1")} }
func (connection *fakeConn) RemoteAddr() net.Addr             { return connection.remote }
func (connection *fakeConn) SetDeadline(time.Time) error      { return nil }
func (connection *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (connection *fakeConn) SetWriteDeadline(time.Time) error { return nil }

func (status staticSync) Status(context.Context) (RoutinatorSyncStatus, error) {
	return status.value, status.err
}
