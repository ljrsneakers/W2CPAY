package ratehttp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type resolverStub struct {
	addresses []netip.Addr
	err       error
	host      string
}

func (stub *resolverStub) LookupNetIP(
	_ context.Context,
	_ string,
	host string,
) ([]netip.Addr, error) {
	stub.host = host
	return stub.addresses, stub.err
}

type dialerStub struct {
	address string
	err     error
}

func (stub *dialerStub) DialContext(
	_ context.Context,
	_ string,
	address string,
) (net.Conn, error) {
	stub.address = address
	if stub.err != nil {
		return nil, stub.err
	}
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func TestNewBuildsRedirectFreeProxyFreeClient(t *testing.T) {
	client, err := New(Options{
		AllowedHosts: []string{
			"api.exchange.coinbase.com",
			"api.kraken.com",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok ||
		transport.Proxy != nil ||
		transport.DialContext == nil ||
		transport.TLSClientConfig == nil ||
		transport.MaxResponseHeaderBytes != maxResponseHeaderBytes {
		t.Fatalf("unexpected transport: %#v", client.Transport)
	}
	if err := client.CheckRedirect(
		&http.Request{},
		nil,
	); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("redirect result = %v", err)
	}
}

func TestClientRejectsOversizedProviderResponseHeaders(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(
		response http.ResponseWriter,
		_ *http.Request,
	) {
		response.Header().Set(
			"X-Oversized-Provider-Header",
			strings.Repeat("x", maxResponseHeaderBytes+1),
		)
		response.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, err := New(Options{
		AllowedHosts: []string{"api.kraken.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(*http.Transport)
	transport.DialContext = (&net.Dialer{}).DialContext
	transport.ForceAttemptHTTP2 = false
	transport.TLSClientConfig = server.Client().
		Transport.(*http.Transport).
		TLSClientConfig.Clone()

	response, requestErr := client.Get(server.URL)
	if response != nil {
		_ = response.Body.Close()
	}
	if requestErr == nil || response != nil {
		t.Fatalf(
			"oversized response header was accepted: response=%#v err=%v",
			response,
			requestErr,
		)
	}
}

func TestNewRejectsUnsafeHostAndTimeoutConfiguration(t *testing.T) {
	tests := []Options{
		{},
		{AllowedHosts: []string{"127.0.0.1"}},
		{AllowedHosts: []string{"metadata.google.internal."}},
		{
			AllowedHosts: []string{"api.kraken.com"},
			DialTimeout:  time.Millisecond,
		},
	}
	for _, options := range tests {
		if client, err := New(options); err == nil || client != nil {
			t.Fatalf("New(%+v) = %#v, %v", options, client, err)
		}
	}
}

func TestRestrictedDialRevalidatesResolvedAddresses(t *testing.T) {
	allowed, err := normalizeAllowedHosts([]string{"api.kraken.com"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		addresses []netip.Addr
		dial      bool
	}{
		{
			name:      "public only",
			addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")},
			dial:      true,
		},
		{
			name: "mixed public and private fails closed",
			addresses: []netip.Addr{
				netip.MustParseAddr("8.8.8.8"),
				netip.MustParseAddr("10.0.0.1"),
			},
		},
		{
			name: "metadata",
			addresses: []netip.Addr{
				netip.MustParseAddr("169.254.169.254"),
			},
		},
		{
			name: "carrier NAT",
			addresses: []netip.Addr{
				netip.MustParseAddr("100.64.0.1"),
			},
		},
		{
			name: "documentation network",
			addresses: []netip.Addr{
				netip.MustParseAddr("203.0.113.8"),
			},
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			resolver := &resolverStub{addresses: testCase.addresses}
			dialer := &dialerStub{}
			dial := restrictedDialContext(resolver, dialer, allowed)
			connection, err := dial(
				context.Background(),
				"tcp",
				"api.kraken.com:443",
			)
			if connection != nil {
				_ = connection.Close()
			}
			if testCase.dial {
				if err != nil ||
					resolver.host != "api.kraken.com" ||
					dialer.address != "8.8.8.8:443" {
					t.Fatalf(
						"dial result = %v, host=%q address=%q",
						err,
						resolver.host,
						dialer.address,
					)
				}
				return
			}
			if err == nil ||
				!strings.Contains(err.Error(), "prohibited") ||
				dialer.address != "" {
				t.Fatalf(
					"unsafe resolution result = %v address=%q",
					err,
					dialer.address,
				)
			}
		})
	}
}

func TestRestrictedDialRejectsUnregisteredHostAndPort(t *testing.T) {
	allowed, err := normalizeAllowedHosts([]string{"api.kraken.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, destination := range []string{
		"example.com:443",
		"api.kraken.com:80",
		"malformed",
	} {
		resolver := &resolverStub{
			addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")},
		}
		dialer := &dialerStub{}
		connection, dialErr := restrictedDialContext(
			resolver,
			dialer,
			allowed,
		)(context.Background(), "tcp", destination)
		if connection != nil {
			_ = connection.Close()
		}
		if dialErr == nil || dialer.address != "" {
			t.Fatalf("%q result = %v, %q", destination, dialErr, dialer.address)
		}
	}
}

func TestPublicProviderIPBoundaries(t *testing.T) {
	tests := map[string]bool{
		"8.8.8.8":           true,
		"2606:4700:4700::1": true,
		"127.0.0.1":         false,
		"10.0.0.1":          false,
		"172.16.0.1":        false,
		"192.168.0.1":       false,
		"169.254.169.254":   false,
		"100.64.0.1":        false,
		"192.0.2.1":         false,
		"198.51.100.1":      false,
		"203.0.113.1":       false,
		"2001:db8::1":       false,
		"::1":               false,
	}
	for value, want := range tests {
		if got := publicProviderIP(netip.MustParseAddr(value)); got != want {
			t.Errorf("publicProviderIP(%q) = %t, want %t", value, got, want)
		}
	}
}
