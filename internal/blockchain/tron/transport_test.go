package tron

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

type rpcResolverFunc func(
	context.Context,
	string,
	string,
) ([]netip.Addr, error)

func (function rpcResolverFunc) LookupNetIP(
	ctx context.Context,
	network string,
	host string,
) ([]netip.Addr, error) {
	return function(ctx, network, host)
}

type rpcDialerFunc func(
	context.Context,
	string,
	string,
) (net.Conn, error)

func (function rpcDialerFunc) DialContext(
	ctx context.Context,
	network string,
	address string,
) (net.Conn, error) {
	return function(ctx, network, address)
}

func TestNewSecureRPCDoerBuildsRestrictedTransport(t *testing.T) {
	doer, err := NewSecureRPCDoer(SecureRPCTransportOptions{
		ProviderHostname: "tron-a.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	secure, ok := doer.(*secureRPCClient)
	if !ok ||
		secure.rpcProviderHostname() != "tron-a.example.com" ||
		secure.client == nil {
		t.Fatalf("unexpected secure doer: %#v", doer)
	}
	idleCloser, ok := doer.(interface{ CloseIdleConnections() })
	if !ok {
		t.Fatal("secure doer cannot release per-observation idle connections")
	}
	defer idleCloser.CloseIdleConnections()
	transport, ok := secure.client.Transport.(*http.Transport)
	if !ok ||
		transport.Proxy != nil ||
		transport.DialContext == nil ||
		transport.TLSClientConfig == nil ||
		transport.TLSClientConfig.MinVersion != tls.VersionTLS12 ||
		!transport.DisableCompression ||
		transport.MaxResponseHeaderBytes !=
			maximumRPCResponseHeaderBytes {
		t.Fatalf("transport is not fail-closed: %#v", transport)
	}
	if err := secure.client.CheckRedirect(
		&http.Request{},
		[]*http.Request{{}},
	); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("redirect error = %v", err)
	}

	client, err := NewRPCClient(RPCClientOptions{
		BaseURL:     testRPCBaseURL,
		TrustDomain: testRPCTrustDomain,
		Doer:        doer,
	})
	if err != nil || client == nil {
		t.Fatalf("NewRPCClient() = %#v, %v", client, err)
	}
}

func TestNewSecureRPCDoerRejectsUnsafeConfiguration(t *testing.T) {
	tests := map[string]SecureRPCTransportOptions{
		"missing host": {},
		"IP host": {
			ProviderHostname: "127.0.0.1",
		},
		"short timeout": {
			ProviderHostname: "tron-a.example.com",
			DialTimeout:      minimumRPCRequestTimeout - time.Millisecond,
		},
		"loopback pin": {
			ProviderHostname: "tron-a.example.com",
			PinnedAddresses:  []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		},
		"metadata pin": {
			ProviderHostname: "tron-a.example.com",
			PinnedAddresses: []netip.Addr{
				netip.MustParseAddr("169.254.169.254"),
			},
		},
		"NAT64 metadata pin": {
			ProviderHostname: "tron-a.example.com",
			PinnedAddresses: []netip.Addr{
				netip.MustParseAddr("64:ff9b::a9fe:a9fe"),
			},
		},
		"6to4 metadata pin": {
			ProviderHostname: "tron-a.example.com",
			PinnedAddresses: []netip.Addr{
				netip.MustParseAddr("2002:a9fe:a9fe::"),
			},
		},
		"AWS IPv6 metadata pin": {
			ProviderHostname: "tron-a.example.com",
			PinnedAddresses: []netip.Addr{
				netip.MustParseAddr("fd00:ec2::254"),
			},
		},
		"GCP IPv6 metadata pin": {
			ProviderHostname: "tron-a.example.com",
			PinnedAddresses: []netip.Addr{
				netip.MustParseAddr("fd20:ce::254"),
			},
		},
		"Azure fabric pin": {
			ProviderHostname: "tron-a.example.com",
			PinnedAddresses: []netip.Addr{
				netip.MustParseAddr("168.63.129.16"),
			},
		},
		"duplicate pin": {
			ProviderHostname: "tron-a.example.com",
			PinnedAddresses: []netip.Addr{
				netip.MustParseAddr("10.0.0.8"),
				netip.MustParseAddr("10.0.0.8"),
			},
		},
	}
	for name, options := range tests {
		t.Run(name, func(t *testing.T) {
			doer, err := NewSecureRPCDoer(options)
			if doer != nil ||
				!errors.Is(err, ErrInvalidSecureRPCTransport) {
				t.Fatalf("NewSecureRPCDoer() = %#v, %v", doer, err)
			}
		})
	}
}

func TestRestrictedRPCDialContextValidatesDNSBeforeDial(t *testing.T) {
	publicAddress := netip.MustParseAddr("93.184.216.34")
	privateAddress := netip.MustParseAddr("10.0.0.8")
	tests := map[string]struct {
		resolved []netip.Addr
		pins     map[netip.Addr]struct{}
		wantDial string
		wantErr  bool
	}{
		"public": {
			resolved: []netip.Addr{publicAddress},
			wantDial: "93.184.216.34:443",
		},
		"private without pin": {
			resolved: []netip.Addr{privateAddress},
			wantErr:  true,
		},
		"private exact pin": {
			resolved: []netip.Addr{privateAddress},
			pins:     map[netip.Addr]struct{}{privateAddress: {}},
			wantDial: "10.0.0.8:443",
		},
		"pin mismatch": {
			resolved: []netip.Addr{privateAddress},
			pins: map[netip.Addr]struct{}{
				netip.MustParseAddr("10.0.0.9"): {},
			},
			wantErr: true,
		},
		"mixed public and prohibited": {
			resolved: []netip.Addr{
				publicAddress,
				netip.MustParseAddr("169.254.169.254"),
			},
			wantErr: true,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var dialed string
			resolver := rpcResolverFunc(func(
				_ context.Context,
				network string,
				host string,
			) ([]netip.Addr, error) {
				if network != "ip" || host != "tron-a.example.com" {
					t.Fatalf("resolution = %q %q", network, host)
				}
				return test.resolved, nil
			})
			dialer := rpcDialerFunc(func(
				_ context.Context,
				network string,
				address string,
			) (net.Conn, error) {
				if network != "tcp" {
					t.Fatalf("network = %q", network)
				}
				dialed = address
				left, right := net.Pipe()
				_ = right.Close()
				return left, nil
			})
			dial := restrictedRPCDialContext(
				resolver,
				dialer,
				"tron-a.example.com",
				test.pins,
			)
			connection, err := dial(
				context.Background(),
				"tcp",
				"tron-a.example.com:443",
			)
			if connection != nil {
				_ = connection.Close()
			}
			if test.wantErr {
				if !errors.Is(err, ErrInvalidSecureRPCTransport) ||
					dialed != "" {
					t.Fatalf("dial = %q, error = %v", dialed, err)
				}
				return
			}
			if err != nil || dialed != test.wantDial {
				t.Fatalf("dial = %q, error = %v", dialed, err)
			}
		})
	}
}

func TestRPCClientRejectsUnmarkedHTTPClient(t *testing.T) {
	client, err := NewRPCClient(RPCClientOptions{
		BaseURL:     testRPCBaseURL,
		TrustDomain: testRPCTrustDomain,
		Doer:        http.DefaultClient,
	})
	if client != nil || !errors.Is(err, ErrInvalidRPCConfiguration) {
		t.Fatalf("NewRPCClient() = %#v, %v", client, err)
	}
}
