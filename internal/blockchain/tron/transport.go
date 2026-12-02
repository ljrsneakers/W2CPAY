package tron

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	rpcHTTPSPort                  = "443"
	maximumRPCResponseHeaderBytes = 64 << 10
	maximumRPCResolvedAddresses   = 16
)

var ErrInvalidSecureRPCTransport = errors.New(
	"invalid secure TRON RPC transport",
)

type SecureRPCTransportOptions struct {
	ProviderHostname      string
	PinnedAddresses       []netip.Addr
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
}

type rpcResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type rpcContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type secureRPCClient struct {
	client           *http.Client
	providerHostname string
}

// NewSecureRPCDoer returns the only production HTTP implementation accepted by
// NewRPCClient. It ignores environment proxies, rejects redirects, resolves and
// validates the configured hostname immediately before every new connection,
// and dials the validated IP directly.
//
// PinnedAddresses is intended for an isolated self-hosted node. Private
// addresses are accepted only as exact pins; loopback, link-local, multicast,
// unspecified, documentation and metadata ranges are never accepted.
func NewSecureRPCDoer(
	options SecureRPCTransportOptions,
) (HTTPDoer, error) {
	dialer := &net.Dialer{
		Timeout:   normalizedRPCDialTimeout(options.DialTimeout),
		KeepAlive: 30 * time.Second,
	}
	client, err := newSecureRPCDoer(options, net.DefaultResolver, dialer)
	if err != nil {
		return nil, err
	}
	return client, nil
}

func newSecureRPCDoer(
	options SecureRPCTransportOptions,
	resolver rpcResolver,
	dialer rpcContextDialer,
) (*secureRPCClient, error) {
	if !validRPCProviderHostname(options.ProviderHostname) ||
		resolver == nil ||
		dialer == nil {
		return nil, ErrInvalidSecureRPCTransport
	}
	if options.DialTimeout == 0 {
		options.DialTimeout = 3 * time.Second
	}
	if options.ResponseHeaderTimeout == 0 {
		options.ResponseHeaderTimeout = 5 * time.Second
	}
	if options.DialTimeout < minimumRPCRequestTimeout ||
		options.DialTimeout > maximumRPCRequestTimeout ||
		options.ResponseHeaderTimeout < minimumRPCRequestTimeout ||
		options.ResponseHeaderTimeout > maximumRPCRequestTimeout {
		return nil, ErrInvalidSecureRPCTransport
	}
	pins, err := normalizeRPCPinnedAddresses(options.PinnedAddresses)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: restrictedRPCDialContext(
			resolver,
			dialer,
			options.ProviderHostname,
			pins,
		),
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           8,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        8,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    options.DialTimeout,
		ResponseHeaderTimeout:  options.ResponseHeaderTimeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: maximumRPCResponseHeaderBytes,
		DisableCompression:     true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	return &secureRPCClient{
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(
				_ *http.Request,
				_ []*http.Request,
			) error {
				return http.ErrUseLastResponse
			},
		},
		providerHostname: options.ProviderHostname,
	}, nil
}

func (client *secureRPCClient) Do(
	request *http.Request,
) (*http.Response, error) {
	if client == nil ||
		client.client == nil ||
		request == nil ||
		request.URL == nil ||
		request.URL.Scheme != "https" ||
		request.URL.Hostname() != client.providerHostname ||
		request.URL.Port() != "" ||
		request.URL.User != nil ||
		(request.Host != "" && request.Host != client.providerHostname) {
		return nil, ErrInvalidSecureRPCTransport
	}
	return client.client.Do(request)
}

// CloseIdleConnections releases connections retained after one bounded
// provider observation. Callers should defer it after constructing a
// per-observation secure client so the four RPC requests can still reuse one
// connection without accumulating idle transports across polling cycles.
func (client *secureRPCClient) CloseIdleConnections() {
	if client == nil || client.client == nil {
		return
	}
	client.client.CloseIdleConnections()
}

func (client *secureRPCClient) rpcProviderHostname() string {
	if client == nil {
		return ""
	}
	return client.providerHostname
}

func (*secureRPCClient) secureRPCTransport() {}

func normalizedRPCDialTimeout(value time.Duration) time.Duration {
	if value == 0 {
		return 3 * time.Second
	}
	return value
}

func normalizeRPCPinnedAddresses(
	values []netip.Addr,
) (map[netip.Addr]struct{}, error) {
	if len(values) > maximumRPCResolvedAddresses {
		return nil, ErrInvalidSecureRPCTransport
	}
	result := make(map[netip.Addr]struct{}, len(values))
	for _, value := range values {
		value = value.Unmap()
		if !safeExplicitRPCPin(value) {
			return nil, ErrInvalidSecureRPCTransport
		}
		if _, duplicate := result[value]; duplicate {
			return nil, ErrInvalidSecureRPCTransport
		}
		result[value] = struct{}{}
	}
	return result, nil
}

func restrictedRPCDialContext(
	resolver rpcResolver,
	dialer rpcContextDialer,
	providerHostname string,
	pins map[netip.Addr]struct{},
) func(context.Context, string, string) (net.Conn, error) {
	return func(
		ctx context.Context,
		network string,
		address string,
	) (net.Conn, error) {
		if ctx == nil ||
			resolver == nil ||
			dialer == nil ||
			(network != "tcp" && network != "tcp4" && network != "tcp6") {
			return nil, ErrInvalidSecureRPCTransport
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil ||
			port != rpcHTTPSPort ||
			strings.ToLower(strings.TrimSuffix(host, ".")) !=
				providerHostname {
			return nil, ErrInvalidSecureRPCTransport
		}
		addresses, err := resolver.LookupNetIP(ctx, "ip", providerHostname)
		if err != nil ||
			len(addresses) == 0 ||
			len(addresses) > maximumRPCResolvedAddresses {
			return nil, fmt.Errorf(
				"%w: DNS resolution failed",
				ErrInvalidSecureRPCTransport,
			)
		}

		seen := make(map[netip.Addr]struct{}, len(addresses))
		validated := make([]netip.Addr, 0, len(addresses))
		for _, candidate := range addresses {
			candidate = candidate.Unmap()
			if _, duplicate := seen[candidate]; duplicate {
				continue
			}
			seen[candidate] = struct{}{}
			if len(pins) == 0 {
				if !publicRPCProviderIP(candidate) {
					return nil, fmt.Errorf(
						"%w: DNS returned a prohibited address",
						ErrInvalidSecureRPCTransport,
					)
				}
			} else if _, allowed := pins[candidate]; !allowed {
				return nil, fmt.Errorf(
					"%w: DNS returned an unpinned address",
					ErrInvalidSecureRPCTransport,
				)
			}
			validated = append(validated, candidate)
		}
		if len(validated) == 0 {
			return nil, ErrInvalidSecureRPCTransport
		}

		var dialErrors []error
		for _, candidate := range validated {
			connection, dialErr := dialer.DialContext(
				ctx,
				network,
				net.JoinHostPort(candidate.String(), port),
			)
			if dialErr == nil {
				return connection, nil
			}
			dialErrors = append(dialErrors, dialErr)
		}
		return nil, fmt.Errorf(
			"%w: all validated addresses failed: %w",
			ErrRPCRequestFailed,
			errors.Join(dialErrors...),
		)
	}
}

var prohibitedRPCNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3ffe::/16"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}

func publicRPCProviderIP(address netip.Addr) bool {
	return safeExplicitRPCPin(address) && !address.Unmap().IsPrivate()
}

func safeExplicitRPCPin(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() ||
		address.Zone() != "" ||
		!address.IsGlobalUnicast() ||
		address.IsLoopback() ||
		address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() ||
		address.IsMulticast() ||
		address.IsUnspecified() {
		return false
	}
	for _, network := range prohibitedRPCNetworks {
		if network.Contains(address) {
			return false
		}
	}
	return true
}
