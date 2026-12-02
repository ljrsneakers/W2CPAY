// Package ratehttp builds an outbound HTTP client for compile-time trusted
// market-data hosts. It is deliberately unsuitable for merchant-controlled
// URLs.
package ratehttp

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
	providerHTTPSPort      = "443"
	maxResponseHeaderBytes = 64 << 10
)

type resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type contextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type Options struct {
	AllowedHosts          []string
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
}

// New returns a redirect-free client whose transport resolves and validates
// every destination immediately before dialing it. Environment proxy settings
// are intentionally ignored.
func New(options Options) (*http.Client, error) {
	allowed, err := normalizeAllowedHosts(options.AllowedHosts)
	if err != nil {
		return nil, err
	}
	if options.DialTimeout == 0 {
		options.DialTimeout = 3 * time.Second
	}
	if options.ResponseHeaderTimeout == 0 {
		options.ResponseHeaderTimeout = 5 * time.Second
	}
	if options.DialTimeout < 100*time.Millisecond ||
		options.DialTimeout > 30*time.Second ||
		options.ResponseHeaderTimeout < 100*time.Millisecond ||
		options.ResponseHeaderTimeout > 30*time.Second {
		return nil, errors.New("invalid trusted rate HTTP timeout")
	}

	dialer := &net.Dialer{
		Timeout:   options.DialTimeout,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: restrictedDialContext(
			net.DefaultResolver,
			dialer,
			allowed,
		),
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           16,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    options.DialTimeout,
		ResponseHeaderTimeout:  options.ResponseHeaderTimeout,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		ExpectContinueTimeout:  time.Second,
		DisableCompression:     true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(
			_ *http.Request,
			_ []*http.Request,
		) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func normalizeAllowedHosts(values []string) (map[string]struct{}, error) {
	if len(values) == 0 || len(values) > 16 {
		return nil, errors.New("trusted rate HTTP hosts are required")
	}
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		host := strings.ToLower(strings.TrimSpace(value))
		if !validDNSName(host) || net.ParseIP(host) != nil {
			return nil, fmt.Errorf("invalid trusted rate HTTP host")
		}
		if _, duplicate := result[host]; duplicate {
			return nil, errors.New("duplicate trusted rate HTTP host")
		}
		result[host] = struct{}{}
	}
	return result, nil
}

func validDNSName(host string) bool {
	if len(host) < 1 ||
		len(host) > 253 ||
		strings.HasPrefix(host, ".") ||
		strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 ||
			len(label) > 63 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for _, character := range []byte(label) {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func restrictedDialContext(
	resolver resolver,
	dialer contextDialer,
	allowed map[string]struct{},
) func(context.Context, string, string) (net.Conn, error) {
	return func(
		ctx context.Context,
		network string,
		address string,
	) (net.Conn, error) {
		if ctx == nil || resolver == nil || dialer == nil {
			return nil, errors.New("trusted rate HTTP dial boundary unavailable")
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil || port != providerHTTPSPort {
			return nil, errors.New("trusted rate HTTP destination rejected")
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if _, ok := allowed[host]; !ok {
			return nil, errors.New("trusted rate HTTP host rejected")
		}
		addresses, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("trusted rate HTTP DNS resolution failed")
		}
		for _, address := range addresses {
			if !publicProviderIP(address) {
				return nil, errors.New(
					"trusted rate HTTP DNS resolved to a prohibited address",
				)
			}
		}

		var dialErrors []error
		for _, address := range addresses {
			connection, dialErr := dialer.DialContext(
				ctx,
				network,
				net.JoinHostPort(address.String(), port),
			)
			if dialErr == nil {
				return connection, nil
			}
			dialErrors = append(dialErrors, dialErr)
		}
		return nil, fmt.Errorf(
			"trusted rate HTTP dial failed: %w",
			errors.Join(dialErrors...),
		)
	}
}

var prohibitedProviderNetworks = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func publicProviderIP(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() ||
		!address.IsGlobalUnicast() ||
		address.IsPrivate() ||
		address.IsLoopback() ||
		address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() ||
		address.IsMulticast() ||
		address.IsUnspecified() {
		return false
	}
	for _, network := range prohibitedProviderNetworks {
		if network.Contains(address) {
			return false
		}
	}
	if address.Is4() {
		octets := address.As4()
		if octets[0] == 0 {
			return false
		}
	}
	return true
}
