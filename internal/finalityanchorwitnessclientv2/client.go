package finalityanchorwitnessclientv2

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

type clientConfigV2 struct {
	authority, address, serverName, serverPin, principalID string
	dialTimeout, handshakeTimeout, mutationTimeout         time.Duration
	resolveAttemptTimeout, resolveBudget, resolveBackoff   time.Duration
	resolveMaxAttempts                                     uint8
	maximumResponseHeaders                                 int
	dialer                                                 DialerV2
}

type ClientV2 struct {
	config    clientConfigV2
	tlsConfig *tls.Config
	limit     chan struct{}

	mu        sync.Mutex
	accepting bool
	active    uint32
	drained   chan struct{}
}

func NewClientV2(config ConfigV2) (*ClientV2, error) {
	parsed, err := url.Parse(config.Endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil ||
		parsed.Host == "" || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		parsed.Host != strings.ToLower(parsed.Host) || parsed.Hostname() != config.ServerName ||
		!validServerNameV2(config.ServerName) || !validAuthorityV2(parsed.Host, config.ServerName) ||
		!validDigestV2(config.ServerLeafSPKISHA256) || config.RootCAs == nil ||
		len(config.ClientCertificate.Certificate) == 0 || config.ClientCertificate.PrivateKey == nil ||
		config.DialTimeout <= 0 || config.DialTimeout > 30*time.Second ||
		config.TLSHandshakeTimeout <= 0 || config.TLSHandshakeTimeout > 30*time.Second ||
		config.MutationTimeout <= 0 || config.MutationTimeout > time.Minute ||
		config.ResolveAttemptTimeout <= 0 || config.ResolveBudget <= 0 ||
		config.ResolveAttemptTimeout > config.ResolveBudget || config.ResolveBudget > time.Minute ||
		config.ResolveBackoff <= 0 || config.ResolveBackoff >= config.ResolveBudget ||
		config.ResolveMaxAttempts == 0 || config.ResolveMaxAttempts > 8 ||
		config.MaxInFlight == 0 || config.MaxInFlight > 1024 ||
		config.MaximumResponseHeaders < 1024 || config.MaximumResponseHeaders > 64<<10 {
		return nil, failV2(FailureConfigV2, PhaseNoneV2, 0, nil)
	}
	if _, keyErr := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: config.PrincipalID, IdempotencyKey: "witness-client-config",
	}); keyErr != nil {
		return nil, failV2(FailureConfigV2, PhaseNoneV2, 0, nil)
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	tlsConfig, err := newTLSConfigV2(config)
	if err != nil {
		return nil, err
	}
	var dialer DialerV2 = &net.Dialer{Timeout: config.DialTimeout, KeepAlive: -1}
	if config.Dialer != nil {
		dialer = config.Dialer
	}
	return &ClientV2{
		config: clientConfigV2{
			authority: parsed.Host, address: net.JoinHostPort(config.ServerName, port),
			serverName: config.ServerName, serverPin: config.ServerLeafSPKISHA256,
			principalID: config.PrincipalID, dialTimeout: config.DialTimeout,
			handshakeTimeout: config.TLSHandshakeTimeout, mutationTimeout: config.MutationTimeout,
			resolveAttemptTimeout: config.ResolveAttemptTimeout, resolveBudget: config.ResolveBudget,
			resolveBackoff: config.ResolveBackoff, resolveMaxAttempts: config.ResolveMaxAttempts,
			maximumResponseHeaders: config.MaximumResponseHeaders,
			dialer:                 dialer,
		},
		tlsConfig: tlsConfig, limit: make(chan struct{}, int(config.MaxInFlight)),
		accepting: true, drained: make(chan struct{}),
	}, nil
}

func (client *ClientV2) beginV2(ctx context.Context) (func(), error) {
	if client == nil || ctx == nil {
		return nil, failV2(FailureConfigV2, PhaseNoneV2, 0, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, failV2(FailureInputV2, PhaseNoneV2, 0, err)
	}
	client.mu.Lock()
	accepting := client.accepting
	client.mu.Unlock()
	if !accepting {
		return nil, failV2(FailureClosedV2, PhaseNoneV2, 0, nil)
	}
	select {
	case client.limit <- struct{}{}:
	default:
		return nil, failV2(FailureLimitedV2, PhaseNoneV2, 0, nil)
	}
	client.mu.Lock()
	if !client.accepting {
		client.mu.Unlock()
		<-client.limit
		return nil, failV2(FailureClosedV2, PhaseNoneV2, 0, nil)
	}
	client.active++
	client.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			<-client.limit
			client.mu.Lock()
			client.active--
			if !client.accepting && client.active == 0 {
				close(client.drained)
			}
			client.mu.Unlock()
		})
	}, nil
}

func (client *ClientV2) Shutdown(ctx context.Context) error {
	if client == nil || ctx == nil {
		return failV2(FailureConfigV2, PhaseNoneV2, 0, nil)
	}
	client.mu.Lock()
	if client.accepting {
		client.accepting = false
		if client.active == 0 {
			close(client.drained)
		}
	}
	drained := client.drained
	client.mu.Unlock()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return failV2(FailureUnavailableV2, PhaseNoneV2, 0, ctx.Err())
	}
}

func validAuthorityV2(authority, serverName string) bool {
	host := authority
	if strings.Contains(authority, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(authority)
		if err != nil || port == "" {
			return false
		}
		value, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || value == 0 || strconv.FormatUint(value, 10) != port {
			return false
		}
	}
	return host == serverName
}

func validServerNameV2(value string) bool {
	if len(value) < 4 || len(value) > 253 || value != strings.ToLower(value) ||
		net.ParseIP(value) != nil || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-') {
				return false
			}
		}
	}
	return true
}
