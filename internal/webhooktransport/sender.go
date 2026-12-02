// Package webhooktransport provides the outbound HTTP security boundary for
// merchant Webhook delivery. It deliberately owns URL validation, DNS pinning,
// redirect policy, response limits, and request signing so callers cannot
// accidentally use a generic HTTP client for merchant-controlled URLs.
package webhooktransport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookprotocol"
	"unicode"
	"unicode/utf8"
)

const (
	defaultConnectTimeout        = 3 * time.Second
	defaultResponseHeaderTimeout = 5 * time.Second
	defaultRequestTimeout        = 10 * time.Second
	defaultMaxResponseBytes      = int64(64 << 10)
	maximumResponseHeaderBytes   = 64 << 10
	maximumResolvedAddresses     = 16
	maximumWebhookURLBytes       = 2048
	maximumWebhookRequestBytes   = 1 << 20
	webhookHTTPSPort             = "443"
	maximumTimestampSkew         = 5 * time.Minute
)

// ErrorCategory is safe to persist and expose in operational metrics. The
// underlying error can contain network details and should remain in protected
// structured logs only.
type ErrorCategory string

const (
	ErrorNone              ErrorCategory = "NONE"
	ErrorInvalidRequest    ErrorCategory = "INVALID_REQUEST"
	ErrorUnsafeDestination ErrorCategory = "UNSAFE_DESTINATION"
	ErrorDNS               ErrorCategory = "DNS_FAILURE"
	ErrorConnect           ErrorCategory = "CONNECT_FAILURE"
	ErrorTLS               ErrorCategory = "TLS_FAILURE"
	ErrorTimeout           ErrorCategory = "TIMEOUT"
	ErrorRedirect          ErrorCategory = "REDIRECT_REJECTED"
	ErrorResponseRead      ErrorCategory = "RESPONSE_READ_FAILURE"
	ErrorResponseTooLarge  ErrorCategory = "RESPONSE_TOO_LARGE"
	ErrorHTTPStatus        ErrorCategory = "HTTP_STATUS"
)

var (
	ErrInvalidRequest    = errors.New("invalid webhook request")
	ErrUnsafeDestination = errors.New("unsafe webhook destination")
	ErrDNSResolution     = errors.New("webhook DNS resolution failed")
	ErrConnect           = errors.New("webhook connection failed")
	ErrRedirect          = errors.New("webhook redirect rejected")
	ErrResponseTooLarge  = errors.New("webhook response exceeds configured limit")
)

type resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type contextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Options configures bounded network operations. Redirects default to disabled
// and V1 permits at most one 307/308 hop, which is revalidated and redialed.
type Options struct {
	ConnectTimeout        time.Duration
	ResponseHeaderTimeout time.Duration
	RequestTimeout        time.Duration
	MaxResponseBytes      int64
	MaxRedirects          int
}

// Delivery contains immutable delivery identity plus the exact payload bytes
// that are signed and sent. Secret must be the 32-byte version fixed when the
// delivery was created; callers retain ownership and must wipe it after Send.
type Delivery struct {
	URL            string
	Event          string
	DeliveryID     string
	WebhookVersion string
	SecretVersion  uint32
	Timestamp      int64
	Secret         []byte
	Payload        []byte
}

// Result contains the bounded evidence needed for a delivery-attempt journal.
// ResponseBody is never larger than Options.MaxResponseBytes. Signature is
// intentionally omitted: persisting a fresh signed request creates replay
// material without helping an operator diagnose delivery.
type Result struct {
	AttemptedAt  time.Time
	CompletedAt  time.Time
	Timestamp    int64
	ResolvedIP   string
	RemoteIP     string
	StatusCode   int
	ResponseBody []byte
	Success      bool
	Category     ErrorCategory
}

// Sender is safe for concurrent use.
type Sender struct {
	client           httpDoer
	requestTimeout   time.Duration
	maxResponseBytes int64
	now              func() time.Time
}

// New constructs a sender that ignores environment proxies, verifies every
// resolved address, pins each connection to a verified IP, and disables keep-
// alive so every attempt (and redirect hop) crosses the DNS security boundary.
func New(options Options) (*Sender, error) {
	return newSender(options, net.DefaultResolver, &net.Dialer{
		Timeout:   normalizedDuration(options.ConnectTimeout, defaultConnectTimeout),
		KeepAlive: -1,
	}, time.Now)
}

func newSender(
	options Options,
	resolver resolver,
	dialer contextDialer,
	now func() time.Time,
) (*Sender, error) {
	if resolver == nil || dialer == nil || now == nil {
		return nil, fmt.Errorf("%w: transport dependency unavailable", ErrInvalidRequest)
	}
	connectTimeout := normalizedDuration(options.ConnectTimeout, defaultConnectTimeout)
	headerTimeout := normalizedDuration(options.ResponseHeaderTimeout, defaultResponseHeaderTimeout)
	requestTimeout := normalizedDuration(options.RequestTimeout, defaultRequestTimeout)
	maxResponseBytes := options.MaxResponseBytes
	if maxResponseBytes == 0 {
		maxResponseBytes = defaultMaxResponseBytes
	}
	if !validTimeout(connectTimeout) || !validTimeout(headerTimeout) ||
		requestTimeout < 100*time.Millisecond || requestTimeout > 30*time.Second ||
		requestTimeout < connectTimeout || requestTimeout < headerTimeout ||
		maxResponseBytes < 1024 || maxResponseBytes > 1<<20 ||
		options.MaxRedirects < 0 || options.MaxRedirects > 1 {
		return nil, fmt.Errorf("%w: invalid transport options", ErrInvalidRequest)
	}

	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            restrictedDialContext(resolver, dialer),
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxConnsPerHost:        2,
		TLSHandshakeTimeout:    connectTimeout,
		ResponseHeaderTimeout:  headerTimeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: maximumResponseHeaderBytes,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   requestTimeout,
	}
	client.CheckRedirect = redirectPolicy(options.MaxRedirects)
	return &Sender{
		client:           client,
		requestTimeout:   requestTimeout,
		maxResponseBytes: maxResponseBytes,
		now:              now,
	}, nil
}

// Send signs and sends exactly one attempt. Only a bounded 2xx response is a
// success. Non-2xx responses are returned without a Go error so retry policy
// can use the status code; security/network/limit failures return an error.
func (sender *Sender) Send(
	ctx context.Context,
	delivery Delivery,
) (Result, error) {
	result := Result{Category: ErrorInvalidRequest}
	if sender == nil || sender.client == nil || sender.now == nil || ctx == nil {
		return result, ErrInvalidRequest
	}
	destination, err := normalizeWebhookURL(delivery.URL)
	if err != nil {
		result.Category = ErrorUnsafeDestination
		return result, err
	}
	if err := validateDelivery(delivery); err != nil {
		return result, err
	}

	attemptedAt := sender.now().UTC()
	result.AttemptedAt = attemptedAt
	result.Timestamp = delivery.Timestamp
	if skew := attemptedAt.Unix() - delivery.Timestamp; delivery.Timestamp <= 0 ||
		skew > int64(maximumTimestampSkew/time.Second) ||
		skew < -int64(maximumTimestampSkew/time.Second) {
		return result, fmt.Errorf("%w: timestamp outside delivery window", ErrInvalidRequest)
	}
	connectionEvidence := &connectionAudit{}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: connectionEvidence.gotConnection,
	})
	request, err := signedRequest(ctx, destination, delivery, delivery.Timestamp)
	if err != nil {
		return result, err
	}

	response, err := sender.client.Do(request)
	result.CompletedAt = sender.now().UTC()
	result.ResolvedIP, result.RemoteIP = connectionEvidence.snapshot()
	if err != nil {
		result.Category = categorizeTransportError(err)
		return result, err
	}
	if response == nil || response.Body == nil {
		result.Category = ErrorResponseRead
		return result, errors.New("webhook transport returned an empty response")
	}
	defer response.Body.Close()
	result.StatusCode = response.StatusCode
	body, readErr := io.ReadAll(io.LimitReader(response.Body, sender.maxResponseBytes+1))
	if int64(len(body)) > sender.maxResponseBytes {
		result.ResponseBody = []byte("[RESPONSE_TOO_LARGE]")
		result.Category = ErrorResponseTooLarge
		return result, ErrResponseTooLarge
	}
	result.ResponseBody = sanitizeResponseBody(
		body,
		sender.maxResponseBytes,
		delivery.Secret,
		[]byte(request.Header.Get("X-W2CPay-Signature")),
	)
	if readErr != nil {
		result.Category = ErrorResponseRead
		return result, fmt.Errorf("webhook response read failed: %w", readErr)
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		result.Category = ErrorHTTPStatus
		return result, nil
	}
	result.Success = true
	result.Category = ErrorNone
	return result, nil
}

func validateDelivery(delivery Delivery) error {
	if len(delivery.Secret) != sha256.Size ||
		len(delivery.Payload) == 0 ||
		len(delivery.Payload) > maximumWebhookRequestBytes ||
		!validHeaderToken(delivery.Event, 128, true) ||
		!validHeaderToken(delivery.DeliveryID, 128, false) ||
		delivery.WebhookVersion != webhookprotocol.Version ||
		delivery.SecretVersion == 0 {
		return ErrInvalidRequest
	}
	return nil
}

func validHeaderToken(value string, maximum int, allowDot bool) bool {
	if value == "" || len(value) > maximum || strings.TrimSpace(value) != value ||
		strings.Contains(value, ",") {
		return false
	}
	for _, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' || character == '_' || (allowDot && character == '.') {
			continue
		}
		return false
	}
	return true
}

func signedRequest(
	ctx context.Context,
	destination *url.URL,
	delivery Delivery,
	timestamp int64,
) (*http.Request, error) {
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		destination.String(),
		bytes.NewReader(delivery.Payload),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot construct request", ErrInvalidRequest)
	}
	timestampText := strconv.FormatInt(timestamp, 10)
	mac := hmac.New(sha256.New, delivery.Secret)
	_, _ = mac.Write([]byte(timestampText))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(delivery.Payload)
	signature := webhookprotocol.HMACSHA256VersionV1 + "=" + hex.EncodeToString(mac.Sum(nil))

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-W2CPay-Event", delivery.Event)
	request.Header.Set("X-W2CPay-Delivery", delivery.DeliveryID)
	request.Header.Set("X-W2CPay-Timestamp", timestampText)
	request.Header.Set("X-W2CPay-Signature", signature)
	request.Header.Set("X-W2CPay-Webhook-Version", delivery.WebhookVersion)
	request.Header.Set("X-W2CPay-Secret-Version", strconv.FormatUint(uint64(delivery.SecretVersion), 10))
	return request, nil
}

func redirectPolicy(maxRedirects int) func(*http.Request, []*http.Request) error {
	return func(request *http.Request, via []*http.Request) error {
		if maxRedirects == 0 {
			return http.ErrUseLastResponse
		}
		if request == nil || request.URL == nil || len(via) > maxRedirects {
			return ErrRedirect
		}
		if request.Method != http.MethodPost || request.Body == nil || request.Response == nil ||
			(request.Response.StatusCode != http.StatusTemporaryRedirect &&
				request.Response.StatusCode != http.StatusPermanentRedirect) {
			return fmt.Errorf("%w: method-preserving HTTPS redirect required", ErrRedirect)
		}
		normalized, err := normalizeWebhookURL(request.URL.String())
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRedirect, err)
		}
		request.URL = normalized
		request.Host = ""
		return nil
	}
}

func normalizeWebhookURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > maximumWebhookURLBytes || strings.TrimSpace(raw) != raw {
		return nil, ErrUnsafeDestination
	}
	for _, character := range raw {
		if unicode.IsControl(character) {
			return nil, ErrUnsafeDestination
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Opaque != "" ||
		parsed.User != nil || parsed.Fragment != "" || parsed.Scheme != "https" ||
		parsed.Port() != "" && parsed.Port() != webhookHTTPSPort {
		return nil, ErrUnsafeDestination
	}
	host := strings.TrimSuffix(parsed.Hostname(), ".")
	if host == "" || net.ParseIP(host) != nil {
		return nil, ErrUnsafeDestination
	}
	asciiHost := strings.ToLower(host)
	if !validDNSName(asciiHost) {
		return nil, ErrUnsafeDestination
	}
	parsed.Scheme = "https"
	parsed.Host = asciiHost
	if parsed.Port() == webhookHTTPSPort {
		parsed.Host = net.JoinHostPort(asciiHost, webhookHTTPSPort)
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed, nil
}

func validDNSName(host string) bool {
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range []byte(label) {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') || character == '-' {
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
) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if ctx == nil || resolver == nil || dialer == nil ||
			(network != "tcp" && network != "tcp4" && network != "tcp6") {
			return nil, ErrUnsafeDestination
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil || port != webhookHTTPSPort {
			return nil, ErrUnsafeDestination
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if !validDNSName(host) || net.ParseIP(host) != nil {
			return nil, ErrUnsafeDestination
		}
		addresses, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addresses) == 0 || len(addresses) > maximumResolvedAddresses {
			return nil, fmt.Errorf("%w: no bounded public answer", ErrDNSResolution)
		}

		seen := make(map[netip.Addr]struct{}, len(addresses))
		validated := make([]netip.Addr, 0, len(addresses))
		for _, candidate := range addresses {
			candidate = candidate.Unmap()
			if !publicWebhookIP(candidate) {
				return nil, ErrUnsafeDestination
			}
			if _, duplicate := seen[candidate]; duplicate {
				continue
			}
			seen[candidate] = struct{}{}
			validated = append(validated, candidate)
		}
		if len(validated) == 0 {
			return nil, ErrUnsafeDestination
		}

		for _, candidate := range validated {
			connection, dialErr := dialer.DialContext(
				ctx,
				network,
				net.JoinHostPort(candidate.String(), port),
			)
			if dialErr != nil {
				continue
			}
			if !connectionMatchesAddress(connection, candidate) {
				_ = connection.Close()
				continue
			}
			return connection, nil
		}
		return nil, ErrConnect
	}
}

type connectionAudit struct {
	mutex sync.Mutex
	ip    string
}

func (audit *connectionAudit) gotConnection(info httptrace.GotConnInfo) {
	if audit == nil || info.Conn == nil || info.Conn.RemoteAddr() == nil {
		return
	}
	host, _, err := net.SplitHostPort(info.Conn.RemoteAddr().String())
	if err != nil {
		return
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || !publicWebhookIP(address) {
		return
	}
	audit.mutex.Lock()
	audit.ip = address.Unmap().String()
	audit.mutex.Unlock()
}

func (audit *connectionAudit) snapshot() (string, string) {
	if audit == nil {
		return "", ""
	}
	audit.mutex.Lock()
	defer audit.mutex.Unlock()
	// restrictedDialContext proves that the connected remote is exactly the
	// selected DNS answer, so these two independently named audit fields share
	// the same value for this direct (proxy-free) transport.
	return audit.ip, audit.ip
}

var (
	bearerPattern = regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]+`)
	jwtPattern    = regexp.MustCompile(
		`\b[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b`,
	)
	credentialAssignmentPattern = regexp.MustCompile(
		`(?i)\b(api[_-]?secret|webhook[_-]?secret|password|access[_-]?token|refresh[_-]?token|authorization|cookie|signature|token)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;&]+)`,
	)
)

func sanitizeResponseBody(
	value []byte,
	maximum int64,
	exactSecrets ...[]byte,
) []byte {
	clean := append([]byte(nil), value...)
	for _, secret := range exactSecrets {
		if len(secret) != 0 {
			clean = bytes.ReplaceAll(clean, secret, []byte("[REDACTED]"))
		}
	}

	decoder := json.NewDecoder(bytes.NewReader(clean))
	decoder.UseNumber()
	var document any
	if decoder.Decode(&document) == nil && decoder.Decode(&struct{}{}) == io.EOF {
		redactJSON(document)
		if encoded, err := json.Marshal(document); err == nil {
			return truncateUTF8(encoded, maximum)
		}
	}

	text := strings.ToValidUTF8(string(clean), "")
	text = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, text)
	text = bearerPattern.ReplaceAllString(text, "Bearer [REDACTED]")
	text = jwtPattern.ReplaceAllString(text, "[JWT REDACTED]")
	text = credentialAssignmentPattern.ReplaceAllString(text, "$1=[REDACTED]")
	return truncateUTF8([]byte(text), maximum)
}

func redactJSON(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if sensitiveResponseKey(key) {
				typed[key] = "[REDACTED]"
				continue
			}
			redactJSON(child)
		}
	case []any:
		for _, child := range typed {
			redactJSON(child)
		}
	}
}

func sensitiveResponseKey(key string) bool {
	normalized := strings.Map(func(character rune) rune {
		if unicode.IsLetter(character) || unicode.IsDigit(character) {
			return unicode.ToLower(character)
		}
		return -1
	}, key)
	switch normalized {
	case "apisecret", "webhooksecret", "password", "token", "accesstoken",
		"refreshtoken", "authorization", "cookie", "signature":
		return true
	default:
		return false
	}
}

func truncateUTF8(value []byte, maximum int64) []byte {
	if int64(len(value)) <= maximum {
		return append([]byte(nil), value...)
	}
	value = value[:maximum]
	for len(value) > 0 && !utf8.Valid(value) {
		value = value[:len(value)-1]
	}
	return append([]byte(nil), value...)
}

func connectionMatchesAddress(connection net.Conn, expected netip.Addr) bool {
	if connection == nil || connection.RemoteAddr() == nil {
		return false
	}
	host, _, err := net.SplitHostPort(connection.RemoteAddr().String())
	if err != nil {
		return false
	}
	actual, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && actual.Unmap() == expected.Unmap() && publicWebhookIP(actual)
}

var prohibitedWebhookNetworks = []netip.Prefix{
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
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3ffe::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}

func publicWebhookIP(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || address.Zone() != "" || !address.IsGlobalUnicast() ||
		address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	for _, network := range prohibitedWebhookNetworks {
		if network.Contains(address) {
			return false
		}
	}
	return true
}

func categorizeTransportError(err error) ErrorCategory {
	if err == nil {
		return ErrorNone
	}
	if errors.Is(err, ErrRedirect) {
		return ErrorRedirect
	}
	if errors.Is(err, ErrUnsafeDestination) {
		return ErrorUnsafeDestination
	}
	if errors.Is(err, ErrDNSResolution) {
		return ErrorDNS
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrorTimeout
	}
	var netError net.Error
	if errors.As(err, &netError) && netError.Timeout() {
		return ErrorTimeout
	}
	var unknownAuthorityError *tls.CertificateVerificationError
	if errors.As(err, &unknownAuthorityError) || strings.Contains(strings.ToLower(err.Error()), "tls") ||
		strings.Contains(strings.ToLower(err.Error()), "certificate") {
		return ErrorTLS
	}
	return ErrorConnect
}

func normalizedDuration(value, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	return value
}

func validTimeout(value time.Duration) bool {
	return value >= 100*time.Millisecond && value <= 30*time.Second
}
