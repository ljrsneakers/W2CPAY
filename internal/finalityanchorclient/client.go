// Package finalityanchorclient implements an isolated fail-closed HTTPS client
// for an independently operated Floor anchor witness.
package finalityanchorclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	RequestSchemaV1  = "w2cpay.finality-anchor-client-request.v1"
	ResponseSchemaV1 = "w2cpay.finality-anchor-client-response.v1"
	maximumDocument  = 256 << 10
)

type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]net.IP, error)
}
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}
type Config struct {
	Endpoint          string
	ServerName        string
	ServerSPKISHA256  string
	RootCAs           *x509.CertPool
	ClientCertificate tls.Certificate
	Resolver          Resolver
	Dialer            Dialer
	Timeout           time.Duration
}
type RequestV1 struct {
	Schema                   string          `json:"schema"`
	RequestID                string          `json:"request_id"`
	IdempotencyKey           string          `json:"idempotency_key"`
	ExpectedCheckpointSHA256 string          `json:"expected_checkpoint_sha256"`
	EvidenceSHA256           string          `json:"evidence_sha256"`
	Evidence                 json.RawMessage `json:"evidence"`
}
type ResponseV1 struct {
	Schema         string          `json:"schema"`
	RequestID      string          `json:"request_id"`
	Status         string          `json:"status"`
	EvidenceSHA256 string          `json:"evidence_sha256"`
	Evidence       json.RawMessage `json:"evidence"`
}
type Client struct {
	endpoint *url.URL
	http     *http.Client
}
type FailureClass string

const (
	FailureConfig      FailureClass = "ANCHOR_CLIENT_CONFIG_INVALID"
	FailureDNS         FailureClass = "ANCHOR_CLIENT_DNS_INVALID"
	FailureTLS         FailureClass = "ANCHOR_CLIENT_TLS_INVALID"
	FailureHTTP        FailureClass = "ANCHOR_CLIENT_HTTP_INVALID"
	FailureCanonical   FailureClass = "ANCHOR_CLIENT_CANONICAL_INVALID"
	FailureBinding     FailureClass = "ANCHOR_CLIENT_BINDING_INVALID"
	FailureUnavailable FailureClass = "ANCHOR_CLIENT_UNAVAILABLE"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality anchor client failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureUnavailable
}

func New(config Config) (*Client, error) {
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" && endpoint.Path != "/" || config.ServerName != endpoint.Hostname() || !validHost(config.ServerName) || !validDigest(config.ServerSPKISHA256) || config.RootCAs == nil || len(config.ClientCertificate.Certificate) == 0 || config.ClientCertificate.PrivateKey == nil || config.Resolver == nil || config.Dialer == nil || config.Timeout < time.Second || config.Timeout > 30*time.Second {
		return nil, fail(FailureConfig)
	}
	port := endpoint.Port()
	if port == "" {
		port = "443"
	}
	endpoint.Host = net.JoinHostPort(endpoint.Hostname(), port)
	endpoint.Path = ""
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: config.ServerName, RootCAs: config.RootCAs, Certificates: []tls.Certificate{config.ClientCertificate}}
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fail(FailureTLS)
		}
		sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(config.ServerSPKISHA256)) != 1 {
			return fail(FailureTLS)
		}
		return nil
	}
	transport := &http.Transport{Proxy: nil, ForceAttemptHTTP2: false, DisableCompression: true, DisableKeepAlives: true, TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, ExpectContinueTimeout: time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ips, lookupErr := config.Resolver.LookupNetIP(ctx, "ip4", endpoint.Hostname())
		if lookupErr != nil || len(ips) == 0 {
			return nil, fail(FailureDNS)
		}
		values := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			value, ok := netip.AddrFromSlice(ip)
			if !ok || !publicIPv4(value.Unmap()) {
				return nil, fail(FailureDNS)
			}
			values = append(values, value.Unmap())
		}
		sort.Slice(values, func(i, j int) bool { return values[i].Less(values[j]) })
		return config.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(values[0].String(), port))
	}
	httpClient := &http.Client{Transport: transport, Timeout: config.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return fail(FailureHTTP) }}
	return &Client{endpoint: endpoint, http: httpClient}, nil
}
func (c *Client) Latest(ctx context.Context, requestID string) (ResponseV1, error) {
	return c.do(ctx, http.MethodGet, "/v1/checkpoint/latest", requestID, nil)
}
func (c *Client) Prepare(ctx context.Context, raw []byte) (ResponseV1, error) {
	request, err := parseRequest(raw)
	if err != nil {
		return ResponseV1{}, err
	}
	return c.do(ctx, http.MethodPost, "/v1/prepare", request.RequestID, raw)
}
func (c *Client) Finalize(ctx context.Context, raw []byte) (ResponseV1, error) {
	request, err := parseRequest(raw)
	if err != nil {
		return ResponseV1{}, err
	}
	return c.do(ctx, http.MethodPost, "/v1/finalize", request.RequestID, raw)
}
func (c *Client) do(ctx context.Context, method, path, requestID string, body []byte) (ResponseV1, error) {
	if c == nil || ctx == nil || !validID(requestID) {
		return ResponseV1{}, fail(FailureConfig)
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.endpoint.String()+path, reader)
	if err != nil {
		return ResponseV1{}, fail(FailureConfig)
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return ResponseV1{}, classifyTransport(err)
	}
	defer response.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(response.Body, maximumDocument+1))
	if readErr != nil || len(raw) == 0 || len(raw) > maximumDocument {
		return ResponseV1{}, fail(FailureHTTP)
	}
	if response.StatusCode != http.StatusOK || mediaType(response.Header.Get("Content-Type")) != "application/json" {
		return ResponseV1{}, fail(FailureHTTP)
	}
	value, err := parseResponse(raw)
	if err != nil {
		return ResponseV1{}, err
	}
	if value.RequestID != requestID {
		return ResponseV1{}, fail(FailureBinding)
	}
	return value, nil
}
func CanonicalRequestV1(value RequestV1) ([]byte, error) {
	if validateRequest(value) != nil {
		return nil, fail(FailureCanonical)
	}
	return json.Marshal(value)
}
func ParseCanonicalRequestV1(raw []byte) (RequestV1, error) { return parseRequest(raw) }
func parseRequest(raw []byte) (RequestV1, error) {
	value, err := parseCanonical[RequestV1](raw)
	if err != nil || validateRequest(value) != nil {
		return RequestV1{}, fail(FailureCanonical)
	}
	return value, nil
}
func parseResponse(raw []byte) (ResponseV1, error) {
	value, err := parseCanonical[ResponseV1](raw)
	if err != nil || value.Schema != ResponseSchemaV1 || !validID(value.RequestID) || value.Status != "OK" || !validDigest(value.EvidenceSHA256) || !canonicalEvidence(value.Evidence) || digest(value.Evidence) != value.EvidenceSHA256 {
		return ResponseV1{}, fail(FailureCanonical)
	}
	return value, nil
}
func parseCanonical[T any](raw []byte) (T, error) {
	var value T
	if len(raw) == 0 || len(raw) > maximumDocument {
		return value, io.ErrUnexpectedEOF
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return value, io.ErrUnexpectedEOF
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, io.ErrUnexpectedEOF
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return value, io.ErrUnexpectedEOF
	}
	return value, nil
}
func validateRequest(v RequestV1) error {
	if v.Schema != RequestSchemaV1 || !validID(v.RequestID) || !validID(v.IdempotencyKey) || !validDigest(v.ExpectedCheckpointSHA256) || !validDigest(v.EvidenceSHA256) || !canonicalEvidence(v.Evidence) || digest(v.Evidence) != v.EvidenceSHA256 {
		return fail(FailureCanonical)
	}
	return nil
}
func canonicalEvidence(raw []byte) bool {
	if len(raw) == 0 || len(raw) > maximumDocument || raw[0] != '{' {
		return false
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return false
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(raw, canonical)
}
func publicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	blocked := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4")}
	for _, prefix := range blocked {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
func classifyTransport(err error) error {
	var failure *Failure
	if errors.As(err, &failure) {
		return failure
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) || strings.Contains(err.Error(), "certificate") {
		return fail(FailureTLS)
	}
	return fail(FailureUnavailable)
}
func validHost(v string) bool {
	if len(v) < 4 || len(v) > 253 || strings.ToLower(v) != v || net.ParseIP(v) != nil || strings.HasPrefix(v, ".") || strings.HasSuffix(v, ".") {
		return false
	}
	labels := strings.Split(v, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
func validID(v string) bool {
	if len(v) < 3 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}
func validDigest(v string) bool {
	if len(v) != 64 || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func mediaType(v string) string {
	return strings.ToLower(strings.TrimSpace(strings.SplitN(v, ";", 2)[0]))
}
