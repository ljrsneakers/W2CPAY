package migration

import (
	"bytes"
	"context"
	"crypto"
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
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane authenticated HTTP client candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument = 64 << 10
	schema56PostgresExternalAdminPlaneProtocolHTTPMaximumHeaders  = 16 << 10

	schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath          = "/v1/schema56/change-leases/acquire"
	schema56PostgresExternalAdminPlaneProtocolHTTPFenceCredentialsPath       = "/v1/schema56/change-leases/fence-credentials"
	schema56PostgresExternalAdminPlaneProtocolHTTPCloseAdmissionPath         = "/v1/schema56/change-leases/close-admission"
	schema56PostgresExternalAdminPlaneProtocolHTTPAttestPinnedAdminPath      = "/v1/schema56/change-leases/attest-pinned-admin"
	schema56PostgresExternalAdminPlaneProtocolHTTPTerminateControlsPath      = "/v1/schema56/change-leases/terminate-control-sessions"
	schema56PostgresExternalAdminPlaneProtocolHTTPAttestPasswordNullPath     = "/v1/schema56/change-leases/attest-password-null"
	schema56PostgresExternalAdminPlaneProtocolHTTPReleaseChangePath          = "/v1/schema56/change-leases/release"
	schema56PostgresExternalAdminPlaneProtocolHTTPFailStopChangePath         = "/v1/schema56/change-leases/fail-stop"
	schema56PostgresExternalAdminPlaneProtocolHTTPAcquireCrashPath           = "/v1/schema56/crash-owners/acquire"
	schema56PostgresExternalAdminPlaneProtocolHTTPTerminateCrashControlsPath = "/v1/schema56/crash-owners/terminate-control-sessions"
	schema56PostgresExternalAdminPlaneProtocolHTTPReleaseCrashPath           = "/v1/schema56/crash-owners/release"
	schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath                = "/v1/schema56/operations/resolve"

	schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader = "X-W2cpay-External-Authority-Sha256"
	schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader   = "X-W2cpay-Request-Sha256"
	schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeader  = "X-W2cpay-Response-Sha256"
)

type schema56PostgresExternalAdminPlaneProtocolHTTPDialerCandidate interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate struct {
	endpoint                 string
	serverName               string
	serverLeafSPKISHA256     [sha256.Size]byte
	externalAuthoritySHA256  [sha256.Size]byte
	serverRoots              *x509.CertPool
	clientCertificate        tls.Certificate
	dialer                   schema56PostgresExternalAdminPlaneProtocolHTTPDialerCandidate
	dialTimeout              time.Duration
	tlsHandshakeTimeout      time.Duration
	responseHeaderTimeout    time.Duration
	maximumResponseHeaderRaw int64
}

type schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate struct {
	endpoint                *url.URL
	externalAuthoritySHA256 [sha256.Size]byte
	externalAuthorityHex    string
	httpClient              *http.Client
	transport               *http.Transport

	mu      sync.Mutex
	closed  bool
	active  uint32
	drained chan struct{}
}

func newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
	config schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate, error) {
	endpoint, err := url.Parse(config.endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Opaque != "" || endpoint.User != nil ||
		endpoint.Path != "" || endpoint.RawPath != "" || endpoint.RawQuery != "" ||
		endpoint.ForceQuery || endpoint.Fragment != "" || endpoint.Host == "" ||
		endpoint.Host != strings.ToLower(endpoint.Host) || endpoint.Hostname() != config.serverName ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPValidServerName(config.serverName) ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPValidAuthority(endpoint.Host, config.serverName) ||
		config.serverLeafSPKISHA256 == ([sha256.Size]byte{}) ||
		config.externalAuthoritySHA256 == ([sha256.Size]byte{}) ||
		config.serverRoots == nil || len(config.serverRoots.Subjects()) == 0 ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPValidClientCertificate(config.clientCertificate) ||
		config.dialTimeout <= 0 || config.dialTimeout > 30*time.Second ||
		config.tlsHandshakeTimeout <= 0 || config.tlsHandshakeTimeout > 30*time.Second ||
		config.responseHeaderTimeout <= 0 || config.responseHeaderTimeout > 30*time.Second ||
		config.maximumResponseHeaderRaw < 1024 ||
		config.maximumResponseHeaderRaw > schema56PostgresExternalAdminPlaneProtocolHTTPMaximumHeaders {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}

	certificate := schema56PostgresExternalAdminPlaneProtocolHTTPCloneCertificate(
		config.clientCertificate,
	)
	serverPin := config.serverLeafSPKISHA256
	serverName := config.serverName
	tlsConfig := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		ServerName:             serverName,
		RootCAs:                config.serverRoots.Clone(),
		Certificates:           []tls.Certificate{certificate},
		NextProtos:             []string{"http/1.1"},
		ClientSessionCache:     nil,
		SessionTicketsDisabled: true,
		Renegotiation:          tls.RenegotiateNever,
	}
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || state.DidResume ||
			state.ServerName != serverName || state.NegotiatedProtocol != "http/1.1" ||
			!state.NegotiatedProtocolIsMutual || len(state.VerifiedChains) == 0 ||
			len(state.VerifiedChains[0]) == 0 || state.VerifiedChains[0][0] == nil {
			return errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
		}
		leaf := state.VerifiedChains[0][0]
		got := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare(got[:], serverPin[:]) != 1 {
			return errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
		}
		return nil
	}

	var dialer schema56PostgresExternalAdminPlaneProtocolHTTPDialerCandidate = &net.Dialer{
		Timeout: config.dialTimeout,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable: false,
		},
	}
	if config.dialer != nil {
		dialer = config.dialer
	}
	address := endpoint.Host
	transport := &http.Transport{
		Proxy:                  nil,
		ForceAttemptHTTP2:      false,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxIdleConns:           0,
		MaxIdleConnsPerHost:    0,
		MaxConnsPerHost:        1,
		IdleConnTimeout:        0,
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    config.tlsHandshakeTimeout,
		ResponseHeaderTimeout:  config.responseHeaderTimeout,
		ExpectContinueTimeout:  0,
		MaxResponseHeaderBytes: config.maximumResponseHeaderRaw,
		WriteBufferSize:        16 << 10,
		ReadBufferSize:         16 << 10,
		DialContext: func(ctx context.Context, network, requestedAddress string) (net.Conn, error) {
			if ctx == nil || ctx.Err() != nil || network != "tcp" || requestedAddress != address {
				return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
			}
			return dialer.DialContext(ctx, network, address)
		},
	}
	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
		},
	}
	return &schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate{
		endpoint:                endpoint,
		externalAuthoritySHA256: config.externalAuthoritySHA256,
		externalAuthorityHex:    hex.EncodeToString(config.externalAuthoritySHA256[:]),
		httpClient:              httpClient,
		transport:               transport,
		drained:                 make(chan struct{}),
	}, nil
}

func (client *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if client == nil {
		return [sha256.Size]byte{}
	}
	return client.externalAuthoritySHA256
}

func (client *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) postCanonical(
	ctx context.Context,
	path string,
	requestRaw []byte,
) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !schema56PostgresExternalAdminPlaneProtocolHTTPPathAllowed(path) ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPCanonicalDocument(requestRaw) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	finish, err := client.begin()
	if err != nil {
		return nil, err
	}
	defer finish()
	requestDigest := sha256.Sum256(requestRaw)
	requestDigestHex := hex.EncodeToString(requestDigest[:])
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		client.endpoint.String()+path,
		bytes.NewReader(requestRaw),
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	request.Close = true
	request.Header = make(http.Header, 4)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader, client.externalAuthorityHex)
	request.Header.Set(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader, requestDigestHex)
	request.Header["User-Agent"] = []string{""}

	response, err := client.httpClient.Do(request)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ProtoMajor != 1 || response.ProtoMinor != 1 ||
		response.TLS == nil || !response.TLS.HandshakeComplete || response.TLS.Version != tls.VersionTLS13 ||
		response.TLS.DidResume || response.TLS.NegotiatedProtocol != "http/1.1" ||
		!response.TLS.NegotiatedProtocolIsMutual || !response.Close || response.Uncompressed ||
		len(response.TransferEncoding) != 0 || response.ContentLength <= 0 ||
		response.ContentLength > schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeadersValid(
			response.Header,
			client.externalAuthorityHex,
			requestDigestHex,
		) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	responseRaw, readErr := io.ReadAll(io.LimitReader(
		response.Body,
		schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument+1,
	))
	if readErr != nil || int64(len(responseRaw)) != response.ContentLength ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPCanonicalDocument(responseRaw) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	responseDigest := sha256.Sum256(responseRaw)
	wantResponseDigest, decodeErr := schema56PostgresExternalAdminPlaneProtocolHTTPDecodeDigest(
		response.Header.Get(schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeader),
	)
	if decodeErr != nil || subtle.ConstantTimeCompare(responseDigest[:], wantResponseDigest[:]) != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	return append([]byte(nil), responseRaw...), nil
}

func (client *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) close(ctx context.Context) error {
	if client == nil || ctx == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	client.mu.Lock()
	if !client.closed {
		client.closed = true
		if client.active == 0 {
			close(client.drained)
		}
	}
	drained := client.drained
	client.mu.Unlock()
	select {
	case <-drained:
		client.transport.CloseIdleConnections()
		return nil
	case <-ctx.Done():
		return errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
}

func (client *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) begin() (func(), error) {
	if client == nil || client.httpClient == nil || client.transport == nil || client.endpoint == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	client.mu.Lock()
	if client.closed || client.active != 0 {
		client.mu.Unlock()
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	client.active = 1
	client.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			client.mu.Lock()
			client.active = 0
			if client.closed {
				close(client.drained)
			}
			client.mu.Unlock()
		})
	}, nil
}

func schema56PostgresExternalAdminPlaneProtocolHTTPPathAllowed(path string) bool {
	switch path {
	case schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath,
		schema56PostgresExternalAdminPlaneProtocolHTTPFenceCredentialsPath,
		schema56PostgresExternalAdminPlaneProtocolHTTPCloseAdmissionPath,
		schema56PostgresExternalAdminPlaneProtocolHTTPAttestPinnedAdminPath,
		schema56PostgresExternalAdminPlaneProtocolHTTPTerminateControlsPath,
		schema56PostgresExternalAdminPlaneProtocolHTTPAttestPasswordNullPath,
		schema56PostgresExternalAdminPlaneProtocolHTTPReleaseChangePath,
		schema56PostgresExternalAdminPlaneProtocolHTTPFailStopChangePath,
		schema56PostgresExternalAdminPlaneProtocolHTTPAcquireCrashPath,
		schema56PostgresExternalAdminPlaneProtocolHTTPTerminateCrashControlsPath,
		schema56PostgresExternalAdminPlaneProtocolHTTPReleaseCrashPath,
		schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath:
		return true
	default:
		return false
	}
}

func schema56PostgresExternalAdminPlaneProtocolHTTPCanonicalDocument(raw []byte) bool {
	if len(raw) == 0 || len(raw) > schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument ||
		!json.Valid(raw) {
		return false
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), raw) {
		return false
	}
	return true
}

func schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeadersValid(
	headers http.Header,
	externalAuthorityHex string,
	requestDigestHex string,
) bool {
	if len(headers) == 0 || len(headers) > 8 ||
		headers.Get("Content-Type") != "application/json" ||
		len(headers.Values("Content-Type")) != 1 ||
		len(headers.Values(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader)) != 1 ||
		len(headers.Values(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader)) != 1 ||
		len(headers.Values(schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeader)) != 1 {
		return false
	}
	contentLengths := headers.Values("Content-Length")
	if len(contentLengths) > 1 {
		return false
	}
	if len(contentLengths) == 1 {
		parsed, err := strconv.ParseUint(contentLengths[0], 10, 63)
		if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != contentLengths[0] {
			return false
		}
	}
	authority := headers.Get(schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader)
	requestDigest := headers.Get(schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader)
	if len(authority) != len(externalAuthorityHex) ||
		subtle.ConstantTimeCompare([]byte(authority), []byte(externalAuthorityHex)) != 1 ||
		len(requestDigest) != len(requestDigestHex) ||
		subtle.ConstantTimeCompare([]byte(requestDigest), []byte(requestDigestHex)) != 1 {
		return false
	}
	for key := range headers {
		switch http.CanonicalHeaderKey(key) {
		case "Content-Length", "Content-Type", "Date", schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader,
			schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader,
			schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeader:
		default:
			return false
		}
	}
	return true
}

func schema56PostgresExternalAdminPlaneProtocolHTTPDecodeDigest(value string) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return result, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return result, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate
	}
	copy(result[:], decoded)
	return result, nil
}

func schema56PostgresExternalAdminPlaneProtocolHTTPValidAuthority(authority, serverName string) bool {
	host, port, err := net.SplitHostPort(authority)
	if err != nil || host != serverName || port == "" {
		return false
	}
	parsed, err := strconv.ParseUint(port, 10, 16)
	return err == nil && parsed > 0 && strconv.FormatUint(parsed, 10) == port &&
		authority == net.JoinHostPort(serverName, port)
}

func schema56PostgresExternalAdminPlaneProtocolHTTPValidServerName(value string) bool {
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

func schema56PostgresExternalAdminPlaneProtocolHTTPValidClientCertificate(value tls.Certificate) bool {
	if len(value.Certificate) == 0 || value.PrivateKey == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(value.Certificate[0])
	if err != nil || leaf == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return false
	}
	hasClientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
		}
	}
	signer, ok := value.PrivateKey.(crypto.Signer)
	if !hasClientAuth || !ok || signer == nil {
		return false
	}
	leafPublic, leafErr := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	signerPublic, signerErr := x509.MarshalPKIXPublicKey(signer.Public())
	return leafErr == nil && signerErr == nil && bytes.Equal(leafPublic, signerPublic)
}

func schema56PostgresExternalAdminPlaneProtocolHTTPCloneCertificate(value tls.Certificate) tls.Certificate {
	cloned := value
	cloned.Certificate = make([][]byte, len(value.Certificate))
	for index := range value.Certificate {
		cloned.Certificate[index] = append([]byte(nil), value.Certificate[index]...)
	}
	cloned.OCSPStaple = append([]byte(nil), value.OCSPStaple...)
	cloned.SignedCertificateTimestamps = make([][]byte, len(value.SignedCertificateTimestamps))
	for index := range value.SignedCertificateTimestamps {
		cloned.SignedCertificateTimestamps[index] = append(
			[]byte(nil),
			value.SignedCertificateTimestamps[index]...,
		)
	}
	return cloned
}
