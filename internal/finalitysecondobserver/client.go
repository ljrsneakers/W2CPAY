package finalitysecondobserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const routeViewsHost = "api.routeviews.org"

type HTTPObserverConfig struct {
	RoutinatorOrigin string
	RequestTimeout   time.Duration
}
type httpObserver struct {
	routeViews       *http.Client
	routinator       *http.Client
	routinatorOrigin *url.URL
	sync             SyncStatusProvider
	config           Config
	now              func() time.Time
}
type addressResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type contextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func NewHTTPObserver(config Config, httpConfig HTTPObserverConfig, syncProvider SyncStatusProvider) (Observer, error) {
	if syncProvider == nil || !validDigest(config.RoutinatorSPKISHA256) || httpConfig.RequestTimeout < time.Second || httpConfig.RequestTimeout > 30*time.Second {
		return nil, fail(FailureTrustPin, ReasonPin)
	}
	origin, err := url.Parse(httpConfig.RoutinatorOrigin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return nil, fail(FailureTrustPin, ReasonPin)
	}
	resolver := net.DefaultResolver
	routeTransport := secureTransport(routeViewsHost, "", resolver, false)
	routinatorTransport := secureTransport(origin.Hostname(), config.RoutinatorSPKISHA256, resolver, true)
	noRedirect := func(*http.Request, []*http.Request) error { return errors.New("redirect disabled") }
	return &httpObserver{routeViews: &http.Client{Transport: routeTransport, Timeout: httpConfig.RequestTimeout, CheckRedirect: noRedirect}, routinator: &http.Client{Transport: routinatorTransport, Timeout: httpConfig.RequestTimeout, CheckRedirect: noRedirect}, routinatorOrigin: origin, sync: syncProvider, config: config, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (observer *httpObserver) ObserveRoute(ctx context.Context, hostPrefix string) (RouteObservation, error) {
	if observer == nil || ctx == nil {
		return RouteObservation{}, fail(FailureInternal, ReasonContext)
	}
	if _, err := finalityHostPrefix(hostPrefix); err != nil {
		return RouteObservation{}, fail(FailureRouteViews, ReasonInput)
	}
	requestURL := RouteViewsOriginV1 + "/prefix/" + hostPrefix
	raw, err := fetchJSON(ctx, observer.routeViews, requestURL)
	if err != nil {
		return RouteObservation{}, fail(FailureRouteViews, ReasonObservation)
	}
	return parseRouteViewsResponse(raw, hostPrefix)
}
func (observer *httpObserver) ValidateOrigin(ctx context.Context, prefix string, asn uint32) (RPKIObservation, error) {
	if observer == nil || ctx == nil || asn == 0 {
		return RPKIObservation{}, fail(FailureInternal, ReasonContext)
	}
	status, err := observer.sync.Status(ctx)
	if err != nil {
		return RPKIObservation{}, fail(FailureRoutinator, ReasonValidation)
	}
	if status.InstanceID != observer.config.RoutinatorInstanceID || status.BuildSHA256 != observer.config.RoutinatorBuildSHA256 || status.TALSetSHA256 != observer.config.RoutinatorTALSetSHA256 || status.SPKISHA256 != observer.config.RoutinatorSPKISHA256 || !validDigest(status.EvidenceSHA256) {
		return RPKIObservation{}, fail(FailureTrustPin, ReasonPin)
	}
	now := observer.now().UTC()
	if status.SynchronizedAt.Before(now.Add(-5*time.Minute)) || status.SynchronizedAt.After(now.Add(2*time.Minute)) {
		return RPKIObservation{}, fail(FailureTime, ReasonTime)
	}
	requestURL := strings.TrimSuffix(observer.routinatorOrigin.String(), "/") + "/api/v1/validity/AS" + strconv.FormatUint(uint64(asn), 10) + "/" + prefix
	raw, err := fetchJSON(ctx, observer.routinator, requestURL)
	if err != nil {
		return RPKIObservation{}, fail(FailureRoutinator, ReasonValidation)
	}
	return parseRoutinatorResponse(raw, prefix, asn, observer.config, now, status.EvidenceSHA256, status.SynchronizedAt)
}

func secureTransport(serverName, spkiSHA string, resolver addressResolver, allowLoopback bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if spkiSHA != "" {
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("missing certificate")
			}
			digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			actual := hex.EncodeToString(digest[:])
			if subtle.ConstantTimeCompare([]byte(actual), []byte(spkiSHA)) != 1 {
				return errors.New("spki mismatch")
			}
			return nil
		}
	}
	return &http.Transport{Proxy: nil, DialContext: validatedDial(dialer, resolver, allowLoopback), ForceAttemptHTTP2: true, TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, ExpectContinueTimeout: time.Second, MaxIdleConns: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, DisableCompression: true}
}

func validatedDial(dialer contextDialer, resolver addressResolver, allowLoopback bool) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, errors.New("invalid endpoint")
		}
		resolved, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(resolved) == 0 {
			return nil, errors.New("dns unavailable")
		}
		allowed := map[netip.Addr]struct{}{}
		for _, item := range resolved {
			item = item.Unmap()
			if !allowedDialAddress(item, allowLoopback) {
				return nil, errors.New("non-public dns result")
			}
			allowed[item] = struct{}{}
		}
		var last error
		for _, item := range resolved {
			connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(item.String(), port))
			if dialErr != nil {
				last = dialErr
				continue
			}
			remoteHost, _, splitErr := net.SplitHostPort(connection.RemoteAddr().String())
			remote, parseErr := netip.ParseAddr(remoteHost)
			remote = remote.Unmap()
			if splitErr != nil || parseErr != nil {
				_ = connection.Close()
				return nil, errors.New("invalid remote")
			}
			if _, ok := allowed[remote]; !ok || !allowedDialAddress(remote, allowLoopback) {
				_ = connection.Close()
				return nil, errors.New("remote rebinding")
			}
			return connection, nil
		}
		return nil, fmt.Errorf("dial unavailable: %w", last)
	}
}
func allowedDialAddress(address netip.Addr, allowLoopback bool) bool {
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() || address.IsPrivate() {
		return false
	}
	if address.IsLoopback() {
		return allowLoopback
	}
	return publicPeerAddress(address)
}
func fetchJSON(ctx context.Context, client *http.Client, requestURL string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("unexpected status")
	}
	contentType := response.Header.Get("Content-Type")
	if contentType != "" && !strings.HasPrefix(strings.ToLower(contentType), "application/json") {
		return nil, errors.New("unexpected content type")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximumAPIResponseSize+1))
	if err != nil || len(raw) == 0 || len(raw) > maximumAPIResponseSize {
		return nil, errors.New("invalid body")
	}
	return raw, nil
}
