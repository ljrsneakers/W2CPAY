package finalitynetwork

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

const (
	ripeStatOrigin    = "https://stat.ripe.net"
	ipv4Bootstrap     = "https://data.iana.org/rdap/ipv4.json"
	ipv6Bootstrap     = "https://data.iana.org/rdap/ipv6.json"
	maximumAPIBody    = int64(128 << 10)
	maximumRDAPBody   = int64(1 << 20)
	maximumBGPDataAge = 24 * time.Hour
)

type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type liveObserver struct {
	client httpDoer
	now    func() time.Time
}

func newLiveObserver() Observer {
	dialer := &net.Dialer{Timeout: operationTimeout, KeepAlive: -1}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           publicDialContext(dialer, net.DefaultResolver),
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, Renegotiation: tls.RenegotiateNever},
		TLSHandshakeTimeout:   operationTimeout,
		ResponseHeaderTimeout: operationTimeout,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       10 * time.Second,
		DisableCompression:    true,
	}
	return &liveObserver{client: &http.Client{
		Transport:     transport,
		Timeout:       operationTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, now: time.Now}
}

// NewLiveObserver returns the fixed-policy RIPEstat/RDAP observer without
// coupling callers to the Stage 2b1 receipt verifier.
func NewLiveObserver() Observer { return newLiveObserver() }

// NewVerifier constructs the fixed-policy network provenance candidate.
func NewVerifier(config Config) (*Verifier, error) {
	return newVerifier(newLiveObserver(), config)
}

func (observer *liveObserver) Observe(ctx context.Context, prefixText string) (Observation, error) {
	if observer == nil || observer.client == nil || observer.now == nil || ctx == nil {
		return Observation{}, errors.New("invalid observer")
	}
	prefix, err := finalityadmission.ParsePublicHostPrefixV1(prefixText)
	if err != nil {
		return Observation{}, errors.New("invalid observation address")
	}
	now := observer.now().UTC().Truncate(time.Microsecond)
	bgp, bgpBody, err := observer.prefixOverview(ctx, prefix.Addr(), now)
	if err != nil {
		return Observation{}, classifyClientError(ctx, FailureBGP)
	}
	rpkiBody, err := observer.rpki(ctx, bgp.ASN, bgp.Prefix, now)
	if err != nil {
		return Observation{}, classifyClientError(ctx, FailureRPKI)
	}
	registration, rdapBody, err := observer.rdap(ctx, prefix.Addr())
	if err != nil {
		return Observation{}, classifyClientError(ctx, FailureRDAP)
	}
	return Observation{
		IPPrefix: prefixText, RoutedPrefix: bgp.Prefix, OriginASN: bgp.ASN,
		ASNHolderSHA256: digestBytes([]byte(bgp.Holder)), BGPEvidenceSHA256: digestBytes(bgpBody),
		RPKIStatus:         "valid",
		RPKIEvidenceSHA256: digestBytes(rpkiBody), RDAPServiceHost: registration.ServiceHost,
		RDAPHandle: registration.Handle, NetworkOwnerID: "rir:" + registration.ServiceHost + ":" + registration.Handle,
		RDAPStartAddress: registration.Start.String(), RDAPEndAddress: registration.End.String(),
		RDAPEvidenceSHA256: digestBytes(rdapBody), BGPObservedAt: now, RPKIObservedAt: now, RDAPObservedAt: now,
	}, nil
}

func classifyClientError(ctx context.Context, class FailureClass) error {
	if ctx == nil || ctx.Err() != nil {
		return fail(FailureUnavailable, ReasonContextInvalid)
	}
	return fail(class, ReasonObservation)
}

type prefixResult struct {
	Prefix string
	ASN    uint32
	Holder string
}

type ripeEnvelope struct {
	Version        string          `json:"version"`
	DataCallName   string          `json:"data_call_name"`
	DataCallStatus string          `json:"data_call_status"`
	Status         string          `json:"status"`
	StatusCode     int             `json:"status_code"`
	Time           string          `json:"time"`
	Data           json.RawMessage `json:"data"`
}

func (observer *liveObserver) prefixOverview(ctx context.Context, address netip.Addr, now time.Time) (prefixResult, []byte, error) {
	endpoint := ripeStatOrigin + "/data/prefix-overview/data.json?min_peers_seeing=10&resource=" + url.QueryEscape(address.String())
	body, err := observer.getJSON(ctx, endpoint, "stat.ripe.net", maximumAPIBody, "application/json")
	if err != nil {
		return prefixResult{}, nil, err
	}
	var envelope ripeEnvelope
	if strictJSON(body, &envelope) != nil || envelope.Version != "1.3" || envelope.DataCallName != "prefix-overview" ||
		envelope.DataCallStatus != "supported" || envelope.Status != "ok" || envelope.StatusCode != http.StatusOK ||
		!freshAPIClock(envelope.Time, now) {
		return prefixResult{}, nil, errors.New("invalid prefix overview envelope")
	}
	var data struct {
		IsLessSpecific bool `json:"is_less_specific"`
		Announced      bool `json:"announced"`
		ASNs           []struct {
			ASN    uint32 `json:"asn"`
			Holder string `json:"holder"`
		} `json:"asns"`
		Resource         string `json:"resource"`
		Type             string `json:"type"`
		ActualNumRelated int    `json:"actual_num_related"`
		QueryTime        string `json:"query_time"`
		NumFilteredOut   int    `json:"num_filtered_out"`
	}
	if strictJSON(envelope.Data, &data) != nil || !data.Announced || len(data.ASNs) != 1 ||
		data.ASNs[0].ASN == 0 || privateASN(data.ASNs[0].ASN) || strings.TrimSpace(data.ASNs[0].Holder) == "" ||
		len(data.ASNs[0].Holder) > 256 || data.Type != "prefix" || data.NumFilteredOut != 0 || data.ActualNumRelated < 0 {
		return prefixResult{}, nil, errors.New("invalid prefix overview data")
	}
	routed, routeErr := netip.ParsePrefix(data.Resource)
	queryTime, timeErr := time.Parse("2006-01-02T15:04:05", data.QueryTime)
	if routeErr != nil || routed != routed.Masked() || routed.String() != data.Resource || !routed.Contains(address) ||
		timeErr != nil || queryTime.After(now.Add(maximumClockSkew)) || queryTime.Before(now.Add(-maximumBGPDataAge)) {
		return prefixResult{}, nil, errors.New("invalid routed prefix")
	}
	return prefixResult{data.Resource, data.ASNs[0].ASN, strings.TrimSpace(data.ASNs[0].Holder)}, body, nil
}

func (observer *liveObserver) rpki(ctx context.Context, asn uint32, prefix string, now time.Time) ([]byte, error) {
	endpoint := ripeStatOrigin + "/data/rpki-validation/data.json?prefix=" + url.QueryEscape(prefix) + "&resource=" + strconv.FormatUint(uint64(asn), 10)
	body, err := observer.getJSON(ctx, endpoint, "stat.ripe.net", maximumAPIBody, "application/json")
	if err != nil {
		return nil, err
	}
	var envelope ripeEnvelope
	if strictJSON(body, &envelope) != nil || envelope.Version != "0.3" || envelope.DataCallName != "rpki-validation" ||
		envelope.DataCallStatus != "supported" || envelope.Status != "ok" || envelope.StatusCode != http.StatusOK ||
		!freshAPIClock(envelope.Time, now) {
		return nil, errors.New("invalid rpki envelope")
	}
	var data struct {
		Resource  string `json:"resource"`
		Prefix    string `json:"prefix"`
		Status    string `json:"status"`
		Validator string `json:"validator"`
	}
	if strictJSON(envelope.Data, &data) != nil || data.Resource != strconv.FormatUint(uint64(asn), 10) ||
		data.Prefix != prefix || data.Status != "valid" || data.Validator != "routinator" {
		return nil, errors.New("invalid rpki data")
	}
	return body, nil
}

type rdapRegistration struct {
	ServiceHost string
	Handle      string
	Start       netip.Addr
	End         netip.Addr
}

func (observer *liveObserver) rdap(ctx context.Context, address netip.Addr) (rdapRegistration, []byte, error) {
	bootstrapURL, expectedDigest := ipv6Bootstrap, IANAIPv6BootstrapSHA256V1
	if address.Is4() {
		bootstrapURL, expectedDigest = ipv4Bootstrap, IANAIPv4BootstrapSHA256V1
	}
	body, err := observer.getJSON(ctx, bootstrapURL, "data.iana.org", maximumAPIBody, "application/json")
	if err != nil || digestBytes(body) != expectedDigest {
		return rdapRegistration{}, nil, errors.New("invalid bootstrap")
	}
	service, err := selectRDAPService(body, address)
	if err != nil {
		return rdapRegistration{}, nil, err
	}
	parsed, err := url.Parse(service)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Host != parsed.Hostname() || !finalityadmission.ValidDNSNameV1(parsed.Hostname()) {
		return rdapRegistration{}, nil, errors.New("unsafe rdap service")
	}
	path := strings.TrimSuffix(parsed.Path, "/") + "/ip/" + url.PathEscape(address.String())
	parsed.Path, parsed.RawPath = path, ""
	rdapBody, err := observer.getJSON(ctx, parsed.String(), parsed.Hostname(), maximumRDAPBody, "application/rdap+json", "application/json")
	if err != nil {
		return rdapRegistration{}, nil, err
	}
	var object struct {
		ObjectClassName string `json:"objectClassName"`
		Handle          string `json:"handle"`
		StartAddress    string `json:"startAddress"`
		EndAddress      string `json:"endAddress"`
		IPVersion       string `json:"ipVersion"`
		Name            string `json:"name"`
		Type            string `json:"type"`
		Country         string `json:"country"`
	}
	if strictJSON(rdapBody, &object) != nil || object.ObjectClassName != "ip network" {
		return rdapRegistration{}, nil, errors.New("invalid rdap object")
	}
	handle := strings.ToLower(strings.TrimSpace(object.Handle))
	start, startErr := netip.ParseAddr(object.StartAddress)
	end, endErr := netip.ParseAddr(object.EndAddress)
	if !validRDAPText(handle) || startErr != nil || endErr != nil || start.Is4() != end.Is4() ||
		start.Is4() != address.Is4() || start.Compare(end) > 0 || address.Compare(start) < 0 || address.Compare(end) > 0 ||
		start.String() != object.StartAddress || end.String() != object.EndAddress ||
		(address.Is4() && object.IPVersion != "v4") || (address.Is6() && object.IPVersion != "v6") ||
		len(object.Name) > 256 || len(object.Type) > 256 || len(object.Country) > 2 {
		return rdapRegistration{}, nil, errors.New("invalid rdap range")
	}
	return rdapRegistration{parsed.Hostname(), handle, start, end}, rdapBody, nil
}

func (observer *liveObserver) getJSON(ctx context.Context, endpoint, expectedHost string, limit int64, accepted ...string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil || request.URL.Scheme != "https" || request.URL.Hostname() != expectedHost || request.URL.User != nil {
		return nil, errors.New("invalid request")
	}
	request.Header.Set("Accept", strings.Join(accepted, ", "))
	request.Header.Set("User-Agent", "w2cpay-finality-network-provenance-v1")
	response, err := observer.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Request == nil || response.Request.URL.String() != request.URL.String() {
		return nil, errors.New("unexpected response")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !contains(accepted, mediaType) || response.ContentLength > limit {
		return nil, errors.New("invalid response type")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(body) == 0 || int64(len(body)) > limit {
		return nil, errors.New("invalid response body")
	}
	return body, nil
}

type lookupResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type networkDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func publicDialContext(dialer networkDialer, resolver lookupResolver) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || (port != "443" && port != "853") {
			return nil, errors.New("unsafe destination")
		}
		addresses, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addresses) == 0 || len(addresses) > 16 {
			return nil, errors.New("unsafe dns result")
		}
		for _, candidate := range addresses {
			bits := 128
			if candidate.Is4() {
				bits = 32
			}
			if _, err := finalityadmission.ParsePublicHostPrefixV1(netip.PrefixFrom(candidate, bits).String()); err != nil {
				return nil, errors.New("prohibited destination")
			}
		}
		var lastErr error
		for _, candidate := range addresses {
			connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.String(), port))
			if dialErr != nil {
				lastErr = dialErr
				continue
			}
			remote, remoteErr := netip.ParseAddrPort(connection.RemoteAddr().String())
			if remoteErr != nil || remote.Addr().Unmap() != candidate.Unmap() || strconv.Itoa(int(remote.Port())) != port {
				_ = connection.Close()
				return nil, errors.New("destination rebinding")
			}
			return connection, nil
		}
		return nil, lastErr
	}
}

func selectRDAPService(raw []byte, address netip.Addr) (string, error) {
	var bootstrap struct {
		Version     string       `json:"version"`
		Publication string       `json:"publication"`
		Services    [][][]string `json:"services"`
	}
	if strictJSON(raw, &bootstrap) != nil || bootstrap.Version == "" || bootstrap.Publication == "" ||
		len(bootstrap.Services) == 0 || len(bootstrap.Services) > 512 {
		return "", errors.New("invalid bootstrap document")
	}
	bestBits := -1
	service := ""
	for _, entry := range bootstrap.Services {
		if len(entry) != 2 || len(entry[0]) == 0 || len(entry[1]) == 0 || len(entry[1]) > 4 {
			return "", errors.New("invalid bootstrap service")
		}
		httpsService := ""
		for _, candidate := range entry[1] {
			parsed, err := url.Parse(candidate)
			if err != nil || parsed.Hostname() == "" {
				return "", errors.New("invalid bootstrap URL")
			}
			if parsed.Scheme == "https" {
				if httpsService != "" {
					return "", errors.New("ambiguous bootstrap HTTPS service")
				}
				httpsService = candidate
			} else if parsed.Scheme != "http" {
				return "", errors.New("invalid bootstrap scheme")
			}
		}
		if httpsService == "" {
			return "", errors.New("missing bootstrap HTTPS service")
		}
		for _, prefixText := range entry[0] {
			prefix, err := netip.ParsePrefix(prefixText)
			if err != nil || prefix != prefix.Masked() {
				return "", errors.New("invalid bootstrap prefix")
			}
			if prefix.Contains(address) && prefix.Bits() > bestBits {
				bestBits, service = prefix.Bits(), httpsService
			}
		}
	}
	if bestBits < 0 || service == "" {
		return "", errors.New("no rdap service")
	}
	return service, nil
}

func strictJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanJSON(decoder, 0); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing json")
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing json")
	}
	return nil
}

func scanJSON(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("json depth")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("json key")
			}
			if _, exists := seen[key]; exists {
				return errors.New("duplicate json key")
			}
			seen[key] = struct{}{}
			if err := scanJSON(decoder, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := scanJSON(decoder, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = decoder.Token()
	return err
}

func freshAPIClock(value string, now time.Time) bool {
	parsed, err := parseRIPETimestamp(value)
	return err == nil && !parsed.After(now.Add(maximumClockSkew)) && !parsed.Before(now.Add(-maximumAge))
}

func parseRIPETimestamp(value string) (time.Time, error) {
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC(), nil
	}
	return time.ParseInLocation("2006-01-02T15:04:05.999999999", value, time.UTC)
}

func digestBytes(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
