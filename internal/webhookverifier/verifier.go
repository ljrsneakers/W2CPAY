// Package webhookverifier verifies merchant-controlled webhook endpoints across
// an SSRF-hardened outbound network boundary before they can be activated.
package webhookverifier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const maxResponseBytes = int64(8 << 10)

var (
	ErrUnsafeDestination = errors.New("unsafe webhook verification destination")
	ErrInvalidProof      = errors.New("invalid webhook verification proof")
)

type Attempt struct {
	ID, EndpointID             string
	LeaseOwner                 string
	LeaseGeneration            int64
	EndpointConfigVersion      int64
	URL                        string
	URLDigest, ChallengeDigest [32]byte
	// Challenge is sensitive, short-lived material recovered from its encrypted
	// durable envelope. A digest alone cannot be used to execute verification.
	Challenge []byte
}

type Evidence struct {
	AttemptID, EndpointID                      string
	LeaseOwner                                 string
	LeaseGeneration                            int64
	EndpointConfigVersion                      int64
	URLDigest, ChallengeDigest, EvidenceDigest [32]byte
	ResolvedIP, RemoteIP                       netip.Addr
}

type Repository interface {
	Claim(context.Context, string, time.Duration) (*Attempt, error)
	Complete(context.Context, Evidence) (bool, error)
	Fail(context.Context, Attempt, string) (bool, error)
}

type resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type Verifier struct {
	client  *http.Client
	timeout time.Duration
}

func New(timeout time.Duration) (*Verifier, error) {
	return newVerifier(timeout, net.DefaultResolver, &net.Dialer{Timeout: 3 * time.Second, KeepAlive: -1})
}

func newVerifier(timeout time.Duration, resolver resolver, dialer dialer) (*Verifier, error) {
	if timeout < time.Second || timeout > 15*time.Second || resolver == nil || dialer == nil {
		return nil, errors.New("invalid verifier configuration")
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: restrictedDial(resolver, dialer)}
	client := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Verifier{client: client, timeout: timeout}, nil
}

func (v *Verifier) Verify(ctx context.Context, a Attempt) (Evidence, error) {
	var out Evidence
	u, err := safeURL(a.URL)
	if err != nil {
		return out, err
	}
	if a.ID == "" || a.EndpointID == "" || a.LeaseOwner == "" || a.LeaseGeneration < 1 || a.EndpointConfigVersion < 1 || len(a.Challenge) < 16 || len(a.Challenge) > 256 ||
		sha256.Sum256([]byte(a.URL)) != a.URLDigest || sha256.Sum256(a.Challenge) != a.ChallengeDigest {
		return out, ErrInvalidProof
	}
	encodedChallenge := base64.RawURLEncoding.EncodeToString(a.Challenge)
	body, _ := json.Marshal(struct {
		AttemptID string `json:"attempt_id"`
		Challenge string `json:"challenge"`
	}{a.ID, encodedChallenge})
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-W2CPay-Verification", "v1")
	audit := &connectionAudit{}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: audit.gotConn}))
	resp, err := v.client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return out, fmt.Errorf("%w: HTTP status %d", ErrInvalidProof, resp.StatusCode)
	}
	if !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		return out, ErrInvalidProof
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return out, err
	}
	if int64(len(raw)) > maxResponseBytes {
		return out, ErrInvalidProof
	}
	var proof struct {
		AttemptID string `json:"attempt_id"`
		Challenge string `json:"challenge"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&proof) != nil || proof.AttemptID != a.ID || proof.Challenge != encodedChallenge {
		return out, ErrInvalidProof
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return out, ErrInvalidProof
	}
	resolved, remote := audit.values()
	if !resolved.IsValid() || resolved != remote || !isPublic(resolved) {
		return out, ErrUnsafeDestination
	}
	out = Evidence{AttemptID: a.ID, EndpointID: a.EndpointID, LeaseOwner: a.LeaseOwner, LeaseGeneration: a.LeaseGeneration, EndpointConfigVersion: a.EndpointConfigVersion, URLDigest: a.URLDigest, ChallengeDigest: a.ChallengeDigest, EvidenceDigest: sha256.Sum256(raw), ResolvedIP: resolved, RemoteIP: remote}
	return out, nil
}

func safeURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return nil, ErrUnsafeDestination
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Fragment != "" {
		return nil, ErrUnsafeDestination
	}
	if p := u.Port(); p != "" && p != "443" {
		return nil, ErrUnsafeDestination
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !isPublic(ip.Unmap()) {
		return nil, ErrUnsafeDestination
	}
	return u, nil
}

type pinnedKey struct{}

func restrictedDial(r resolver, d dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || port != "443" {
			return nil, ErrUnsafeDestination
		}
		ips, err := r.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 || len(ips) > 16 {
			return nil, ErrUnsafeDestination
		}
		var chosen netip.Addr
		for _, ip := range ips {
			ip = ip.Unmap()
			if !isPublic(ip) {
				return nil, ErrUnsafeDestination
			}
			if !chosen.IsValid() {
				chosen = ip
			}
		}
		conn, err := d.DialContext(context.WithValue(ctx, pinnedKey{}, chosen), network, net.JoinHostPort(chosen.String(), port))
		if err != nil {
			return nil, err
		}
		remote, parseErr := netip.ParseAddrPort(conn.RemoteAddr().String())
		if parseErr != nil || remote.Addr().Unmap() != chosen {
			conn.Close()
			return nil, ErrUnsafeDestination
		}
		return &auditedConn{Conn: conn, resolved: chosen}, nil
	}
}

type auditedConn struct {
	net.Conn
	resolved netip.Addr
}
type connectionAudit struct{ resolved, remote netip.Addr }

func (a *connectionAudit) gotConn(i httptrace.GotConnInfo) {
	c, ok := i.Conn.(*auditedConn)
	if !ok {
		return
	}
	a.resolved = c.resolved
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		a.remote = ap.Addr().Unmap()
	}
}
func (a *connectionAudit) values() (netip.Addr, netip.Addr) { return a.resolved, a.remote }

func isPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	blocked := []string{"0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32"}
	for _, s := range blocked {
		p := netip.MustParsePrefix(s)
		if p.Contains(ip) {
			return false
		}
	}
	return ip.IsGlobalUnicast()
}
