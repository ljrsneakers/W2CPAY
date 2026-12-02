package webhookendpoint

import (
	"net"
	"net/url"
	"strings"
	"unicode"
)

const maxURLBytes = 2048

// NormalizeURL performs deterministic syntax canonicalization. DNS and every
// resolved/connected IP must additionally be checked by the outbound transport.
func NormalizeURL(raw string) (string, error) {
	if raw == "" || len(raw) > maxURLBytes || strings.TrimSpace(raw) != raw {
		return "", ErrInvalidRequest
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", ErrInvalidRequest
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" ||
		u.User != nil || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") {
		return "", ErrInvalidRequest
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !validDNSName(host) || net.ParseIP(host) != nil {
		return "", ErrInvalidRequest
	}
	u.Scheme = "https"
	u.Host = host
	if u.Port() == "443" {
		u.Host = net.JoinHostPort(host, "443")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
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
		for _, c := range []byte(label) {
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}
