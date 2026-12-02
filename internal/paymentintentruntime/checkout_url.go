package paymentintentruntime

import (
	"bytes"
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/w2cpay/w2c-crypto-pay/internal/checkouttoken"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

const (
	maxCheckoutURLBytes = 2048
	checkoutPath        = "/checkout/"
)

var checkoutCarrierSize = len(checkouttoken.TokenPrefix) +
	base64.RawURLEncoding.EncodedLen(checkouttoken.RandomSize)

// CheckoutURLBuilder appends a validated checkout carrier to one immutable,
// canonical HTTPS origin and optional path prefix.
type CheckoutURLBuilder struct {
	baseURL string
}

var _ paymentintent.CheckoutURLBuilder = (*CheckoutURLBuilder)(nil)

// NewCheckoutURLBuilder validates and canonicalizes a checkout base URL.
// A single trailing slash is accepted, but queries, fragments, userinfo,
// encoded paths, and dot-segment paths are rejected.
func NewCheckoutURLBuilder(
	baseURL string,
) (*CheckoutURLBuilder, error) {
	normalized, ok := normalizeCheckoutBaseURL(baseURL)
	if !ok {
		return nil, ErrInvalidCheckoutBaseURL
	}
	return &CheckoutURLBuilder{baseURL: normalized}, nil
}

// BuildCheckoutURL returns {base path}/checkout/{carrier}. The carrier must be
// one canonical checkouttoken bearer, so it cannot introduce a path, query, or
// fragment delimiter.
func (builder *CheckoutURLBuilder) BuildCheckoutURL(
	carrier []byte,
) (string, error) {
	if builder == nil || builder.baseURL == "" {
		return "", ErrInvalidConfiguration
	}
	if !validCheckoutCarrier(carrier) {
		return "", ErrInvalidCheckoutCarrier
	}
	result := builder.baseURL + checkoutPath + string(carrier)
	if len(result) > maxCheckoutURLBytes {
		return "", ErrInvalidCheckoutBaseURL
	}
	return result, nil
}

func normalizeCheckoutBaseURL(value string) (string, bool) {
	maxBaseBytes := maxCheckoutURLBytes -
		len(checkoutPath) -
		checkoutCarrierSize
	if value == "" ||
		len(value) > maxBaseBytes ||
		value != strings.TrimSpace(value) ||
		!strings.HasPrefix(value, "https://") ||
		strings.ContainsAny(value, "\x00\r\n\t\\") {
		return "", false
	}

	parsed, err := url.Parse(value)
	if err != nil ||
		parsed.Scheme != "https" ||
		parsed.Host == "" ||
		parsed.Hostname() == "" ||
		parsed.User != nil ||
		parsed.Opaque != "" ||
		parsed.RawQuery != "" ||
		parsed.ForceQuery ||
		parsed.Fragment != "" ||
		parsed.RawFragment != "" ||
		strings.Contains(value, "#") ||
		parsed.RawPath != "" ||
		strings.Contains(parsed.EscapedPath(), "%") ||
		parsed.String() != value {
		return "", false
	}

	hostname := parsed.Hostname()
	if hostname != strings.ToLower(hostname) ||
		strings.HasSuffix(hostname, ".") ||
		strings.Contains(parsed.Host, "%") ||
		!validURLHostname(hostname) {
		return "", false
	}
	if port := parsed.Port(); port != "" {
		portNumber, portErr := strconv.Atoi(port)
		if portErr != nil || portNumber < 1 || portNumber > 65535 {
			return "", false
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return "", false
	}

	pathPrefix, ok := normalizePathPrefix(parsed.Path)
	if !ok {
		return "", false
	}
	parsed.Path = pathPrefix
	parsed.RawPath = ""
	normalized := parsed.String()
	if len(normalized)+len(checkoutPath)+checkoutCarrierSize >
		maxCheckoutURLBytes {
		return "", false
	}
	return normalized, true
}

func normalizePathPrefix(value string) (string, bool) {
	if value == "" || value == "/" {
		return "", true
	}
	if value[0] != '/' {
		return "", false
	}
	if strings.HasSuffix(value, "/") {
		value = strings.TrimSuffix(value, "/")
		if value == "" {
			return "", true
		}
	}
	segments := strings.Split(strings.TrimPrefix(value, "/"), "/")
	for _, segment := range segments {
		if segment == "" ||
			segment == "." ||
			segment == ".." ||
			!isUnreservedPathSegment(segment) {
			return "", false
		}
	}
	return value, true
}

func isUnreservedPathSegment(value string) bool {
	for index := range len(value) {
		character := value[index]
		if (character < 'a' || character > 'z') &&
			(character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') &&
			character != '-' &&
			character != '.' &&
			character != '_' &&
			character != '~' {
			return false
		}
	}
	return true
}

func validURLHostname(value string) bool {
	if net.ParseIP(value) != nil {
		return true
	}
	if len(value) > 253 {
		return false
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if len(label) == 0 ||
			len(label) > 63 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for index := range len(label) {
			character := label[index]
			if (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') &&
				character != '-' {
				return false
			}
		}
	}
	return true
}

func validCheckoutCarrier(carrier []byte) bool {
	if len(carrier) != checkoutCarrierSize ||
		!bytes.HasPrefix(carrier, []byte(checkouttoken.TokenPrefix)) {
		return false
	}
	encoded := carrier[len(checkouttoken.TokenPrefix):]
	decoded := make([]byte, checkouttoken.RandomSize)
	defer wipeBytes(decoded)
	count, err := base64.RawURLEncoding.Decode(decoded, encoded)
	if err != nil || count != checkouttoken.RandomSize {
		return false
	}
	canonical := make([]byte, len(encoded))
	defer wipeBytes(canonical)
	base64.RawURLEncoding.Encode(canonical, decoded)
	return bytes.Equal(canonical, encoded)
}
