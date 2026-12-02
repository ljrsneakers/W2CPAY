package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func validatePaymentIntentConfig(
	config PaymentIntentConfig,
	environment string,
) error {
	if config.RequestTimeout < 100*time.Millisecond ||
		config.RequestTimeout > 30*time.Second {
		return fmt.Errorf(
			"W2CPAY_PAYMENT_INTENT_REQUEST_TIMEOUT must be between 100ms and 30s",
		)
	}
	if config.ClaimLease < 5*time.Second ||
		config.ClaimLease > 120*time.Second {
		return fmt.Errorf(
			"W2CPAY_PAYMENT_INTENT_CLAIM_LEASE must be between 5s and 120s",
		)
	}
	if config.ClaimLease < config.RequestTimeout+2*time.Second {
		return fmt.Errorf(
			"W2CPAY_PAYMENT_INTENT_CLAIM_LEASE must exceed request timeout by at least 2s",
		)
	}

	raw := config.CheckoutBaseURL
	if raw == "" || raw != strings.TrimSpace(raw) ||
		strings.ContainsAny(raw, "\x00\r\n\\") {
		return fmt.Errorf("W2CPAY_CHECKOUT_BASE_URL is invalid")
	}
	parsed, err := url.Parse(raw)
	if err != nil ||
		parsed.Scheme != "https" ||
		parsed.Host == "" ||
		parsed.Hostname() == "" ||
		parsed.User != nil ||
		parsed.Opaque != "" ||
		parsed.RawQuery != "" ||
		parsed.ForceQuery ||
		parsed.Fragment != "" ||
		parsed.RawPath != "" ||
		strings.Contains(parsed.Path, "//") ||
		strings.Contains(parsed.Path, "%") ||
		hasDotURLSegment(parsed.Path) {
		return fmt.Errorf(
			"W2CPAY_CHECKOUT_BASE_URL must be an absolute HTTPS origin with an optional safe path prefix",
		)
	}
	if parsed.Hostname() != strings.ToLower(parsed.Hostname()) {
		return fmt.Errorf(
			"W2CPAY_CHECKOUT_BASE_URL hostname must be lower-case",
		)
	}
	if port := parsed.Port(); port != "" {
		number, portErr := strconv.Atoi(port)
		if portErr != nil || number < 1 || number > 65535 {
			return fmt.Errorf(
				"W2CPAY_CHECKOUT_BASE_URL contains an invalid port",
			)
		}
	}
	if environment == "staging" || environment == "production" {
		host := parsed.Hostname()
		if host == "localhost" ||
			strings.HasSuffix(host, ".localhost") ||
			unsafePublicCheckoutIP(net.ParseIP(host)) {
			return fmt.Errorf(
				"W2CPAY_CHECKOUT_BASE_URL must use a public hostname in %s",
				environment,
			)
		}
	}
	return nil
}

func hasDotURLSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func unsafePublicCheckoutIP(address net.IP) bool {
	if address == nil {
		return false
	}
	return address.IsUnspecified() ||
		address.IsLoopback() ||
		address.IsPrivate() ||
		address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() ||
		address.IsMulticast()
}
