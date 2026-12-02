package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// AdminAccessTokenIssuer and AdminAccessTokenAudience are deliberately
	// compile-time trust-domain values. Environment-controlled claim contexts
	// could make tokens portable across an unintended deployment boundary.
	AdminAccessTokenIssuer   = "w2cpay-admin"
	AdminAccessTokenAudience = "w2cpay-internal-api"

	DefaultAdminAccessTTL = 10 * time.Minute
	MaxAdminAccessTTL     = 15 * time.Minute
	// Refresh defaults to the same 24-hour absolute Session boundary. The
	// database and browser cookie must clamp refresh expiry to that boundary.
	DefaultAdminRefreshTTL = 24 * time.Hour
	MaxAdminRefreshTTL     = 30 * 24 * time.Hour
	DefaultAdminSessionTTL = 24 * time.Hour
	// PostgreSQL auth.create_auth_session rejects an absolute Session expiry
	// beyond 31 days. Keep the configuration boundary identical so a valid
	// startup configuration cannot make every MFA completion fail.
	MaxAdminSessionTTL = 31 * 24 * time.Hour

	maxAdminAllowedOrigins = 64
	maxAdminOriginLength   = 2048
)

type AdminAuthConfig struct {
	AllowedOrigins []string
	AccessTTL      time.Duration
	RefreshTTL     time.Duration
	SessionTTL     time.Duration
	Issuer         string
	Audience       string
}

func loadAdminAuthConfig(environment string) (AdminAuthConfig, error) {
	rawOrigins, configured := os.LookupEnv("W2CPAY_ADMIN_ALLOWED_ORIGINS")
	if !configured {
		if environment == "production" || environment == "staging" {
			return AdminAuthConfig{}, errors.New(
				"W2CPAY_ADMIN_ALLOWED_ORIGINS is required in production or staging",
			)
		}
		rawOrigins = "https://127.0.0.1"
	}

	allowedOrigins, err := parseAdminAllowedOrigins(rawOrigins)
	if err != nil {
		return AdminAuthConfig{}, err
	}

	config := AdminAuthConfig{
		AllowedOrigins: allowedOrigins,
		AccessTTL: durationOrDefault(
			"W2CPAY_ADMIN_ACCESS_TTL",
			DefaultAdminAccessTTL,
		),
		RefreshTTL: durationOrDefault(
			"W2CPAY_ADMIN_REFRESH_TTL",
			DefaultAdminRefreshTTL,
		),
		SessionTTL: durationOrDefault(
			"W2CPAY_ADMIN_SESSION_TTL",
			DefaultAdminSessionTTL,
		),
		Issuer:   AdminAccessTokenIssuer,
		Audience: AdminAccessTokenAudience,
	}
	if err := validateAdminAuthConfig(config); err != nil {
		return AdminAuthConfig{}, err
	}
	return config, nil
}

func validateAdminAuthConfig(config AdminAuthConfig) error {
	var problems []error

	origins, err := parseAdminAllowedOrigins(
		strings.Join(config.AllowedOrigins, ","),
	)
	if err != nil {
		problems = append(problems, err)
	} else if len(origins) != len(config.AllowedOrigins) {
		problems = append(
			problems,
			errors.New("W2CPAY_ADMIN_ALLOWED_ORIGINS contains duplicate origins"),
		)
	} else {
		for index := range origins {
			if origins[index] != config.AllowedOrigins[index] {
				problems = append(
					problems,
					errors.New("W2CPAY_ADMIN_ALLOWED_ORIGINS must be canonical"),
				)
				break
			}
		}
	}

	if config.AccessTTL <= 0 ||
		config.AccessTTL > MaxAdminAccessTTL ||
		config.AccessTTL%time.Second != 0 {
		problems = append(
			problems,
			fmt.Errorf(
				"W2CPAY_ADMIN_ACCESS_TTL must be a whole number of seconds between 1s and %s",
				MaxAdminAccessTTL,
			),
		)
	}
	if config.RefreshTTL < 5*time.Minute ||
		config.RefreshTTL > MaxAdminRefreshTTL ||
		config.RefreshTTL%time.Second != 0 {
		problems = append(
			problems,
			fmt.Errorf(
				"W2CPAY_ADMIN_REFRESH_TTL must be a whole number of seconds between 5m and %s",
				MaxAdminRefreshTTL,
			),
		)
	}
	if config.SessionTTL <= 0 ||
		config.SessionTTL > MaxAdminSessionTTL ||
		config.SessionTTL%time.Second != 0 {
		problems = append(
			problems,
			fmt.Errorf(
				"W2CPAY_ADMIN_SESSION_TTL must be a whole number of seconds between 1s and %s",
				MaxAdminSessionTTL,
			),
		)
	}
	if config.RefreshTTL > 0 &&
		config.SessionTTL > 0 &&
		config.RefreshTTL > config.SessionTTL {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_ADMIN_REFRESH_TTL must not exceed W2CPAY_ADMIN_SESSION_TTL",
			),
		)
	}
	if config.Issuer != AdminAccessTokenIssuer {
		problems = append(problems, errors.New("administrator token issuer is invalid"))
	}
	if config.Audience != AdminAccessTokenAudience {
		problems = append(problems, errors.New("administrator token audience is invalid"))
	}

	return errors.Join(problems...)
}

func parseAdminAllowedOrigins(raw string) ([]string, error) {
	if raw == "" {
		return nil, errors.New("W2CPAY_ADMIN_ALLOWED_ORIGINS cannot be empty")
	}

	parts := strings.Split(raw, ",")
	if len(parts) > maxAdminAllowedOrigins {
		return nil, fmt.Errorf(
			"W2CPAY_ADMIN_ALLOWED_ORIGINS cannot contain more than %d origins",
			maxAdminAllowedOrigins,
		)
	}

	origins := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		candidate := strings.TrimSpace(part)
		canonical, err := canonicalAdminHTTPSOrigin(candidate)
		if err != nil {
			return nil, errors.New(
				"W2CPAY_ADMIN_ALLOWED_ORIGINS contains an invalid HTTPS origin",
			)
		}
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		origins = append(origins, canonical)
	}
	if len(origins) == 0 {
		return nil, errors.New("W2CPAY_ADMIN_ALLOWED_ORIGINS cannot be empty")
	}
	return origins, nil
}

func canonicalAdminHTTPSOrigin(raw string) (string, error) {
	if raw == "" ||
		len(raw) > maxAdminOriginLength ||
		!isVisibleASCII(raw) ||
		strings.EqualFold(raw, "null") ||
		strings.ContainsAny(raw, `\*?#`) {
		return "", errors.New("invalid origin")
	}

	parsed, err := url.Parse(raw)
	if err != nil ||
		!strings.EqualFold(parsed.Scheme, "https") ||
		parsed.Opaque != "" ||
		parsed.User != nil ||
		parsed.Host == "" ||
		parsed.Path != "" ||
		parsed.RawPath != "" ||
		parsed.RawQuery != "" ||
		parsed.ForceQuery ||
		parsed.Fragment != "" ||
		parsed.RawFragment != "" {
		return "", errors.New("invalid origin")
	}

	hostname := parsed.Hostname()
	if hostname == "" {
		return "", errors.New("invalid origin")
	}

	canonicalHost, bracketed, err := canonicalAdminOriginHost(hostname)
	if err != nil {
		return "", err
	}
	authorityHost := canonicalHost
	if bracketed {
		authorityHost = "[" + canonicalHost + "]"
	}

	port := parsed.Port()
	canonicalPort := ""
	if port != "" {
		portNumber, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || portNumber == 0 {
			return "", errors.New("invalid origin")
		}
		canonicalPort = strconv.FormatUint(portNumber, 10)
	}

	expectedAuthority := authorityHost
	if canonicalPort != "" {
		expectedAuthority += ":" + canonicalPort
	}
	if !strings.EqualFold(parsed.Host, expectedAuthority) {
		return "", errors.New("invalid origin")
	}

	canonical := "https://" + authorityHost
	if canonicalPort != "" && canonicalPort != "443" {
		canonical += ":" + canonicalPort
	}
	return canonical, nil
}

func canonicalAdminOriginHost(hostname string) (string, bool, error) {
	if address, err := netip.ParseAddr(hostname); err == nil {
		if address.Zone() != "" {
			return "", false, errors.New("invalid origin")
		}
		return address.String(), address.Is6(), nil
	}

	host := strings.ToLower(hostname)
	if len(host) == 0 || len(host) > 253 || onlyDigitsAndDotsOrigin(host) {
		return "", false, errors.New("invalid origin")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 ||
			len(label) > 63 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return "", false, errors.New("invalid origin")
		}
		for index := 0; index < len(label); index++ {
			value := label[index]
			if (value >= 'a' && value <= 'z') ||
				(value >= '0' && value <= '9') ||
				value == '-' {
				continue
			}
			return "", false, errors.New("invalid origin")
		}
	}
	return host, false, nil
}

func isVisibleASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

func onlyDigitsAndDotsOrigin(value string) bool {
	for index := 0; index < len(value); index++ {
		if (value[index] < '0' || value[index] > '9') && value[index] != '.' {
			return false
		}
	}
	return true
}
