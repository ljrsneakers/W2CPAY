package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// AdminRefreshCookieName uses the __Host- prefix so supporting user agents
	// require Secure, Path=/, and the absence of a Domain attribute.
	AdminRefreshCookieName = "__Host-w2cpay_refresh"

	// AdminCSRFCookieName is intentionally readable by the admin frontend. Its
	// value must also be presented in AdminCSRFHeaderName.
	AdminCSRFCookieName = "__Host-w2cpay_csrf"
	AdminCSRFHeaderName = "X-W2CPay-CSRF-Token"

	// AdminMFABindingCookieName carries the independent browser secret that
	// binds a password-stage pre-auth token to the browser completing MFA.
	AdminMFABindingCookieName = "__Host-w2cpay_mfa_binding"

	// AdminStepUpBindingCookieName is independent from the login-MFA binding.
	// It remains browser-only while the short-lived proof is used by the exact
	// high-risk action for which the challenge was created.
	AdminStepUpBindingCookieName = "__Host-w2cpay_step_up_binding"

	CSRFTokenPrefix      = "w2c_csrf_1_"
	CSRFTokenEntropySize = 32

	csrfTokenEncodedEntropySize = (CSRFTokenEntropySize*8 + 5) / 6
	CSRFTokenLength             = len(CSRFTokenPrefix) + csrfTokenEncodedEntropySize

	// The database session-creation function enforces the same 31-day
	// absolute maximum. Browser policy must never accept a longer lifetime.
	MaxBrowserSessionTTL = 31 * 24 * time.Hour
	maxAllowedOrigins    = 64
	maxOriginLength      = 2048
)

var (
	ErrInvalidBrowserSecurityConfig = errors.New("invalid browser security configuration")
	ErrInvalidBrowserCookieValue    = errors.New("invalid browser cookie value")
	ErrCSRFTokenEntropy             = errors.New("CSRF token entropy unavailable")
	ErrCSRFRejected                 = errors.New("CSRF validation failed")
	ErrOriginRejected               = errors.New("request origin rejected")
	ErrBrowserStateChangeRejected   = errors.New("browser state-change request rejected")
)

// BrowserSecurityOptions defines the fixed browser trust boundary used by the
// admin application. RefreshTTL and at least one HTTPS origin are required.
type BrowserSecurityOptions struct {
	RefreshTTL     time.Duration
	AllowedOrigins []string
	Clock          AccessTokenClock
}

// BrowserSecurity owns immutable, validated cookie and Origin policy. It is
// safe for concurrent use when a caller-supplied Clock is safe for concurrent
// calls.
type BrowserSecurity struct {
	refreshTTL     time.Duration
	allowedOrigins map[string]struct{}
	clock          AccessTokenClock
}

// NewBrowserSecurity validates all policy before making it available to
// handlers. Wildcards, HTTP origins, origin paths, and duplicate canonical
// origins are rejected rather than silently weakened or ignored.
func NewBrowserSecurity(options BrowserSecurityOptions) (*BrowserSecurity, error) {
	if options.RefreshTTL <= 0 ||
		options.RefreshTTL > MaxBrowserSessionTTL ||
		options.RefreshTTL%time.Second != 0 {
		return nil, fmt.Errorf(
			"%w: refresh TTL must be a whole number of seconds between 1 second and %s",
			ErrInvalidBrowserSecurityConfig,
			MaxBrowserSessionTTL,
		)
	}
	if len(options.AllowedOrigins) == 0 || len(options.AllowedOrigins) > maxAllowedOrigins {
		return nil, fmt.Errorf(
			"%w: between 1 and %d allowed origins are required",
			ErrInvalidBrowserSecurityConfig,
			maxAllowedOrigins,
		)
	}

	allowedOrigins := make(map[string]struct{}, len(options.AllowedOrigins))
	for _, configuredOrigin := range options.AllowedOrigins {
		canonicalOrigin, err := canonicalHTTPSOrigin(configuredOrigin)
		if err != nil {
			return nil, fmt.Errorf(
				"%w: invalid allowed origin",
				ErrInvalidBrowserSecurityConfig,
			)
		}
		if _, duplicate := allowedOrigins[canonicalOrigin]; duplicate {
			return nil, fmt.Errorf(
				"%w: duplicate canonical allowed origin",
				ErrInvalidBrowserSecurityConfig,
			)
		}
		allowedOrigins[canonicalOrigin] = struct{}{}
	}

	clock := options.Clock
	if clock == nil {
		clock = systemAccessTokenClock{}
	}
	if isNilAuthValue(clock) {
		return nil, fmt.Errorf(
			"%w: clock is invalid",
			ErrInvalidBrowserSecurityConfig,
		)
	}

	return &BrowserSecurity{
		refreshTTL:     options.RefreshTTL,
		allowedOrigins: allowedOrigins,
		clock:          clock,
	}, nil
}

// NewRefreshCookie constructs the only refresh-token cookie profile accepted
// by W2C. The refresh carrier is validated before it is copied into a cookie.
func (security *BrowserSecurity) NewRefreshCookie(
	refreshToken string,
) (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	if _, err := HashRefreshToken(refreshToken); err != nil {
		return nil, ErrInvalidBrowserCookieValue
	}
	return security.newPersistentCookie(
		AdminRefreshCookieName,
		refreshToken,
		true,
	)
}

// NewRefreshCookieUntil binds the browser cookie to the absolute expiry
// returned by PostgreSQL after a refresh rotation. That expiry may be earlier
// than the configured TTL because the database clamps it to the immutable
// Session boundary.
func (security *BrowserSecurity) NewRefreshCookieUntil(
	refreshToken string,
	expiresAt time.Time,
) (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	if _, err := HashRefreshToken(refreshToken); err != nil {
		return nil, ErrInvalidBrowserCookieValue
	}
	return security.newAbsoluteCookie(
		AdminRefreshCookieName,
		refreshToken,
		true,
		expiresAt,
		security.refreshTTL,
	)
}

// ClearRefreshCookie expires the refresh cookie immediately using the same
// fixed scope and security attributes as the issued cookie.
func (security *BrowserSecurity) ClearRefreshCookie() (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	return clearedBrowserCookie(AdminRefreshCookieName, true), nil
}

// NewCSRFCookie constructs the readable half of the double-submit CSRF
// mechanism. The token is still Secure, SameSite=Strict, and host-only.
func (security *BrowserSecurity) NewCSRFCookie(
	csrfToken string,
) (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	_, valid := parseAndHashCSRFToken(csrfToken)
	if valid != 1 {
		return nil, ErrInvalidBrowserCookieValue
	}
	return security.newPersistentCookie(
		AdminCSRFCookieName,
		csrfToken,
		false,
	)
}

// ClearCSRFCookie expires the readable CSRF cookie immediately.
func (security *BrowserSecurity) ClearCSRFCookie() (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	return clearedBrowserCookie(AdminCSRFCookieName, false), nil
}

// NewMFABindingCookie constructs the browser-only half of an administrator
// MFA challenge. Its lifetime comes from the database-owned challenge expiry,
// never from the much longer refresh-token TTL.
func (security *BrowserSecurity) NewMFABindingCookie(
	clientBindingToken string,
	expiresAt time.Time,
) (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	if _, err := HashAdminMFAClientBindingToken(clientBindingToken); err != nil {
		return nil, ErrInvalidBrowserCookieValue
	}
	return security.newAbsoluteCookie(
		AdminMFABindingCookieName,
		clientBindingToken,
		true,
		expiresAt,
		maxAdminMFAChallengeTTL,
	)
}

// ClearMFABindingCookie explicitly expires the MFA browser binding. Validation
// never clears this cookie: handlers decide whether an outcome is terminal,
// so a wrong TOTP can retain the binding for the remaining allowed attempts.
func (security *BrowserSecurity) ClearMFABindingCookie() (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	return clearedBrowserCookie(AdminMFABindingCookieName, true), nil
}

// NewStepUpBindingCookie constructs the browser-only half of an
// administrator step-up challenge. The database challenge expiry is the
// authoritative upper bound.
func (security *BrowserSecurity) NewStepUpBindingCookie(
	bindingToken string,
	expiresAt time.Time,
) (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	if _, err := HashAdminStepUpBrowserBindingToken(bindingToken); err != nil {
		return nil, ErrInvalidBrowserCookieValue
	}
	return security.newAbsoluteCookie(
		AdminStepUpBindingCookieName,
		bindingToken,
		true,
		expiresAt,
		maxAdminStepUpChallengeTTL,
	)
}

// ClearStepUpBindingCookie expires the browser binding. A successful TOTP
// verification does not clear it because the final high-risk request must
// present both the proof header and this independent browser cookie.
func (security *BrowserSecurity) ClearStepUpBindingCookie() (*http.Cookie, error) {
	if security == nil {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	return clearedBrowserCookie(AdminStepUpBindingCookieName, true), nil
}

func (security *BrowserSecurity) newPersistentCookie(
	name string,
	value string,
	httpOnly bool,
) (*http.Cookie, error) {
	if security.clock == nil ||
		security.refreshTTL <= 0 ||
		security.refreshTTL > MaxBrowserSessionTTL ||
		security.refreshTTL%time.Second != 0 {
		return nil, ErrInvalidBrowserSecurityConfig
	}

	now := security.clock.Now().UTC()
	expiresAt := now.Truncate(time.Second).Add(security.refreshTTL)
	if now.Year() < 1970 ||
		expiresAt.Year() > 9999 ||
		!expiresAt.After(now) {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	maxAge := int(expiresAt.Sub(now) / time.Second)
	if maxAge < 1 || maxAge > int(security.refreshTTL/time.Second) {
		return nil, ErrInvalidBrowserSecurityConfig
	}

	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Domain:   "",
		Expires:  expiresAt,
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: httpOnly,
		SameSite: http.SameSiteStrictMode,
	}, nil
}

func (security *BrowserSecurity) newAbsoluteCookie(
	name string,
	value string,
	httpOnly bool,
	expiresAt time.Time,
	maximumTTL time.Duration,
) (*http.Cookie, error) {
	if security.clock == nil ||
		maximumTTL <= 0 ||
		maximumTTL > MaxBrowserSessionTTL ||
		maximumTTL%time.Second != 0 {
		return nil, ErrInvalidBrowserSecurityConfig
	}

	// HTTP cookie expiry has one-second precision. Requiring the authoritative
	// database expiry to use the same precision prevents silent truncation at
	// the browser boundary.
	if expiresAt.IsZero() ||
		expiresAt.Location() != time.UTC ||
		expiresAt.Nanosecond() != 0 ||
		expiresAt.Year() < 1970 ||
		expiresAt.Year() > 9999 {
		return nil, ErrInvalidBrowserCookieValue
	}

	now := security.clock.Now().UTC()
	if now.Year() < 1970 || now.Year() > 9999 {
		return nil, ErrInvalidBrowserSecurityConfig
	}
	remaining := expiresAt.Sub(now)
	if remaining <= 0 || remaining > maximumTTL {
		return nil, ErrInvalidBrowserCookieValue
	}
	// Max-Age takes precedence over Expires in modern browsers. Round down so
	// it can never retain a carrier beyond the database-owned absolute expiry.
	maxAge := int(remaining / time.Second)
	if maxAge < 1 || maxAge > int(maximumTTL/time.Second) {
		return nil, ErrInvalidBrowserCookieValue
	}

	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Domain:   "",
		Expires:  expiresAt,
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: httpOnly,
		SameSite: http.SameSiteStrictMode,
	}, nil
}

func clearedBrowserCookie(name string, httpOnly bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		Domain:   "",
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: httpOnly,
		SameSite: http.SameSiteStrictMode,
	}
}

// GenerateCSRFToken creates a versioned 256-bit double-submit token.
func GenerateCSRFToken() (string, error) {
	return GenerateCSRFTokenWithEntropy(rand.Reader)
}

// GenerateCSRFTokenWithEntropy allows deterministic and error-path testing.
// Production callers should use GenerateCSRFToken.
func GenerateCSRFTokenWithEntropy(entropy io.Reader) (string, error) {
	var (
		randomBytes  [CSRFTokenEntropySize]byte
		encodedBytes [csrfTokenEncodedEntropySize]byte
		carrierBytes [CSRFTokenLength]byte
	)
	defer wipeHTTPSecurityBytes(randomBytes[:])
	defer wipeHTTPSecurityBytes(encodedBytes[:])
	defer wipeHTTPSecurityBytes(carrierBytes[:])

	if isNilAuthValue(entropy) {
		return "", ErrCSRFTokenEntropy
	}
	if _, err := io.ReadFull(entropy, randomBytes[:]); err != nil {
		return "", ErrCSRFTokenEntropy
	}

	base64.RawURLEncoding.Encode(encodedBytes[:], randomBytes[:])
	copy(carrierBytes[:], CSRFTokenPrefix)
	copy(carrierBytes[len(CSRFTokenPrefix):], encodedBytes[:])
	return string(carrierBytes[:]), nil
}

// ValidateCSRF verifies exactly one scalar CSRF header and exactly one
// same-named cookie. Malformed, missing, duplicate, and unequal values all
// produce the same external error.
func (security *BrowserSecurity) ValidateCSRF(request *http.Request) error {
	if security == nil ||
		request == nil ||
		security.refreshTTL <= 0 ||
		len(security.allowedOrigins) == 0 {
		return ErrCSRFRejected
	}

	headerToken, headerScalar := singleScalarHeader(
		request.Header,
		AdminCSRFHeaderName,
	)
	cookieToken, cookieScalar := singleNamedCookie(
		request,
		AdminCSRFCookieName,
	)

	headerDigest, headerValid := parseAndHashCSRFToken(headerToken)
	cookieDigest, cookieValid := parseAndHashCSRFToken(cookieToken)
	valid := headerScalar & cookieScalar & headerValid & cookieValid
	valid &= subtle.ConstantTimeCompare(headerDigest[:], cookieDigest[:])
	if valid != 1 {
		return ErrCSRFRejected
	}
	return nil
}

// ValidateOrigin accepts exactly one Origin header whose canonical HTTPS
// scheme, host, and port match the constructor-validated allowlist. Forwarded
// and X-Forwarded-* headers are intentionally never consulted.
func (security *BrowserSecurity) ValidateOrigin(request *http.Request) error {
	if security == nil || request == nil || len(security.allowedOrigins) == 0 {
		return ErrOriginRejected
	}

	rawOrigin, scalar := singleScalarHeader(request.Header, "Origin")
	if scalar != 1 {
		return ErrOriginRejected
	}
	canonicalOrigin, err := canonicalHTTPSOrigin(rawOrigin)
	if err != nil {
		return ErrOriginRejected
	}
	if _, allowed := security.allowedOrigins[canonicalOrigin]; !allowed {
		return ErrOriginRejected
	}
	return nil
}

// ValidateBrowserStateChange is the common browser boundary for login, MFA,
// refresh, and logout. Every such endpoint must be POST and must satisfy both
// the exact HTTPS Origin allowlist and double-submit CSRF policy.
func (security *BrowserSecurity) ValidateBrowserStateChange(
	request *http.Request,
) error {
	methodValid := request != nil && request.Method == http.MethodPost
	originErr := security.ValidateOrigin(request)
	csrfErr := security.ValidateCSRF(request)
	if !methodValid || originErr != nil || csrfErr != nil {
		return ErrBrowserStateChangeRejected
	}
	return nil
}

func (security *BrowserSecurity) validateMFABindingCookie(
	request *http.Request,
) (string, error) {
	if security == nil || request == nil {
		return "", ErrBrowserStateChangeRejected
	}
	clientBindingToken, scalar := singleNamedCookie(
		request,
		AdminMFABindingCookieName,
	)
	if scalar != 1 {
		return "", ErrBrowserStateChangeRejected
	}
	return clientBindingToken, nil
}

// ValidateMFAStateChange is the single entry point for MFA verification
// handlers. It combines POST, exact Origin, double-submit CSRF, and the fixed
// host-only binding cookie so a handler cannot accidentally omit one browser
// boundary. Carrier syntax remains deferred to
// HashAdminMFAClientBindingToken, preserving the reserved-digest DB lookup for
// malformed values.
func (security *BrowserSecurity) ValidateMFAStateChange(
	request *http.Request,
) (string, error) {
	if security.ValidateBrowserStateChange(request) != nil {
		return "", ErrBrowserStateChangeRejected
	}
	return security.validateMFABindingCookie(request)
}

// ValidateStepUpStateChange combines the state-changing browser boundary with
// exactly one independent step-up binding cookie. Carrier syntax remains
// deferred to the service so malformed carriers follow the same database
// lookup and external error path as unknown challenges.
func (security *BrowserSecurity) ValidateStepUpStateChange(
	request *http.Request,
) (string, error) {
	if security.ValidateBrowserStateChange(request) != nil {
		return "", ErrBrowserStateChangeRejected
	}
	return security.validateStepUpBindingCookie(request)
}

// ValidateStepUpUpdateStateChange is the narrow browser boundary for
// administrator configuration replacement endpoints. It deliberately accepts
// only PUT; the POST-only login, MFA, refresh, logout, and step-up flows keep
// using ValidateBrowserStateChange or ValidateStepUpStateChange and therefore
// cannot be widened accidentally by adding Tenant update routes.
func (security *BrowserSecurity) ValidateStepUpUpdateStateChange(
	request *http.Request,
) (string, error) {
	methodValid := request != nil && request.Method == http.MethodPut
	originErr := security.ValidateOrigin(request)
	csrfErr := security.ValidateCSRF(request)
	if !methodValid || originErr != nil || csrfErr != nil {
		return "", ErrBrowserStateChangeRejected
	}
	return security.validateStepUpBindingCookie(request)
}

func (security *BrowserSecurity) validateStepUpBindingCookie(
	request *http.Request,
) (string, error) {
	if security == nil || request == nil {
		return "", ErrBrowserStateChangeRejected
	}
	bindingToken, scalar := singleNamedCookie(
		request,
		AdminStepUpBindingCookieName,
	)
	if scalar != 1 {
		return "", ErrBrowserStateChangeRejected
	}
	return bindingToken, nil
}

// ValidateRefreshStateChange is the single entry point for refresh and logout
// handlers. It prevents integrations from accidentally checking Origin but
// omitting CSRF (or vice versa), and it returns exactly one refresh carrier
// from the fixed host-only cookie. Carrier syntax is intentionally left to
// HashRefreshToken so malformed values still take its dummy-digest DB path.
func (security *BrowserSecurity) ValidateRefreshStateChange(
	request *http.Request,
) (string, error) {
	if security.ValidateBrowserStateChange(request) != nil {
		return "", ErrBrowserStateChangeRejected
	}

	refreshToken, scalar := singleNamedCookie(
		request,
		AdminRefreshCookieName,
	)
	if scalar != 1 {
		return "", ErrBrowserStateChangeRejected
	}
	return refreshToken, nil
}

func parseAndHashCSRFToken(token string) ([sha256.Size]byte, int) {
	var (
		normalized [CSRFTokenLength]byte
		decoded    [CSRFTokenEntropySize]byte
		canonical  [csrfTokenEncodedEntropySize]byte
		hashInput  [CSRFTokenLength]byte
	)
	defer wipeHTTPSecurityBytes(normalized[:])
	defer wipeHTTPSecurityBytes(decoded[:])
	defer wipeHTTPSecurityBytes(canonical[:])
	defer wipeHTTPSecurityBytes(hashInput[:])

	valid := constantTimeLengthEqual(len(token), CSRFTokenLength)
	copy(normalized[:], token)
	valid &= subtle.ConstantTimeCompare(
		normalized[:len(CSRFTokenPrefix)],
		[]byte(CSRFTokenPrefix),
	)
	for _, value := range normalized[len(CSRFTokenPrefix):] {
		valid &= constantTimeRawBase64URLByte(value)
	}

	decodedLength, decodeErr := base64.RawURLEncoding.Strict().Decode(
		decoded[:],
		normalized[len(CSRFTokenPrefix):],
	)
	decodeValid := 0
	if decodeErr == nil {
		decodeValid = constantTimeLengthEqual(decodedLength, CSRFTokenEntropySize)
	}
	valid &= decodeValid

	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	valid &= subtle.ConstantTimeCompare(
		normalized[len(CSRFTokenPrefix):],
		canonical[:],
	)

	subtle.ConstantTimeCopy(valid, hashInput[:], normalized[:])
	return sha256.Sum256(hashInput[:]), valid
}

func singleScalarHeader(header http.Header, name string) (string, int) {
	value := ""
	count := 0
	for headerName, values := range header {
		if !strings.EqualFold(headerName, name) {
			continue
		}
		for _, candidate := range values {
			if count == 0 {
				value = candidate
			}
			count++
		}
	}
	return value, constantTimeLengthEqual(count, 1)
}

func singleNamedCookie(request *http.Request, name string) (string, int) {
	value := ""
	count := 0
	for _, cookie := range request.Cookies() {
		if cookie.Name != name {
			continue
		}
		if count == 0 {
			value = cookie.Value
		}
		count++
	}
	return value, constantTimeLengthEqual(count, 1)
}

func canonicalHTTPSOrigin(rawOrigin string) (string, error) {
	if rawOrigin == "" ||
		len(rawOrigin) > maxOriginLength ||
		rawOrigin != strings.TrimSpace(rawOrigin) ||
		!isASCIIString(rawOrigin) ||
		strings.EqualFold(rawOrigin, "null") ||
		strings.ContainsAny(rawOrigin, `\?#`) {
		return "", ErrOriginRejected
	}

	parsed, err := url.Parse(rawOrigin)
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
		return "", ErrOriginRejected
	}

	hostname := parsed.Hostname()
	if hostname == "" {
		return "", ErrOriginRejected
	}

	canonicalHost, bracketed, err := canonicalOriginHost(hostname)
	if err != nil {
		return "", ErrOriginRejected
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
			return "", ErrOriginRejected
		}
		canonicalPort = strconv.FormatUint(portNumber, 10)
	}

	expectedAuthority := authorityHost
	if canonicalPort != "" {
		expectedAuthority += ":" + canonicalPort
	}
	if !strings.EqualFold(parsed.Host, expectedAuthority) {
		return "", ErrOriginRejected
	}

	canonicalOrigin := "https://" + authorityHost
	if canonicalPort != "" && canonicalPort != "443" {
		canonicalOrigin += ":" + canonicalPort
	}
	return canonicalOrigin, nil
}

func canonicalOriginHost(hostname string) (string, bool, error) {
	if address, err := netip.ParseAddr(hostname); err == nil {
		if address.Zone() != "" {
			return "", false, ErrOriginRejected
		}
		return address.String(), address.Is6(), nil
	}

	canonicalHost := strings.ToLower(hostname)
	if len(canonicalHost) == 0 || len(canonicalHost) > 253 {
		return "", false, ErrOriginRejected
	}
	if onlyDigitsAndDots(canonicalHost) {
		return "", false, ErrOriginRejected
	}

	for _, label := range strings.Split(canonicalHost, ".") {
		if len(label) == 0 ||
			len(label) > 63 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return "", false, ErrOriginRejected
		}
		for _, value := range []byte(label) {
			if (value >= 'a' && value <= 'z') ||
				(value >= '0' && value <= '9') ||
				value == '-' {
				continue
			}
			return "", false, ErrOriginRejected
		}
	}
	return canonicalHost, false, nil
}

func isASCIIString(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

func onlyDigitsAndDots(value string) bool {
	for index := 0; index < len(value); index++ {
		if (value[index] < '0' || value[index] > '9') && value[index] != '.' {
			return false
		}
	}
	return true
}

func wipeHTTPSecurityBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
