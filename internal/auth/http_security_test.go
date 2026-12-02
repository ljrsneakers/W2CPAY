package auth

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var browserSecurityTestNow = time.Date(2026, 7, 28, 12, 30, 45, 987654321, time.UTC)

func newTestBrowserSecurity(t *testing.T, origins ...string) *BrowserSecurity {
	t.Helper()
	security, err := NewBrowserSecurity(BrowserSecurityOptions{
		RefreshTTL:     30 * 24 * time.Hour,
		AllowedOrigins: origins,
		Clock: AccessTokenClockFunc(func() time.Time {
			return browserSecurityTestNow
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return security
}

func deterministicRefreshToken(t *testing.T) string {
	t.Helper()
	token, _, err := GenerateRefreshTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{0x73}, RefreshTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func deterministicCSRFToken(t *testing.T, value byte) string {
	t.Helper()
	token, err := GenerateCSRFTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{value}, CSRFTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func deterministicMFABindingToken(t *testing.T) string {
	t.Helper()
	token, _, err := GenerateAdminMFAClientBindingTokenWithEntropy(
		bytes.NewReader(bytes.Repeat(
			[]byte{0x4d},
			AdminMFAClientBindingTokenEntropySize,
		)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestBrowserSecurityRejectsUnsafeConfiguration(t *testing.T) {
	validOrigin := "https://admin-pay.example.com"
	tooManyOrigins := make([]string, maxAllowedOrigins+1)
	for index := range tooManyOrigins {
		tooManyOrigins[index] = "https://admin-" + strconvForTest(index) + ".example.com"
	}

	tests := []struct {
		name    string
		options BrowserSecurityOptions
	}{
		{
			name: "zero TTL",
			options: BrowserSecurityOptions{
				AllowedOrigins: []string{validOrigin},
			},
		},
		{
			name: "negative TTL",
			options: BrowserSecurityOptions{
				RefreshTTL:     -time.Second,
				AllowedOrigins: []string{validOrigin},
			},
		},
		{
			name: "fractional TTL",
			options: BrowserSecurityOptions{
				RefreshTTL:     time.Second + time.Nanosecond,
				AllowedOrigins: []string{validOrigin},
			},
		},
		{
			name: "excessive TTL",
			options: BrowserSecurityOptions{
				RefreshTTL:     MaxBrowserSessionTTL + time.Second,
				AllowedOrigins: []string{validOrigin},
			},
		},
		{
			name: "missing origins",
			options: BrowserSecurityOptions{
				RefreshTTL: time.Hour,
			},
		},
		{
			name: "too many origins",
			options: BrowserSecurityOptions{
				RefreshTTL:     time.Hour,
				AllowedOrigins: tooManyOrigins,
			},
		},
		{
			name: "duplicate canonical origins",
			options: BrowserSecurityOptions{
				RefreshTTL: time.Hour,
				AllowedOrigins: []string{
					"https://ADMIN-PAY.example.com:443",
					validOrigin,
				},
			},
		},
		{
			name: "typed nil clock",
			options: BrowserSecurityOptions{
				RefreshTTL:     time.Hour,
				AllowedOrigins: []string{validOrigin},
				Clock:          AccessTokenClockFunc(nil),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			security, err := NewBrowserSecurity(test.options)
			if security != nil {
				t.Fatal("unsafe configuration returned a security policy")
			}
			if !errors.Is(err, ErrInvalidBrowserSecurityConfig) {
				t.Fatalf("error = %v; want ErrInvalidBrowserSecurityConfig", err)
			}
		})
	}
}

func TestBrowserSecurityRejectsMalformedConfiguredOrigins(t *testing.T) {
	invalidOrigins := []string{
		"",
		"null",
		"http://admin-pay.example.com",
		"//admin-pay.example.com",
		"https://",
		"https://user@admin-pay.example.com",
		"https://admin-pay.example.com/",
		"https://admin-pay.example.com/path",
		"https://admin-pay.example.com?query",
		"https://admin-pay.example.com#fragment",
		"https://*.example.com",
		"https://admin_pay.example.com",
		"https://-admin.example.com",
		"https://admin-.example.com",
		"https://admin..example.com",
		"https://admin-pay.example.com:",
		"https://admin-pay.example.com:0",
		"https://admin-pay.example.com:65536",
		"https://admin-pay.example.com:0443",
		"https://[0:0:0:0:0:0:0:1]",
		"https://[fe80::1%25eth0]",
		"https://127.000.000.001",
		" https://admin-pay.example.com",
		"https://admin-pay.example.com ",
		"https://admin-pay.example.com\n",
		"https://例子.example",
		strings.Repeat("a", maxOriginLength+1),
	}

	for _, origin := range invalidOrigins {
		t.Run(strings.ReplaceAll(origin, "/", "_"), func(t *testing.T) {
			security, err := NewBrowserSecurity(BrowserSecurityOptions{
				RefreshTTL:     time.Hour,
				AllowedOrigins: []string{origin},
			})
			if security != nil {
				t.Fatalf("invalid origin %q returned a security policy", origin)
			}
			if !errors.Is(err, ErrInvalidBrowserSecurityConfig) {
				t.Fatalf("origin %q error = %v", origin, err)
			}
		})
	}
}

func TestBrowserCookieProfilesAreFixedAndExplicit(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	refreshToken := deterministicRefreshToken(t)
	csrfToken := deterministicCSRFToken(t, 0x42)
	mfaBindingToken := deterministicMFABindingToken(t)
	mfaExpiresAt := browserSecurityTestNow.UTC().
		Truncate(time.Second).
		Add(5 * time.Minute)

	refreshCookie, err := security.NewRefreshCookie(refreshToken)
	if err != nil {
		t.Fatal(err)
	}
	assertBrowserCookie(
		t,
		refreshCookie,
		AdminRefreshCookieName,
		refreshToken,
		true,
		int((30*24*time.Hour)/time.Second)-1,
		browserSecurityTestNow.UTC().Truncate(time.Second).Add(30*24*time.Hour),
	)

	clampedRefreshExpiry := browserSecurityTestNow.UTC().
		Truncate(time.Second).
		Add(4 * time.Hour)
	clampedRefreshCookie, err := security.NewRefreshCookieUntil(
		refreshToken,
		clampedRefreshExpiry,
	)
	if err != nil {
		t.Fatalf("clamped refresh cookie: %v", err)
	}
	assertBrowserCookie(
		t,
		clampedRefreshCookie,
		AdminRefreshCookieName,
		refreshToken,
		true,
		4*60*60-1,
		clampedRefreshExpiry,
	)

	csrfCookie, err := security.NewCSRFCookie(csrfToken)
	if err != nil {
		t.Fatal(err)
	}
	assertBrowserCookie(
		t,
		csrfCookie,
		AdminCSRFCookieName,
		csrfToken,
		false,
		int((30*24*time.Hour)/time.Second)-1,
		browserSecurityTestNow.UTC().Truncate(time.Second).Add(30*24*time.Hour),
	)

	mfaBindingCookie, err := security.NewMFABindingCookie(
		mfaBindingToken,
		mfaExpiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	assertBrowserCookie(
		t,
		mfaBindingCookie,
		AdminMFABindingCookieName,
		mfaBindingToken,
		true,
		299,
		mfaExpiresAt,
	)

	if !strings.Contains(refreshCookie.String(), "HttpOnly") ||
		!strings.Contains(refreshCookie.String(), "Secure") ||
		!strings.Contains(refreshCookie.String(), "SameSite=Strict") {
		t.Fatalf("refresh Set-Cookie is missing fixed attributes: %s", refreshCookie)
	}
	if strings.Contains(csrfCookie.String(), "HttpOnly") {
		t.Fatalf("CSRF cookie must remain readable: %s", csrfCookie)
	}
	if !strings.Contains(mfaBindingCookie.String(), "HttpOnly") ||
		!strings.Contains(mfaBindingCookie.String(), "Secure") ||
		!strings.Contains(mfaBindingCookie.String(), "SameSite=Strict") {
		t.Fatalf("MFA binding Set-Cookie is missing fixed attributes: %s", mfaBindingCookie)
	}
	for _, cookie := range []*http.Cookie{
		refreshCookie,
		csrfCookie,
		mfaBindingCookie,
	} {
		if strings.Contains(strings.ToLower(cookie.String()), "domain=") {
			t.Fatalf("__Host- cookie unexpectedly has Domain: %s", cookie)
		}
	}
}

func TestBrowserCookieClearingUsesIdenticalSecurityScope(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	refreshCookie, err := security.ClearRefreshCookie()
	if err != nil {
		t.Fatal(err)
	}
	csrfCookie, err := security.ClearCSRFCookie()
	if err != nil {
		t.Fatal(err)
	}
	mfaBindingCookie, err := security.ClearMFABindingCookie()
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		cookie   *http.Cookie
		name     string
		httpOnly bool
	}{
		{cookie: refreshCookie, name: AdminRefreshCookieName, httpOnly: true},
		{cookie: csrfCookie, name: AdminCSRFCookieName, httpOnly: false},
		{
			cookie:   mfaBindingCookie,
			name:     AdminMFABindingCookieName,
			httpOnly: true,
		},
	} {
		assertBrowserCookie(
			t,
			test.cookie,
			test.name,
			"",
			test.httpOnly,
			-1,
			time.Unix(1, 0).UTC(),
		)
	}
}

func TestBrowserCookieConstructionRejectsInvalidValuesAndClock(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	if cookie, err := security.NewRefreshCookie("not-a-refresh-token"); cookie != nil ||
		!errors.Is(err, ErrInvalidBrowserCookieValue) {
		t.Fatalf("invalid refresh cookie = %#v, %v", cookie, err)
	}
	if cookie, err := security.NewCSRFCookie("not-a-csrf-token"); cookie != nil ||
		!errors.Is(err, ErrInvalidBrowserCookieValue) {
		t.Fatalf("invalid CSRF cookie = %#v, %v", cookie, err)
	}
	validMFAExpiresAt := browserSecurityTestNow.UTC().
		Truncate(time.Second).
		Add(5 * time.Minute)
	if cookie, err := security.NewMFABindingCookie(
		"not-an-mfa-binding",
		validMFAExpiresAt,
	); cookie != nil || !errors.Is(err, ErrInvalidBrowserCookieValue) {
		t.Fatalf("invalid MFA binding cookie = %#v, %v", cookie, err)
	}

	badClockSecurity, err := NewBrowserSecurity(BrowserSecurityOptions{
		RefreshTTL:     time.Hour,
		AllowedOrigins: []string{"https://admin-pay.example.com"},
		Clock: AccessTokenClockFunc(func() time.Time {
			return time.Date(9999, 12, 31, 23, 30, 0, 0, time.UTC)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if cookie, cookieErr := badClockSecurity.NewRefreshCookie(deterministicRefreshToken(t)); cookie != nil ||
		!errors.Is(cookieErr, ErrInvalidBrowserSecurityConfig) {
		t.Fatalf("overflowing clock cookie = %#v, %v", cookie, cookieErr)
	}

	var nilSecurity *BrowserSecurity
	if cookie, err := nilSecurity.NewRefreshCookie(deterministicRefreshToken(t)); cookie != nil ||
		!errors.Is(err, ErrInvalidBrowserSecurityConfig) {
		t.Fatalf("nil receiver refresh cookie = %#v, %v", cookie, err)
	}
	if cookie, err := nilSecurity.ClearCSRFCookie(); cookie != nil ||
		!errors.Is(err, ErrInvalidBrowserSecurityConfig) {
		t.Fatalf("nil receiver clear cookie = %#v, %v", cookie, err)
	}
	if cookie, err := nilSecurity.NewMFABindingCookie(
		deterministicMFABindingToken(t),
		validMFAExpiresAt,
	); cookie != nil || !errors.Is(err, ErrInvalidBrowserSecurityConfig) {
		t.Fatalf("nil receiver MFA binding cookie = %#v, %v", cookie, err)
	}
}

func TestMFABindingCookieRejectsAmbiguousOrUnsafeExpiry(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	token := deterministicMFABindingToken(t)
	now := browserSecurityTestNow.UTC()
	wholeSecondNow := now.Truncate(time.Second)

	tests := []struct {
		name      string
		expiresAt time.Time
	}{
		{name: "zero", expiresAt: time.Time{}},
		{name: "past", expiresAt: wholeSecondNow.Add(-time.Second)},
		{name: "present second", expiresAt: wholeSecondNow},
		{
			name:      "beyond challenge maximum",
			expiresAt: wholeSecondNow.Add(maxAdminMFAChallengeTTL + time.Second),
		},
		{
			name:      "subsecond ambiguity",
			expiresAt: wholeSecondNow.Add(5*time.Minute + time.Nanosecond),
		},
		{
			name: "non UTC location",
			expiresAt: wholeSecondNow.
				Add(5 * time.Minute).
				In(time.FixedZone("UTC-alias", 0)),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cookie, err := security.NewMFABindingCookie(token, test.expiresAt)
			if cookie != nil ||
				err != ErrInvalidBrowserCookieValue ||
				!errors.Is(err, ErrInvalidBrowserCookieValue) {
				t.Fatalf("cookie = %#v, error = %v", cookie, err)
			}
		})
	}
}

func TestRefreshCookieUntilRejectsNonAuthoritativeExpiry(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	token := deterministicRefreshToken(t)
	now := browserSecurityTestNow.UTC()
	wholeSecondNow := now.Truncate(time.Second)
	tests := []struct {
		name      string
		expiresAt time.Time
	}{
		{name: "zero", expiresAt: time.Time{}},
		{name: "past", expiresAt: wholeSecondNow.Add(-time.Second)},
		{name: "subsecond", expiresAt: wholeSecondNow.Add(time.Hour + time.Nanosecond)},
		{name: "non UTC", expiresAt: wholeSecondNow.Add(time.Hour).In(time.FixedZone("UTC+1", 3600))},
		{name: "beyond configured TTL", expiresAt: wholeSecondNow.Add(30*24*time.Hour + time.Second)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cookie, err := security.NewRefreshCookieUntil(token, test.expiresAt)
			if cookie != nil ||
				err != ErrInvalidBrowserCookieValue ||
				!errors.Is(err, ErrInvalidBrowserCookieValue) {
				t.Fatalf("cookie, error = %#v, %v", cookie, err)
			}
		})
	}
	if cookie, err := security.NewRefreshCookieUntil(
		"malformed",
		wholeSecondNow.Add(time.Hour),
	); cookie != nil || !errors.Is(err, ErrInvalidBrowserCookieValue) {
		t.Fatalf("malformed carrier result = %#v, %v", cookie, err)
	}
}

func TestCSRFTokenGenerationIsCanonicalAndUnique(t *testing.T) {
	token := deterministicCSRFToken(t, 0xa5)
	if len(token) != CSRFTokenLength {
		t.Fatalf("token length = %d; want %d", len(token), CSRFTokenLength)
	}
	if !strings.HasPrefix(token, CSRFTokenPrefix) || strings.Contains(token, "=") {
		t.Fatalf("token is not canonical: %q", token)
	}
	if _, valid := parseAndHashCSRFToken(token); valid != 1 {
		t.Fatal("generated deterministic token did not validate")
	}

	const sampleSize = 128
	seen := make(map[string]struct{}, sampleSize)
	for index := 0; index < sampleSize; index++ {
		generated, err := GenerateCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		if _, duplicate := seen[generated]; duplicate {
			t.Fatalf("duplicate CSRF token at sample %d", index)
		}
		seen[generated] = struct{}{}
		if _, valid := parseAndHashCSRFToken(generated); valid != 1 {
			t.Fatalf("generated token %d failed validation", index)
		}
	}
}

type retainingCSRFRandomReader struct {
	retained []byte
	limit    int
	err      error
}

func (reader *retainingCSRFRandomReader) Read(destination []byte) (int, error) {
	reader.retained = destination
	limit := len(destination)
	if reader.limit >= 0 && reader.limit < limit {
		limit = reader.limit
	}
	for index := 0; index < limit; index++ {
		destination[index] = 0x5a
	}
	if reader.err != nil {
		return limit, reader.err
	}
	if limit != len(destination) {
		return limit, io.EOF
	}
	return limit, nil
}

func TestCSRFTokenEntropyFailuresAreUniformAndWiped(t *testing.T) {
	secretError := errors.New("SHOULD_NOT_ESCAPE")
	tests := []io.Reader{
		nil,
		bytes.NewReader(bytes.Repeat([]byte{0x44}, CSRFTokenEntropySize-1)),
		&retainingCSRFRandomReader{
			limit: CSRFTokenEntropySize / 2,
			err:   secretError,
		},
	}
	for _, entropy := range tests {
		token, err := GenerateCSRFTokenWithEntropy(entropy)
		if token != "" {
			t.Fatalf("entropy failure returned partial token %q", token)
		}
		if err != ErrCSRFTokenEntropy ||
			!errors.Is(err, ErrCSRFTokenEntropy) ||
			strings.Contains(err.Error(), "SHOULD_NOT_ESCAPE") {
			t.Fatalf("entropy error = %v", err)
		}
	}

	reader := &retainingCSRFRandomReader{limit: CSRFTokenEntropySize}
	if _, err := GenerateCSRFTokenWithEntropy(reader); err != nil {
		t.Fatal(err)
	}
	for index, value := range reader.retained {
		if value != 0 {
			t.Fatalf("entropy byte %d was not wiped", index)
		}
	}
}

func TestCSRFDoubleSubmitValidation(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	token := deterministicCSRFToken(t, 0x29)
	request := httptest.NewRequest(http.MethodPost, "https://api.example.test/refresh", nil)
	request.Header.Set(AdminCSRFHeaderName, token)
	request.AddCookie(&http.Cookie{Name: AdminCSRFCookieName, Value: token})
	if err := security.ValidateCSRF(request); err != nil {
		t.Fatalf("valid double-submit token rejected: %v", err)
	}

	differentToken := deterministicCSRFToken(t, 0x2a)
	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "missing header", mutate: func(r *http.Request) {
			r.Header.Del(AdminCSRFHeaderName)
		}},
		{name: "missing cookie", mutate: func(r *http.Request) {
			r.Header.Del("Cookie")
		}},
		{name: "mismatch", mutate: func(r *http.Request) {
			r.Header.Set(AdminCSRFHeaderName, differentToken)
		}},
		{name: "malformed header", mutate: func(r *http.Request) {
			r.Header.Set(AdminCSRFHeaderName, token[:len(token)-1])
		}},
		{name: "malformed cookie", mutate: func(r *http.Request) {
			r.Header.Set("Cookie", AdminCSRFCookieName+"="+token+"=")
		}},
		{name: "duplicate header", mutate: func(r *http.Request) {
			r.Header.Add(AdminCSRFHeaderName, token)
		}},
		{name: "duplicate differently cased header map key", mutate: func(r *http.Request) {
			r.Header["x-w2cpay-csrf-token"] = []string{token}
		}},
		{name: "duplicate cookie", mutate: func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: AdminCSRFCookieName, Value: token})
		}},
		{name: "comma joined header", mutate: func(r *http.Request) {
			r.Header.Set(AdminCSRFHeaderName, token+","+token)
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := request.Clone(request.Context())
			candidate.Header = request.Header.Clone()
			test.mutate(candidate)
			err := security.ValidateCSRF(candidate)
			if err != ErrCSRFRejected || !errors.Is(err, ErrCSRFRejected) {
				t.Fatalf("error = %v; want uniform ErrCSRFRejected", err)
			}
		})
	}

	if err := security.ValidateCSRF(nil); err != ErrCSRFRejected {
		t.Fatalf("nil request error = %v", err)
	}
	var nilSecurity *BrowserSecurity
	if err := nilSecurity.ValidateCSRF(request); err != ErrCSRFRejected {
		t.Fatalf("nil receiver error = %v", err)
	}
}

func TestOriginValidationUsesCanonicalExactAllowlist(t *testing.T) {
	security := newTestBrowserSecurity(
		t,
		"https://ADMIN-PAY.example.com:443",
		"https://admin-pay.example.com:8443",
		"https://[2001:db8::1]:9443",
	)

	accepted := []string{
		"https://admin-pay.example.com",
		"https://ADMIN-PAY.EXAMPLE.COM",
		"https://admin-pay.example.com:443",
		"https://admin-pay.example.com:8443",
		"https://[2001:db8::1]:9443",
	}
	for _, origin := range accepted {
		request := httptest.NewRequest(http.MethodPost, "https://api.example.test/refresh", nil)
		request.Header.Set("Origin", origin)
		if err := security.ValidateOrigin(request); err != nil {
			t.Fatalf("allowed origin %q rejected: %v", origin, err)
		}
	}

	rejected := []string{
		"",
		"null",
		"http://admin-pay.example.com",
		"https://evil.example.com",
		"https://admin-pay.example.com:444",
		"https://user@admin-pay.example.com",
		"https://admin-pay.example.com/",
		"https://admin-pay.example.com/path",
		"https://admin-pay.example.com?query",
		"https://admin-pay.example.com#fragment",
		"https://admin-pay.example.com, https://evil.example.com",
		"https://admin-pay.example.com ",
	}
	for _, origin := range rejected {
		request := httptest.NewRequest(http.MethodPost, "https://api.example.test/refresh", nil)
		if origin != "" {
			request.Header.Set("Origin", origin)
		}
		if err := security.ValidateOrigin(request); err != ErrOriginRejected {
			t.Fatalf("origin %q error = %v; want ErrOriginRejected", origin, err)
		}
	}
}

func TestOriginValidationRejectsDuplicatesAndIgnoresForwardedHeaders(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")

	duplicate := httptest.NewRequest(http.MethodPost, "https://api.example.test/refresh", nil)
	duplicate.Header.Add("Origin", "https://admin-pay.example.com")
	duplicate.Header.Add("Origin", "https://admin-pay.example.com")
	if err := security.ValidateOrigin(duplicate); err != ErrOriginRejected {
		t.Fatalf("duplicate Origin error = %v", err)
	}

	differentCaseDuplicate := httptest.NewRequest(http.MethodPost, "https://api.example.test/refresh", nil)
	differentCaseDuplicate.Header["Origin"] = []string{"https://admin-pay.example.com"}
	differentCaseDuplicate.Header["origin"] = []string{"https://admin-pay.example.com"}
	if err := security.ValidateOrigin(differentCaseDuplicate); err != ErrOriginRejected {
		t.Fatalf("case-variant duplicate Origin error = %v", err)
	}

	forwardedOnly := httptest.NewRequest(http.MethodPost, "https://api.example.test/refresh", nil)
	forwardedOnly.Header.Set("Forwarded", "host=admin-pay.example.com;proto=https")
	forwardedOnly.Header.Set("X-Forwarded-Host", "admin-pay.example.com")
	forwardedOnly.Header.Set("X-Forwarded-Proto", "https")
	if err := security.ValidateOrigin(forwardedOnly); err != ErrOriginRejected {
		t.Fatalf("forwarded-only request error = %v", err)
	}

	allowedWithHostileForwarded := forwardedOnly.Clone(forwardedOnly.Context())
	allowedWithHostileForwarded.Header = forwardedOnly.Header.Clone()
	allowedWithHostileForwarded.Header.Set("Origin", "https://admin-pay.example.com")
	allowedWithHostileForwarded.Header.Set("Forwarded", "host=evil.example.com;proto=http")
	allowedWithHostileForwarded.Header.Set("X-Forwarded-Host", "evil.example.com")
	if err := security.ValidateOrigin(allowedWithHostileForwarded); err != nil {
		t.Fatalf("valid Origin was affected by forwarded headers: %v", err)
	}

	if err := security.ValidateOrigin(nil); err != ErrOriginRejected {
		t.Fatalf("nil request error = %v", err)
	}
	var nilSecurity *BrowserSecurity
	if err := nilSecurity.ValidateOrigin(allowedWithHostileForwarded); err != ErrOriginRejected {
		t.Fatalf("nil receiver error = %v", err)
	}
}

func TestValidateBrowserStateChangeCombinesPOSTOriginAndCSRF(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	csrfToken := deterministicCSRFToken(t, 0x55)

	validRequest := func() *http.Request {
		request := httptest.NewRequest(
			http.MethodPost,
			"/api/admin/v1/auth/login",
			nil,
		)
		request.Header.Set("Origin", "https://admin-pay.example.com")
		request.Header.Set(AdminCSRFHeaderName, csrfToken)
		request.AddCookie(&http.Cookie{
			Name:  AdminCSRFCookieName,
			Value: csrfToken,
		})
		return request
	}

	if err := security.ValidateBrowserStateChange(validRequest()); err != nil {
		t.Fatalf("valid browser state change rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "wrong method", mutate: func(request *http.Request) {
			request.Method = http.MethodGet
		}},
		{name: "missing origin", mutate: func(request *http.Request) {
			request.Header.Del("Origin")
		}},
		{name: "missing CSRF header", mutate: func(request *http.Request) {
			request.Header.Del(AdminCSRFHeaderName)
		}},
		{name: "missing CSRF cookie", mutate: func(request *http.Request) {
			request.Header.Del("Cookie")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			test.mutate(request)
			err := security.ValidateBrowserStateChange(request)
			if err != ErrBrowserStateChangeRejected ||
				!errors.Is(err, ErrBrowserStateChangeRejected) {
				t.Fatalf("error = %v; want uniform browser rejection", err)
			}
		})
	}

	if err := security.ValidateBrowserStateChange(nil); err != ErrBrowserStateChangeRejected {
		t.Fatalf("nil request error = %v", err)
	}
	var nilSecurity *BrowserSecurity
	if err := nilSecurity.ValidateBrowserStateChange(validRequest()); err != ErrBrowserStateChangeRejected {
		t.Fatalf("nil receiver error = %v", err)
	}
}

func TestValidateMFAStateChangeCombinesBrowserChecksAndPreservesCarrier(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	bindingToken := deterministicMFABindingToken(t)
	csrfToken := deterministicCSRFToken(t, 0x52)
	validRequest := func() *http.Request {
		request := httptest.NewRequest(
			http.MethodPost,
			"/api/admin/v1/auth/mfa/verify",
			nil,
		)
		request.Header.Set("Origin", "https://admin-pay.example.com")
		request.Header.Set(AdminCSRFHeaderName, csrfToken)
		request.AddCookie(&http.Cookie{
			Name:  AdminCSRFCookieName,
			Value: csrfToken,
		})
		request.AddCookie(&http.Cookie{
			Name:  AdminMFABindingCookieName,
			Value: bindingToken,
		})
		return request
	}

	request := validRequest()
	for attempt := 0; attempt < 2; attempt++ {
		carrier, err := security.ValidateMFAStateChange(request)
		if err != nil || carrier != bindingToken {
			t.Fatalf("attempt %d result = %q, %v", attempt, carrier, err)
		}
	}
	cookies := request.CookiesNamed(AdminMFABindingCookieName)
	if len(cookies) != 1 || cookies[0].Value != bindingToken {
		t.Fatal("validation implicitly cleared or mutated the MFA binding cookie")
	}

	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "wrong method", mutate: func(request *http.Request) {
			request.Method = http.MethodGet
		}},
		{name: "missing origin", mutate: func(request *http.Request) {
			request.Header.Del("Origin")
		}},
		{name: "missing CSRF header", mutate: func(request *http.Request) {
			request.Header.Del(AdminCSRFHeaderName)
		}},
		{name: "missing CSRF cookie", mutate: func(request *http.Request) {
			cookies := request.CookiesNamed(AdminMFABindingCookieName)
			request.Header.Del("Cookie")
			request.AddCookie(cookies[0])
		}},
		{name: "missing", mutate: func(request *http.Request) {
			cookies := request.CookiesNamed(AdminCSRFCookieName)
			request.Header.Del("Cookie")
			request.AddCookie(cookies[0])
		}},
		{name: "duplicate", mutate: func(request *http.Request) {
			request.AddCookie(&http.Cookie{
				Name:  AdminMFABindingCookieName,
				Value: bindingToken,
			})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest()
			test.mutate(request)
			carrier, err := security.ValidateMFAStateChange(request)
			if carrier != "" ||
				err != ErrBrowserStateChangeRejected ||
				!errors.Is(err, ErrBrowserStateChangeRejected) {
				t.Fatalf("result = %q, %v", carrier, err)
			}
		})
	}

	if carrier, err := security.ValidateMFAStateChange(nil); carrier != "" ||
		err != ErrBrowserStateChangeRejected {
		t.Fatalf("nil request result = %q, %v", carrier, err)
	}
	var nilSecurity *BrowserSecurity
	if carrier, err := nilSecurity.ValidateMFAStateChange(validRequest()); carrier != "" ||
		err != ErrBrowserStateChangeRejected {
		t.Fatalf("nil receiver result = %q, %v", carrier, err)
	}

	malformedRequest := validRequest()
	malformedRequest.Header.Set(
		"Cookie",
		AdminCSRFCookieName+"="+csrfToken+"; "+
			AdminMFABindingCookieName+"=malformed",
	)
	malformedCarrier, err := security.ValidateMFAStateChange(malformedRequest)
	if err != nil || malformedCarrier != "malformed" {
		t.Fatalf("malformed carrier handoff = %q, %v", malformedCarrier, err)
	}
	dummyDigest, hashErr := HashAdminMFAClientBindingToken(malformedCarrier)
	if hashErr != ErrInvalidAdminMFAClientBindingToken ||
		!errors.Is(hashErr, ErrInvalidAdminMFAClientBindingToken) ||
		dummyDigest != (AdminMFAClientBindingHash{}) {
		t.Fatalf("reserved hash result = %x, %v", dummyDigest, hashErr)
	}
}

func TestValidateStepUpUpdateStateChangeRequiresPUTWithoutWideningPOST(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	csrfToken := deterministicCSRFToken(t, 0x5a)
	bindingToken := "step_up_binding_carrier"

	validRequest := func(method string) *http.Request {
		request := httptest.NewRequest(
			method,
			"/api/admin/v1/merchants/m_example",
			nil,
		)
		request.Header.Set("Origin", "https://admin-pay.example.com")
		request.Header.Set(AdminCSRFHeaderName, csrfToken)
		request.AddCookie(&http.Cookie{
			Name:  AdminCSRFCookieName,
			Value: csrfToken,
		})
		request.AddCookie(&http.Cookie{
			Name:  AdminStepUpBindingCookieName,
			Value: bindingToken,
		})
		return request
	}

	for attempt := 0; attempt < 2; attempt++ {
		carrier, err := security.ValidateStepUpUpdateStateChange(
			validRequest(http.MethodPut),
		)
		if err != nil || carrier != bindingToken {
			t.Fatalf("attempt %d result = %q, %v", attempt, carrier, err)
		}
	}

	if carrier, err := security.ValidateStepUpStateChange(
		validRequest(http.MethodPut),
	); carrier != "" || err != ErrBrowserStateChangeRejected {
		t.Fatalf("POST validator accepted PUT = %q, %v", carrier, err)
	}
	if carrier, err := security.ValidateStepUpUpdateStateChange(
		validRequest(http.MethodPost),
	); carrier != "" || err != ErrBrowserStateChangeRejected {
		t.Fatalf("PUT validator accepted POST = %q, %v", carrier, err)
	}
	if carrier, err := security.ValidateStepUpStateChange(
		validRequest(http.MethodPost),
	); carrier != bindingToken || err != nil {
		t.Fatalf("POST validator regressed = %q, %v", carrier, err)
	}

	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "wrong method", mutate: func(request *http.Request) {
			request.Method = http.MethodPatch
		}},
		{name: "missing origin", mutate: func(request *http.Request) {
			request.Header.Del("Origin")
		}},
		{name: "missing CSRF header", mutate: func(request *http.Request) {
			request.Header.Del(AdminCSRFHeaderName)
		}},
		{name: "missing CSRF cookie", mutate: func(request *http.Request) {
			binding := request.CookiesNamed(AdminStepUpBindingCookieName)[0]
			request.Header.Del("Cookie")
			request.AddCookie(binding)
		}},
		{name: "missing binding", mutate: func(request *http.Request) {
			csrf := request.CookiesNamed(AdminCSRFCookieName)[0]
			request.Header.Del("Cookie")
			request.AddCookie(csrf)
		}},
		{name: "duplicate binding", mutate: func(request *http.Request) {
			request.AddCookie(&http.Cookie{
				Name:  AdminStepUpBindingCookieName,
				Value: bindingToken,
			})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validRequest(http.MethodPut)
			test.mutate(request)
			carrier, err :=
				security.ValidateStepUpUpdateStateChange(request)
			if carrier != "" ||
				err != ErrBrowserStateChangeRejected ||
				!errors.Is(err, ErrBrowserStateChangeRejected) {
				t.Fatalf("result = %q, %v", carrier, err)
			}
		})
	}

	if carrier, err := security.ValidateStepUpUpdateStateChange(nil); carrier != "" ||
		err != ErrBrowserStateChangeRejected {
		t.Fatalf("nil request result = %q, %v", carrier, err)
	}
	var nilSecurity *BrowserSecurity
	if carrier, err := nilSecurity.ValidateStepUpUpdateStateChange(
		validRequest(http.MethodPut),
	); carrier != "" || err != ErrBrowserStateChangeRejected {
		t.Fatalf("nil receiver result = %q, %v", carrier, err)
	}
}

func TestValidateRefreshStateChangeCombinesAllBrowserChecks(t *testing.T) {
	security := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	refreshToken := deterministicRefreshToken(t)
	csrfToken := deterministicCSRFToken(t, 0x61)

	validRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/auth/refresh", nil)
		request.Header.Set("Origin", "https://admin-pay.example.com")
		request.Header.Set(AdminCSRFHeaderName, csrfToken)
		request.AddCookie(&http.Cookie{Name: AdminCSRFCookieName, Value: csrfToken})
		request.AddCookie(&http.Cookie{Name: AdminRefreshCookieName, Value: refreshToken})
		return request
	}

	token, err := security.ValidateRefreshStateChange(validRequest())
	if err != nil || token != refreshToken {
		t.Fatalf("valid state change = %q, %v", token, err)
	}

	testCases := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "wrong method", mutate: func(request *http.Request) {
			request.Method = http.MethodGet
		}},
		{name: "missing origin", mutate: func(request *http.Request) {
			request.Header.Del("Origin")
		}},
		{name: "missing CSRF", mutate: func(request *http.Request) {
			request.Header.Del(AdminCSRFHeaderName)
		}},
		{name: "missing refresh", mutate: func(request *http.Request) {
			request.Header.Set(
				"Cookie",
				AdminCSRFCookieName+"="+csrfToken,
			)
		}},
		{name: "duplicate refresh", mutate: func(request *http.Request) {
			request.AddCookie(&http.Cookie{
				Name:  AdminRefreshCookieName,
				Value: refreshToken,
			})
		}},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			request := validRequest()
			testCase.mutate(request)
			token, err := security.ValidateRefreshStateChange(request)
			if token != "" ||
				err != ErrBrowserStateChangeRejected ||
				!errors.Is(err, ErrBrowserStateChangeRejected) {
				t.Fatalf("result = %q, %v", token, err)
			}
		})
	}

	malformedRequest := validRequest()
	malformedRequest.Header.Set(
		"Cookie",
		AdminCSRFCookieName+"="+csrfToken+"; "+
			AdminRefreshCookieName+"=malformed",
	)
	malformedCarrier, err := security.ValidateRefreshStateChange(malformedRequest)
	if err != nil || malformedCarrier != "malformed" {
		t.Fatalf("malformed carrier handoff = %q, %v", malformedCarrier, err)
	}
	dummyDigest, hashErr := HashRefreshToken(malformedCarrier)
	if hashErr != ErrInvalidRefreshToken ||
		!errors.Is(hashErr, ErrInvalidRefreshToken) ||
		dummyDigest == ([32]byte{}) {
		t.Fatalf("dummy hash result = %x, %v", dummyDigest, hashErr)
	}
}

func assertBrowserCookie(
	t *testing.T,
	cookie *http.Cookie,
	name string,
	value string,
	httpOnly bool,
	maxAge int,
	expires time.Time,
) {
	t.Helper()
	if cookie == nil {
		t.Fatal("cookie is nil")
	}
	if cookie.Name != name ||
		cookie.Value != value ||
		cookie.Path != "/" ||
		cookie.Domain != "" ||
		cookie.MaxAge != maxAge ||
		!cookie.Expires.Equal(expires) ||
		!cookie.Secure ||
		cookie.HttpOnly != httpOnly ||
		cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie profile: %#v", cookie)
	}
}

func strconvForTest(value int) string {
	if value == 0 {
		return "0"
	}
	var buffer [20]byte
	index := len(buffer)
	for value > 0 {
		index--
		buffer[index] = byte('0' + value%10)
		value /= 10
	}
	return string(buffer[index:])
}
