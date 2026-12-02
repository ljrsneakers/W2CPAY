package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testAccessSubject   = "019fa801-1234-7123-8123-1234567890ab"
	testAccessSessionID = "019fa802-1234-7123-8123-1234567890ab"
	testAccessTokenID   = "019fa803-1234-7123-8123-1234567890ab"
)

var testAccessNow = time.Date(2026, 7, 28, 10, 0, 0, 0, time.UTC)

type fixedAccessClock struct {
	now time.Time
}

func (clock *fixedAccessClock) Now() time.Time {
	return clock.now
}

func TestAccessTokenIssueAndVerify(t *testing.T) {
	manager, clock, _ := newTestAccessTokenManager(t, 0)
	token, issued, err := manager.Issue(testAccessIdentity())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(token, ".") != 2 {
		t.Fatalf("token does not contain three segments: %q", token)
	}
	if !strings.HasPrefix(token, accessTokenHeader+".") {
		t.Fatalf("token does not use the fixed header: %q", token)
	}
	if issued.Issuer != "w2cpay-admin" ||
		issued.Audience != "w2cpay-internal-api" ||
		issued.TokenUse != accessTokenUse ||
		issued.Subject != testAccessSubject ||
		issued.SessionID != testAccessSessionID ||
		issued.TokenID != testAccessTokenID {
		t.Fatalf("unexpected issued claims: %#v", issued)
	}
	if issued.IssuedAt != testAccessNow ||
		issued.NotBefore != testAccessNow ||
		issued.ExpiresAt != testAccessNow.Add(DefaultAccessTokenTTL) {
		t.Fatalf("unexpected issued times: %#v", issued)
	}

	verified, err := manager.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if verified != issued {
		t.Fatalf("Verify() claims = %#v; want %#v", verified, issued)
	}

	clock.now = issued.ExpiresAt.Add(-time.Second)
	if _, err := manager.Verify(token); err != nil {
		t.Fatalf("token rejected before expiry: %v", err)
	}
	clock.now = issued.ExpiresAt
	if _, err := manager.Verify(token); !errors.Is(err, ErrAccessTokenExpired) {
		t.Fatalf("expiry error = %v", err)
	}
}

func TestAccessTokenCustomTTLAndBounds(t *testing.T) {
	manager, _, _ := newTestAccessTokenManager(t, MaxAccessTokenTTL)
	_, claims, err := manager.Issue(testAccessIdentity())
	if err != nil {
		t.Fatal(err)
	}
	if claims.ExpiresAt.Sub(claims.IssuedAt) != MaxAccessTokenTTL {
		t.Fatalf("TTL = %s", claims.ExpiresAt.Sub(claims.IssuedAt))
	}

	key := bytes.Repeat([]byte{0x42}, sha256.Size)
	tests := []struct {
		name string
		ttl  time.Duration
	}{
		{name: "negative", ttl: -time.Second},
		{name: "over maximum", ttl: MaxAccessTokenTTL + time.Second},
		{name: "fractional second", ttl: time.Second + time.Nanosecond},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewAccessTokenManager(key, AccessTokenOptions{
				Issuer:   "w2cpay-admin",
				Audience: "w2cpay-internal-api",
				TTL:      test.ttl,
			})
			if !errors.Is(err, ErrInvalidAccessTokenConfig) {
				t.Fatalf("NewAccessTokenManager() error = %v", err)
			}
		})
	}
}

func TestAccessTokenVerificationEnforcesConfiguredTTL(t *testing.T) {
	const configuredTTL = time.Minute
	manager, _, key := newTestAccessTokenManager(t, configuredTTL)
	now := testAccessNow.Unix()

	shorterToken := signTestAccessToken(
		key,
		accessTokenHeaderJSON,
		validTestPayload(now, now+int64(configuredTTL/time.Second)-1),
	)
	if _, err := manager.Verify(shorterToken); err != nil {
		t.Fatalf("shorter token was rejected: %v", err)
	}

	overlongToken := signTestAccessToken(
		key,
		accessTokenHeaderJSON,
		validTestPayload(now, now+int64(configuredTTL/time.Second)+1),
	)
	if _, err := manager.Verify(overlongToken); !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("overlong token error = %v; want ErrInvalidAccessToken", err)
	}
}

func TestAccessTokenManagerConfiguration(t *testing.T) {
	validKey := bytes.Repeat([]byte{0x42}, sha256.Size)
	tests := []struct {
		name     string
		key      []byte
		issuer   string
		audience string
	}{
		{name: "short key", key: validKey[:sha256.Size-1], issuer: "issuer", audience: "audience"},
		{name: "empty issuer", key: validKey, issuer: "", audience: "audience"},
		{name: "issuer whitespace", key: validKey, issuer: " issuer", audience: "audience"},
		{name: "issuer control", key: validKey, issuer: "issuer\n", audience: "audience"},
		{name: "empty audience", key: validKey, issuer: "issuer", audience: ""},
		{name: "audience whitespace", key: validKey, issuer: "issuer", audience: "audience "},
		{name: "audience too long", key: validKey, issuer: "issuer", audience: strings.Repeat("a", maxAccessClaimValueSize+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewAccessTokenManager(test.key, AccessTokenOptions{
				Issuer:   test.issuer,
				Audience: test.audience,
			})
			if !errors.Is(err, ErrInvalidAccessTokenConfig) {
				t.Fatalf("NewAccessTokenManager() error = %v", err)
			}
		})
	}
}

func TestAccessTokenManagerCopiesAndWipesKey(t *testing.T) {
	sourceKey := bytes.Repeat([]byte{0x5a}, sha256.Size)
	manager, err := NewAccessTokenManager(sourceKey, AccessTokenOptions{
		Issuer:   "w2cpay-admin",
		Audience: "w2cpay-internal-api",
		Clock:    &fixedAccessClock{now: testAccessNow},
	})
	if err != nil {
		t.Fatal(err)
	}
	if &manager.key[0] == &sourceKey[0] {
		t.Fatal("manager retained the caller-owned key slice")
	}
	for index := range sourceKey {
		sourceKey[index] = 0
	}
	token, _, err := manager.Issue(testAccessIdentity())
	if err != nil {
		t.Fatalf("source-key mutation affected manager: %v", err)
	}
	if _, err := manager.Verify(token); err != nil {
		t.Fatalf("source-key mutation affected verification: %v", err)
	}

	ownedKey := manager.key
	manager.Wipe()
	for index, value := range ownedKey {
		if value != 0 {
			t.Fatalf("owned key byte %d was not wiped", index)
		}
	}
	if manager.key != nil || !manager.closed {
		t.Fatal("manager did not release its key and close")
	}
	if _, _, err := manager.Issue(testAccessIdentity()); !errors.Is(err, ErrAccessTokenManagerClosed) {
		t.Fatalf("Issue() after Wipe() error = %v", err)
	}
	if _, err := manager.Verify(token); !errors.Is(err, ErrAccessTokenManagerClosed) {
		t.Fatalf("Verify() after Wipe() error = %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("idempotent Close() error = %v", err)
	}
}

func TestAccessTokenRejectsInvalidIdentities(t *testing.T) {
	manager, _, _ := newTestAccessTokenManager(t, 0)
	tests := []struct {
		name     string
		identity AccessTokenIdentity
	}{
		{name: "empty subject", identity: AccessTokenIdentity{SessionID: testAccessSessionID, TokenID: testAccessTokenID}},
		{name: "uppercase subject", identity: AccessTokenIdentity{Subject: strings.ToUpper(testAccessSubject), SessionID: testAccessSessionID, TokenID: testAccessTokenID}},
		{name: "bad hyphens", identity: AccessTokenIdentity{Subject: strings.ReplaceAll(testAccessSubject, "-", ""), SessionID: testAccessSessionID, TokenID: testAccessTokenID}},
		{name: "non hex", identity: AccessTokenIdentity{Subject: testAccessSubject, SessionID: testAccessSessionID, TokenID: "019fa803-1234-7123-8123-1234567890ag"}},
		{name: "bad version", identity: AccessTokenIdentity{Subject: testAccessSubject, SessionID: "019fa802-1234-0123-8123-1234567890ab", TokenID: testAccessTokenID}},
		{name: "bad variant", identity: AccessTokenIdentity{Subject: testAccessSubject, SessionID: testAccessSessionID, TokenID: "019fa803-1234-7123-7123-1234567890ab"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := manager.Issue(test.identity); !errors.Is(err, ErrInvalidAccessTokenIdentity) {
				t.Fatalf("Issue() error = %v", err)
			}
		})
	}
}

func TestAccessTokenRejectsStructureAndSignatureAttacks(t *testing.T) {
	manager, _, key := newTestAccessTokenManager(t, 0)
	token, _, err := manager.Issue(testAccessIdentity())
	if err != nil {
		t.Fatal(err)
	}
	segments := strings.Split(token, ".")
	tests := []struct {
		name  string
		token string
	}{
		{name: "empty", token: ""},
		{name: "two segments", token: segments[0] + "." + segments[1]},
		{name: "four segments", token: token + ".extra"},
		{name: "empty payload", token: segments[0] + ".." + segments[2]},
		{name: "padded payload", token: segments[0] + "." + segments[1] + "=." + segments[2]},
		{name: "padded signature", token: token + "="},
		{name: "tampered payload", token: segments[0] + "." + segments[1][:len(segments[1])-1] + "A." + segments[2]},
		{name: "tampered signature", token: token[:len(token)-1] + "A"},
		{name: "alg none", token: signTestAccessToken(key, `{"alg":"none","typ":"JWT"}`, validTestPayload(testAccessNow.Unix(), testAccessNow.Unix()+600))},
		{name: "algorithm confusion", token: signTestAccessToken(key, `{"alg":"HS384","typ":"JWT"}`, validTestPayload(testAccessNow.Unix(), testAccessNow.Unix()+600))},
		{name: "header key order", token: signTestAccessToken(key, `{"typ":"JWT","alg":"HS256"}`, validTestPayload(testAccessNow.Unix(), testAccessNow.Unix()+600))},
		{name: "unknown header", token: signTestAccessToken(key, `{"alg":"HS256","typ":"JWT","kid":"x"}`, validTestPayload(testAccessNow.Unix(), testAccessNow.Unix()+600))},
		{name: "duplicate header", token: signTestAccessToken(key, `{"alg":"HS256","alg":"HS256","typ":"JWT"}`, validTestPayload(testAccessNow.Unix(), testAccessNow.Unix()+600))},
		{name: "too long", token: strings.Repeat("a", MaxAccessTokenLength+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := manager.Verify(test.token); !errors.Is(err, ErrInvalidAccessToken) {
				t.Fatalf("Verify() error = %v", err)
			}
		})
	}
}

func TestAccessTokenRejectsClaimConfusion(t *testing.T) {
	manager, _, key := newTestAccessTokenManager(t, 0)
	now := testAccessNow.Unix()
	valid := validTestPayload(now, now+600)
	tests := []struct {
		name    string
		payload string
		want    error
	}{
		{name: "wrong issuer", payload: strings.Replace(valid, `"iss":"w2cpay-admin"`, `"iss":"other"`, 1), want: ErrInvalidAccessToken},
		{name: "wrong audience", payload: strings.Replace(valid, `"aud":"w2cpay-internal-api"`, `"aud":"other"`, 1), want: ErrInvalidAccessToken},
		{name: "wrong use", payload: strings.Replace(valid, `"token_use":"access"`, `"token_use":"refresh"`, 1), want: ErrInvalidAccessToken},
		{name: "duplicate issuer", payload: strings.Replace(valid, `"iss":"w2cpay-admin"`, `"iss":"w2cpay-admin","iss":"w2cpay-admin"`, 1), want: ErrInvalidAccessToken},
		{name: "unknown claim", payload: strings.TrimSuffix(valid, "}") + `,"role":"SUPER_ADMIN"}`, want: ErrInvalidAccessToken},
		{name: "missing jti", payload: strings.Replace(valid, `,"jti":"`+testAccessTokenID+`"`, "", 1), want: ErrInvalidAccessToken},
		{name: "array audience", payload: strings.Replace(valid, `"aud":"w2cpay-internal-api"`, `"aud":["w2cpay-internal-api"]`, 1), want: ErrInvalidAccessToken},
		{name: "numeric subject", payload: strings.Replace(valid, `"sub":"`+testAccessSubject+`"`, `"sub":1`, 1), want: ErrInvalidAccessToken},
		{name: "uppercase ID", payload: strings.Replace(valid, testAccessSubject, strings.ToUpper(testAccessSubject), 1), want: ErrInvalidAccessToken},
		{name: "leading whitespace", payload: " " + valid, want: ErrInvalidAccessToken},
		{name: "trailing JSON", payload: valid + `{}`, want: ErrInvalidAccessToken},
		{name: "non object", payload: `[]`, want: ErrInvalidAccessToken},
		{name: "fractional iat", payload: strings.Replace(valid, `"iat":1785232800`, `"iat":1785232800.0`, 1), want: ErrInvalidAccessToken},
		{name: "exponent iat", payload: strings.Replace(valid, `"iat":1785232800`, `"iat":1.7852328e9`, 1), want: ErrInvalidAccessToken},
		{name: "string iat", payload: strings.Replace(valid, `"iat":1785232800`, `"iat":"1785232800"`, 1), want: ErrInvalidAccessToken},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			token := signTestAccessToken(key, accessTokenHeaderJSON, test.payload)
			if _, err := manager.Verify(token); !errors.Is(err, test.want) {
				t.Fatalf("Verify() error = %v; want %v", err, test.want)
			}
		})
	}
}

func TestAccessTokenRejectsInvalidTimes(t *testing.T) {
	manager, _, key := newTestAccessTokenManager(t, 0)
	now := testAccessNow.Unix()
	tests := []struct {
		name      string
		issued    int64
		notBefore int64
		expires   int64
		want      error
	}{
		{name: "expired", issued: now - 600, notBefore: now - 600, expires: now, want: ErrAccessTokenExpired},
		{name: "future issued", issued: now + 1, notBefore: now + 1, expires: now + 601, want: ErrAccessTokenNotActive},
		{name: "future not before", issued: now, notBefore: now + 1, expires: now + 600, want: ErrAccessTokenNotActive},
		{name: "not before precedes issued", issued: now - 1, notBefore: now - 2, expires: now + 599, want: ErrInvalidAccessToken},
		{name: "expiry equals not before", issued: now, notBefore: now, expires: now, want: ErrInvalidAccessToken},
		{name: "TTL over maximum", issued: now, notBefore: now, expires: now + int64(MaxAccessTokenTTL/time.Second) + 1, want: ErrInvalidAccessToken},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := testPayload(test.issued, test.notBefore, test.expires)
			token := signTestAccessToken(key, accessTokenHeaderJSON, payload)
			if _, err := manager.Verify(token); !errors.Is(err, test.want) {
				t.Fatalf("Verify() error = %v; want %v", err, test.want)
			}
		})
	}
}

func TestNilAccessTokenManagerIsClosed(t *testing.T) {
	var manager *AccessTokenManager
	if _, _, err := manager.Issue(testAccessIdentity()); !errors.Is(err, ErrAccessTokenManagerClosed) {
		t.Fatalf("Issue() error = %v", err)
	}
	if _, err := manager.Verify("token"); !errors.Is(err, ErrAccessTokenManagerClosed) {
		t.Fatalf("Verify() error = %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func newTestAccessTokenManager(t *testing.T, ttl time.Duration) (*AccessTokenManager, *fixedAccessClock, []byte) {
	t.Helper()
	key := bytes.Repeat([]byte{0x42}, sha256.Size)
	clock := &fixedAccessClock{now: testAccessNow}
	manager, err := NewAccessTokenManager(key, AccessTokenOptions{
		Issuer:   "w2cpay-admin",
		Audience: "w2cpay-internal-api",
		TTL:      ttl,
		Clock:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = manager.Close()
	})
	return manager, clock, key
}

func testAccessIdentity() AccessTokenIdentity {
	return AccessTokenIdentity{
		Subject:   testAccessSubject,
		SessionID: testAccessSessionID,
		TokenID:   testAccessTokenID,
	}
}

func validTestPayload(issuedAt, expiresAt int64) string {
	return testPayload(issuedAt, issuedAt, expiresAt)
}

func testPayload(issuedAt, notBefore, expiresAt int64) string {
	return `{"iss":"w2cpay-admin","aud":"w2cpay-internal-api","token_use":"access",` +
		`"sub":"` + testAccessSubject + `","session_id":"` + testAccessSessionID + `",` +
		`"jti":"` + testAccessTokenID + `","iat":` + strconv.FormatInt(issuedAt, 10) +
		`,"nbf":` + strconv.FormatInt(notBefore, 10) + `,"exp":` + strconv.FormatInt(expiresAt, 10) + `}`
}

func signTestAccessToken(key []byte, headerJSON, payloadJSON string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	payload := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	signingInput := header + "." + payload
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
