package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DefaultAccessTokenTTL is intentionally short because access-token
	// revocation is checked only when the token is exchanged for an
	// authenticated request.
	DefaultAccessTokenTTL = 10 * time.Minute
	MaxAccessTokenTTL     = 15 * time.Minute
	MaxAccessTokenLength  = 4096

	accessTokenUse          = "access"
	accessTokenHeaderJSON   = `{"alg":"HS256","typ":"JWT"}`
	accessTokenHeader       = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
	maxAccessClaimValueSize = 256
	maxAccessPayloadSize    = 2048
	maxJWTUnixTime          = int64(253402300799) // 9999-12-31T23:59:59Z
)

var (
	ErrInvalidAccessTokenConfig   = errors.New("invalid access token configuration")
	ErrInvalidAccessTokenIdentity = errors.New("invalid access token identity")
	ErrInvalidAccessToken         = errors.New("invalid access token")
	ErrAccessTokenExpired         = errors.New("access token expired")
	ErrAccessTokenNotActive       = errors.New("access token is not active")
	ErrAccessTokenManagerClosed   = errors.New("access token manager is closed")
)

// AccessTokenClock makes token validity deterministic in tests and allows the
// caller to use one process-wide wall-clock source. A custom implementation
// must be safe for concurrent calls when its manager is shared by requests.
type AccessTokenClock interface {
	Now() time.Time
}

// AccessTokenClockFunc adapts a function to AccessTokenClock.
type AccessTokenClockFunc func() time.Time

func (clock AccessTokenClockFunc) Now() time.Time {
	return clock()
}

type systemAccessTokenClock struct{}

func (systemAccessTokenClock) Now() time.Time {
	return time.Now()
}

// AccessTokenOptions defines the trust domain of access tokens. Issuer and
// audience are required and are matched exactly during verification. TTL is
// both the lifetime used for issuance and the maximum lifetime accepted during
// verification.
type AccessTokenOptions struct {
	Issuer   string
	Audience string
	TTL      time.Duration
	Clock    AccessTokenClock
}

// AccessTokenIdentity contains database-backed identifiers bound into a token.
// All three values must be lowercase canonical RFC UUID strings.
type AccessTokenIdentity struct {
	Subject   string
	SessionID string
	TokenID   string
}

// AccessTokenClaims is the validated representation returned to callers. A
// caller must still verify that the referenced session is active before
// authorizing a request.
type AccessTokenClaims struct {
	Issuer    string
	Audience  string
	TokenUse  string
	Subject   string
	SessionID string
	TokenID   string
	IssuedAt  time.Time
	NotBefore time.Time
	ExpiresAt time.Time
}

// AccessTokenManager signs and verifies only the fixed W2C internal access
// token profile. It deliberately does not implement a general-purpose JWT
// algorithm negotiation surface.
type AccessTokenManager struct {
	mu       sync.RWMutex
	key      []byte
	issuer   string
	audience string
	ttl      time.Duration
	clock    AccessTokenClock
	closed   bool
}

type accessTokenWireClaims struct {
	Issuer    string `json:"iss"`
	Audience  string `json:"aud"`
	TokenUse  string `json:"token_use"`
	Subject   string `json:"sub"`
	SessionID string `json:"session_id"`
	TokenID   string `json:"jti"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	ExpiresAt int64  `json:"exp"`
}

func NewAccessTokenManager(key []byte, options AccessTokenOptions) (*AccessTokenManager, error) {
	if len(key) < sha256.Size {
		return nil, fmt.Errorf(
			"%w: HMAC key must contain at least %d bytes",
			ErrInvalidAccessTokenConfig,
			sha256.Size,
		)
	}
	if err := validateAccessClaimContext("issuer", options.Issuer); err != nil {
		return nil, err
	}
	if err := validateAccessClaimContext("audience", options.Audience); err != nil {
		return nil, err
	}

	ttl := options.TTL
	if ttl == 0 {
		ttl = DefaultAccessTokenTTL
	}
	if ttl <= 0 || ttl > MaxAccessTokenTTL || ttl%time.Second != 0 {
		return nil, fmt.Errorf(
			"%w: TTL must be a whole number of seconds between 1 second and %s",
			ErrInvalidAccessTokenConfig,
			MaxAccessTokenTTL,
		)
	}

	clock := options.Clock
	if clock == nil {
		clock = systemAccessTokenClock{}
	}
	if isNilAuthValue(clock) {
		return nil, fmt.Errorf(
			"%w: clock is invalid",
			ErrInvalidAccessTokenConfig,
		)
	}

	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &AccessTokenManager{
		key:      keyCopy,
		issuer:   options.Issuer,
		audience: options.Audience,
		ttl:      ttl,
		clock:    clock,
	}, nil
}

// Issue creates an HS256 token using the fixed header and claim set.
func (manager *AccessTokenManager) Issue(identity AccessTokenIdentity) (string, AccessTokenClaims, error) {
	if manager == nil {
		return "", AccessTokenClaims{}, ErrAccessTokenManagerClosed
	}
	if err := validateAccessTokenIdentity(identity); err != nil {
		return "", AccessTokenClaims{}, err
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.closed || len(manager.key) == 0 {
		return "", AccessTokenClaims{}, ErrAccessTokenManagerClosed
	}

	now := manager.clock.Now().UTC().Truncate(time.Second)
	issuedAt := now.Unix()
	if !validJWTUnixTime(issuedAt) {
		return "", AccessTokenClaims{}, fmt.Errorf(
			"%w: clock returned an unsupported time",
			ErrInvalidAccessTokenConfig,
		)
	}
	expiresAt := issuedAt + int64(manager.ttl/time.Second)
	if !validJWTUnixTime(expiresAt) {
		return "", AccessTokenClaims{}, fmt.Errorf(
			"%w: token expiry is outside the supported range",
			ErrInvalidAccessTokenConfig,
		)
	}

	wireClaims := accessTokenWireClaims{
		Issuer:    manager.issuer,
		Audience:  manager.audience,
		TokenUse:  accessTokenUse,
		Subject:   identity.Subject,
		SessionID: identity.SessionID,
		TokenID:   identity.TokenID,
		IssuedAt:  issuedAt,
		NotBefore: issuedAt,
		ExpiresAt: expiresAt,
	}
	payload, err := json.Marshal(wireClaims)
	if err != nil {
		return "", AccessTokenClaims{}, fmt.Errorf("encode access token claims: %w", err)
	}
	payloadSegment := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := accessTokenHeader + "." + payloadSegment
	signature := signAccessToken(manager.key, signingInput)
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	if len(token) > MaxAccessTokenLength {
		return "", AccessTokenClaims{}, fmt.Errorf(
			"%w: encoded token exceeds the maximum length",
			ErrInvalidAccessTokenConfig,
		)
	}

	return token, accessClaimsFromWire(wireClaims), nil
}

// Verify authenticates and strictly validates a W2C internal access token.
func (manager *AccessTokenManager) Verify(token string) (AccessTokenClaims, error) {
	if manager == nil {
		return AccessTokenClaims{}, ErrAccessTokenManagerClosed
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.closed || len(manager.key) == 0 {
		return AccessTokenClaims{}, ErrAccessTokenManagerClosed
	}
	if len(token) == 0 || len(token) > MaxAccessTokenLength || strings.Count(token, ".") != 2 {
		return AccessTokenClaims{}, ErrInvalidAccessToken
	}

	segments := strings.Split(token, ".")
	if len(segments) != 3 || segments[0] != accessTokenHeader ||
		segments[1] == "" || segments[2] == "" {
		return AccessTokenClaims{}, ErrInvalidAccessToken
	}

	signature, err := decodeRawBase64URL(segments[2], sha256.Size)
	if err != nil {
		return AccessTokenClaims{}, ErrInvalidAccessToken
	}
	signingInput := segments[0] + "." + segments[1]
	expectedSignature := signAccessToken(manager.key, signingInput)
	if subtle.ConstantTimeCompare(signature, expectedSignature) != 1 {
		return AccessTokenClaims{}, ErrInvalidAccessToken
	}

	payload, err := decodeRawBase64URL(segments[1], maxAccessPayloadSize)
	if err != nil {
		return AccessTokenClaims{}, ErrInvalidAccessToken
	}
	wireClaims, err := parseAccessTokenClaims(payload)
	if err != nil {
		return AccessTokenClaims{}, ErrInvalidAccessToken
	}
	if wireClaims.Issuer != manager.issuer ||
		wireClaims.Audience != manager.audience ||
		wireClaims.TokenUse != accessTokenUse {
		return AccessTokenClaims{}, ErrInvalidAccessToken
	}
	if err := validateAccessTokenIdentity(AccessTokenIdentity{
		Subject:   wireClaims.Subject,
		SessionID: wireClaims.SessionID,
		TokenID:   wireClaims.TokenID,
	}); err != nil {
		return AccessTokenClaims{}, ErrInvalidAccessToken
	}
	if err := validateAccessTokenTimes(
		wireClaims,
		manager.clock.Now().UTC().Unix(),
		int64(manager.ttl/time.Second),
	); err != nil {
		return AccessTokenClaims{}, err
	}

	return accessClaimsFromWire(wireClaims), nil
}

// Wipe overwrites the manager-owned key and permanently closes the manager.
// It is safe to call more than once and waits for in-flight operations.
func (manager *AccessTokenManager) Wipe() {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return
	}
	for index := range manager.key {
		manager.key[index] = 0
	}
	manager.key = nil
	manager.closed = true
}

// Close implements io.Closer-style lifecycle management.
func (manager *AccessTokenManager) Close() error {
	manager.Wipe()
	return nil
}

func signAccessToken(key []byte, signingInput string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(signingInput))
	return mac.Sum(nil)
}

func decodeRawBase64URL(segment string, maximumDecodedSize int) ([]byte, error) {
	if segment == "" || strings.Contains(segment, "=") {
		return nil, ErrInvalidAccessToken
	}
	if base64.RawURLEncoding.DecodedLen(len(segment)) > maximumDecodedSize {
		return nil, ErrInvalidAccessToken
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(segment)
	if err != nil || len(decoded) > maximumDecodedSize {
		return nil, ErrInvalidAccessToken
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != segment {
		return nil, ErrInvalidAccessToken
	}
	return decoded, nil
}

func parseAccessTokenClaims(payload []byte) (accessTokenWireClaims, error) {
	if len(payload) == 0 || len(payload) > maxAccessPayloadSize ||
		!bytes.Equal(bytes.TrimSpace(payload), payload) {
		return accessTokenWireClaims{}, ErrInvalidAccessToken
	}

	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return accessTokenWireClaims{}, ErrInvalidAccessToken
	}

	var claims accessTokenWireClaims
	seen := make(map[string]struct{}, 9)
	for decoder.More() {
		rawName, err := decoder.Token()
		if err != nil {
			return accessTokenWireClaims{}, ErrInvalidAccessToken
		}
		name, ok := rawName.(string)
		if !ok {
			return accessTokenWireClaims{}, ErrInvalidAccessToken
		}
		if _, duplicate := seen[name]; duplicate {
			return accessTokenWireClaims{}, ErrInvalidAccessToken
		}
		seen[name] = struct{}{}

		switch name {
		case "iss":
			if err := decoder.Decode(&claims.Issuer); err != nil {
				return accessTokenWireClaims{}, ErrInvalidAccessToken
			}
		case "aud":
			if err := decoder.Decode(&claims.Audience); err != nil {
				return accessTokenWireClaims{}, ErrInvalidAccessToken
			}
		case "token_use":
			if err := decoder.Decode(&claims.TokenUse); err != nil {
				return accessTokenWireClaims{}, ErrInvalidAccessToken
			}
		case "sub":
			if err := decoder.Decode(&claims.Subject); err != nil {
				return accessTokenWireClaims{}, ErrInvalidAccessToken
			}
		case "session_id":
			if err := decoder.Decode(&claims.SessionID); err != nil {
				return accessTokenWireClaims{}, ErrInvalidAccessToken
			}
		case "jti":
			if err := decoder.Decode(&claims.TokenID); err != nil {
				return accessTokenWireClaims{}, ErrInvalidAccessToken
			}
		case "iat":
			claims.IssuedAt, err = decodeJWTUnixTime(decoder)
		case "nbf":
			claims.NotBefore, err = decodeJWTUnixTime(decoder)
		case "exp":
			claims.ExpiresAt, err = decodeJWTUnixTime(decoder)
		default:
			return accessTokenWireClaims{}, ErrInvalidAccessToken
		}
		if err != nil {
			return accessTokenWireClaims{}, ErrInvalidAccessToken
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return accessTokenWireClaims{}, ErrInvalidAccessToken
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return accessTokenWireClaims{}, ErrInvalidAccessToken
	}
	if len(seen) != 9 {
		return accessTokenWireClaims{}, ErrInvalidAccessToken
	}
	return claims, nil
}

func decodeJWTUnixTime(decoder *json.Decoder) (int64, error) {
	var encoded json.RawMessage
	if err := decoder.Decode(&encoded); err != nil {
		return 0, ErrInvalidAccessToken
	}
	value := string(encoded)
	if value == "" {
		return 0, ErrInvalidAccessToken
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, ErrInvalidAccessToken
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || !validJWTUnixTime(parsed) {
		return 0, ErrInvalidAccessToken
	}
	return parsed, nil
}

func validateAccessTokenTimes(claims accessTokenWireClaims, now, maximumLifetime int64) error {
	if !validJWTUnixTime(now) ||
		!validJWTUnixTime(claims.IssuedAt) ||
		!validJWTUnixTime(claims.NotBefore) ||
		!validJWTUnixTime(claims.ExpiresAt) ||
		maximumLifetime <= 0 ||
		maximumLifetime > int64(MaxAccessTokenTTL/time.Second) {
		return ErrInvalidAccessToken
	}
	if claims.NotBefore < claims.IssuedAt ||
		claims.ExpiresAt <= claims.NotBefore ||
		claims.ExpiresAt-claims.IssuedAt > maximumLifetime {
		return ErrInvalidAccessToken
	}
	if claims.IssuedAt > now || claims.NotBefore > now {
		return ErrAccessTokenNotActive
	}
	if claims.ExpiresAt <= now {
		return ErrAccessTokenExpired
	}
	return nil
}

func validateAccessTokenIdentity(identity AccessTokenIdentity) error {
	for name, value := range map[string]string{
		"subject":    identity.Subject,
		"session_id": identity.SessionID,
		"jti":        identity.TokenID,
	} {
		if !isCanonicalRFCUUID(value) {
			return fmt.Errorf("%w: %s must be a canonical RFC UUID", ErrInvalidAccessTokenIdentity, name)
		}
	}
	return nil
}

func isCanonicalRFCUUID(value string) bool {
	if len(value) != 36 ||
		value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}

	var decoded [16]byte
	sourceIndex := 0
	decodedIndex := 0
	for decodedIndex < len(decoded) {
		if sourceIndex == 8 || sourceIndex == 13 || sourceIndex == 18 || sourceIndex == 23 {
			sourceIndex++
		}
		high, ok := lowercaseHexValue(value[sourceIndex])
		if !ok {
			return false
		}
		low, ok := lowercaseHexValue(value[sourceIndex+1])
		if !ok {
			return false
		}
		decoded[decodedIndex] = high<<4 | low
		sourceIndex += 2
		decodedIndex++
	}

	version := decoded[6] >> 4
	return version >= 1 && version <= 8 &&
		decoded[8]&0xc0 == 0x80 &&
		decoded != [16]byte{}
}

func lowercaseHexValue(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	default:
		return 0, false
	}
}

func validateAccessClaimContext(name, value string) error {
	if value == "" || len(value) > maxAccessClaimValueSize ||
		strings.TrimSpace(value) != value || !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s is invalid", ErrInvalidAccessTokenConfig, name)
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return fmt.Errorf("%w: %s is invalid", ErrInvalidAccessTokenConfig, name)
		}
	}
	return nil
}

func validJWTUnixTime(value int64) bool {
	return value >= 0 && value <= maxJWTUnixTime
}

func accessClaimsFromWire(claims accessTokenWireClaims) AccessTokenClaims {
	return AccessTokenClaims{
		Issuer:    claims.Issuer,
		Audience:  claims.Audience,
		TokenUse:  claims.TokenUse,
		Subject:   claims.Subject,
		SessionID: claims.SessionID,
		TokenID:   claims.TokenID,
		IssuedAt:  time.Unix(claims.IssuedAt, 0).UTC(),
		NotBefore: time.Unix(claims.NotBefore, 0).UTC(),
		ExpiresAt: time.Unix(claims.ExpiresAt, 0).UTC(),
	}
}
