package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const (
	adminRefreshTokenType = "Bearer"

	minAdminHTTPRefreshTTL = 5 * time.Minute
	maxAdminHTTPRefreshTTL = 30 * 24 * time.Hour

	DefaultAdminHTTPDatabaseTimeout = 3 * time.Second
	minAdminHTTPDatabaseTimeout     = 100 * time.Millisecond
	maxAdminHTTPDatabaseTimeout     = 10 * time.Second

	adminRefreshRejectedBody    = "{\"error\":\"authentication_failed\"}\n"
	adminRefreshUnavailableBody = "{\"error\":\"temporarily_unavailable\"}\n"
)

var (
	ErrInvalidAdminRefreshHTTPConfig = errors.New("invalid administrator refresh HTTP configuration")
	ErrInvalidAdminLogoutHTTPConfig  = errors.New("invalid administrator logout HTTP configuration")
)

// AdminRefreshRotator is the hash-only database boundary used by the browser
// refresh transport. Implementations must not require a caller-supplied user,
// Session, or family identifier.
type AdminRefreshRotator interface {
	RotateRefreshByHash(
		ctx context.Context,
		input RotateAdminRefreshByHashInput,
	) (AdminRefreshRotation, error)
}

// AdminHashLogoutRevoker is the identity-free database boundary used by the
// browser logout transport.
type AdminHashLogoutRevoker interface {
	RevokeByRefreshHash(
		ctx context.Context,
		input RevokeAdminSessionByRefreshHashInput,
	) (AdminSessionHashLogoutResult, error)
}

// AdminClientIPResolver resolves a client address only through a deployment's
// explicitly configured proxy trust boundary. The refresh handler never reads
// X-Forwarded-For or similar headers on its own.
type AdminClientIPResolver interface {
	ResolveAdminClientIP(request *http.Request) (netip.Addr, error)
}

// AdminClientIPResolverFunc adapts a function to AdminClientIPResolver.
type AdminClientIPResolverFunc func(*http.Request) (netip.Addr, error)

func (resolver AdminClientIPResolverFunc) ResolveAdminClientIP(
	request *http.Request,
) (netip.Addr, error) {
	return resolver(request)
}

type adminRefreshTokenGenerator func() (string, [sha256.Size]byte, error)
type adminUUIDv7Generator func() (string, error)

// AdminRefreshHTTPHandler is a net/http transport boundary. It is independent
// of Gin and can be mounted by a later router without moving authentication
// decisions into the router.
type AdminRefreshHTTPHandler struct {
	browser         *BrowserSecurity
	rotator         AdminRefreshRotator
	accessTokens    *AccessTokenManager
	clientIPs       AdminClientIPResolver
	generateToken   adminRefreshTokenGenerator
	generateID      adminUUIDv7Generator
	databaseTimeout time.Duration
}

func NewAdminRefreshHTTPHandler(
	browser *BrowserSecurity,
	rotator AdminRefreshRotator,
	accessTokens *AccessTokenManager,
	clientIPs AdminClientIPResolver,
) (*AdminRefreshHTTPHandler, error) {
	return newAdminRefreshHTTPHandler(
		browser,
		rotator,
		accessTokens,
		clientIPs,
		GenerateRefreshToken,
		id.NewUUIDv7,
	)
}

func newAdminRefreshHTTPHandler(
	browser *BrowserSecurity,
	rotator AdminRefreshRotator,
	accessTokens *AccessTokenManager,
	clientIPs AdminClientIPResolver,
	generateToken adminRefreshTokenGenerator,
	generateID adminUUIDv7Generator,
) (*AdminRefreshHTTPHandler, error) {
	if browser == nil ||
		browser.clock == nil ||
		browser.refreshTTL < minAdminHTTPRefreshTTL ||
		browser.refreshTTL > maxAdminHTTPRefreshTTL ||
		browser.refreshTTL%time.Second != 0 ||
		len(browser.allowedOrigins) == 0 ||
		isNilAuthValue(rotator) ||
		accessTokens == nil ||
		isNilAuthValue(clientIPs) ||
		generateToken == nil ||
		generateID == nil {
		return nil, ErrInvalidAdminRefreshHTTPConfig
	}
	return &AdminRefreshHTTPHandler{
		browser:         browser,
		rotator:         rotator,
		accessTokens:    accessTokens,
		clientIPs:       clientIPs,
		generateToken:   generateToken,
		generateID:      generateID,
		databaseTimeout: DefaultAdminHTTPDatabaseTimeout,
	}, nil
}

type adminRefreshHTTPSuccess struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresAt   string `json:"expires_at"`
}

// ServeHTTP rotates exactly one refresh carrier and returns a new short-lived
// access token. Request bodies are forbidden. Expected authentication failures
// are externally indistinguishable; dependency failures use one separate 503
// response and never include database status or identity.
func (handler *AdminRefreshHTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if handler == nil ||
		handler.browser == nil ||
		handler.rotator == nil ||
		handler.accessTokens == nil ||
		handler.clientIPs == nil ||
		handler.generateToken == nil ||
		handler.generateID == nil ||
		!validAdminHTTPDatabaseTimeout(handler.databaseTimeout) ||
		writer == nil ||
		request == nil {
		writeAdminRefreshError(writer, http.StatusServiceUnavailable, false, nil)
		return
	}

	presentedToken, err := handler.browser.ValidateRefreshStateChange(request)
	if err != nil || !emptyAdminAuthRequestBody(writer, request) {
		writeAdminRefreshError(
			writer,
			http.StatusUnauthorized,
			false,
			handler.browser,
		)
		return
	}

	requestIP, err := handler.clientIPs.ResolveAdminClientIP(request)
	requestIP = requestIP.Unmap()
	if err != nil || !requestIP.IsValid() || requestIP.Zone() != "" {
		writeAdminRefreshError(
			writer,
			http.StatusUnauthorized,
			false,
			handler.browser,
		)
		return
	}
	userAgentHash := sha256.Sum256([]byte(request.UserAgent()))

	// HashRefreshToken returns a reserved dummy digest for malformed carriers.
	// Keep the syntax result only for post-query consistency checking: the
	// database lookup below must still occur to avoid a token-format oracle.
	presentedHash, presentedHashErr := HashRefreshToken(presentedToken)

	newRefreshToken, newRefreshHash, err := handler.generateToken()
	if err != nil {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			false,
			handler.browser,
		)
		return
	}
	verifiedNewRefreshHash, verifyNewRefreshErr := HashRefreshToken(newRefreshToken)
	if verifyNewRefreshErr != nil ||
		verifiedNewRefreshHash != newRefreshHash ||
		newRefreshHash == ([sha256.Size]byte{}) {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			false,
			handler.browser,
		)
		return
	}
	newRefreshTokenID, err := handler.generateID()
	if err != nil || !isCanonicalUUIDv7(newRefreshTokenID) {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			false,
			handler.browser,
		)
		return
	}
	accessTokenID, err := handler.generateID()
	if err != nil || !isCanonicalUUIDv7(accessTokenID) {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			false,
			handler.browser,
		)
		return
	}

	requestedRefreshExpiry := handler.browser.clock.Now().
		UTC().
		Add(handler.browser.refreshTTL).
		Truncate(time.Second)
	databaseContext, cancelDatabase := context.WithTimeout(
		request.Context(),
		handler.databaseTimeout,
	)
	defer cancelDatabase()
	rotation, err := handler.rotator.RotateRefreshByHash(
		databaseContext,
		RotateAdminRefreshByHashInput{
			PresentedTokenHash:  presentedHash,
			NewRefreshTokenID:   newRefreshTokenID,
			NewRefreshTokenHash: newRefreshHash,
			NewRefreshExpiresAt: requestedRefreshExpiry,
			RequestIP:           requestIP,
			UserAgentHash:       userAgentHash,
		},
	)
	if err != nil {
		// The database outcome is uncertain. Discard the old carrier rather than
		// retrying it and potentially converting a committed rotation into reuse.
		// This includes protocol errors: PostgreSQL may already have committed a
		// ROTATED result whose returned identity or expiry then failed the Go
		// protocol check.
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			true,
			handler.browser,
		)
		return
	}
	if rotation.Status == AdminSessionRotateConflict {
		// PostgreSQL preserves the old carrier on replacement collision. This is
		// an internal availability failure, not an authentication decision.
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			false,
			handler.browser,
		)
		return
	}
	if adminRefreshTerminalRejection(rotation.Status) {
		writeAdminRefreshError(
			writer,
			http.StatusUnauthorized,
			true,
			handler.browser,
		)
		return
	}
	if rotation.Status != AdminSessionRotateRotated {
		// INVALID_INPUT, TOKEN_INVALID_STATE, SCOPE_MISMATCH, and unknown
		// statuses cannot arise from this handler's validated command. Preserve
		// the old cookie and expose only a generic dependency failure.
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			false,
			handler.browser,
		)
		return
	}
	if presentedHashErr != nil {
		// A reserved malformed digest must never resolve to a live token.
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			true,
			handler.browser,
		)
		return
	}

	refreshCookie, err := handler.browser.NewRefreshCookieUntil(
		newRefreshToken,
		rotation.RefreshExpiresAt,
	)
	if err != nil {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			true,
			handler.browser,
		)
		return
	}
	accessToken, claims, err := handler.accessTokens.Issue(AccessTokenIdentity{
		Subject:   rotation.UserID,
		SessionID: rotation.SessionID,
		TokenID:   accessTokenID,
	})
	if err != nil {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			true,
			handler.browser,
		)
		return
	}

	responseBody, err := json.Marshal(adminRefreshHTTPSuccess{
		AccessToken: accessToken,
		TokenType:   adminRefreshTokenType,
		ExpiresAt:   claims.ExpiresAt.UTC().Format(time.RFC3339),
	})
	if err != nil {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			true,
			handler.browser,
		)
		return
	}
	responseBody = append(responseBody, '\n')

	setAdminRefreshResponseHeaders(writer)
	http.SetCookie(writer, refreshCookie)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(responseBody)
}

func emptyAdminAuthRequestBody(
	writer http.ResponseWriter,
	request *http.Request,
) bool {
	if request == nil || request.Body == nil || request.Body == http.NoBody {
		return true
	}
	limited := http.MaxBytesReader(writer, request.Body, 0)
	defer limited.Close()
	_, err := io.Copy(io.Discard, limited)
	return err == nil
}

func adminRefreshTerminalRejection(status string) bool {
	switch status {
	case AdminSessionRotateReuseDetected,
		AdminSessionRotateTokenNotFound,
		AdminSessionRotateCompromised,
		AdminSessionRotateRevoked,
		AdminSessionRotateSessionExpired,
		AdminSessionRotateUserInactive,
		AdminSessionRotateTokenRevoked,
		AdminSessionRotateTokenExpired:
		return true
	default:
		return false
	}
}

func validAdminHTTPDatabaseTimeout(timeout time.Duration) bool {
	return timeout >= minAdminHTTPDatabaseTimeout &&
		timeout <= maxAdminHTTPDatabaseTimeout &&
		timeout%time.Millisecond == 0
}

func writeAdminRefreshError(
	writer http.ResponseWriter,
	status int,
	clearRefresh bool,
	browser *BrowserSecurity,
) {
	if writer == nil {
		return
	}
	setAdminRefreshResponseHeaders(writer)
	if clearRefresh && browser != nil {
		if cookie, err := browser.ClearRefreshCookie(); err == nil {
			http.SetCookie(writer, cookie)
		}
	}
	body := adminRefreshRejectedBody
	if status == http.StatusServiceUnavailable {
		body = adminRefreshUnavailableBody
	}
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(body))
}

func setAdminRefreshResponseHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}

// AdminLogoutHTTPHandler revokes a Session using only the refresh carrier hash.
type AdminLogoutHTTPHandler struct {
	browser         *BrowserSecurity
	revoker         AdminHashLogoutRevoker
	clientIPs       AdminClientIPResolver
	databaseTimeout time.Duration
}

func NewAdminLogoutHTTPHandler(
	browser *BrowserSecurity,
	revoker AdminHashLogoutRevoker,
	clientIPs AdminClientIPResolver,
) (*AdminLogoutHTTPHandler, error) {
	if browser == nil ||
		browser.clock == nil ||
		len(browser.allowedOrigins) == 0 ||
		isNilAuthValue(revoker) ||
		isNilAuthValue(clientIPs) {
		return nil, ErrInvalidAdminLogoutHTTPConfig
	}
	return &AdminLogoutHTTPHandler{
		browser:         browser,
		revoker:         revoker,
		clientIPs:       clientIPs,
		databaseTimeout: DefaultAdminHTTPDatabaseTimeout,
	}, nil
}

// ServeHTTP makes every known terminal or unknown-token database result
// indistinguishable: HTTP 204 with the refresh cookie cleared. Browser-boundary
// failures are 401 without clearing. Database/protocol failures are 503 and
// preserve the cookie so a hash-only logout can be retried idempotently.
func (handler *AdminLogoutHTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if handler == nil ||
		handler.browser == nil ||
		handler.revoker == nil ||
		handler.clientIPs == nil ||
		!validAdminHTTPDatabaseTimeout(handler.databaseTimeout) ||
		writer == nil ||
		request == nil {
		writeAdminRefreshError(writer, http.StatusServiceUnavailable, false, nil)
		return
	}

	presentedToken, err := handler.browser.ValidateRefreshStateChange(request)
	if err != nil || !emptyAdminAuthRequestBody(writer, request) {
		writeAdminRefreshError(
			writer,
			http.StatusUnauthorized,
			false,
			handler.browser,
		)
		return
	}
	requestIP, err := handler.clientIPs.ResolveAdminClientIP(request)
	requestIP = requestIP.Unmap()
	if err != nil || !requestIP.IsValid() || requestIP.Zone() != "" {
		writeAdminRefreshError(
			writer,
			http.StatusUnauthorized,
			false,
			handler.browser,
		)
		return
	}
	userAgentHash := sha256.Sum256([]byte(request.UserAgent()))

	// Malformed carriers produce the reserved dummy digest and still execute
	// the database lookup. TOKEN_NOT_FOUND then shares the normal 204 response.
	presentedHash, _ := HashRefreshToken(presentedToken)
	databaseContext, cancelDatabase := context.WithTimeout(
		request.Context(),
		handler.databaseTimeout,
	)
	defer cancelDatabase()
	result, err := handler.revoker.RevokeByRefreshHash(
		databaseContext,
		RevokeAdminSessionByRefreshHashInput{
			PresentedTokenHash: presentedHash,
			RequestIP:          requestIP,
			UserAgentHash:      userAgentHash,
		},
	)
	if err != nil || !adminHashLogoutTerminal(result.Status) {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			false,
			handler.browser,
		)
		return
	}

	setAdminNoStoreHeaders(writer)
	if cookie, clearErr := handler.browser.ClearRefreshCookie(); clearErr != nil {
		writeAdminRefreshError(
			writer,
			http.StatusServiceUnavailable,
			false,
			handler.browser,
		)
		return
	} else {
		http.SetCookie(writer, cookie)
	}
	writer.WriteHeader(http.StatusNoContent)
}

func adminHashLogoutTerminal(status string) bool {
	switch status {
	case AdminSessionRevokeRevoked,
		AdminSessionRevokeAlreadyRevoked,
		AdminSessionRevokeAlreadyCompromised,
		AdminSessionRevokeExpired,
		AdminSessionRevokeUserInactiveRevoked,
		AdminSessionRevokeTokenNotFound:
		return true
	default:
		return false
	}
}

func setAdminNoStoreHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}
