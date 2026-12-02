package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const (
	maxAdminLoginHTTPBodyBytes = 16 * 1024

	// AdminMFALoginOperationTimeout bounds Redis limiting, PostgreSQL
	// challenge load, AEAD/TOTP verification, and the final atomic Session
	// completion together. The wrong-code failure recorder retains its own
	// shorter server-owned mutation timeout so attempts are durably counted.
	DefaultAdminMFALoginOperationTimeout = 10 * time.Second
	minAdminMFALoginOperationTimeout     = time.Second
	maxAdminMFALoginOperationTimeout     = 15 * time.Second

	adminLoginRejectedBody    = "{\"error\":\"authentication_failed\"}\n"
	adminLoginInvalidBody     = "{\"error\":\"invalid_request\"}\n"
	adminLoginRateLimitedBody = "{\"error\":\"rate_limited\"}\n"
	adminLoginUnavailableBody = "{\"error\":\"temporarily_unavailable\"}\n"
)

var (
	ErrInvalidAdminPasswordLoginHTTPConfig = errors.New(
		"invalid administrator password-login HTTP configuration",
	)
	ErrInvalidAdminMFALoginHTTPConfig = errors.New(
		"invalid administrator MFA-login HTTP configuration",
	)
	ErrInvalidAdminCSRFBootstrapHTTPConfig = errors.New(
		"invalid administrator CSRF-bootstrap HTTP configuration",
	)
)

type adminPasswordAuthenticationService interface {
	AuthenticatePassword(
		context.Context,
		string,
		[]byte,
		netip.Addr,
	) (AdminPasswordAuthentication, RateLimitDecision, error)
}

type adminMFAChallengeIssuer interface {
	IssueFromPasswordAuthentication(
		context.Context,
		AdminPasswordAuthentication,
		netip.Addr,
	) (AdminMFAChallenge, error)
}

type adminMFALoginCompleter interface {
	Complete(
		context.Context,
		CompleteAdminMFALoginInput,
	) (AdminMFALoginCompletion, RateLimitDecision, error)
}

// AdminPasswordLoginHTTPHandler implements only the password stage of browser
// login. A successful password never creates an authenticated Session. It
// creates a short-lived, independently browser-bound MFA challenge instead.
type AdminPasswordLoginHTTPHandler struct {
	browser         *BrowserSecurity
	authenticator   adminPasswordAuthenticationService
	challenges      adminMFAChallengeIssuer
	clientIPs       AdminClientIPResolver
	databaseTimeout time.Duration
}

func NewAdminPasswordLoginHTTPHandler(
	browser *BrowserSecurity,
	authenticator *AdminPasswordAuthenticator,
	challenges *AdminMFAChallengeService,
	clientIPs AdminClientIPResolver,
) (*AdminPasswordLoginHTTPHandler, error) {
	return newAdminPasswordLoginHTTPHandler(
		browser,
		authenticator,
		challenges,
		clientIPs,
	)
}

func newAdminPasswordLoginHTTPHandler(
	browser *BrowserSecurity,
	authenticator adminPasswordAuthenticationService,
	challenges adminMFAChallengeIssuer,
	clientIPs AdminClientIPResolver,
) (*AdminPasswordLoginHTTPHandler, error) {
	if !validAdminLoginHTTPBrowser(browser) ||
		isNilAuthValue(authenticator) ||
		isNilAuthValue(challenges) ||
		isNilAuthValue(clientIPs) {
		return nil, ErrInvalidAdminPasswordLoginHTTPConfig
	}
	return &AdminPasswordLoginHTTPHandler{
		browser:         browser,
		authenticator:   authenticator,
		challenges:      challenges,
		clientIPs:       clientIPs,
		databaseTimeout: DefaultAdminHTTPDatabaseTimeout,
	}, nil
}

type adminPasswordLoginRequest struct {
	identifier string
	password   []byte
}

type adminPasswordLoginSuccess struct {
	PreauthToken string `json:"preauth_token"`
	ExpiresAt    string `json:"expires_at"`
}

func (handler *AdminPasswordLoginHTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if handler == nil ||
		!validAdminLoginHTTPBrowser(handler.browser) ||
		isNilAuthValue(handler.authenticator) ||
		isNilAuthValue(handler.challenges) ||
		isNilAuthValue(handler.clientIPs) ||
		!validAdminHTTPDatabaseTimeout(handler.databaseTimeout) ||
		writer == nil ||
		request == nil {
		writeAdminLoginHTTPError(writer, http.StatusServiceUnavailable, 0, nil, false)
		return
	}

	if handler.browser.ValidateBrowserStateChange(request) != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusUnauthorized,
			0,
			handler.browser,
			false,
		)
		return
	}
	input, ok := decodeAdminPasswordLoginRequest(writer, request)
	if !ok {
		writeAdminLoginHTTPError(
			writer,
			http.StatusBadRequest,
			0,
			handler.browser,
			false,
		)
		return
	}
	defer wipeLoginBytes(input.password)

	requestIP, err := handler.clientIPs.ResolveAdminClientIP(request)
	requestIP = requestIP.Unmap()
	if err != nil || !requestIP.IsValid() || requestIP.Zone() != "" {
		writeAdminLoginHTTPError(
			writer,
			http.StatusUnauthorized,
			0,
			handler.browser,
			false,
		)
		return
	}

	authenticationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.databaseTimeout,
	)
	defer cancel()
	authentication, decision, err := handler.authenticator.AuthenticatePassword(
		authenticationContext,
		input.identifier,
		input.password,
		requestIP,
	)
	if err != nil {
		switch {
		case errors.Is(err, ErrAdminAuthenticationRateLimited):
			if !validAdminHTTPRetryAfter(decision.RetryAfter) {
				writeAdminLoginHTTPError(
					writer,
					http.StatusServiceUnavailable,
					0,
					handler.browser,
					false,
				)
				return
			}
			writeAdminLoginHTTPError(
				writer,
				http.StatusTooManyRequests,
				decision.RetryAfter,
				handler.browser,
				false,
			)
		case errors.Is(err, ErrAdminAuthenticationFailed):
			writeAdminLoginHTTPError(
				writer,
				http.StatusUnauthorized,
				0,
				handler.browser,
				false,
			)
		default:
			writeAdminLoginHTTPError(
				writer,
				http.StatusServiceUnavailable,
				0,
				handler.browser,
				false,
			)
		}
		return
	}

	// An administrator without an active MFA method is deliberately
	// indistinguishable from an ordinary authentication failure and receives
	// neither a challenge nor an authenticated Session.
	if authentication.Stage == AdminPasswordStageMFAEnrollmentRequired {
		writeAdminLoginHTTPError(
			writer,
			http.StatusUnauthorized,
			0,
			handler.browser,
			false,
		)
		return
	}
	if authentication.Stage != AdminPasswordStageTOTPRequired {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}

	challenge, err := handler.challenges.IssueFromPasswordAuthentication(
		authenticationContext,
		authentication,
		requestIP,
	)
	if err != nil {
		if errors.Is(err, ErrAdminMFAChallengeRejected) {
			writeAdminLoginHTTPError(
				writer,
				http.StatusUnauthorized,
				0,
				handler.browser,
				false,
			)
			return
		}
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	bindingCookie, err := handler.browser.NewMFABindingCookie(
		challenge.ClientBindingCookieValue(),
		challenge.ExpiresAt,
	)
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	response, err := json.Marshal(adminPasswordLoginSuccess{
		PreauthToken: challenge.PreauthToken,
		ExpiresAt:    challenge.ExpiresAt.UTC().Format(time.RFC3339),
	})
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}

	setAdminLoginHTTPResponseHeaders(writer)
	http.SetCookie(writer, bindingCookie)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(append(response, '\n'))
}

// AdminMFALoginHTTPHandler consumes a browser-bound TOTP challenge and asks
// PostgreSQL to atomically consume the challenge and create the Session.
type AdminMFALoginHTTPHandler struct {
	browser          *BrowserSecurity
	coordinator      adminMFALoginCompleter
	accessTokens     *AccessTokenManager
	clientIPs        AdminClientIPResolver
	generateToken    adminRefreshTokenGenerator
	generateCSRF     func() (string, error)
	generateID       adminUUIDv7Generator
	sessionTTL       time.Duration
	operationTimeout time.Duration
}

// AdminMFALoginHTTPOptions separates the immutable Session boundary from the
// refresh-carrier lifetime and applies one deadline to the complete MFA
// operation. A refresh carrier may expire before its Session, but it must
// never outlive that Session.
type AdminMFALoginHTTPOptions struct {
	SessionTTL       time.Duration
	OperationTimeout time.Duration
}

func NewAdminMFALoginHTTPHandler(
	browser *BrowserSecurity,
	coordinator *AdminMFALoginCoordinator,
	accessTokens *AccessTokenManager,
	clientIPs AdminClientIPResolver,
) (*AdminMFALoginHTTPHandler, error) {
	sessionTTL := time.Duration(0)
	if browser != nil {
		sessionTTL = browser.refreshTTL
	}
	return NewAdminMFALoginHTTPHandlerWithOptions(
		browser,
		coordinator,
		accessTokens,
		clientIPs,
		AdminMFALoginHTTPOptions{
			SessionTTL:       sessionTTL,
			OperationTimeout: DefaultAdminMFALoginOperationTimeout,
		},
	)
}

// NewAdminMFALoginHTTPHandlerWithOptions should be used by production wiring
// so the configured SessionTTL remains independent from RefreshTTL. The
// compatibility constructor above deliberately defaults both boundaries to
// the browser refresh lifetime.
func NewAdminMFALoginHTTPHandlerWithOptions(
	browser *BrowserSecurity,
	coordinator *AdminMFALoginCoordinator,
	accessTokens *AccessTokenManager,
	clientIPs AdminClientIPResolver,
	options AdminMFALoginHTTPOptions,
) (*AdminMFALoginHTTPHandler, error) {
	return newAdminMFALoginHTTPHandler(
		browser,
		coordinator,
		accessTokens,
		clientIPs,
		GenerateRefreshToken,
		GenerateCSRFToken,
		id.NewUUIDv7,
		options,
	)
}

func newAdminMFALoginHTTPHandler(
	browser *BrowserSecurity,
	coordinator adminMFALoginCompleter,
	accessTokens *AccessTokenManager,
	clientIPs AdminClientIPResolver,
	generateToken adminRefreshTokenGenerator,
	generateCSRF func() (string, error),
	generateID adminUUIDv7Generator,
	options AdminMFALoginHTTPOptions,
) (*AdminMFALoginHTTPHandler, error) {
	if options.OperationTimeout == 0 {
		options.OperationTimeout = DefaultAdminMFALoginOperationTimeout
	}
	if !validAdminLoginHTTPBrowser(browser) ||
		isNilAuthValue(coordinator) ||
		accessTokens == nil ||
		isNilAuthValue(clientIPs) ||
		generateToken == nil ||
		generateCSRF == nil ||
		generateID == nil ||
		!validAdminMFALoginHTTPOptions(browser, options) {
		return nil, ErrInvalidAdminMFALoginHTTPConfig
	}
	return &AdminMFALoginHTTPHandler{
		browser:          browser,
		coordinator:      coordinator,
		accessTokens:     accessTokens,
		clientIPs:        clientIPs,
		generateToken:    generateToken,
		generateCSRF:     generateCSRF,
		generateID:       generateID,
		sessionTTL:       options.SessionTTL,
		operationTimeout: options.OperationTimeout,
	}, nil
}

type adminMFALoginRequest struct {
	preauthToken string
	code         string
}

type adminMFALoginSuccess struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresAt   string `json:"expires_at"`
	CSRFToken   string `json:"csrf_token"`
}

func (handler *AdminMFALoginHTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if handler == nil ||
		!validAdminLoginHTTPBrowser(handler.browser) ||
		isNilAuthValue(handler.coordinator) ||
		handler.accessTokens == nil ||
		isNilAuthValue(handler.clientIPs) ||
		handler.generateToken == nil ||
		handler.generateCSRF == nil ||
		handler.generateID == nil ||
		!validAdminMFALoginHTTPOptions(
			handler.browser,
			AdminMFALoginHTTPOptions{
				SessionTTL:       handler.sessionTTL,
				OperationTimeout: handler.operationTimeout,
			},
		) ||
		writer == nil ||
		request == nil {
		writeAdminLoginHTTPError(writer, http.StatusServiceUnavailable, 0, nil, false)
		return
	}

	clientBinding, err := handler.browser.ValidateMFAStateChange(request)
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusUnauthorized,
			0,
			handler.browser,
			false,
		)
		return
	}
	input, ok := decodeAdminMFALoginRequest(writer, request)
	if !ok {
		writeAdminLoginHTTPError(
			writer,
			http.StatusBadRequest,
			0,
			handler.browser,
			false,
		)
		return
	}
	requestIP, err := handler.clientIPs.ResolveAdminClientIP(request)
	requestIP = requestIP.Unmap()
	if err != nil || !requestIP.IsValid() || requestIP.Zone() != "" {
		writeAdminLoginHTTPError(
			writer,
			http.StatusUnauthorized,
			0,
			handler.browser,
			false,
		)
		return
	}

	refreshToken, refreshHash, err := handler.generateToken()
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	verifiedRefreshHash, hashErr := HashRefreshToken(refreshToken)
	if hashErr != nil ||
		verifiedRefreshHash != refreshHash ||
		refreshHash == ([sha256.Size]byte{}) {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}

	ids := make([]string, 4)
	for index := range ids {
		ids[index], err = handler.generateID()
		if err != nil || !isCanonicalUUIDv7(ids[index]) {
			writeAdminLoginHTTPError(
				writer,
				http.StatusServiceUnavailable,
				0,
				handler.browser,
				false,
			)
			return
		}
	}
	sessionID, familyID, refreshTokenID, accessTokenID :=
		ids[0], ids[1], ids[2], ids[3]

	now := handler.browser.clock.Now().UTC().Truncate(time.Second)
	sessionExpiresAt := now.Add(handler.sessionTTL)
	refreshExpiresAt := now.Add(handler.browser.refreshTTL)
	refreshCookie, err := handler.browser.NewRefreshCookieUntil(
		refreshToken,
		refreshExpiresAt,
	)
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	csrfToken, err := handler.generateCSRF()
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	csrfCookie, err := handler.browser.NewCSRFCookie(csrfToken)
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}

	operationContext, cancelOperation := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancelOperation()
	completion, decision, err := handler.coordinator.Complete(
		operationContext,
		CompleteAdminMFALoginInput{
			PreauthToken:       input.preauthToken,
			ClientBindingToken: clientBinding,
			Code:               input.code,
			RequestIP:          requestIP,
			Session: AdminMFASessionMaterial{
				SessionID:        sessionID,
				FamilyID:         familyID,
				RefreshTokenID:   refreshTokenID,
				RefreshTokenHash: refreshHash,
				UserAgentHash: sha256.Sum256(
					[]byte(request.UserAgent()),
				),
				SessionExpiresAt: sessionExpiresAt,
				RefreshExpiresAt: refreshExpiresAt,
			},
		},
	)
	if err != nil {
		switch {
		case errors.Is(err, ErrAdminMFAChallengeRateLimited):
			if !validAdminHTTPRetryAfter(decision.RetryAfter) {
				writeAdminLoginHTTPError(
					writer,
					http.StatusServiceUnavailable,
					0,
					handler.browser,
					true,
				)
				return
			}
			writeAdminLoginHTTPError(
				writer,
				http.StatusTooManyRequests,
				decision.RetryAfter,
				handler.browser,
				false,
			)
		case errors.Is(err, ErrAdminMFAChallengeRejected):
			// The coordinator deliberately makes wrong, expired, consumed,
			// replayed, and exhausted challenges externally indistinguishable.
			// Only the coordinator's trusted, durable wrong-code result may
			// retain the browser binding for another attempt.
			writeAdminLoginHTTPError(
				writer,
				http.StatusUnauthorized,
				0,
				handler.browser,
				!errors.Is(err, ErrAdminMFAChallengeRetryable),
			)
		default:
			// completeAdminMFALogin may have committed before a transport or
			// protocol error became visible. Never report success and never
			// retain a binding whose database outcome is uncertain.
			writeAdminLoginHTTPError(
				writer,
				http.StatusServiceUnavailable,
				0,
				handler.browser,
				true,
			)
		}
		return
	}
	if completion.SessionID != sessionID ||
		completion.RefreshTokenID != refreshTokenID ||
		!isCanonicalUUIDv7(completion.UserID) ||
		completion.CredentialVersion < 1 {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			true,
		)
		return
	}

	accessToken, claims, err := handler.accessTokens.Issue(AccessTokenIdentity{
		Subject:   completion.UserID,
		SessionID: completion.SessionID,
		TokenID:   accessTokenID,
	})
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			true,
		)
		return
	}
	response, err := json.Marshal(adminMFALoginSuccess{
		AccessToken: accessToken,
		TokenType:   adminRefreshTokenType,
		ExpiresAt:   claims.ExpiresAt.UTC().Format(time.RFC3339),
		CSRFToken:   csrfToken,
	})
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			true,
		)
		return
	}
	clearBinding, err := handler.browser.ClearMFABindingCookie()
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			true,
		)
		return
	}

	setAdminLoginHTTPResponseHeaders(writer)
	http.SetCookie(writer, refreshCookie)
	http.SetCookie(writer, csrfCookie)
	http.SetCookie(writer, clearBinding)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(append(response, '\n'))
}

// AdminCSRFBootstrapHTTPHandler issues the readable cookie half of the
// double-submit policy. It requires an exact same-origin Fetch Metadata value;
// browsers that also send Origin must match the configured HTTPS allowlist.
type AdminCSRFBootstrapHTTPHandler struct {
	browser      *BrowserSecurity
	generateCSRF func() (string, error)
}

func NewAdminCSRFBootstrapHTTPHandler(
	browser *BrowserSecurity,
) (*AdminCSRFBootstrapHTTPHandler, error) {
	return newAdminCSRFBootstrapHTTPHandler(browser, GenerateCSRFToken)
}

func newAdminCSRFBootstrapHTTPHandler(
	browser *BrowserSecurity,
	generateCSRF func() (string, error),
) (*AdminCSRFBootstrapHTTPHandler, error) {
	if !validAdminLoginHTTPBrowser(browser) || generateCSRF == nil {
		return nil, ErrInvalidAdminCSRFBootstrapHTTPConfig
	}
	return &AdminCSRFBootstrapHTTPHandler{
		browser:      browser,
		generateCSRF: generateCSRF,
	}, nil
}

type adminCSRFBootstrapSuccess struct {
	Token string `json:"token"`
}

func (handler *AdminCSRFBootstrapHTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if handler == nil ||
		!validAdminLoginHTTPBrowser(handler.browser) ||
		handler.generateCSRF == nil ||
		writer == nil ||
		request == nil {
		writeAdminLoginHTTPError(writer, http.StatusServiceUnavailable, 0, nil, false)
		return
	}
	if request.Method != http.MethodGet ||
		!validAdminCSRFBootstrapFetchBoundary(handler.browser, request) ||
		!emptyAdminAuthRequestBody(writer, request) {
		writeAdminLoginHTTPError(
			writer,
			http.StatusUnauthorized,
			0,
			handler.browser,
			false,
		)
		return
	}
	token, err := handler.generateCSRF()
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	cookie, err := handler.browser.NewCSRFCookie(token)
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	response, err := json.Marshal(adminCSRFBootstrapSuccess{Token: token})
	if err != nil {
		writeAdminLoginHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}

	setAdminLoginHTTPResponseHeaders(writer)
	http.SetCookie(writer, cookie)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(append(response, '\n'))
}

func decodeAdminPasswordLoginRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (adminPasswordLoginRequest, bool) {
	raw, ok := readStrictAdminLoginJSON(writer, request)
	if !ok {
		return adminPasswordLoginRequest{}, false
	}
	defer wipeLoginBytes(raw)

	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return adminPasswordLoginRequest{}, false
	}
	var result adminPasswordLoginRequest
	seen := make(map[string]struct{}, 2)
	for decoder.More() {
		name, ok := nextUniqueAdminLoginJSONField(decoder, seen)
		if !ok {
			wipeLoginBytes(result.password)
			return adminPasswordLoginRequest{}, false
		}
		var value string
		if err := decoder.Decode(&value); err != nil {
			wipeLoginBytes(result.password)
			return adminPasswordLoginRequest{}, false
		}
		switch name {
		case "identifier":
			result.identifier = value
		case "password":
			result.password = append([]byte(nil), value...)
		default:
			wipeLoginBytes(result.password)
			return adminPasswordLoginRequest{}, false
		}
		value = ""
	}
	if !finishStrictAdminLoginJSONObject(decoder) ||
		len(seen) != 2 ||
		len(result.password) > maxAdminLoginHTTPBodyBytes {
		wipeLoginBytes(result.password)
		return adminPasswordLoginRequest{}, false
	}
	return result, true
}

func decodeAdminMFALoginRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (adminMFALoginRequest, bool) {
	raw, ok := readStrictAdminLoginJSON(writer, request)
	if !ok {
		return adminMFALoginRequest{}, false
	}
	defer wipeLoginBytes(raw)

	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return adminMFALoginRequest{}, false
	}
	var result adminMFALoginRequest
	seen := make(map[string]struct{}, 2)
	for decoder.More() {
		name, ok := nextUniqueAdminLoginJSONField(decoder, seen)
		if !ok {
			return adminMFALoginRequest{}, false
		}
		var value string
		if err := decoder.Decode(&value); err != nil {
			return adminMFALoginRequest{}, false
		}
		switch name {
		case "preauth_token":
			result.preauthToken = value
		case "code":
			result.code = value
		default:
			return adminMFALoginRequest{}, false
		}
	}
	if !finishStrictAdminLoginJSONObject(decoder) || len(seen) != 2 {
		return adminMFALoginRequest{}, false
	}
	return result, true
}

func readStrictAdminLoginJSON(
	writer http.ResponseWriter,
	request *http.Request,
) ([]byte, bool) {
	if writer == nil ||
		request == nil ||
		request.Body == nil ||
		request.Body == http.NoBody {
		return nil, false
	}
	contentType, scalar := singleScalarHeader(request.Header, "Content-Type")
	if scalar != 1 || !strings.EqualFold(contentType, "application/json") {
		return nil, false
	}
	limited := http.MaxBytesReader(
		writer,
		request.Body,
		maxAdminLoginHTTPBodyBytes,
	)
	defer limited.Close()
	raw, err := io.ReadAll(limited)
	if err != nil ||
		len(raw) == 0 ||
		len(raw) > maxAdminLoginHTTPBodyBytes ||
		!utf8.Valid(raw) {
		wipeLoginBytes(raw)
		return nil, false
	}
	return raw, true
}

func nextUniqueAdminLoginJSONField(
	decoder *json.Decoder,
	seen map[string]struct{},
) (string, bool) {
	rawName, err := decoder.Token()
	if err != nil {
		return "", false
	}
	name, ok := rawName.(string)
	if !ok {
		return "", false
	}
	if _, duplicate := seen[name]; duplicate {
		return "", false
	}
	seen[name] = struct{}{}
	return name, true
}

func finishStrictAdminLoginJSONObject(decoder *json.Decoder) bool {
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func validAdminLoginHTTPBrowser(browser *BrowserSecurity) bool {
	return browser != nil &&
		browser.clock != nil &&
		browser.refreshTTL >= minAdminHTTPRefreshTTL &&
		browser.refreshTTL <= maxAdminHTTPRefreshTTL &&
		browser.refreshTTL%time.Second == 0 &&
		len(browser.allowedOrigins) > 0
}

func validAdminMFALoginHTTPOptions(
	browser *BrowserSecurity,
	options AdminMFALoginHTTPOptions,
) bool {
	return browser != nil &&
		options.SessionTTL >= browser.refreshTTL &&
		options.SessionTTL <= MaxBrowserSessionTTL &&
		options.SessionTTL%time.Second == 0 &&
		options.OperationTimeout >= minAdminMFALoginOperationTimeout &&
		options.OperationTimeout <= maxAdminMFALoginOperationTimeout &&
		options.OperationTimeout%time.Millisecond == 0
}

func validAdminCSRFBootstrapFetchBoundary(
	browser *BrowserSecurity,
	request *http.Request,
) bool {
	if browser == nil || request == nil {
		return false
	}
	fetchSite, fetchSiteScalar := singleScalarHeader(
		request.Header,
		"Sec-Fetch-Site",
	)
	if fetchSiteScalar != 1 || fetchSite != "same-origin" {
		return false
	}

	originCount := 0
	for name, values := range request.Header {
		if strings.EqualFold(name, "Origin") {
			originCount += len(values)
		}
	}
	switch originCount {
	case 0:
		return true
	case 1:
		return browser.ValidateOrigin(request) == nil
	default:
		return false
	}
}

func validAdminHTTPRetryAfter(value time.Duration) bool {
	return value > 0 &&
		value <= maxRateLimitWindow &&
		value%time.Millisecond == 0
}

func writeAdminLoginHTTPError(
	writer http.ResponseWriter,
	status int,
	retryAfter time.Duration,
	browser *BrowserSecurity,
	clearMFABinding bool,
) {
	if writer == nil {
		return
	}
	setAdminLoginHTTPResponseHeaders(writer)
	if clearMFABinding && browser != nil {
		if cookie, err := browser.ClearMFABindingCookie(); err == nil {
			http.SetCookie(writer, cookie)
		}
	}
	if status == http.StatusTooManyRequests && validAdminHTTPRetryAfter(retryAfter) {
		seconds := int64((retryAfter + time.Second - 1) / time.Second)
		writer.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	}
	body := adminLoginRejectedBody
	switch status {
	case http.StatusBadRequest:
		body = adminLoginInvalidBody
	case http.StatusTooManyRequests:
		body = adminLoginRateLimitedBody
	case http.StatusServiceUnavailable:
		body = adminLoginUnavailableBody
	}
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(body))
}

func setAdminLoginHTTPResponseHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}
