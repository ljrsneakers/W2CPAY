package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxAdminStepUpHTTPBodyBytes = 16 * 1024

	DefaultAdminStepUpHTTPOperationTimeout = 10 * time.Second
	minAdminStepUpHTTPOperationTimeout     = time.Second
	maxAdminStepUpHTTPOperationTimeout     = 15 * time.Second

	adminStepUpInvalidBody     = "{\"error\":\"invalid_request\"}\n"
	adminStepUpBrowserBody     = "{\"error\":\"browser_request_rejected\"}\n"
	adminStepUpForbiddenBody   = "{\"error\":\"forbidden\"}\n"
	adminStepUpRejectedBody    = "{\"error\":\"step_up_rejected\"}\n"
	adminStepUpRateLimitedBody = "{\"error\":\"rate_limited\"}\n"
	adminStepUpUnavailableBody = "{\"error\":\"temporarily_unavailable\"}\n"
)

var (
	ErrInvalidAdminStepUpChallengeHTTPConfig = errors.New(
		"invalid administrator step-up challenge HTTP configuration",
	)
	ErrInvalidAdminStepUpVerifyHTTPConfig = errors.New(
		"invalid administrator step-up verification HTTP configuration",
	)
	ErrAdminStepUpActionInvalid = errors.New(
		"administrator step-up action is invalid",
	)
	ErrAdminStepUpActionForbidden = errors.New(
		"administrator step-up action is forbidden",
	)
	ErrAdminStepUpActionUnavailable = errors.New(
		"administrator step-up action resolver unavailable",
	)
)

type adminStepUpChallengePreflightIssuer interface {
	preflightAdminStepUpIssue(
		context.Context,
		AdminRequestPrincipal,
		netip.Addr,
	) (*adminStepUpIssuePreflight, RateLimitDecision, error)
	issueAdminStepUpAfterPreflight(
		context.Context,
		*adminStepUpIssuePreflight,
		AdminStepUpBinding,
	) (AdminStepUpChallenge, RateLimitDecision, error)
}

type AdminStepUpProofIssuer interface {
	Verify(
		context.Context,
		AdminRequestPrincipal,
		string,
		string,
		string,
		netip.Addr,
	) (AdminStepUpProof, RateLimitDecision, error)
}

// AdminStepUpActionResolver is the server-owned action registry. It resolves
// a public resource reference to an internal UUID, checks live merchant-scoped
// permission from the trusted principal, and builds the final
// domain-separated request hash.
type AdminStepUpActionResolver interface {
	ResolveAdminStepUpAction(
		context.Context,
		AdminRequestPrincipal,
		string,
		string,
		string,
		[sha256.Size]byte,
	) (AdminStepUpBinding, error)
}

type AdminStepUpHTTPOptions struct {
	OperationTimeout time.Duration
}

func DefaultAdminStepUpHTTPOptions() AdminStepUpHTTPOptions {
	return AdminStepUpHTTPOptions{
		OperationTimeout: DefaultAdminStepUpHTTPOperationTimeout,
	}
}

type AdminStepUpChallengeHTTPHandler struct {
	browser          *BrowserSecurity
	issuer           adminStepUpChallengePreflightIssuer
	actions          AdminStepUpActionResolver
	principals       AdminRequestPrincipalProvider
	clientIPs        AdminClientIPResolver
	operationTimeout time.Duration
}

func NewAdminStepUpChallengeHTTPHandler(
	browser *BrowserSecurity,
	issuer *AdminStepUpService,
	actions AdminStepUpActionResolver,
	principals AdminRequestPrincipalProvider,
	clientIPs AdminClientIPResolver,
	options AdminStepUpHTTPOptions,
) (*AdminStepUpChallengeHTTPHandler, error) {
	return newAdminStepUpChallengeHTTPHandler(
		browser,
		issuer,
		actions,
		principals,
		clientIPs,
		options,
	)
}

func newAdminStepUpChallengeHTTPHandler(
	browser *BrowserSecurity,
	issuer adminStepUpChallengePreflightIssuer,
	actions AdminStepUpActionResolver,
	principals AdminRequestPrincipalProvider,
	clientIPs AdminClientIPResolver,
	options AdminStepUpHTTPOptions,
) (*AdminStepUpChallengeHTTPHandler, error) {
	if !validAdminLoginHTTPBrowser(browser) ||
		isNilAuthValue(issuer) ||
		isNilAuthValue(actions) ||
		isNilAuthValue(principals) ||
		isNilAuthValue(clientIPs) ||
		!validAdminStepUpHTTPOptions(options) {
		return nil, ErrInvalidAdminStepUpChallengeHTTPConfig
	}
	return &AdminStepUpChallengeHTTPHandler{
		browser:          browser,
		issuer:           issuer,
		actions:          actions,
		principals:       principals,
		clientIPs:        clientIPs,
		operationTimeout: options.OperationTimeout,
	}, nil
}

type adminStepUpChallengeHTTPRequest struct {
	actionCode        string
	resourceType      string
	resourceRef       string
	requestBodySHA256 [sha256.Size]byte
}

type adminStepUpChallengeHTTPSuccess struct {
	ChallengeToken string `json:"challenge_token"`
	ExpiresAt      string `json:"expires_at"`
}

func (handler *AdminStepUpChallengeHTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil {
		return
	}
	setAdminStepUpHTTPHeaders(writer)
	if !usableAdminStepUpChallengeHTTPHandler(handler, request) {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handlerBrowser(handler),
			false,
		)
		return
	}
	if handler.browser.ValidateBrowserStateChange(request) != nil {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusForbidden,
			0,
			handler.browser,
			false,
		)
		return
	}
	input, ok := decodeAdminStepUpChallengeHTTPRequest(writer, request)
	if !ok {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusBadRequest,
			0,
			handler.browser,
			false,
		)
		return
	}
	principal, err := handler.principals.ResolveAdminRequestPrincipal(request)
	if err != nil || !validAdminStepUpPrincipal(principal) {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	requestIP, err := handler.clientIPs.ResolveAdminClientIP(request)
	requestIP = requestIP.Unmap()
	if err != nil || !requestIP.IsValid() || requestIP.Zone() != "" {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusForbidden,
			0,
			handler.browser,
			false,
		)
		return
	}

	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()
	preflight, decision, err := handler.issuer.preflightAdminStepUpIssue(
		operationContext,
		principal,
		requestIP,
	)
	if err != nil {
		writeAdminStepUpServiceError(
			writer,
			err,
			decision,
			handler.browser,
			false,
		)
		return
	}
	binding, err := handler.actions.ResolveAdminStepUpAction(
		operationContext,
		principal,
		input.actionCode,
		input.resourceType,
		input.resourceRef,
		input.requestBodySHA256,
	)
	if err != nil {
		status := http.StatusServiceUnavailable
		switch {
		case errors.Is(err, ErrAdminStepUpActionInvalid):
			status = http.StatusBadRequest
		case errors.Is(err, ErrAdminStepUpActionForbidden):
			status = http.StatusForbidden
		}
		writeAdminStepUpHTTPError(
			writer,
			status,
			0,
			handler.browser,
			false,
		)
		return
	}

	challenge, decision, err := handler.issuer.issueAdminStepUpAfterPreflight(
		operationContext,
		preflight,
		binding,
	)
	if err != nil {
		writeAdminStepUpServiceError(
			writer,
			err,
			decision,
			handler.browser,
			false,
		)
		return
	}
	if challenge.ChallengeToken == "" ||
		challenge.ExpiresAt.IsZero() ||
		challenge.ExpiresAt.Location() != time.UTC {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	bindingCookie, err := handler.browser.NewStepUpBindingCookie(
		challenge.BrowserBindingCookieValue(),
		challenge.ExpiresAt,
	)
	if err != nil {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	body, err := json.Marshal(adminStepUpChallengeHTTPSuccess{
		ChallengeToken: challenge.ChallengeToken,
		ExpiresAt:      challenge.ExpiresAt.Format(time.RFC3339),
	})
	if err != nil {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	http.SetCookie(writer, bindingCookie)
	body = append(body, '\n')
	writer.WriteHeader(http.StatusCreated)
	_, _ = writer.Write(body)
}

type AdminStepUpVerifyHTTPHandler struct {
	browser          *BrowserSecurity
	issuer           AdminStepUpProofIssuer
	principals       AdminRequestPrincipalProvider
	clientIPs        AdminClientIPResolver
	operationTimeout time.Duration
}

func NewAdminStepUpVerifyHTTPHandler(
	browser *BrowserSecurity,
	issuer *AdminStepUpService,
	principals AdminRequestPrincipalProvider,
	clientIPs AdminClientIPResolver,
	options AdminStepUpHTTPOptions,
) (*AdminStepUpVerifyHTTPHandler, error) {
	return newAdminStepUpVerifyHTTPHandler(
		browser,
		issuer,
		principals,
		clientIPs,
		options,
	)
}

func newAdminStepUpVerifyHTTPHandler(
	browser *BrowserSecurity,
	issuer AdminStepUpProofIssuer,
	principals AdminRequestPrincipalProvider,
	clientIPs AdminClientIPResolver,
	options AdminStepUpHTTPOptions,
) (*AdminStepUpVerifyHTTPHandler, error) {
	if !validAdminLoginHTTPBrowser(browser) ||
		isNilAuthValue(issuer) ||
		isNilAuthValue(principals) ||
		isNilAuthValue(clientIPs) ||
		!validAdminStepUpHTTPOptions(options) {
		return nil, ErrInvalidAdminStepUpVerifyHTTPConfig
	}
	return &AdminStepUpVerifyHTTPHandler{
		browser:          browser,
		issuer:           issuer,
		principals:       principals,
		clientIPs:        clientIPs,
		operationTimeout: options.OperationTimeout,
	}, nil
}

type adminStepUpVerifyHTTPRequest struct {
	challengeToken string
	code           string
}

type adminStepUpVerifyHTTPSuccess struct {
	ProofToken string `json:"proof_token"`
	ExpiresAt  string `json:"expires_at"`
}

func (handler *AdminStepUpVerifyHTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil {
		return
	}
	setAdminStepUpHTTPHeaders(writer)
	if !usableAdminStepUpVerifyHTTPHandler(handler, request) {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			verifyHandlerBrowser(handler),
			false,
		)
		return
	}
	browserBindingToken, err :=
		handler.browser.ValidateStepUpStateChange(request)
	if err != nil {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusForbidden,
			0,
			handler.browser,
			false,
		)
		return
	}
	input, ok := decodeAdminStepUpVerifyHTTPRequest(writer, request)
	if !ok {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusBadRequest,
			0,
			handler.browser,
			false,
		)
		return
	}
	principal, err := handler.principals.ResolveAdminRequestPrincipal(request)
	if err != nil || !validAdminStepUpPrincipal(principal) {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	requestIP, err := handler.clientIPs.ResolveAdminClientIP(request)
	requestIP = requestIP.Unmap()
	if err != nil || !requestIP.IsValid() || requestIP.Zone() != "" {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusForbidden,
			0,
			handler.browser,
			false,
		)
		return
	}

	operationContext, cancel := context.WithTimeout(
		request.Context(),
		handler.operationTimeout,
	)
	defer cancel()
	proof, decision, err := handler.issuer.Verify(
		operationContext,
		principal,
		input.challengeToken,
		browserBindingToken,
		input.code,
		requestIP,
	)
	if err != nil {
		writeAdminStepUpServiceError(
			writer,
			err,
			decision,
			handler.browser,
			false,
		)
		return
	}
	if proof.ProofToken == "" ||
		proof.ExpiresAt.IsZero() ||
		proof.ExpiresAt.Location() != time.UTC {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	body, err := json.Marshal(adminStepUpVerifyHTTPSuccess{
		ProofToken: proof.ProofToken,
		ExpiresAt:  proof.ExpiresAt.Format(time.RFC3339),
	})
	if err != nil {
		writeAdminStepUpHTTPError(
			writer,
			http.StatusServiceUnavailable,
			0,
			handler.browser,
			false,
		)
		return
	}
	body = append(body, '\n')
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(body)
}

func decodeAdminStepUpChallengeHTTPRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (adminStepUpChallengeHTTPRequest, bool) {
	raw, ok := readStrictAdminStepUpJSON(writer, request)
	if !ok {
		return adminStepUpChallengeHTTPRequest{}, false
	}
	defer wipeMFAChallengeBytes(raw)

	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return adminStepUpChallengeHTTPRequest{}, false
	}
	seen := make(map[string]struct{}, 4)
	var (
		result  adminStepUpChallengeHTTPRequest
		hashHex string
	)
	for decoder.More() {
		name, ok := nextUniqueAdminLoginJSONField(decoder, seen)
		if !ok {
			return adminStepUpChallengeHTTPRequest{}, false
		}
		var value string
		if err := decoder.Decode(&value); err != nil {
			return adminStepUpChallengeHTTPRequest{}, false
		}
		switch name {
		case "action":
			result.actionCode = value
		case "resource_type":
			result.resourceType = value
		case "resource_ref":
			result.resourceRef = value
		case "request_body_sha256":
			hashHex = value
		default:
			return adminStepUpChallengeHTTPRequest{}, false
		}
	}
	if !finishStrictAdminLoginJSONObject(decoder) ||
		len(seen) != 4 ||
		!parseLowerHexSHA256(hashHex, &result.requestBodySHA256) ||
		!validAdminStepUpActionCode(result.actionCode) ||
		!validAdminStepUpResourceType(result.resourceType) ||
		result.resourceRef == "" ||
		len(result.resourceRef) > 128 {
		return adminStepUpChallengeHTTPRequest{}, false
	}
	return result, true
}

func decodeAdminStepUpVerifyHTTPRequest(
	writer http.ResponseWriter,
	request *http.Request,
) (adminStepUpVerifyHTTPRequest, bool) {
	raw, ok := readStrictAdminStepUpJSON(writer, request)
	if !ok {
		return adminStepUpVerifyHTTPRequest{}, false
	}
	defer wipeMFAChallengeBytes(raw)

	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return adminStepUpVerifyHTTPRequest{}, false
	}
	seen := make(map[string]struct{}, 2)
	var result adminStepUpVerifyHTTPRequest
	for decoder.More() {
		name, ok := nextUniqueAdminLoginJSONField(decoder, seen)
		if !ok {
			return adminStepUpVerifyHTTPRequest{}, false
		}
		var value string
		if err := decoder.Decode(&value); err != nil {
			return adminStepUpVerifyHTTPRequest{}, false
		}
		switch name {
		case "challenge_token":
			result.challengeToken = value
		case "code":
			result.code = value
		default:
			return adminStepUpVerifyHTTPRequest{}, false
		}
	}
	if !finishStrictAdminLoginJSONObject(decoder) ||
		len(seen) != 2 ||
		result.challengeToken == "" ||
		len(result.challengeToken) > AdminStepUpChallengeTokenLength ||
		len(result.code) != DefaultTOTPDigits {
		return adminStepUpVerifyHTTPRequest{}, false
	}
	return result, true
}

func readStrictAdminStepUpJSON(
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
		maxAdminStepUpHTTPBodyBytes,
	)
	defer limited.Close()
	raw, err := ioReadAllValidUTF8(limited, maxAdminStepUpHTTPBodyBytes)
	if err != nil {
		wipeMFAChallengeBytes(raw)
		return nil, false
	}
	return raw, true
}

func ioReadAllValidUTF8(
	reader io.Reader,
	maximum int,
) ([]byte, error) {
	// Kept as a small wrapper to make the strict size/UTF-8 contract explicit
	// without exporting the request bytes beyond this transport.
	raw, err := io.ReadAll(reader)
	if err != nil ||
		len(raw) == 0 ||
		len(raw) > maximum ||
		!utf8.Valid(raw) {
		return raw, errors.New("invalid strict JSON body")
	}
	return raw, nil
}

func parseLowerHexSHA256(
	value string,
	destination *[sha256.Size]byte,
) bool {
	if destination == nil || len(value) != sha256.Size*2 {
		return false
	}
	for _, character := range []byte(value) {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return false
	}
	copy(destination[:], decoded)
	wipeMFAChallengeBytes(decoded)
	return !isZeroSHA256(*destination)
}

func validAdminStepUpHTTPOptions(options AdminStepUpHTTPOptions) bool {
	return options.OperationTimeout >= minAdminStepUpHTTPOperationTimeout &&
		options.OperationTimeout <= maxAdminStepUpHTTPOperationTimeout &&
		options.OperationTimeout%time.Millisecond == 0
}

func usableAdminStepUpChallengeHTTPHandler(
	handler *AdminStepUpChallengeHTTPHandler,
	request *http.Request,
) bool {
	return handler != nil &&
		request != nil &&
		request.Context() != nil &&
		request.Context().Err() == nil &&
		validAdminLoginHTTPBrowser(handler.browser) &&
		!isNilAuthValue(handler.issuer) &&
		!isNilAuthValue(handler.actions) &&
		!isNilAuthValue(handler.principals) &&
		!isNilAuthValue(handler.clientIPs) &&
		validAdminStepUpHTTPOptions(AdminStepUpHTTPOptions{
			OperationTimeout: handler.operationTimeout,
		})
}

func usableAdminStepUpVerifyHTTPHandler(
	handler *AdminStepUpVerifyHTTPHandler,
	request *http.Request,
) bool {
	return handler != nil &&
		request != nil &&
		request.Context() != nil &&
		request.Context().Err() == nil &&
		validAdminLoginHTTPBrowser(handler.browser) &&
		!isNilAuthValue(handler.issuer) &&
		!isNilAuthValue(handler.principals) &&
		!isNilAuthValue(handler.clientIPs) &&
		validAdminStepUpHTTPOptions(AdminStepUpHTTPOptions{
			OperationTimeout: handler.operationTimeout,
		})
}

func handlerBrowser(
	handler *AdminStepUpChallengeHTTPHandler,
) *BrowserSecurity {
	if handler == nil {
		return nil
	}
	return handler.browser
}

func verifyHandlerBrowser(
	handler *AdminStepUpVerifyHTTPHandler,
) *BrowserSecurity {
	if handler == nil {
		return nil
	}
	return handler.browser
}

func writeAdminStepUpServiceError(
	writer http.ResponseWriter,
	err error,
	decision RateLimitDecision,
	browser *BrowserSecurity,
	clearBinding bool,
) {
	switch {
	case errors.Is(err, ErrAdminStepUpRateLimited):
		if validAdminHTTPRetryAfter(decision.RetryAfter) {
			writeAdminStepUpHTTPError(
				writer,
				http.StatusTooManyRequests,
				decision.RetryAfter,
				browser,
				clearBinding,
			)
			return
		}
	case errors.Is(err, ErrAdminStepUpRejected):
		writeAdminStepUpHTTPError(
			writer,
			http.StatusForbidden,
			0,
			browser,
			clearBinding,
		)
		return
	}
	writeAdminStepUpHTTPError(
		writer,
		http.StatusServiceUnavailable,
		0,
		browser,
		clearBinding,
	)
}

func writeAdminStepUpHTTPError(
	writer http.ResponseWriter,
	status int,
	retryAfter time.Duration,
	browser *BrowserSecurity,
	clearBinding bool,
) {
	if writer == nil {
		return
	}
	setAdminStepUpHTTPHeaders(writer)
	if clearBinding && browser != nil {
		if cookie, err := browser.ClearStepUpBindingCookie(); err == nil {
			http.SetCookie(writer, cookie)
		}
	}
	if status == http.StatusTooManyRequests &&
		validAdminHTTPRetryAfter(retryAfter) {
		seconds := int64((retryAfter + time.Second - 1) / time.Second)
		writer.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	}
	body := adminStepUpUnavailableBody
	switch status {
	case http.StatusBadRequest:
		body = adminStepUpInvalidBody
	case http.StatusForbidden:
		body = adminStepUpRejectedBody
	case http.StatusTooManyRequests:
		body = adminStepUpRateLimitedBody
	}
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(body))
}

func setAdminStepUpHTTPHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}
