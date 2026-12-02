package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	stepUpHTTPUserID     = "019fa811-1234-7123-8123-1234567890ab"
	stepUpHTTPSessionID  = "019fa812-1234-7123-8123-1234567890ab"
	stepUpHTTPResourceID = "019fa813-1234-7123-8123-1234567890ab"
	stepUpHTTPOrigin     = "https://admin-pay.example.com"
	stepUpHTTPAction     = "invoice.manual_confirm"
	stepUpHTTPResource   = "INVOICE"
	stepUpHTTPRef        = "inv_01KTEST"
)

var stepUpHTTPNow = time.Date(2026, 7, 29, 14, 0, 0, 0, time.UTC)

type stepUpHTTPChallengeIssuerStub struct {
	result      AdminStepUpChallenge
	decision    RateLimitDecision
	err         error
	ctx         context.Context
	principal   AdminRequestPrincipal
	binding     AdminStepUpBinding
	requestIP   netip.Addr
	callCount   int
	issueCalls  int
	hasDeadline bool
	deadline    time.Time
	preflight   *adminStepUpIssuePreflight
	events      *[]string
}

func (stub *stepUpHTTPChallengeIssuerStub) Issue(
	ctx context.Context,
	principal AdminRequestPrincipal,
	binding AdminStepUpBinding,
	requestIP netip.Addr,
) (AdminStepUpChallenge, RateLimitDecision, error) {
	preflight, decision, err := stub.preflightAdminStepUpIssue(
		ctx,
		principal,
		requestIP,
	)
	if err != nil {
		return AdminStepUpChallenge{}, decision, err
	}
	return stub.issueAdminStepUpAfterPreflight(ctx, preflight, binding)
}

func (stub *stepUpHTTPChallengeIssuerStub) preflightAdminStepUpIssue(
	ctx context.Context,
	principal AdminRequestPrincipal,
	requestIP netip.Addr,
) (*adminStepUpIssuePreflight, RateLimitDecision, error) {
	if stub.events != nil {
		*stub.events = append(*stub.events, "preflight")
	}
	stub.callCount++
	stub.ctx = ctx
	stub.principal = principal
	stub.requestIP = requestIP
	stub.deadline, stub.hasDeadline = ctx.Deadline()
	if stub.err != nil {
		return nil, stub.decision, stub.err
	}
	stub.preflight = &adminStepUpIssuePreflight{
		principal:    principal,
		normalizedIP: requestIP,
		decision:     stub.decision,
	}
	return stub.preflight, stub.decision, nil
}

func (stub *stepUpHTTPChallengeIssuerStub) issueAdminStepUpAfterPreflight(
	ctx context.Context,
	preflight *adminStepUpIssuePreflight,
	binding AdminStepUpBinding,
) (AdminStepUpChallenge, RateLimitDecision, error) {
	if stub.events != nil {
		*stub.events = append(*stub.events, "issue")
	}
	stub.issueCalls++
	stub.ctx = ctx
	stub.preflight = preflight
	stub.binding = binding
	stub.deadline, stub.hasDeadline = ctx.Deadline()
	return stub.result, stub.decision, nil
}

type stepUpHTTPProofIssuerStub struct {
	result              AdminStepUpProof
	decision            RateLimitDecision
	err                 error
	ctx                 context.Context
	principal           AdminRequestPrincipal
	challengeToken      string
	browserBindingToken string
	code                string
	requestIP           netip.Addr
	callCount           int
	hasDeadline         bool
	deadline            time.Time
}

func (stub *stepUpHTTPProofIssuerStub) Verify(
	ctx context.Context,
	principal AdminRequestPrincipal,
	challengeToken string,
	browserBindingToken string,
	code string,
	requestIP netip.Addr,
) (AdminStepUpProof, RateLimitDecision, error) {
	stub.callCount++
	stub.ctx = ctx
	stub.principal = principal
	stub.challengeToken = challengeToken
	stub.browserBindingToken = browserBindingToken
	stub.code = code
	stub.requestIP = requestIP
	stub.deadline, stub.hasDeadline = ctx.Deadline()
	return stub.result, stub.decision, stub.err
}

type stepUpHTTPActionResolverStub struct {
	result          AdminStepUpBinding
	err             error
	ctx             context.Context
	principal       AdminRequestPrincipal
	actionCode      string
	resourceType    string
	resourceRef     string
	requestBodyHash [sha256.Size]byte
	callCount       int
	events          *[]string
}

func (stub *stepUpHTTPActionResolverStub) ResolveAdminStepUpAction(
	ctx context.Context,
	principal AdminRequestPrincipal,
	actionCode string,
	resourceType string,
	resourceRef string,
	requestBodyHash [sha256.Size]byte,
) (AdminStepUpBinding, error) {
	if stub.events != nil {
		*stub.events = append(*stub.events, "resolve")
	}
	stub.callCount++
	stub.ctx = ctx
	stub.principal = principal
	stub.actionCode = actionCode
	stub.resourceType = resourceType
	stub.resourceRef = resourceRef
	stub.requestBodyHash = requestBodyHash
	return stub.result, stub.err
}

type stepUpHTTPPrincipalProviderStub struct {
	principal AdminRequestPrincipal
	err       error
	request   *http.Request
	callCount int
}

func (stub *stepUpHTTPPrincipalProviderStub) ResolveAdminRequestPrincipal(
	request *http.Request,
) (AdminRequestPrincipal, error) {
	stub.callCount++
	stub.request = request
	return stub.principal, stub.err
}

type stepUpHTTPIPResolverStub struct {
	address   netip.Addr
	err       error
	request   *http.Request
	callCount int
}

func (stub *stepUpHTTPIPResolverStub) ResolveAdminClientIP(
	request *http.Request,
) (netip.Addr, error) {
	stub.callCount++
	stub.request = request
	return stub.address, stub.err
}

func newStepUpHTTPBrowser(t *testing.T) *BrowserSecurity {
	t.Helper()
	browser, err := NewBrowserSecurity(BrowserSecurityOptions{
		RefreshTTL:     8 * time.Hour,
		AllowedOrigins: []string{stepUpHTTPOrigin},
		Clock: AccessTokenClockFunc(func() time.Time {
			return stepUpHTTPNow
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return browser
}

func stepUpHTTPPrincipal(t *testing.T) AdminRequestPrincipal {
	t.Helper()
	authorization, err := NewAuthorization(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return AdminRequestPrincipal{
		UserID:        stepUpHTTPUserID,
		SessionID:     stepUpHTTPSessionID,
		Username:      "admin",
		Email:         "admin@example.com",
		Authorization: authorization,
	}
}

func deterministicStepUpHTTPToken(
	t *testing.T,
	value byte,
	generate func(
		io.Reader,
	) (string, [sha256.Size]byte, error),
) string {
	t.Helper()
	token, _, err := generate(bytes.NewReader(bytes.Repeat(
		[]byte{value},
		AdminStepUpChallengeTokenEntropySize,
	)))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func stepUpHTTPChallengeToken(t *testing.T) string {
	t.Helper()
	return deterministicStepUpHTTPToken(
		t,
		0x51,
		GenerateAdminStepUpChallengeTokenWithEntropy,
	)
}

func stepUpHTTPBindingToken(t *testing.T) string {
	t.Helper()
	return deterministicStepUpHTTPToken(
		t,
		0x52,
		GenerateAdminStepUpBrowserBindingTokenWithEntropy,
	)
}

func stepUpHTTPProofToken(t *testing.T) string {
	t.Helper()
	return deterministicStepUpHTTPToken(
		t,
		0x53,
		GenerateAdminStepUpProofTokenWithEntropy,
	)
}

func stepUpHTTPCSRFToken(t *testing.T) string {
	t.Helper()
	token, err := GenerateCSRFTokenWithEntropy(bytes.NewReader(bytes.Repeat(
		[]byte{0x54},
		CSRFTokenEntropySize,
	)))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func validStepUpHTTPRawRequestHash() string {
	return strings.Repeat("ab", sha256.Size)
}

func validStepUpHTTPChallengeBody() string {
	return `{"action":"` + stepUpHTTPAction +
		`","resource_type":"` + stepUpHTTPResource +
		`","resource_ref":"` + stepUpHTTPRef +
		`","request_body_sha256":"` + validStepUpHTTPRawRequestHash() + `"}`
}

func validStepUpHTTPVerifyBody(t *testing.T) string {
	t.Helper()
	return `{"challenge_token":"` + stepUpHTTPChallengeToken(t) +
		`","code":"123456"}`
}

func newStepUpHTTPStateChangeRequest(
	t *testing.T,
	path string,
	body string,
) *http.Request {
	t.Helper()
	csrf := stepUpHTTPCSRFToken(t)
	request := httptest.NewRequest(
		http.MethodPost,
		path,
		strings.NewReader(body),
	)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", stepUpHTTPOrigin)
	request.Header.Set(AdminCSRFHeaderName, csrf)
	request.AddCookie(&http.Cookie{
		Name:  AdminCSRFCookieName,
		Value: csrf,
	})
	return request
}

func newStepUpHTTPChallengeRequest(
	t *testing.T,
	body string,
) *http.Request {
	t.Helper()
	return newStepUpHTTPStateChangeRequest(
		t,
		"/api/admin/v1/auth/step-up/challenges",
		body,
	)
}

func newStepUpHTTPVerifyRequest(
	t *testing.T,
	body string,
) *http.Request {
	t.Helper()
	request := newStepUpHTTPStateChangeRequest(
		t,
		"/api/admin/v1/auth/step-up/verify",
		body,
	)
	request.AddCookie(&http.Cookie{
		Name:  AdminStepUpBindingCookieName,
		Value: stepUpHTTPBindingToken(t),
	})
	return request
}

func validStepUpHTTPBinding() AdminStepUpBinding {
	return AdminStepUpBinding{
		ActionCode:   stepUpHTTPAction,
		ResourceType: stepUpHTTPResource,
		ResourceID:   stepUpHTTPResourceID,
		RequestHash:  sha256.Sum256([]byte("resolved future request")),
	}
}

func validStepUpHTTPChallengeFixture(
	t *testing.T,
) (
	*AdminStepUpChallengeHTTPHandler,
	*stepUpHTTPChallengeIssuerStub,
	*stepUpHTTPActionResolverStub,
	*stepUpHTTPPrincipalProviderStub,
	*stepUpHTTPIPResolverStub,
) {
	t.Helper()
	events := make([]string, 0, 3)
	issuer := &stepUpHTTPChallengeIssuerStub{
		result: AdminStepUpChallenge{
			ChallengeToken:      stepUpHTTPChallengeToken(t),
			ExpiresAt:           stepUpHTTPNow.Add(4 * time.Minute),
			browserBindingToken: stepUpHTTPBindingToken(t),
		},
		decision: RateLimitDecision{Allowed: true},
		events:   &events,
	}
	actions := &stepUpHTTPActionResolverStub{
		result: validStepUpHTTPBinding(),
		events: &events,
	}
	principals := &stepUpHTTPPrincipalProviderStub{
		principal: stepUpHTTPPrincipal(t),
	}
	clientIPs := &stepUpHTTPIPResolverStub{
		address: netip.MustParseAddr("::ffff:192.0.2.44"),
	}
	handler, err := newAdminStepUpChallengeHTTPHandler(
		newStepUpHTTPBrowser(t),
		issuer,
		actions,
		principals,
		clientIPs,
		DefaultAdminStepUpHTTPOptions(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return handler, issuer, actions, principals, clientIPs
}

func validStepUpHTTPVerifyFixture(
	t *testing.T,
) (
	*AdminStepUpVerifyHTTPHandler,
	*stepUpHTTPProofIssuerStub,
	*stepUpHTTPPrincipalProviderStub,
	*stepUpHTTPIPResolverStub,
) {
	t.Helper()
	issuer := &stepUpHTTPProofIssuerStub{
		result: AdminStepUpProof{
			ProofToken: stepUpHTTPProofToken(t),
			ExpiresAt:  stepUpHTTPNow.Add(90 * time.Second),
		},
		decision: RateLimitDecision{Allowed: true},
	}
	principals := &stepUpHTTPPrincipalProviderStub{
		principal: stepUpHTTPPrincipal(t),
	}
	clientIPs := &stepUpHTTPIPResolverStub{
		address: netip.MustParseAddr("::ffff:192.0.2.45"),
	}
	handler, err := newAdminStepUpVerifyHTTPHandler(
		newStepUpHTTPBrowser(t),
		issuer,
		principals,
		clientIPs,
		DefaultAdminStepUpHTTPOptions(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return handler, issuer, principals, clientIPs
}

func TestNewAdminStepUpHTTPHandlersRejectUnsafeConfiguration(t *testing.T) {
	browser := newStepUpHTTPBrowser(t)
	issuer := &stepUpHTTPChallengeIssuerStub{}
	actions := &stepUpHTTPActionResolverStub{}
	principals := &stepUpHTTPPrincipalProviderStub{}
	clientIPs := &stepUpHTTPIPResolverStub{}

	var typedNilChallengeIssuer *stepUpHTTPChallengeIssuerStub
	var typedNilActions *stepUpHTTPActionResolverStub
	var typedNilPrincipals *stepUpHTTPPrincipalProviderStub
	var typedNilIPs *stepUpHTTPIPResolverStub
	challengeTests := []struct {
		name       string
		browser    *BrowserSecurity
		issuer     adminStepUpChallengePreflightIssuer
		actions    AdminStepUpActionResolver
		principals AdminRequestPrincipalProvider
		clientIPs  AdminClientIPResolver
		options    AdminStepUpHTTPOptions
	}{
		{
			name: "nil browser", issuer: issuer, actions: actions,
			principals: principals, clientIPs: clientIPs,
			options: DefaultAdminStepUpHTTPOptions(),
		},
		{
			name: "typed nil issuer", browser: browser,
			issuer: typedNilChallengeIssuer, actions: actions,
			principals: principals, clientIPs: clientIPs,
			options: DefaultAdminStepUpHTTPOptions(),
		},
		{
			name: "typed nil action resolver", browser: browser,
			issuer: issuer, actions: typedNilActions,
			principals: principals, clientIPs: clientIPs,
			options: DefaultAdminStepUpHTTPOptions(),
		},
		{
			name: "typed nil principal provider", browser: browser,
			issuer: issuer, actions: actions,
			principals: typedNilPrincipals, clientIPs: clientIPs,
			options: DefaultAdminStepUpHTTPOptions(),
		},
		{
			name: "typed nil IP resolver", browser: browser,
			issuer: issuer, actions: actions,
			principals: principals, clientIPs: typedNilIPs,
			options: DefaultAdminStepUpHTTPOptions(),
		},
	}
	for _, test := range challengeTests {
		t.Run("challenge "+test.name, func(t *testing.T) {
			handler, err := newAdminStepUpChallengeHTTPHandler(
				test.browser,
				test.issuer,
				test.actions,
				test.principals,
				test.clientIPs,
				test.options,
			)
			if handler != nil ||
				!errors.Is(err, ErrInvalidAdminStepUpChallengeHTTPConfig) {
				t.Fatalf("handler=%#v error=%v", handler, err)
			}
		})
	}

	var typedNilProofIssuer *stepUpHTTPProofIssuerStub
	verifyTests := []struct {
		name       string
		issuer     AdminStepUpProofIssuer
		principals AdminRequestPrincipalProvider
		clientIPs  AdminClientIPResolver
	}{
		{
			name: "typed nil issuer", issuer: typedNilProofIssuer,
			principals: principals, clientIPs: clientIPs,
		},
		{
			name: "typed nil principal provider", issuer: &stepUpHTTPProofIssuerStub{},
			principals: typedNilPrincipals, clientIPs: clientIPs,
		},
		{
			name: "typed nil IP resolver", issuer: &stepUpHTTPProofIssuerStub{},
			principals: principals, clientIPs: typedNilIPs,
		},
	}
	for _, test := range verifyTests {
		t.Run("verify "+test.name, func(t *testing.T) {
			handler, err := newAdminStepUpVerifyHTTPHandler(
				browser,
				test.issuer,
				test.principals,
				test.clientIPs,
				DefaultAdminStepUpHTTPOptions(),
			)
			if handler != nil ||
				!errors.Is(err, ErrInvalidAdminStepUpVerifyHTTPConfig) {
				t.Fatalf("handler=%#v error=%v", handler, err)
			}
		})
	}

	for _, timeout := range []time.Duration{
		0,
		minAdminStepUpHTTPOperationTimeout - time.Millisecond,
		maxAdminStepUpHTTPOperationTimeout + time.Millisecond,
		minAdminStepUpHTTPOperationTimeout + time.Microsecond,
	} {
		t.Run("challenge invalid timeout "+timeout.String(), func(t *testing.T) {
			handler, err := newAdminStepUpChallengeHTTPHandler(
				browser,
				issuer,
				actions,
				principals,
				clientIPs,
				AdminStepUpHTTPOptions{OperationTimeout: timeout},
			)
			if handler != nil ||
				!errors.Is(err, ErrInvalidAdminStepUpChallengeHTTPConfig) {
				t.Fatalf("handler=%#v error=%v", handler, err)
			}
		})
		t.Run("verify invalid timeout "+timeout.String(), func(t *testing.T) {
			handler, err := newAdminStepUpVerifyHTTPHandler(
				browser,
				&stepUpHTTPProofIssuerStub{},
				principals,
				clientIPs,
				AdminStepUpHTTPOptions{OperationTimeout: timeout},
			)
			if handler != nil ||
				!errors.Is(err, ErrInvalidAdminStepUpVerifyHTTPConfig) {
				t.Fatalf("handler=%#v error=%v", handler, err)
			}
		})
	}

	if handler, err := NewAdminStepUpChallengeHTTPHandler(
		browser,
		nil,
		actions,
		principals,
		clientIPs,
		DefaultAdminStepUpHTTPOptions(),
	); handler != nil ||
		!errors.Is(err, ErrInvalidAdminStepUpChallengeHTTPConfig) {
		t.Fatalf("public challenge constructor handler=%#v error=%v", handler, err)
	}
	if handler, err := NewAdminStepUpVerifyHTTPHandler(
		browser,
		nil,
		principals,
		clientIPs,
		DefaultAdminStepUpHTTPOptions(),
	); handler != nil ||
		!errors.Is(err, ErrInvalidAdminStepUpVerifyHTTPConfig) {
		t.Fatalf("public verify constructor handler=%#v error=%v", handler, err)
	}
}

func TestAdminStepUpChallengeHTTPHandlerCreatesBrowserBoundChallenge(
	t *testing.T,
) {
	handler, issuer, actions, principals, clientIPs :=
		validStepUpHTTPChallengeFixture(t)
	request := newStepUpHTTPChallengeRequest(
		t,
		validStepUpHTTPChallengeBody(),
	)
	request.Header.Set("X-Admin-User-ID", "attacker-controlled")
	request.Header.Set("X-Forwarded-For", "10.0.0.1")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response adminStepUpChallengeHTTPSuccess
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.ChallengeToken != issuer.result.ChallengeToken ||
		response.ExpiresAt != issuer.result.ExpiresAt.Format(time.RFC3339) {
		t.Fatalf("response=%+v", response)
	}
	if strings.Contains(
		recorder.Body.String(),
		issuer.result.BrowserBindingCookieValue(),
	) {
		t.Fatal("browser binding was reflected in the JSON response")
	}

	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies=%#v; want one binding cookie", cookies)
	}
	cookie := cookies[0]
	if cookie.Name != AdminStepUpBindingCookieName ||
		cookie.Value != issuer.result.BrowserBindingCookieValue() ||
		cookie.Path != "/" ||
		cookie.Domain != "" ||
		!cookie.Secure ||
		!cookie.HttpOnly ||
		cookie.SameSite != http.SameSiteStrictMode ||
		!cookie.Expires.Equal(issuer.result.ExpiresAt) ||
		cookie.MaxAge != int(4*time.Minute/time.Second) {
		t.Fatalf("binding cookie=%#v", cookie)
	}
	if principals.callCount != 1 || principals.request != request ||
		clientIPs.callCount != 1 || clientIPs.request != request ||
		actions.callCount != 1 || issuer.callCount != 1 ||
		issuer.issueCalls != 1 {
		t.Fatalf(
			"calls principals=%d IP=%d actions=%d preflight=%d issue=%d",
			principals.callCount,
			clientIPs.callCount,
			actions.callCount,
			issuer.callCount,
			issuer.issueCalls,
		)
	}
	if issuer.events == nil ||
		strings.Join(*issuer.events, ",") != "preflight,resolve,issue" {
		t.Fatalf("unexpected call order: %#v", issuer.events)
	}
	if issuer.principal.UserID != stepUpHTTPUserID ||
		issuer.principal.SessionID != stepUpHTTPSessionID ||
		issuer.requestIP != netip.MustParseAddr("192.0.2.44") ||
		issuer.binding != actions.result {
		t.Fatalf(
			"issuer principal=%+v IP=%s binding=%+v",
			issuer.principal,
			issuer.requestIP,
			issuer.binding,
		)
	}
	var wantRawHash [sha256.Size]byte
	for index := range wantRawHash {
		wantRawHash[index] = 0xab
	}
	if actions.actionCode != stepUpHTTPAction ||
		actions.resourceType != stepUpHTTPResource ||
		actions.resourceRef != stepUpHTTPRef ||
		actions.requestBodyHash != wantRawHash ||
		actions.principal.UserID != stepUpHTTPUserID {
		t.Fatalf(
			"resolver action=%q type=%q ref=%q hash=%x principal=%+v",
			actions.actionCode,
			actions.resourceType,
			actions.resourceRef,
			actions.requestBodyHash,
			actions.principal,
		)
	}
	if !issuer.hasDeadline || issuer.ctx == nil ||
		actions.ctx != issuer.ctx ||
		time.Until(issuer.deadline) <= 0 {
		t.Fatal("action resolution and issuance did not share a live bounded context")
	}
	assertStepUpHTTPSecurityHeaders(t, recorder)
}

func TestAdminStepUpVerifyHTTPHandlerReturnsProofOnlyInJSON(t *testing.T) {
	handler, issuer, principals, clientIPs :=
		validStepUpHTTPVerifyFixture(t)
	request := newStepUpHTTPVerifyRequest(t, validStepUpHTTPVerifyBody(t))
	request.Header.Set("X-Admin-User-ID", "attacker-controlled")
	request.Header.Set("X-Real-IP", "10.0.0.2")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response adminStepUpVerifyHTTPSuccess
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.ProofToken != issuer.result.ProofToken ||
		response.ExpiresAt != issuer.result.ExpiresAt.Format(time.RFC3339) {
		t.Fatalf("response=%+v", response)
	}
	if len(recorder.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf(
			"proof or binding was placed in a response cookie: %#v",
			recorder.Header().Values("Set-Cookie"),
		)
	}
	if issuer.callCount != 1 ||
		principals.callCount != 1 || principals.request != request ||
		clientIPs.callCount != 1 || clientIPs.request != request ||
		issuer.principal.UserID != stepUpHTTPUserID ||
		issuer.principal.SessionID != stepUpHTTPSessionID ||
		issuer.challengeToken != stepUpHTTPChallengeToken(t) ||
		issuer.browserBindingToken != stepUpHTTPBindingToken(t) ||
		issuer.code != "123456" ||
		issuer.requestIP != netip.MustParseAddr("192.0.2.45") {
		t.Fatalf(
			"verify calls=%d principal=%+v challenge=%q binding=%q code=%q IP=%s",
			issuer.callCount,
			issuer.principal,
			issuer.challengeToken,
			issuer.browserBindingToken,
			issuer.code,
			issuer.requestIP,
		)
	}
	if !issuer.hasDeadline || issuer.ctx == nil ||
		time.Until(issuer.deadline) <= 0 {
		t.Fatal("verification did not receive a live bounded context")
	}
	assertStepUpHTTPSecurityHeaders(t, recorder)
}

func TestAdminStepUpChallengeHTTPHandlerRejectsNonCanonicalJSON(t *testing.T) {
	valid := validStepUpHTTPChallengeBody()
	tests := []struct {
		name   string
		body   string
		mutate func(*http.Request)
	}{
		{
			name: "missing content type",
			body: valid,
			mutate: func(request *http.Request) {
				request.Header.Del("Content-Type")
			},
		},
		{
			name: "content type parameters",
			body: valid,
			mutate: func(request *http.Request) {
				request.Header.Set("Content-Type", "application/json; charset=utf-8")
			},
		},
		{
			name: "duplicate content type",
			body: valid,
			mutate: func(request *http.Request) {
				request.Header["Content-Type"] = []string{
					"application/json",
					"application/json",
				}
			},
		},
		{
			name: "duplicate field",
			body: `{"action":"` + stepUpHTTPAction +
				`","action":"` + stepUpHTTPAction +
				`","resource_type":"INVOICE","resource_ref":"inv_1",` +
				`"request_body_sha256":"` +
				validStepUpHTTPRawRequestHash() + `"}`,
		},
		{
			name: "unknown field",
			body: strings.TrimSuffix(valid, "}") + `,"unknown":"value"}`,
		},
		{
			name: "oversized",
			body: strings.Repeat("x", maxAdminStepUpHTTPBodyBytes+1),
		},
		{
			name: "uppercase hash",
			body: strings.Replace(
				valid,
				validStepUpHTTPRawRequestHash(),
				strings.ToUpper(validStepUpHTTPRawRequestHash()),
				1,
			),
		},
		{
			name: "zero hash",
			body: strings.Replace(
				valid,
				validStepUpHTTPRawRequestHash(),
				strings.Repeat("0", sha256.Size*2),
				1,
			),
		},
		{
			name: "trailing JSON",
			body: valid + `{}`,
		},
		{
			name: "missing required field",
			body: `{"action":"` + stepUpHTTPAction +
				`","resource_type":"INVOICE","resource_ref":"inv_1"}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, issuer, actions, principals, clientIPs :=
				validStepUpHTTPChallengeFixture(t)
			request := newStepUpHTTPChallengeRequest(t, test.body)
			if test.mutate != nil {
				test.mutate(request)
			}
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusBadRequest ||
				recorder.Body.String() != adminStepUpInvalidBody {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
			if principals.callCount != 0 ||
				clientIPs.callCount != 0 ||
				actions.callCount != 0 ||
				issuer.callCount != 0 {
				t.Fatal("dependency called before strict request decoding")
			}
			assertStepUpHTTPSecurityHeaders(t, recorder)
		})
	}
}

func TestAdminStepUpVerifyHTTPHandlerRejectsNonCanonicalJSON(t *testing.T) {
	valid := validStepUpHTTPVerifyBody(t)
	tests := []struct {
		name   string
		body   string
		mutate func(*http.Request)
	}{
		{
			name: "missing content type",
			body: valid,
			mutate: func(request *http.Request) {
				request.Header.Del("Content-Type")
			},
		},
		{
			name: "duplicate content type",
			body: valid,
			mutate: func(request *http.Request) {
				request.Header["Content-Type"] = []string{
					"application/json",
					"application/json",
				}
			},
		},
		{
			name: "duplicate field",
			body: `{"challenge_token":"` + stepUpHTTPChallengeToken(t) +
				`","challenge_token":"` + stepUpHTTPChallengeToken(t) +
				`","code":"123456"}`,
		},
		{
			name: "unknown field",
			body: strings.TrimSuffix(valid, "}") + `,"unknown":"value"}`,
		},
		{
			name: "oversized",
			body: strings.Repeat("x", maxAdminStepUpHTTPBodyBytes+1),
		},
		{
			name: "missing field",
			body: `{"challenge_token":"` + stepUpHTTPChallengeToken(t) + `"}`,
		},
		{
			name: "trailing JSON",
			body: valid + `{}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, issuer, principals, clientIPs :=
				validStepUpHTTPVerifyFixture(t)
			request := newStepUpHTTPVerifyRequest(t, test.body)
			if test.mutate != nil {
				test.mutate(request)
			}
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusBadRequest ||
				recorder.Body.String() != adminStepUpInvalidBody {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
			if principals.callCount != 0 ||
				clientIPs.callCount != 0 ||
				issuer.callCount != 0 {
				t.Fatal("dependency called before strict request decoding")
			}
			assertStepUpHTTPSecurityHeaders(t, recorder)
		})
	}
}

func TestAdminStepUpHTTPHandlersEnforceOriginCSRFCookieAndPOST(
	t *testing.T,
) {
	type handlerFixture struct {
		handler http.Handler
		request *http.Request
		calls   func() int
	}
	fixtures := map[string]func(*testing.T) handlerFixture{
		"challenge": func(t *testing.T) handlerFixture {
			handler, issuer, actions, principals, clientIPs :=
				validStepUpHTTPChallengeFixture(t)
			return handlerFixture{
				handler: handler,
				request: newStepUpHTTPChallengeRequest(
					t,
					validStepUpHTTPChallengeBody(),
				),
				calls: func() int {
					return issuer.callCount + actions.callCount +
						principals.callCount + clientIPs.callCount
				},
			}
		},
		"verify": func(t *testing.T) handlerFixture {
			handler, issuer, principals, clientIPs :=
				validStepUpHTTPVerifyFixture(t)
			return handlerFixture{
				handler: handler,
				request: newStepUpHTTPVerifyRequest(
					t,
					validStepUpHTTPVerifyBody(t),
				),
				calls: func() int {
					return issuer.callCount + principals.callCount +
						clientIPs.callCount
				},
			}
		},
	}
	mutations := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{
			name: "GET",
			mutate: func(request *http.Request) {
				request.Method = http.MethodGet
			},
		},
		{
			name: "PUT",
			mutate: func(request *http.Request) {
				request.Method = http.MethodPut
			},
		},
		{
			name: "missing origin",
			mutate: func(request *http.Request) {
				request.Header.Del("Origin")
			},
		},
		{
			name: "duplicate origin",
			mutate: func(request *http.Request) {
				request.Header["Origin"] = []string{
					stepUpHTTPOrigin,
					stepUpHTTPOrigin,
				}
			},
		},
		{
			name: "untrusted origin",
			mutate: func(request *http.Request) {
				request.Header.Set("Origin", "https://attacker.example")
			},
		},
		{
			name: "missing CSRF header",
			mutate: func(request *http.Request) {
				request.Header.Del(AdminCSRFHeaderName)
			},
		},
		{
			name: "mismatched CSRF header",
			mutate: func(request *http.Request) {
				request.Header.Set(
					AdminCSRFHeaderName,
					strings.Repeat("x", CSRFTokenLength),
				)
			},
		},
		{
			name: "duplicate CSRF header",
			mutate: func(request *http.Request) {
				value := request.Header.Get(AdminCSRFHeaderName)
				request.Header[AdminCSRFHeaderName] = []string{value, value}
			},
		},
	}
	for fixtureName, createFixture := range fixtures {
		for _, mutation := range mutations {
			t.Run(fixtureName+" "+mutation.name, func(t *testing.T) {
				fixture := createFixture(t)
				mutation.mutate(fixture.request)
				recorder := httptest.NewRecorder()

				fixture.handler.ServeHTTP(recorder, fixture.request)

				if recorder.Code != http.StatusForbidden ||
					recorder.Body.String() != adminStepUpRejectedBody {
					t.Fatalf(
						"status=%d body=%q",
						recorder.Code,
						recorder.Body.String(),
					)
				}
				if fixture.calls() != 0 {
					t.Fatal("dependency called after browser-boundary rejection")
				}
				assertStepUpHTTPSecurityHeaders(t, recorder)
			})
		}
	}

	for _, name := range []string{"missing", "duplicate"} {
		t.Run("verify "+name+" binding cookie", func(t *testing.T) {
			handler, issuer, principals, clientIPs :=
				validStepUpHTTPVerifyFixture(t)
			request := newStepUpHTTPStateChangeRequest(
				t,
				"/api/admin/v1/auth/step-up/verify",
				validStepUpHTTPVerifyBody(t),
			)
			if name == "duplicate" {
				request.AddCookie(&http.Cookie{
					Name:  AdminStepUpBindingCookieName,
					Value: stepUpHTTPBindingToken(t),
				})
				request.AddCookie(&http.Cookie{
					Name:  AdminStepUpBindingCookieName,
					Value: stepUpHTTPBindingToken(t),
				})
			}
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusForbidden ||
				recorder.Body.String() != adminStepUpRejectedBody {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
			if issuer.callCount+principals.callCount+clientIPs.callCount != 0 {
				t.Fatal("dependency called without exactly one binding cookie")
			}
		})
	}
}

func TestAdminStepUpChallengeHTTPHandlerFailsClosedForPrincipalAndIP(
	t *testing.T,
) {
	tests := []struct {
		name       string
		principal  func(*testing.T) AdminRequestPrincipal
		principalE error
		ip         netip.Addr
		ipErr      error
		wantStatus int
	}{
		{
			name: "principal unavailable",
			principal: func(t *testing.T) AdminRequestPrincipal {
				return stepUpHTTPPrincipal(t)
			},
			principalE: ErrAdminRequestPrincipalUnavailable,
			ip:         netip.MustParseAddr("192.0.2.1"),
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "principal missing authorization",
			principal: func(t *testing.T) AdminRequestPrincipal {
				value := stepUpHTTPPrincipal(t)
				value.Authorization = nil
				return value
			},
			ip:         netip.MustParseAddr("192.0.2.1"),
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "IP unavailable",
			principal: func(t *testing.T) AdminRequestPrincipal {
				return stepUpHTTPPrincipal(t)
			},
			ip:         netip.MustParseAddr("192.0.2.1"),
			ipErr:      errors.New("proxy chain rejected"),
			wantStatus: http.StatusForbidden,
		},
		{
			name: "invalid IP",
			principal: func(t *testing.T) AdminRequestPrincipal {
				return stepUpHTTPPrincipal(t)
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name: "zoned IP",
			principal: func(t *testing.T) AdminRequestPrincipal {
				return stepUpHTTPPrincipal(t)
			},
			ip:         netip.MustParseAddr("fe80::1%eth0"),
			wantStatus: http.StatusForbidden,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, issuer, actions, principals, clientIPs :=
				validStepUpHTTPChallengeFixture(t)
			principals.principal = test.principal(t)
			principals.err = test.principalE
			clientIPs.address = test.ip
			clientIPs.err = test.ipErr
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(
				recorder,
				newStepUpHTTPChallengeRequest(
					t,
					validStepUpHTTPChallengeBody(),
				),
			)

			if recorder.Code != test.wantStatus {
				t.Fatalf(
					"status=%d body=%s; want %d",
					recorder.Code,
					recorder.Body.String(),
					test.wantStatus,
				)
			}
			if actions.callCount != 0 || issuer.callCount != 0 {
				t.Fatal("action or challenge issuer called with untrusted identity/IP")
			}
			if test.wantStatus == http.StatusServiceUnavailable &&
				clientIPs.callCount != 0 {
				t.Fatal("IP resolver called after principal rejection")
			}
			assertStepUpHTTPSecurityHeaders(t, recorder)
		})
	}
}

func TestAdminStepUpVerifyHTTPHandlerFailsClosedForPrincipalAndIP(
	t *testing.T,
) {
	tests := []struct {
		name       string
		mutate     func(*testing.T, *stepUpHTTPPrincipalProviderStub, *stepUpHTTPIPResolverStub)
		wantStatus int
	}{
		{
			name: "principal unavailable",
			mutate: func(_ *testing.T, principal *stepUpHTTPPrincipalProviderStub, _ *stepUpHTTPIPResolverStub) {
				principal.err = ErrAdminRequestPrincipalUnavailable
			},
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "invalid principal",
			mutate: func(_ *testing.T, principal *stepUpHTTPPrincipalProviderStub, _ *stepUpHTTPIPResolverStub) {
				principal.principal.SessionID = "invalid"
			},
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "IP unavailable",
			mutate: func(_ *testing.T, _ *stepUpHTTPPrincipalProviderStub, ip *stepUpHTTPIPResolverStub) {
				ip.err = errors.New("proxy chain rejected")
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name: "zoned IP",
			mutate: func(_ *testing.T, _ *stepUpHTTPPrincipalProviderStub, ip *stepUpHTTPIPResolverStub) {
				ip.address = netip.MustParseAddr("fe80::1%eth0")
			},
			wantStatus: http.StatusForbidden,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, issuer, principals, clientIPs :=
				validStepUpHTTPVerifyFixture(t)
			test.mutate(t, principals, clientIPs)
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(
				recorder,
				newStepUpHTTPVerifyRequest(t, validStepUpHTTPVerifyBody(t)),
			)

			if recorder.Code != test.wantStatus {
				t.Fatalf(
					"status=%d body=%s; want %d",
					recorder.Code,
					recorder.Body.String(),
					test.wantStatus,
				)
			}
			if issuer.callCount != 0 {
				t.Fatal("proof issuer called with untrusted identity/IP")
			}
			if test.wantStatus == http.StatusServiceUnavailable &&
				clientIPs.callCount != 0 {
				t.Fatal("IP resolver called after principal rejection")
			}
			assertStepUpHTTPSecurityHeaders(t, recorder)
		})
	}
}

func TestAdminStepUpChallengeHTTPHandlerMapsActionResolverErrors(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantBody   string
	}{
		{
			name:       "invalid",
			err:        ErrAdminStepUpActionInvalid,
			wantStatus: http.StatusBadRequest,
			wantBody:   adminStepUpInvalidBody,
		},
		{
			name:       "forbidden",
			err:        ErrAdminStepUpActionForbidden,
			wantStatus: http.StatusForbidden,
			wantBody:   adminStepUpRejectedBody,
		},
		{
			name:       "unavailable",
			err:        ErrAdminStepUpActionUnavailable,
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   adminStepUpUnavailableBody,
		},
		{
			name:       "unknown error",
			err:        errors.New("action registry failed"),
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   adminStepUpUnavailableBody,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, issuer, actions, _, _ :=
				validStepUpHTTPChallengeFixture(t)
			actions.err = test.err
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(
				recorder,
				newStepUpHTTPChallengeRequest(
					t,
					validStepUpHTTPChallengeBody(),
				),
			)

			if recorder.Code != test.wantStatus ||
				recorder.Body.String() != test.wantBody {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
			if actions.callCount != 1 ||
				issuer.callCount != 1 ||
				issuer.issueCalls != 0 {
				t.Fatalf(
					"action calls=%d preflight calls=%d issue calls=%d",
					actions.callCount,
					issuer.callCount,
					issuer.issueCalls,
				)
			}
			if issuer.events == nil ||
				strings.Join(*issuer.events, ",") != "preflight,resolve" {
				t.Fatalf("unexpected call order: %#v", issuer.events)
			}
		})
	}
}

func TestAdminStepUpChallengeHTTPHandlerRateLimitsBeforeActionResolution(
	t *testing.T,
) {
	handler, issuer, actions, _, _ := validStepUpHTTPChallengeFixture(t)
	issuer.decision = RateLimitDecision{
		Allowed:    false,
		RetryAfter: time.Minute,
	}
	issuer.err = ErrAdminStepUpRateLimited
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(
		recorder,
		newStepUpHTTPChallengeRequest(t, validStepUpHTTPChallengeBody()),
	)

	if recorder.Code != http.StatusTooManyRequests ||
		recorder.Body.String() != adminStepUpRateLimitedBody ||
		recorder.Header().Get("Retry-After") != "60" {
		t.Fatalf(
			"status=%d body=%q retry=%q",
			recorder.Code,
			recorder.Body.String(),
			recorder.Header().Get("Retry-After"),
		)
	}
	if issuer.callCount != 1 ||
		issuer.issueCalls != 0 ||
		actions.callCount != 0 {
		t.Fatalf(
			"preflight=%d issue=%d resolver=%d",
			issuer.callCount,
			issuer.issueCalls,
			actions.callCount,
		)
	}
	if issuer.events == nil ||
		strings.Join(*issuer.events, ",") != "preflight" {
		t.Fatalf("unexpected call order: %#v", issuer.events)
	}
}

func TestAdminStepUpHTTPHandlersMapServiceErrors(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		decision   RateLimitDecision
		wantStatus int
		wantBody   string
		wantRetry  string
	}{
		{
			name:       "rejected",
			err:        ErrAdminStepUpRejected,
			wantStatus: http.StatusForbidden,
			wantBody:   adminStepUpRejectedBody,
		},
		{
			name: "rate limited",
			err:  ErrAdminStepUpRateLimited,
			decision: RateLimitDecision{
				Allowed:    false,
				RetryAfter: 1501 * time.Millisecond,
			},
			wantStatus: http.StatusTooManyRequests,
			wantBody:   adminStepUpRateLimitedBody,
			wantRetry:  "2",
		},
		{
			name:       "rate limit without valid retry",
			err:        ErrAdminStepUpRateLimited,
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   adminStepUpUnavailableBody,
		},
		{
			name:       "unavailable",
			err:        ErrAdminStepUpUnavailable,
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   adminStepUpUnavailableBody,
		},
		{
			name:       "unknown",
			err:        errors.New("dependency failed"),
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   adminStepUpUnavailableBody,
		},
	}
	for _, endpoint := range []string{"challenge", "verify"} {
		for _, test := range tests {
			t.Run(endpoint+" "+test.name, func(t *testing.T) {
				var (
					handler http.Handler
					request *http.Request
					calls   func() int
				)
				if endpoint == "challenge" {
					challengeHandler, issuer, _, _, _ :=
						validStepUpHTTPChallengeFixture(t)
					issuer.err = test.err
					issuer.decision = test.decision
					handler = challengeHandler
					request = newStepUpHTTPChallengeRequest(
						t,
						validStepUpHTTPChallengeBody(),
					)
					calls = func() int { return issuer.callCount }
				} else {
					verifyHandler, issuer, _, _ :=
						validStepUpHTTPVerifyFixture(t)
					issuer.err = test.err
					issuer.decision = test.decision
					handler = verifyHandler
					request = newStepUpHTTPVerifyRequest(
						t,
						validStepUpHTTPVerifyBody(t),
					)
					calls = func() int { return issuer.callCount }
				}
				recorder := httptest.NewRecorder()

				handler.ServeHTTP(recorder, request)

				if recorder.Code != test.wantStatus ||
					recorder.Body.String() != test.wantBody ||
					recorder.Header().Get("Retry-After") != test.wantRetry {
					t.Fatalf(
						"status=%d body=%q retry=%q",
						recorder.Code,
						recorder.Body.String(),
						recorder.Header().Get("Retry-After"),
					)
				}
				if calls() != 1 {
					t.Fatal("service was not called exactly once")
				}
				assertStepUpHTTPSecurityHeaders(t, recorder)
			})
		}
	}
}

func TestAdminStepUpHTTPHandlersRejectInvalidSuccessfulResults(t *testing.T) {
	challengeCases := []AdminStepUpChallenge{
		{
			ExpiresAt:           stepUpHTTPNow.Add(time.Minute),
			browserBindingToken: stepUpHTTPBindingToken(t),
		},
		{
			ChallengeToken:      stepUpHTTPChallengeToken(t),
			browserBindingToken: stepUpHTTPBindingToken(t),
		},
		{
			ChallengeToken:      stepUpHTTPChallengeToken(t),
			ExpiresAt:           stepUpHTTPNow.Add(time.Minute).In(time.FixedZone("UTC+1", 3600)),
			browserBindingToken: stepUpHTTPBindingToken(t),
		},
		{
			ChallengeToken:      stepUpHTTPChallengeToken(t),
			ExpiresAt:           stepUpHTTPNow.Add(time.Minute),
			browserBindingToken: "invalid",
		},
	}
	for index, result := range challengeCases {
		t.Run("challenge "+string(rune('A'+index)), func(t *testing.T) {
			handler, issuer, _, _, _ :=
				validStepUpHTTPChallengeFixture(t)
			issuer.result = result
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newStepUpHTTPChallengeRequest(
					t,
					validStepUpHTTPChallengeBody(),
				),
			)
			if recorder.Code != http.StatusServiceUnavailable ||
				recorder.Body.String() != adminStepUpUnavailableBody {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
		})
	}

	proofCases := []AdminStepUpProof{
		{ExpiresAt: stepUpHTTPNow.Add(time.Minute)},
		{ProofToken: stepUpHTTPProofToken(t)},
		{
			ProofToken: stepUpHTTPProofToken(t),
			ExpiresAt: stepUpHTTPNow.Add(time.Minute).
				In(time.FixedZone("UTC+1", 3600)),
		},
	}
	for index, result := range proofCases {
		t.Run("proof "+string(rune('A'+index)), func(t *testing.T) {
			handler, issuer, _, _ := validStepUpHTTPVerifyFixture(t)
			issuer.result = result
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newStepUpHTTPVerifyRequest(t, validStepUpHTTPVerifyBody(t)),
			)
			if recorder.Code != http.StatusServiceUnavailable ||
				recorder.Body.String() != adminStepUpUnavailableBody {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestNilAdminStepUpHTTPHandlersFailClosed(t *testing.T) {
	var challengeHandler *AdminStepUpChallengeHTTPHandler
	challengeRecorder := httptest.NewRecorder()
	challengeHandler.ServeHTTP(
		challengeRecorder,
		newStepUpHTTPChallengeRequest(t, validStepUpHTTPChallengeBody()),
	)
	if challengeRecorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil challenge handler status=%d", challengeRecorder.Code)
	}
	assertStepUpHTTPSecurityHeaders(t, challengeRecorder)

	var verifyHandler *AdminStepUpVerifyHTTPHandler
	verifyRecorder := httptest.NewRecorder()
	verifyHandler.ServeHTTP(
		verifyRecorder,
		newStepUpHTTPVerifyRequest(t, validStepUpHTTPVerifyBody(t)),
	)
	if verifyRecorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil verify handler status=%d", verifyRecorder.Code)
	}
	assertStepUpHTTPSecurityHeaders(t, verifyRecorder)
}

func assertStepUpHTTPSecurityHeaders(
	t *testing.T,
	recorder *httptest.ResponseRecorder,
) {
	t.Helper()
	if recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("Pragma") != "no-cache" ||
		recorder.Header().Get("X-Content-Type-Options") != "nosniff" ||
		recorder.Header().Get("Content-Type") !=
			"application/json; charset=utf-8" {
		t.Fatalf("unexpected response headers: %#v", recorder.Header())
	}
}
