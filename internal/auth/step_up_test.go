package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	testAdminStepUpResourceID      = "019fa831-1234-7123-8123-1234567890aa"
	testAdminStepUpOtherResourceID = "019fa831-1234-7123-8123-1234567890ab"
)

type adminStepUpStoreStub struct {
	createResult   adminStepUpCreateResult
	loadResult     adminStepUpLoadResult
	failureResult  adminStepUpFailureResult
	completeResult adminStepUpCompleteResult
	createErr      error
	loadErr        error
	failureErr     error
	completeErr    error
	loadHook       func()

	createCalls   int
	loadCalls     int
	failureCalls  int
	completeCalls int

	createdPrincipal          AdminRequestPrincipal
	createdBinding            AdminStepUpBinding
	createdChallengeHash      [sha256.Size]byte
	createdBrowserBindingHash [sha256.Size]byte
	createdIP                 netip.Addr
	createdTTLSeconds         int
	createdMaxAttempts        int

	loadedPrincipal          AdminRequestPrincipal
	loadedChallengeHash      [sha256.Size]byte
	loadedBrowserBindingHash [sha256.Size]byte
	loadedIP                 netip.Addr

	failedPrincipal          AdminRequestPrincipal
	failedChallengeHash      [sha256.Size]byte
	failedBrowserBindingHash [sha256.Size]byte
	failedIP                 netip.Addr
	failureContextErr        error
	failureHasDeadline       bool
	failureDeadline          time.Time

	completedPrincipal          AdminRequestPrincipal
	completedChallengeHash      [sha256.Size]byte
	completedBrowserBindingHash [sha256.Size]byte
	completedIP                 netip.Addr
	completedTimeStep           int64
	completedProofHash          [sha256.Size]byte
	completedGrantTTLSeconds    int
}

func (store *adminStepUpStoreStub) createAdminStepUpChallenge(
	_ context.Context,
	principal AdminRequestPrincipal,
	binding AdminStepUpBinding,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
	ttlSeconds int,
	maxAttempts int,
) (adminStepUpCreateResult, error) {
	store.createCalls++
	store.createdPrincipal = principal
	store.createdBinding = binding
	store.createdChallengeHash = challengeHash
	store.createdBrowserBindingHash = browserBindingHash
	store.createdIP = requestIP
	store.createdTTLSeconds = ttlSeconds
	store.createdMaxAttempts = maxAttempts
	return store.createResult, store.createErr
}

func (store *adminStepUpStoreStub) loadAdminStepUpChallenge(
	_ context.Context,
	principal AdminRequestPrincipal,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
) (adminStepUpLoadResult, error) {
	store.loadCalls++
	store.loadedPrincipal = principal
	store.loadedChallengeHash = challengeHash
	store.loadedBrowserBindingHash = browserBindingHash
	store.loadedIP = requestIP
	if store.loadHook != nil {
		store.loadHook()
	}
	return store.loadResult, store.loadErr
}

func (store *adminStepUpStoreStub) recordAdminStepUpFailure(
	ctx context.Context,
	principal AdminRequestPrincipal,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
) (adminStepUpFailureResult, error) {
	store.failureCalls++
	store.failedPrincipal = principal
	store.failedChallengeHash = challengeHash
	store.failedBrowserBindingHash = browserBindingHash
	store.failedIP = requestIP
	store.failureContextErr = ctx.Err()
	store.failureDeadline, store.failureHasDeadline = ctx.Deadline()
	return store.failureResult, store.failureErr
}

func (store *adminStepUpStoreStub) completeAdminStepUpChallenge(
	_ context.Context,
	principal AdminRequestPrincipal,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
	timeStep int64,
	proofHash [sha256.Size]byte,
	grantTTLSeconds int,
) (adminStepUpCompleteResult, error) {
	store.completeCalls++
	store.completedPrincipal = principal
	store.completedChallengeHash = challengeHash
	store.completedBrowserBindingHash = browserBindingHash
	store.completedIP = requestIP
	store.completedTimeStep = timeStep
	store.completedProofHash = proofHash
	store.completedGrantTTLSeconds = grantTTLSeconds
	return store.completeResult, store.completeErr
}

type adminStepUpLimiterStub struct {
	decision RateLimitDecision
	err      error
	calls    int
	policies []RateLimitPolicy
}

func (limiter *adminStepUpLimiterStub) Check(
	_ context.Context,
	policies ...RateLimitPolicy,
) (RateLimitDecision, error) {
	limiter.calls++
	limiter.policies = append([]RateLimitPolicy(nil), policies...)
	return limiter.decision, limiter.err
}

type adminStepUpSecretResolverStub struct {
	manager    *MFASecretManager
	err        error
	calls      int
	keyVersion int32
}

func (resolver *adminStepUpSecretResolverStub) ResolveMFASecretManager(
	keyVersion int32,
) (*MFASecretManager, error) {
	resolver.calls++
	resolver.keyVersion = keyVersion
	return resolver.manager, resolver.err
}

func TestAdminStepUpOptionsAcceptExactBoundaries(t *testing.T) {
	totp := newAdminStepUpTestTOTP(t, time.Now())
	dependencies := func() (
		*adminStepUpStoreStub,
		*adminStepUpLimiterStub,
		*adminStepUpSecretResolverStub,
	) {
		return &adminStepUpStoreStub{},
			&adminStepUpLimiterStub{},
			&adminStepUpSecretResolverStub{}
	}

	valid := []AdminStepUpOptions{
		DefaultAdminStepUpOptions(),
		{
			ChallengeTTL:         minAdminStepUpChallengeTTL,
			GrantTTL:             minAdminStepUpGrantTTL,
			MaxAttempts:          minAdminStepUpMaxAttempts,
			IssueUserLimit:       int64(minAdminStepUpMaxAttempts),
			IssueSessionLimit:    int64(minAdminStepUpMaxAttempts),
			IssueIPLimit:         int64(minAdminStepUpMaxAttempts),
			VerifyChallengeLimit: int64(minAdminStepUpMaxAttempts),
			VerifySessionLimit:   int64(minAdminStepUpMaxAttempts),
			VerifyIPLimit:        int64(minAdminStepUpMaxAttempts),
			GlobalLimit:          int64(minAdminStepUpMaxAttempts),
			RateLimitWindow:      minRateLimitWindow,
			MutationTimeout:      minAdminStepUpMutationTimeout,
		},
		{
			ChallengeTTL:         maxAdminStepUpChallengeTTL,
			GrantTTL:             maxAdminStepUpGrantTTL,
			MaxAttempts:          maxAdminStepUpMaxAttempts,
			IssueUserLimit:       maxRateLimitRequests,
			IssueSessionLimit:    maxRateLimitRequests,
			IssueIPLimit:         maxRateLimitRequests,
			VerifyChallengeLimit: maxRateLimitRequests,
			VerifySessionLimit:   maxRateLimitRequests,
			VerifyIPLimit:        maxRateLimitRequests,
			GlobalLimit:          maxRateLimitRequests,
			RateLimitWindow:      maxRateLimitWindow,
			MutationTimeout:      maxAdminStepUpMutationTimeout,
		},
	}
	for index, options := range valid {
		store, limiter, resolver := dependencies()
		if _, err := newAdminStepUpService(
			store,
			limiter,
			resolver,
			options,
			totp,
		); err != nil {
			t.Fatalf("valid boundary %d rejected: options=%#v error=%v", index, options, err)
		}
	}
}

func TestAdminStepUpOptionsRejectUnsafeBoundaries(t *testing.T) {
	totp := newAdminStepUpTestTOTP(t, time.Now())
	tests := []struct {
		name   string
		mutate func(*AdminStepUpOptions)
	}{
		{name: "challenge below minimum", mutate: func(value *AdminStepUpOptions) {
			value.ChallengeTTL = minAdminStepUpChallengeTTL - time.Second
		}},
		{name: "challenge above maximum", mutate: func(value *AdminStepUpOptions) {
			value.ChallengeTTL = maxAdminStepUpChallengeTTL + time.Second
		}},
		{name: "challenge fractional second", mutate: func(value *AdminStepUpOptions) {
			value.ChallengeTTL = minAdminStepUpChallengeTTL + time.Nanosecond
		}},
		{name: "grant below minimum", mutate: func(value *AdminStepUpOptions) {
			value.GrantTTL = minAdminStepUpGrantTTL - time.Second
		}},
		{name: "grant above maximum", mutate: func(value *AdminStepUpOptions) {
			value.GrantTTL = maxAdminStepUpGrantTTL + time.Second
		}},
		{name: "grant fractional second", mutate: func(value *AdminStepUpOptions) {
			value.GrantTTL = minAdminStepUpGrantTTL + time.Nanosecond
		}},
		{name: "grant exceeds challenge", mutate: func(value *AdminStepUpOptions) {
			value.ChallengeTTL = minAdminStepUpChallengeTTL
			value.GrantTTL = minAdminStepUpGrantTTL + time.Second
		}},
		{name: "attempts below minimum", mutate: func(value *AdminStepUpOptions) {
			value.MaxAttempts = minAdminStepUpMaxAttempts - 1
		}},
		{name: "attempts above maximum", mutate: func(value *AdminStepUpOptions) {
			value.MaxAttempts = maxAdminStepUpMaxAttempts + 1
		}},
		{name: "issue user below attempts", mutate: func(value *AdminStepUpOptions) {
			value.IssueUserLimit = int64(value.MaxAttempts - 1)
		}},
		{name: "issue session below user", mutate: func(value *AdminStepUpOptions) {
			value.IssueSessionLimit = value.IssueUserLimit - 1
		}},
		{name: "issue IP below session", mutate: func(value *AdminStepUpOptions) {
			value.IssueIPLimit = value.IssueSessionLimit - 1
		}},
		{name: "verify challenge below attempts", mutate: func(value *AdminStepUpOptions) {
			value.VerifyChallengeLimit = int64(value.MaxAttempts - 1)
		}},
		{name: "verify session below challenge", mutate: func(value *AdminStepUpOptions) {
			value.VerifySessionLimit = value.VerifyChallengeLimit - 1
		}},
		{name: "verify IP below session", mutate: func(value *AdminStepUpOptions) {
			value.VerifyIPLimit = value.VerifySessionLimit - 1
		}},
		{name: "global below issue IP", mutate: func(value *AdminStepUpOptions) {
			value.GlobalLimit = value.IssueIPLimit - 1
		}},
		{name: "global below verify IP", mutate: func(value *AdminStepUpOptions) {
			value.GlobalLimit = value.VerifyIPLimit - 1
		}},
		{name: "global above maximum", mutate: func(value *AdminStepUpOptions) {
			value.GlobalLimit = maxRateLimitRequests + 1
		}},
		{name: "window below minimum", mutate: func(value *AdminStepUpOptions) {
			value.RateLimitWindow = minRateLimitWindow - time.Millisecond
		}},
		{name: "window above maximum", mutate: func(value *AdminStepUpOptions) {
			value.RateLimitWindow = maxRateLimitWindow + time.Millisecond
		}},
		{name: "window fractional millisecond", mutate: func(value *AdminStepUpOptions) {
			value.RateLimitWindow += time.Nanosecond
		}},
		{name: "mutation below minimum", mutate: func(value *AdminStepUpOptions) {
			value.MutationTimeout = minAdminStepUpMutationTimeout - time.Millisecond
		}},
		{name: "mutation above maximum", mutate: func(value *AdminStepUpOptions) {
			value.MutationTimeout = maxAdminStepUpMutationTimeout + time.Millisecond
		}},
		{name: "mutation fractional millisecond", mutate: func(value *AdminStepUpOptions) {
			value.MutationTimeout += time.Nanosecond
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options := DefaultAdminStepUpOptions()
			test.mutate(&options)
			_, err := newAdminStepUpService(
				&adminStepUpStoreStub{},
				&adminStepUpLimiterStub{},
				&adminStepUpSecretResolverStub{},
				options,
				totp,
			)
			if !errors.Is(err, ErrInvalidAdminStepUpConfig) {
				t.Fatalf("options=%#v error=%v", options, err)
			}
		})
	}
}

func TestAdminStepUpServiceRejectsInvalidDependencies(t *testing.T) {
	totp := newAdminStepUpTestTOTP(t, time.Now())
	store := &adminStepUpStoreStub{}
	limiter := &adminStepUpLimiterStub{}
	resolver := &adminStepUpSecretResolverStub{}

	var nilStore *adminStepUpStoreStub
	var nilLimiter *adminStepUpLimiterStub
	var nilResolver *adminStepUpSecretResolverStub
	tests := []struct {
		name     string
		store    adminStepUpStore
		limiter  AdminMFAChallengeRateLimiter
		resolver AdminMFASecretManagerResolver
		totp     *TOTP
	}{
		{name: "nil store", limiter: limiter, resolver: resolver, totp: totp},
		{name: "typed nil store", store: nilStore, limiter: limiter, resolver: resolver, totp: totp},
		{name: "nil limiter", store: store, resolver: resolver, totp: totp},
		{name: "typed nil limiter", store: store, limiter: nilLimiter, resolver: resolver, totp: totp},
		{name: "nil resolver", store: store, limiter: limiter, totp: totp},
		{name: "typed nil resolver", store: store, limiter: limiter, resolver: nilResolver, totp: totp},
		{name: "nil TOTP", store: store, limiter: limiter, resolver: resolver},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := newAdminStepUpService(
				test.store,
				test.limiter,
				test.resolver,
				DefaultAdminStepUpOptions(),
				test.totp,
			)
			if !errors.Is(err, ErrInvalidAdminStepUpConfig) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestBuildAdminStepUpRequestHashBindsEveryField(t *testing.T) {
	rawBodyHash := sha256.Sum256([]byte(`{"name":"merchant-a"}`))
	baseline := struct {
		actionCode    string
		resourceType  string
		resourceID    string
		method        string
		routeTemplate string
		rawBodyHash   [sha256.Size]byte
	}{
		actionCode:    "merchant.write",
		resourceType:  "MERCHANT",
		resourceID:    testAdminStepUpResourceID,
		method:        "PATCH",
		routeTemplate: "/api/admin/v1/merchants/{merchant_ref}/a",
		rawBodyHash:   rawBodyHash,
	}
	expected, err := BuildAdminStepUpRequestHash(
		baseline.actionCode,
		baseline.resourceType,
		baseline.resourceID,
		baseline.method,
		baseline.routeTemplate,
		baseline.rawBodyHash,
	)
	if err != nil || isZeroSHA256(expected) {
		t.Fatalf("baseline digest=%x error=%v", expected, err)
	}
	repeated, err := BuildAdminStepUpRequestHash(
		baseline.actionCode,
		baseline.resourceType,
		baseline.resourceID,
		baseline.method,
		baseline.routeTemplate,
		baseline.rawBodyHash,
	)
	if err != nil || repeated != expected {
		t.Fatalf("request hash is not deterministic: got=%x want=%x error=%v", repeated, expected, err)
	}

	mutatedBodyHash := baseline.rawBodyHash
	mutatedBodyHash[0] ^= 0x01
	tests := []struct {
		name          string
		actionCode    string
		resourceType  string
		resourceID    string
		method        string
		routeTemplate string
		rawBodyHash   [sha256.Size]byte
	}{
		{
			name:          "action one bit",
			actionCode:    "merchant.writd",
			resourceType:  baseline.resourceType,
			resourceID:    baseline.resourceID,
			method:        baseline.method,
			routeTemplate: baseline.routeTemplate,
			rawBodyHash:   baseline.rawBodyHash,
		},
		{
			name:          "resource type one bit",
			actionCode:    baseline.actionCode,
			resourceType:  "MERCHALT",
			resourceID:    baseline.resourceID,
			method:        baseline.method,
			routeTemplate: baseline.routeTemplate,
			rawBodyHash:   baseline.rawBodyHash,
		},
		{
			name:          "resource ID one bit",
			actionCode:    baseline.actionCode,
			resourceType:  baseline.resourceType,
			resourceID:    testAdminStepUpOtherResourceID,
			method:        baseline.method,
			routeTemplate: baseline.routeTemplate,
			rawBodyHash:   baseline.rawBodyHash,
		},
		{
			name:          "method",
			actionCode:    baseline.actionCode,
			resourceType:  baseline.resourceType,
			resourceID:    baseline.resourceID,
			method:        "POST",
			routeTemplate: baseline.routeTemplate,
			rawBodyHash:   baseline.rawBodyHash,
		},
		{
			name:          "route one bit",
			actionCode:    baseline.actionCode,
			resourceType:  baseline.resourceType,
			resourceID:    baseline.resourceID,
			method:        baseline.method,
			routeTemplate: "/api/admin/v1/merchants/{merchant_ref}/c",
			rawBodyHash:   baseline.rawBodyHash,
		},
		{
			name:          "raw body one bit",
			actionCode:    baseline.actionCode,
			resourceType:  baseline.resourceType,
			resourceID:    baseline.resourceID,
			method:        baseline.method,
			routeTemplate: baseline.routeTemplate,
			rawBodyHash:   mutatedBodyHash,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			digest, err := BuildAdminStepUpRequestHash(
				test.actionCode,
				test.resourceType,
				test.resourceID,
				test.method,
				test.routeTemplate,
				test.rawBodyHash,
			)
			if err != nil {
				t.Fatalf("mutation rejected: %v", err)
			}
			if digest == expected {
				t.Fatalf("mutated field retained digest %x", digest)
			}
		})
	}
}

func TestBuildAdminStepUpRequestHashRejectsInvalidBinding(t *testing.T) {
	validBodyHash := sha256.Sum256([]byte("{}"))
	tests := []struct {
		name          string
		actionCode    string
		resourceType  string
		resourceID    string
		method        string
		routeTemplate string
		rawBodyHash   [sha256.Size]byte
	}{
		{name: "short action", actionCode: "a"},
		{name: "uppercase action", actionCode: "Merchant.write"},
		{name: "double action separator", actionCode: "merchant..write"},
		{name: "trailing action separator", actionCode: "merchant."},
		{name: "lowercase resource", resourceType: "merchant"},
		{name: "short resource", resourceType: "M"},
		{name: "double resource separator", resourceType: "MERCHANT__STORE"},
		{name: "trailing resource separator", resourceType: "MERCHANT_"},
		{name: "noncanonical resource ID", resourceID: "019FA831-1234-7123-8123-1234567890AA"},
		{name: "non UUID resource ID", resourceID: "merchant-public-ref"},
		{name: "read method", method: "GET"},
		{name: "lowercase method", method: "post"},
		{name: "short route", routeTemplate: "/"},
		{name: "relative route", routeTemplate: "api/admin"},
		{name: "oversized route", routeTemplate: "/" + strings.Repeat("a", maxAdminStepUpRouteTemplateLength)},
		{name: "zero body hash", rawBodyHash: [sha256.Size]byte{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actionCode := test.actionCode
			if actionCode == "" {
				actionCode = "merchant.write"
			}
			resourceType := test.resourceType
			if resourceType == "" {
				resourceType = "MERCHANT"
			}
			resourceID := test.resourceID
			if resourceID == "" {
				resourceID = testAdminStepUpResourceID
			}
			method := test.method
			if method == "" {
				method = "PATCH"
			}
			routeTemplate := test.routeTemplate
			if routeTemplate == "" {
				routeTemplate = "/api/admin/v1/merchants/{merchant_ref}"
			}
			rawBodyHash := test.rawBodyHash
			if test.name != "zero body hash" {
				rawBodyHash = validBodyHash
			}
			digest, err := BuildAdminStepUpRequestHash(
				actionCode,
				resourceType,
				resourceID,
				method,
				routeTemplate,
				rawBodyHash,
			)
			if !errors.Is(err, ErrInvalidAdminStepUpBinding) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("digest=%x error=%v", digest, err)
			}
		})
	}
}

func TestAdminStepUpIssueCreatesIndependentBoundCarriers(t *testing.T) {
	expiresAt := time.Date(2026, 7, 29, 15, 5, 0, 0, time.FixedZone("CST", 8*60*60))
	store := &adminStepUpStoreStub{
		createResult: adminStepUpCreateResult{
			Status:       adminStepUpCreateStatusCreated,
			ExpiresAt:    expiresAt,
			HasExpiresAt: true,
		},
	}
	limiter := &adminStepUpLimiterStub{
		decision: RateLimitDecision{Allowed: true},
	}
	service := newAdminStepUpTestService(
		t,
		store,
		limiter,
		&adminStepUpSecretResolverStub{},
		time.Date(2026, 7, 29, 7, 0, 0, 0, time.UTC),
	)
	principal := newAdminStepUpTestPrincipal(t)
	binding := newAdminStepUpTestBinding()

	challenge, decision, err := service.Issue(
		context.Background(),
		principal,
		binding,
		netip.MustParseAddr("::ffff:192.0.2.140"),
	)
	challengeHash, challengeHashErr := HashAdminStepUpChallengeToken(
		challenge.ChallengeToken,
	)
	browserBindingHash, browserBindingHashErr :=
		HashAdminStepUpBrowserBindingToken(
			challenge.BrowserBindingCookieValue(),
		)
	if err != nil ||
		challengeHashErr != nil ||
		browserBindingHashErr != nil ||
		!decision.Allowed ||
		challenge.ChallengeToken == challenge.BrowserBindingCookieValue() ||
		!challenge.ExpiresAt.Equal(expiresAt.UTC()) ||
		store.createCalls != 1 ||
		store.createdPrincipal.UserID != principal.UserID ||
		store.createdPrincipal.SessionID != principal.SessionID ||
		store.createdBinding != binding ||
		store.createdChallengeHash != challengeHash ||
		store.createdBrowserBindingHash != browserBindingHash ||
		store.createdIP.String() != "192.0.2.140" ||
		store.createdTTLSeconds != int(DefaultAdminStepUpChallengeTTL/time.Second) ||
		store.createdMaxAttempts != DefaultAdminStepUpMaxAttempts ||
		limiter.calls != 1 {
		t.Fatalf(
			"challenge=%#v decision=%#v store=%#v error=%v",
			challenge,
			decision,
			store,
			err,
		)
	}
	if len(limiter.policies) != 4 ||
		limiter.policies[0].Scope != adminStepUpIssueUserScope ||
		limiter.policies[0].Identifier != principal.UserID ||
		limiter.policies[1].Scope != adminStepUpIssueSessionScope ||
		limiter.policies[1].Identifier != principal.SessionID ||
		limiter.policies[2].Scope != adminStepUpIssueIPScope ||
		limiter.policies[2].Identifier != "192.0.2.140" ||
		limiter.policies[3].Scope != adminStepUpIssueGlobalScope ||
		limiter.policies[3].Identifier != adminStepUpGlobalIdentifier {
		t.Fatalf("unexpected policies=%#v", limiter.policies)
	}
}

func TestAdminStepUpIssuePreflightIsSingleUseAndDoesNotRelimit(
	t *testing.T,
) {
	expiresAt := time.Now().UTC().Add(DefaultAdminStepUpChallengeTTL)
	store := &adminStepUpStoreStub{
		createResult: adminStepUpCreateResult{
			Status:       adminStepUpCreateStatusCreated,
			ExpiresAt:    expiresAt,
			HasExpiresAt: true,
		},
	}
	limiter := &adminStepUpLimiterStub{
		decision: RateLimitDecision{Allowed: true},
	}
	service := newAdminStepUpTestService(
		t,
		store,
		limiter,
		&adminStepUpSecretResolverStub{},
		time.Now(),
	)
	principal := newAdminStepUpTestPrincipal(t)
	preflight, decision, err := service.preflightAdminStepUpIssue(
		context.Background(),
		principal,
		netip.MustParseAddr("192.0.2.145"),
	)
	if err != nil || preflight == nil || !decision.Allowed {
		t.Fatalf(
			"preflight=%#v decision=%#v error=%v",
			preflight,
			decision,
			err,
		)
	}

	challenge, issuedDecision, err :=
		service.issueAdminStepUpAfterPreflight(
			context.Background(),
			preflight,
			newAdminStepUpTestBinding(),
		)
	if err != nil ||
		challenge.ChallengeToken == "" ||
		!issuedDecision.Allowed {
		t.Fatalf(
			"challenge=%#v decision=%#v error=%v",
			challenge,
			issuedDecision,
			err,
		)
	}
	replayed, replayDecision, replayErr :=
		service.issueAdminStepUpAfterPreflight(
			context.Background(),
			preflight,
			newAdminStepUpTestBinding(),
		)
	if !errors.Is(replayErr, ErrAdminStepUpUnavailable) ||
		replayed != (AdminStepUpChallenge{}) ||
		replayDecision != (RateLimitDecision{}) ||
		limiter.calls != 1 ||
		store.createCalls != 1 {
		t.Fatalf(
			"replayed=%#v decision=%#v limiter=%d store=%d error=%v",
			replayed,
			replayDecision,
			limiter.calls,
			store.createCalls,
			replayErr,
		)
	}
}

func TestAdminStepUpIssueRateLimitAndStoreResultsFailClosed(t *testing.T) {
	t.Run("rate limited", func(t *testing.T) {
		store := &adminStepUpStoreStub{}
		limiter := &adminStepUpLimiterStub{
			decision: RateLimitDecision{
				Allowed:    false,
				RetryAfter: time.Minute,
			},
		}
		service := newAdminStepUpTestService(
			t,
			store,
			limiter,
			&adminStepUpSecretResolverStub{},
			time.Now(),
		)
		challenge, decision, err := service.Issue(
			context.Background(),
			newAdminStepUpTestPrincipal(t),
			newAdminStepUpTestBinding(),
			netip.MustParseAddr("192.0.2.141"),
		)
		if !errors.Is(err, ErrAdminStepUpRateLimited) ||
			challenge != (AdminStepUpChallenge{}) ||
			decision.Allowed ||
			decision.RetryAfter != time.Minute ||
			store.createCalls != 0 {
			t.Fatalf("challenge=%#v decision=%#v store=%#v error=%v", challenge, decision, store, err)
		}
	})

	tests := []struct {
		name       string
		result     adminStepUpCreateResult
		storeErr   error
		want       error
		wantCalled bool
	}{
		{
			name:       "store rejection",
			result:     adminStepUpCreateResult{Status: "REJECTED"},
			want:       ErrAdminStepUpRejected,
			wantCalled: true,
		},
		{
			name:       "store invalid input",
			result:     adminStepUpCreateResult{Status: "INVALID_INPUT"},
			want:       ErrAdminStepUpUnavailable,
			wantCalled: true,
		},
		{
			name:       "store conflict",
			result:     adminStepUpCreateResult{Status: "CONFLICT"},
			want:       ErrAdminStepUpUnavailable,
			wantCalled: true,
		},
		{
			name:       "unknown status",
			result:     adminStepUpCreateResult{Status: "CREATED"},
			want:       ErrAdminStepUpUnavailable,
			wantCalled: true,
		},
		{
			name:       "store dependency failure",
			storeErr:   errors.New("database unavailable"),
			want:       ErrAdminStepUpUnavailable,
			wantCalled: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := &adminStepUpStoreStub{
				createResult: test.result,
				createErr:    test.storeErr,
			}
			service := newAdminStepUpTestService(
				t,
				store,
				&adminStepUpLimiterStub{
					decision: RateLimitDecision{Allowed: true},
				},
				&adminStepUpSecretResolverStub{},
				time.Now(),
			)
			challenge, decision, err := service.Issue(
				context.Background(),
				newAdminStepUpTestPrincipal(t),
				newAdminStepUpTestBinding(),
				netip.MustParseAddr("192.0.2.142"),
			)
			if !errors.Is(err, test.want) ||
				challenge != (AdminStepUpChallenge{}) ||
				!decision.Allowed ||
				(store.createCalls == 1) != test.wantCalled {
				t.Fatalf("challenge=%#v decision=%#v calls=%d error=%v", challenge, decision, store.createCalls, err)
			}
		})
	}
}

func TestAdminStepUpIssueRejectsInvalidInputBeforeDependencies(t *testing.T) {
	tests := []struct {
		name      string
		principal func(*testing.T) AdminRequestPrincipal
		binding   AdminStepUpBinding
		requestIP netip.Addr
	}{
		{
			name: "invalid user",
			principal: func(t *testing.T) AdminRequestPrincipal {
				value := newAdminStepUpTestPrincipal(t)
				value.UserID = "not-a-user"
				return value
			},
			binding:   newAdminStepUpTestBinding(),
			requestIP: netip.MustParseAddr("192.0.2.143"),
		},
		{
			name: "missing authorization",
			principal: func(t *testing.T) AdminRequestPrincipal {
				value := newAdminStepUpTestPrincipal(t)
				value.Authorization = nil
				return value
			},
			binding:   newAdminStepUpTestBinding(),
			requestIP: netip.MustParseAddr("192.0.2.143"),
		},
		{
			name:      "invalid binding",
			principal: newAdminStepUpTestPrincipal,
			binding: AdminStepUpBinding{
				ActionCode:   "merchant.write",
				ResourceType: "MERCHANT",
				ResourceID:   testAdminStepUpResourceID,
			},
			requestIP: netip.MustParseAddr("192.0.2.143"),
		},
		{
			name:      "invalid IP",
			principal: newAdminStepUpTestPrincipal,
			binding:   newAdminStepUpTestBinding(),
			requestIP: netip.Addr{},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := &adminStepUpStoreStub{}
			limiter := &adminStepUpLimiterStub{
				decision: RateLimitDecision{Allowed: true},
			}
			service := newAdminStepUpTestService(
				t,
				store,
				limiter,
				&adminStepUpSecretResolverStub{},
				time.Now(),
			)
			_, _, err := service.Issue(
				context.Background(),
				test.principal(t),
				test.binding,
				test.requestIP,
			)
			if !errors.Is(err, ErrAdminStepUpRejected) ||
				limiter.calls != 0 ||
				store.createCalls != 0 {
				t.Fatalf("limiter=%d store=%d error=%v", limiter.calls, store.createCalls, err)
			}
		})
	}
}

func TestAdminStepUpIssueLimiterFailuresAreUnavailable(t *testing.T) {
	tests := []struct {
		name     string
		decision RateLimitDecision
		err      error
	}{
		{
			name:     "dependency error",
			decision: RateLimitDecision{Allowed: true},
			err:      errors.New("redis unavailable"),
		},
		{
			name: "allowed with retry after",
			decision: RateLimitDecision{
				Allowed:    true,
				RetryAfter: time.Second,
			},
		},
		{
			name:     "denied without retry after",
			decision: RateLimitDecision{Allowed: false},
		},
		{
			name: "retry exceeds window",
			decision: RateLimitDecision{
				Allowed:    false,
				RetryAfter: DefaultAdminStepUpRateLimitWindow + time.Second,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := &adminStepUpStoreStub{}
			service := newAdminStepUpTestService(
				t,
				store,
				&adminStepUpLimiterStub{
					decision: test.decision,
					err:      test.err,
				},
				&adminStepUpSecretResolverStub{},
				time.Now(),
			)
			_, decision, err := service.Issue(
				context.Background(),
				newAdminStepUpTestPrincipal(t),
				newAdminStepUpTestBinding(),
				netip.MustParseAddr("192.0.2.144"),
			)
			if !errors.Is(err, ErrAdminStepUpUnavailable) ||
				decision != (RateLimitDecision{}) ||
				store.createCalls != 0 {
				t.Fatalf("decision=%#v store=%d error=%v", decision, store.createCalls, err)
			}
		})
	}
}

func TestAdminStepUpVerifyCompletesProofAndWipesEncryptedMaterial(t *testing.T) {
	fixture := newAdminStepUpVerificationFixture(t)
	code, expectedStep, err := fixture.totp.CodeAt(
		fixture.secret,
		fixture.now,
	)
	if err != nil {
		t.Fatalf("code: %v", err)
	}

	proof, decision, err := fixture.service.Verify(
		context.Background(),
		fixture.principal,
		fixture.challengeToken,
		fixture.browserBindingToken,
		code,
		netip.MustParseAddr("::ffff:192.0.2.150"),
	)
	proofHash, proofHashErr := HashAdminStepUpProofToken(proof.ProofToken)
	if err != nil ||
		proofHashErr != nil ||
		!decision.Allowed ||
		!proof.ExpiresAt.Equal(fixture.proofExpiresAt.UTC()) ||
		fixture.store.loadCalls != 1 ||
		fixture.store.failureCalls != 0 ||
		fixture.store.completeCalls != 1 ||
		fixture.store.loadedPrincipal.UserID != fixture.principal.UserID ||
		fixture.store.loadedPrincipal.SessionID != fixture.principal.SessionID ||
		fixture.store.loadedChallengeHash != fixture.challengeHash ||
		fixture.store.loadedBrowserBindingHash != fixture.browserBindingHash ||
		fixture.store.loadedIP.String() != "192.0.2.150" ||
		fixture.store.completedPrincipal.UserID != fixture.principal.UserID ||
		fixture.store.completedPrincipal.SessionID != fixture.principal.SessionID ||
		fixture.store.completedChallengeHash != fixture.challengeHash ||
		fixture.store.completedBrowserBindingHash != fixture.browserBindingHash ||
		fixture.store.completedIP.String() != "192.0.2.150" ||
		fixture.store.completedTimeStep != expectedStep ||
		fixture.store.completedProofHash != proofHash ||
		fixture.store.completedGrantTTLSeconds != int(DefaultAdminStepUpGrantTTL/time.Second) ||
		fixture.resolver.calls != 1 ||
		fixture.resolver.keyVersion != 4 {
		t.Fatalf(
			"proof=%#v decision=%#v store=%#v resolver=%#v error=%v",
			proof,
			decision,
			fixture.store,
			fixture.resolver,
			err,
		)
	}
	if len(fixture.limiter.policies) != 4 ||
		fixture.limiter.policies[0].Scope != adminStepUpVerifyChallengeScope ||
		fixture.limiter.policies[0].Identifier != hex.EncodeToString(fixture.challengeHash[:]) ||
		fixture.limiter.policies[1].Scope != adminStepUpVerifySessionScope ||
		fixture.limiter.policies[1].Identifier != fixture.principal.SessionID ||
		fixture.limiter.policies[2].Scope != adminStepUpVerifyIPScope ||
		fixture.limiter.policies[2].Identifier != "192.0.2.150" ||
		fixture.limiter.policies[3].Scope != adminStepUpVerifyGlobalScope {
		t.Fatalf("unexpected policies=%#v", fixture.limiter.policies)
	}
	if !allZero(fixture.store.loadResult.SecretCiphertext) ||
		!allZero(fixture.store.loadResult.SecretNonce) {
		t.Fatal("loaded encrypted MFA ciphertext or nonce was not wiped")
	}
}

func TestAdminStepUpVerifyWrongCodeRecordsFailureAfterParentCancellation(
	t *testing.T,
) {
	fixture := newAdminStepUpVerificationFixture(t)
	fixture.store.failureResult = adminStepUpFailureResult{
		Status:          adminStepUpFailureStatusExhausted,
		AttemptCount:    DefaultAdminStepUpMaxAttempts,
		HasAttemptCount: true,
	}
	correct, _, err := fixture.totp.CodeAt(fixture.secret, fixture.now)
	if err != nil {
		t.Fatalf("correct code: %v", err)
	}
	wrong := "000000"
	if wrong == correct {
		wrong = "000001"
	}
	parent, cancelParent := context.WithCancel(context.Background())
	fixture.store.loadHook = cancelParent

	startedAt := time.Now()
	proof, decision, err := fixture.service.Verify(
		parent,
		fixture.principal,
		fixture.challengeToken,
		fixture.browserBindingToken,
		wrong,
		netip.MustParseAddr("192.0.2.151"),
	)
	if !errors.Is(err, ErrAdminStepUpRejected) ||
		proof != (AdminStepUpProof{}) ||
		!decision.Allowed ||
		fixture.store.failureCalls != 1 ||
		fixture.store.completeCalls != 0 ||
		fixture.store.failedPrincipal.UserID != fixture.principal.UserID ||
		fixture.store.failedPrincipal.SessionID != fixture.principal.SessionID ||
		fixture.store.failedChallengeHash != fixture.challengeHash ||
		fixture.store.failedBrowserBindingHash != fixture.browserBindingHash ||
		fixture.store.failedIP.String() != "192.0.2.151" ||
		fixture.store.failureContextErr != nil ||
		!fixture.store.failureHasDeadline ||
		fixture.store.failureDeadline.Before(startedAt.Add(100*time.Millisecond)) ||
		fixture.store.failureDeadline.After(startedAt.Add(DefaultAdminStepUpMutationTimeout+time.Second)) {
		t.Fatalf(
			"proof=%#v decision=%#v store=%#v parent=%v error=%v",
			proof,
			decision,
			fixture.store,
			parent.Err(),
			err,
		)
	}
	if parent.Err() != context.Canceled {
		t.Fatalf("load hook did not cancel parent: %v", parent.Err())
	}
	if !allZero(fixture.store.loadResult.SecretCiphertext) ||
		!allZero(fixture.store.loadResult.SecretNonce) {
		t.Fatal("wrong-code path retained encrypted MFA material")
	}
}

func TestAdminStepUpVerifyMalformedCarriersUseLimiterAndDummyStorePath(
	t *testing.T,
) {
	tests := []struct {
		name               string
		challengeToken     func(adminStepUpVerificationFixture) string
		browserBinding     func(adminStepUpVerificationFixture) string
		wantChallengeHash  func(adminStepUpVerificationFixture) [sha256.Size]byte
		wantBrowserBinding func(adminStepUpVerificationFixture) [sha256.Size]byte
	}{
		{
			name:           "both malformed",
			challengeToken: func(adminStepUpVerificationFixture) string { return "bad-challenge" },
			browserBinding: func(adminStepUpVerificationFixture) string { return "bad-binding" },
			wantChallengeHash: func(adminStepUpVerificationFixture) [sha256.Size]byte {
				return [sha256.Size]byte{}
			},
			wantBrowserBinding: func(adminStepUpVerificationFixture) [sha256.Size]byte {
				return [sha256.Size]byte{}
			},
		},
		{
			name:           "challenge malformed",
			challengeToken: func(adminStepUpVerificationFixture) string { return "bad-challenge" },
			browserBinding: func(value adminStepUpVerificationFixture) string {
				return value.browserBindingToken
			},
			wantChallengeHash: func(adminStepUpVerificationFixture) [sha256.Size]byte {
				return [sha256.Size]byte{}
			},
			wantBrowserBinding: func(value adminStepUpVerificationFixture) [sha256.Size]byte {
				return value.browserBindingHash
			},
		},
		{
			name: "browser binding malformed",
			challengeToken: func(value adminStepUpVerificationFixture) string {
				return value.challengeToken
			},
			browserBinding: func(adminStepUpVerificationFixture) string { return "bad-binding" },
			wantChallengeHash: func(value adminStepUpVerificationFixture) [sha256.Size]byte {
				return value.challengeHash
			},
			wantBrowserBinding: func(adminStepUpVerificationFixture) [sha256.Size]byte {
				return [sha256.Size]byte{}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminStepUpVerificationFixture(t)
			fixture.store.loadResult = adminStepUpLoadResult{
				Status: "INVALID_INPUT",
			}
			proof, decision, err := fixture.service.Verify(
				context.Background(),
				fixture.principal,
				test.challengeToken(fixture),
				test.browserBinding(fixture),
				"000000",
				netip.MustParseAddr("192.0.2.152"),
			)
			if !errors.Is(err, ErrAdminStepUpRejected) ||
				proof != (AdminStepUpProof{}) ||
				!decision.Allowed ||
				fixture.limiter.calls != 1 ||
				fixture.store.loadCalls != 1 ||
				fixture.store.loadedChallengeHash != test.wantChallengeHash(fixture) ||
				fixture.store.loadedBrowserBindingHash != test.wantBrowserBinding(fixture) ||
				fixture.store.failureCalls != 0 ||
				fixture.store.completeCalls != 0 ||
				fixture.resolver.calls != 0 {
				t.Fatalf(
					"proof=%#v decision=%#v store=%#v resolver=%#v error=%v",
					proof,
					decision,
					fixture.store,
					fixture.resolver,
					err,
				)
			}
			expectedChallengeHash := test.wantChallengeHash(fixture)
			if len(fixture.limiter.policies) != 4 ||
				fixture.limiter.policies[0].Identifier !=
					hex.EncodeToString(expectedChallengeHash[:]) {
				t.Fatalf("unexpected policies=%#v", fixture.limiter.policies)
			}
		})
	}
}

func TestAdminStepUpVerifyRateLimitAndLimiterFailures(t *testing.T) {
	t.Run("rate limited", func(t *testing.T) {
		fixture := newAdminStepUpVerificationFixture(t)
		fixture.limiter.decision = RateLimitDecision{
			Allowed:    false,
			RetryAfter: time.Minute,
		}
		proof, decision, err := fixture.service.Verify(
			context.Background(),
			fixture.principal,
			fixture.challengeToken,
			fixture.browserBindingToken,
			"000000",
			netip.MustParseAddr("192.0.2.153"),
		)
		if !errors.Is(err, ErrAdminStepUpRateLimited) ||
			proof != (AdminStepUpProof{}) ||
			decision.Allowed ||
			decision.RetryAfter != time.Minute ||
			fixture.store.loadCalls != 0 {
			t.Fatalf("proof=%#v decision=%#v store=%#v error=%v", proof, decision, fixture.store, err)
		}
	})

	tests := []struct {
		name     string
		decision RateLimitDecision
		err      error
	}{
		{
			name:     "dependency error",
			decision: RateLimitDecision{Allowed: true},
			err:      errors.New("redis unavailable"),
		},
		{
			name: "malformed allowed decision",
			decision: RateLimitDecision{
				Allowed:    true,
				RetryAfter: time.Second,
			},
		},
		{
			name:     "malformed denied decision",
			decision: RateLimitDecision{Allowed: false},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminStepUpVerificationFixture(t)
			fixture.limiter.decision = test.decision
			fixture.limiter.err = test.err
			proof, decision, err := fixture.service.Verify(
				context.Background(),
				fixture.principal,
				fixture.challengeToken,
				fixture.browserBindingToken,
				"000000",
				netip.MustParseAddr("192.0.2.154"),
			)
			if !errors.Is(err, ErrAdminStepUpUnavailable) ||
				proof != (AdminStepUpProof{}) ||
				decision != (RateLimitDecision{}) ||
				fixture.store.loadCalls != 0 {
				t.Fatalf("proof=%#v decision=%#v store=%#v error=%v", proof, decision, fixture.store, err)
			}
		})
	}
}

func TestAdminStepUpVerifyMapsDatabaseCompletionStatuses(t *testing.T) {
	tests := []struct {
		name     string
		result   adminStepUpCompleteResult
		storeErr error
		want     error
	}{
		{
			name:   "TOTP replay",
			result: adminStepUpCompleteResult{Status: "TOTP_REPLAY"},
			want:   ErrAdminStepUpRejected,
		},
		{
			name:   "database rejection",
			result: adminStepUpCompleteResult{Status: "REJECTED"},
			want:   ErrAdminStepUpRejected,
		},
		{
			name:   "database conflict",
			result: adminStepUpCompleteResult{Status: "CONFLICT"},
			want:   ErrAdminStepUpUnavailable,
		},
		{
			name:   "database invalid input",
			result: adminStepUpCompleteResult{Status: "INVALID_INPUT"},
			want:   ErrAdminStepUpUnavailable,
		},
		{
			name:   "unknown database status",
			result: adminStepUpCompleteResult{Status: "SURPRISE"},
			want:   ErrAdminStepUpUnavailable,
		},
		{
			name:   "malformed completed result",
			result: adminStepUpCompleteResult{Status: adminStepUpCompleteStatusCompleted},
			want:   ErrAdminStepUpUnavailable,
		},
		{
			name:     "database dependency failure",
			storeErr: errors.New("database unavailable"),
			want:     ErrAdminStepUpUnavailable,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminStepUpVerificationFixture(t)
			fixture.store.completeResult = test.result
			fixture.store.completeErr = test.storeErr
			code, _, err := fixture.totp.CodeAt(fixture.secret, fixture.now)
			if err != nil {
				t.Fatalf("code: %v", err)
			}
			proof, decision, err := fixture.service.Verify(
				context.Background(),
				fixture.principal,
				fixture.challengeToken,
				fixture.browserBindingToken,
				code,
				netip.MustParseAddr("192.0.2.155"),
			)
			if !errors.Is(err, test.want) ||
				proof != (AdminStepUpProof{}) ||
				!decision.Allowed ||
				fixture.store.completeCalls != 1 ||
				fixture.store.failureCalls != 0 {
				t.Fatalf("proof=%#v decision=%#v store=%#v error=%v", proof, decision, fixture.store, err)
			}
			if !allZero(fixture.store.loadResult.SecretCiphertext) ||
				!allZero(fixture.store.loadResult.SecretNonce) {
				t.Fatal("database completion failure retained encrypted MFA material")
			}
		})
	}
}

func TestAdminStepUpVerifyDependencyFailuresAreUnavailable(t *testing.T) {
	t.Run("load dependency", func(t *testing.T) {
		fixture := newAdminStepUpVerificationFixture(t)
		fixture.store.loadErr = errors.New("database unavailable")
		_, _, err := fixture.service.Verify(
			context.Background(),
			fixture.principal,
			fixture.challengeToken,
			fixture.browserBindingToken,
			"000000",
			netip.MustParseAddr("192.0.2.156"),
		)
		if !errors.Is(err, ErrAdminStepUpUnavailable) ||
			fixture.resolver.calls != 0 ||
			fixture.store.completeCalls != 0 {
			t.Fatalf("store=%#v resolver=%#v error=%v", fixture.store, fixture.resolver, err)
		}
	})

	t.Run("malformed ready row", func(t *testing.T) {
		fixture := newAdminStepUpVerificationFixture(t)
		fixture.store.loadResult.SecretCiphertext = bytes.Repeat(
			[]byte{0x7c},
			MinTOTPSecretSize+mfaSecretTagSize-1,
		)
		_, _, err := fixture.service.Verify(
			context.Background(),
			fixture.principal,
			fixture.challengeToken,
			fixture.browserBindingToken,
			"000000",
			netip.MustParseAddr("192.0.2.157"),
		)
		if !errors.Is(err, ErrAdminStepUpUnavailable) ||
			fixture.resolver.calls != 0 ||
			fixture.store.completeCalls != 0 ||
			!allZero(fixture.store.loadResult.SecretCiphertext) ||
			!allZero(fixture.store.loadResult.SecretNonce) {
			t.Fatalf("store=%#v resolver=%#v error=%v", fixture.store, fixture.resolver, err)
		}
	})

	t.Run("secret resolver", func(t *testing.T) {
		fixture := newAdminStepUpVerificationFixture(t)
		fixture.resolver.err = errors.New("key unavailable")
		fixture.resolver.manager = nil
		_, _, err := fixture.service.Verify(
			context.Background(),
			fixture.principal,
			fixture.challengeToken,
			fixture.browserBindingToken,
			"000000",
			netip.MustParseAddr("192.0.2.158"),
		)
		if !errors.Is(err, ErrAdminStepUpUnavailable) ||
			fixture.resolver.calls != 1 ||
			fixture.store.completeCalls != 0 ||
			!allZero(fixture.store.loadResult.SecretCiphertext) ||
			!allZero(fixture.store.loadResult.SecretNonce) {
			t.Fatalf("store=%#v resolver=%#v error=%v", fixture.store, fixture.resolver, err)
		}
	})

	t.Run("secret decryption", func(t *testing.T) {
		fixture := newAdminStepUpVerificationFixture(t)
		fixture.store.loadResult.SecretCiphertext[0] ^= 0x01
		_, _, err := fixture.service.Verify(
			context.Background(),
			fixture.principal,
			fixture.challengeToken,
			fixture.browserBindingToken,
			"000000",
			netip.MustParseAddr("192.0.2.159"),
		)
		if !errors.Is(err, ErrAdminStepUpUnavailable) ||
			fixture.store.completeCalls != 0 ||
			!allZero(fixture.store.loadResult.SecretCiphertext) ||
			!allZero(fixture.store.loadResult.SecretNonce) {
			t.Fatalf("store=%#v error=%v", fixture.store, err)
		}
	})

	t.Run("wrong code failure persistence", func(t *testing.T) {
		fixture := newAdminStepUpVerificationFixture(t)
		fixture.store.failureErr = errors.New("database unavailable")
		correct, _, err := fixture.totp.CodeAt(fixture.secret, fixture.now)
		if err != nil {
			t.Fatal(err)
		}
		wrong := "000000"
		if wrong == correct {
			wrong = "000001"
		}
		_, _, err = fixture.service.Verify(
			context.Background(),
			fixture.principal,
			fixture.challengeToken,
			fixture.browserBindingToken,
			wrong,
			netip.MustParseAddr("192.0.2.160"),
		)
		if !errors.Is(err, ErrAdminStepUpUnavailable) ||
			fixture.store.failureCalls != 1 ||
			fixture.store.completeCalls != 0 ||
			!allZero(fixture.store.loadResult.SecretCiphertext) ||
			!allZero(fixture.store.loadResult.SecretNonce) {
			t.Fatalf("store=%#v error=%v", fixture.store, err)
		}
	})
}

func TestAdminStepUpVerifyRejectsInvalidPrincipalAndIPBeforeLimiter(
	t *testing.T,
) {
	tests := []struct {
		name      string
		principal func(adminStepUpVerificationFixture) AdminRequestPrincipal
		requestIP netip.Addr
	}{
		{
			name: "invalid principal",
			principal: func(value adminStepUpVerificationFixture) AdminRequestPrincipal {
				result := value.principal
				result.SessionID = "invalid-session"
				return result
			},
			requestIP: netip.MustParseAddr("192.0.2.161"),
		},
		{
			name: "invalid IP",
			principal: func(value adminStepUpVerificationFixture) AdminRequestPrincipal {
				return value.principal
			},
			requestIP: netip.Addr{},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminStepUpVerificationFixture(t)
			_, _, err := fixture.service.Verify(
				context.Background(),
				test.principal(fixture),
				fixture.challengeToken,
				fixture.browserBindingToken,
				"000000",
				test.requestIP,
			)
			if !errors.Is(err, ErrAdminStepUpRejected) ||
				fixture.limiter.calls != 0 ||
				fixture.store.loadCalls != 0 {
				t.Fatalf("limiter=%d store=%d error=%v", fixture.limiter.calls, fixture.store.loadCalls, err)
			}
		})
	}
}

type adminStepUpVerificationFixture struct {
	service             *AdminStepUpService
	store               *adminStepUpStoreStub
	limiter             *adminStepUpLimiterStub
	resolver            *adminStepUpSecretResolverStub
	manager             *MFASecretManager
	totp                *TOTP
	principal           AdminRequestPrincipal
	challengeToken      string
	challengeHash       [sha256.Size]byte
	browserBindingToken string
	browserBindingHash  [sha256.Size]byte
	secret              []byte
	now                 time.Time
	proofExpiresAt      time.Time
}

func newAdminStepUpVerificationFixture(
	t *testing.T,
) adminStepUpVerificationFixture {
	t.Helper()
	now := time.Date(2026, 7, 29, 7, 30, 0, 0, time.UTC)
	proofExpiresAt := now.Add(DefaultAdminStepUpGrantTTL)
	secret := bytes.Repeat([]byte{0x5a}, DefaultTOTPSecretSize)
	rootKey := bytes.Repeat([]byte{0x6b}, MFASecretEncryptionKeySize)
	manager, err := NewMFASecretManager(rootKey, 4)
	wipeMFAChallengeBytes(rootKey)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	t.Cleanup(manager.Wipe)
	t.Cleanup(func() { wipeMFAChallengeBytes(secret) })

	envelope, err := manager.Encrypt(secret, MFASecretBinding{
		UserID:      testAdminUserID,
		MFAMethodID: testAdminMFAMethodID,
	})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	store := &adminStepUpStoreStub{
		loadResult: adminStepUpLoadResult{
			Status:               adminStepUpLoadStatusReady,
			UserID:               testAdminUserID,
			SessionID:            testAdminSessionID,
			MFAMethodID:          testAdminMFAMethodID,
			SecretCiphertext:     envelope.Ciphertext,
			SecretNonce:          envelope.Nonce,
			SecretKeyVersion:     envelope.KeyVersion,
			ExpiresAt:            now.Add(DefaultAdminStepUpChallengeTTL),
			AttemptCount:         0,
			MaxAttempts:          DefaultAdminStepUpMaxAttempts,
			CredentialVersion:    3,
			HasUserID:            true,
			HasSessionID:         true,
			HasMFAMethodID:       true,
			HasSecretCiphertext:  true,
			HasSecretNonce:       true,
			HasSecretKeyVersion:  true,
			HasExpiresAt:         true,
			HasAttemptCount:      true,
			HasMaxAttempts:       true,
			HasCredentialVersion: true,
		},
		completeResult: adminStepUpCompleteResult{
			Status:       adminStepUpCompleteStatusCompleted,
			ExpiresAt:    proofExpiresAt,
			HasExpiresAt: true,
		},
	}
	limiter := &adminStepUpLimiterStub{
		decision: RateLimitDecision{Allowed: true},
	}
	resolver := &adminStepUpSecretResolverStub{manager: manager}
	totp := newAdminStepUpTestTOTP(t, now)
	service, err := newAdminStepUpService(
		store,
		limiter,
		resolver,
		DefaultAdminStepUpOptions(),
		totp,
	)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	challengeToken, challengeHash, err :=
		GenerateAdminStepUpChallengeToken()
	if err != nil {
		t.Fatalf("challenge token: %v", err)
	}
	browserBindingToken, browserBindingHash, err :=
		GenerateAdminStepUpBrowserBindingToken()
	if err != nil {
		t.Fatalf("browser binding token: %v", err)
	}
	return adminStepUpVerificationFixture{
		service:             service,
		store:               store,
		limiter:             limiter,
		resolver:            resolver,
		manager:             manager,
		totp:                totp,
		principal:           newAdminStepUpTestPrincipal(t),
		challengeToken:      challengeToken,
		challengeHash:       challengeHash,
		browserBindingToken: browserBindingToken,
		browserBindingHash:  browserBindingHash,
		secret:              secret,
		now:                 now,
		proofExpiresAt:      proofExpiresAt,
	}
}

func newAdminStepUpTestService(
	t *testing.T,
	store adminStepUpStore,
	limiter AdminMFAChallengeRateLimiter,
	resolver AdminMFASecretManagerResolver,
	now time.Time,
) *AdminStepUpService {
	t.Helper()
	service, err := newAdminStepUpService(
		store,
		limiter,
		resolver,
		DefaultAdminStepUpOptions(),
		newAdminStepUpTestTOTP(t, now),
	)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	return service
}

func newAdminStepUpTestTOTP(t *testing.T, now time.Time) *TOTP {
	t.Helper()
	totp, err := NewTOTP(TOTPOptions{
		Digits: DefaultTOTPDigits,
		Period: DefaultTOTPPeriod,
		Window: 1,
		Clock: TOTPClockFunc(func() time.Time {
			return now
		}),
	})
	if err != nil {
		t.Fatalf("TOTP: %v", err)
	}
	return totp
}

func newAdminStepUpTestPrincipal(t *testing.T) AdminRequestPrincipal {
	t.Helper()
	authorization, err := NewAuthorization(nil, nil)
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	return AdminRequestPrincipal{
		UserID:        testAdminUserID,
		SessionID:     testAdminSessionID,
		Authorization: authorization,
	}
}

func newAdminStepUpTestBinding() AdminStepUpBinding {
	return AdminStepUpBinding{
		ActionCode:   "merchant.write",
		ResourceType: "MERCHANT",
		ResourceID:   testAdminStepUpResourceID,
		RequestHash: sha256.Sum256(
			[]byte("admin-step-up-request-binding"),
		),
	}
}
