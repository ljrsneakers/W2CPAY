package auth

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	DefaultAdminStepUpChallengeTTL         = 5 * time.Minute
	DefaultAdminStepUpGrantTTL             = 2 * time.Minute
	DefaultAdminStepUpMaxAttempts          = 5
	DefaultAdminStepUpIssueUserLimit       = int64(5)
	DefaultAdminStepUpIssueSessionLimit    = int64(5)
	DefaultAdminStepUpIssueIPLimit         = int64(20)
	DefaultAdminStepUpVerifyChallengeLimit = int64(5)
	DefaultAdminStepUpVerifySessionLimit   = int64(10)
	DefaultAdminStepUpVerifyIPLimit        = int64(30)
	DefaultAdminStepUpGlobalLimit          = int64(500)
	DefaultAdminStepUpRateLimitWindow      = 5 * time.Minute
	DefaultAdminStepUpMutationTimeout      = 3 * time.Second

	minAdminStepUpChallengeTTL    = 30 * time.Second
	maxAdminStepUpChallengeTTL    = 5 * time.Minute
	minAdminStepUpGrantTTL        = 30 * time.Second
	maxAdminStepUpGrantTTL        = 2 * time.Minute
	minAdminStepUpMaxAttempts     = 1
	maxAdminStepUpMaxAttempts     = 5
	minAdminStepUpMutationTimeout = 100 * time.Millisecond
	maxAdminStepUpMutationTimeout = 10 * time.Second

	adminStepUpIssueUserScope       = "step_up_issue_user"
	adminStepUpIssueSessionScope    = "step_up_issue_session"
	adminStepUpIssueIPScope         = "step_up_issue_ip"
	adminStepUpIssueGlobalScope     = "step_up_issue_global"
	adminStepUpVerifyChallengeScope = "step_up_verify_challenge"
	adminStepUpVerifySessionScope   = "step_up_verify_session"
	adminStepUpVerifyIPScope        = "step_up_verify_ip"
	adminStepUpVerifyGlobalScope    = "step_up_verify_global"
	adminStepUpGlobalIdentifier     = "admin_step_up"

	adminStepUpCreateStatusCreated     = "CREATED"
	adminStepUpLoadStatusReady         = "READY"
	adminStepUpFailureStatusRecorded   = "ATTEMPT_RECORDED"
	adminStepUpFailureStatusExhausted  = "ATTEMPTS_EXHAUSTED"
	adminStepUpCompleteStatusCompleted = "COMPLETED"
	adminStepUpRequestHashDomain       = "W2CPAY_ADMIN_STEP_UP_V1"
	maxAdminStepUpActionCodeLength     = 96
	maxAdminStepUpResourceTypeLength   = 64
	maxAdminStepUpRouteTemplateLength  = 256
)

var (
	// ErrAdminStepUpRejected deliberately combines unknown, expired,
	// replayed, stale, incorrectly bound, and invalid-code attempts.
	ErrAdminStepUpRejected = errors.New(
		"administrator step-up rejected",
	)
	ErrAdminStepUpRateLimited = errors.New(
		"administrator step-up rate limited",
	)
	ErrAdminStepUpUnavailable = errors.New(
		"administrator step-up dependency unavailable",
	)
	ErrInvalidAdminStepUpConfig = errors.New(
		"invalid administrator step-up configuration",
	)
	ErrInvalidAdminStepUpBinding = errors.New(
		"invalid administrator step-up action binding",
	)
)

// AdminStepUpOptions owns the short-lived challenge/proof policy and the
// independent Redis limits used by the authenticated step-up flow.
type AdminStepUpOptions struct {
	ChallengeTTL         time.Duration
	GrantTTL             time.Duration
	MaxAttempts          int
	IssueUserLimit       int64
	IssueSessionLimit    int64
	IssueIPLimit         int64
	VerifyChallengeLimit int64
	VerifySessionLimit   int64
	VerifyIPLimit        int64
	GlobalLimit          int64
	RateLimitWindow      time.Duration
	MutationTimeout      time.Duration
}

func DefaultAdminStepUpOptions() AdminStepUpOptions {
	return AdminStepUpOptions{
		ChallengeTTL:         DefaultAdminStepUpChallengeTTL,
		GrantTTL:             DefaultAdminStepUpGrantTTL,
		MaxAttempts:          DefaultAdminStepUpMaxAttempts,
		IssueUserLimit:       DefaultAdminStepUpIssueUserLimit,
		IssueSessionLimit:    DefaultAdminStepUpIssueSessionLimit,
		IssueIPLimit:         DefaultAdminStepUpIssueIPLimit,
		VerifyChallengeLimit: DefaultAdminStepUpVerifyChallengeLimit,
		VerifySessionLimit:   DefaultAdminStepUpVerifySessionLimit,
		VerifyIPLimit:        DefaultAdminStepUpVerifyIPLimit,
		GlobalLimit:          DefaultAdminStepUpGlobalLimit,
		RateLimitWindow:      DefaultAdminStepUpRateLimitWindow,
		MutationTimeout:      DefaultAdminStepUpMutationTimeout,
	}
}

// AdminStepUpBinding is resolved only by a server-side action registry. The
// browser supplies a public resource reference and the raw future body digest;
// it never supplies this internal UUID or the final domain-separated hash.
type AdminStepUpBinding struct {
	ActionCode   string
	ResourceType string
	ResourceID   string
	RequestHash  [sha256.Size]byte
}

// AdminStepUpChallenge contains the only JSON carrier returned by challenge
// creation. The independent binding secret is available solely for the HTTP
// layer to place into a Secure, HttpOnly, SameSite=Strict cookie.
type AdminStepUpChallenge struct {
	ChallengeToken      string
	ExpiresAt           time.Time
	browserBindingToken string
}

func (challenge AdminStepUpChallenge) BrowserBindingCookieValue() string {
	return challenge.browserBindingToken
}

// AdminStepUpProof is returned once after a successful TOTP verification.
// PostgreSQL retains only its SHA-256 digest.
type AdminStepUpProof struct {
	ProofToken string
	ExpiresAt  time.Time
}

type adminStepUpStore interface {
	createAdminStepUpChallenge(
		context.Context,
		AdminRequestPrincipal,
		AdminStepUpBinding,
		[sha256.Size]byte,
		[sha256.Size]byte,
		netip.Addr,
		int,
		int,
	) (adminStepUpCreateResult, error)
	loadAdminStepUpChallenge(
		context.Context,
		AdminRequestPrincipal,
		[sha256.Size]byte,
		[sha256.Size]byte,
		netip.Addr,
	) (adminStepUpLoadResult, error)
	recordAdminStepUpFailure(
		context.Context,
		AdminRequestPrincipal,
		[sha256.Size]byte,
		[sha256.Size]byte,
		netip.Addr,
	) (adminStepUpFailureResult, error)
	completeAdminStepUpChallenge(
		context.Context,
		AdminRequestPrincipal,
		[sha256.Size]byte,
		[sha256.Size]byte,
		netip.Addr,
		int64,
		[sha256.Size]byte,
		int,
	) (adminStepUpCompleteResult, error)
}

type adminStepUpCreateResult struct {
	Status       string
	ExpiresAt    time.Time
	HasExpiresAt bool
}

type adminStepUpLoadResult struct {
	Status               string
	UserID               string
	SessionID            string
	MFAMethodID          string
	SecretCiphertext     []byte
	SecretNonce          []byte
	SecretKeyVersion     int32
	ExpiresAt            time.Time
	AttemptCount         int
	MaxAttempts          int
	CredentialVersion    int64
	HasUserID            bool
	HasSessionID         bool
	HasMFAMethodID       bool
	HasSecretCiphertext  bool
	HasSecretNonce       bool
	HasSecretKeyVersion  bool
	HasExpiresAt         bool
	HasAttemptCount      bool
	HasMaxAttempts       bool
	HasCredentialVersion bool
}

type adminStepUpFailureResult struct {
	Status          string
	AttemptCount    int
	HasAttemptCount bool
}

type adminStepUpCompleteResult struct {
	Status       string
	ExpiresAt    time.Time
	HasExpiresAt bool
}

// AdminStepUpService performs entropy generation, Redis limiting, local
// AEAD/TOTP verification, and calls only narrow PostgreSQL functions. It never
// holds a database transaction across Redis or secret decryption.
type AdminStepUpService struct {
	store                adminStepUpStore
	limiter              AdminMFAChallengeRateLimiter
	secretResolver       AdminMFASecretManagerResolver
	totp                 *TOTP
	challengeTTLSeconds  int
	grantTTLSeconds      int
	maxAttempts          int
	issueUserLimit       int64
	issueSessionLimit    int64
	issueIPLimit         int64
	verifyChallengeLimit int64
	verifySessionLimit   int64
	verifyIPLimit        int64
	globalLimit          int64
	rateLimitWindow      time.Duration
	mutationTimeout      time.Duration
}

// adminStepUpIssuePreflight is a single-use, package-private capability issued
// only after the Redis user/session/IP/global limits have allowed the request.
// Keeping it opaque prevents callers from skipping or replaying the preflight
// when the resource binding is resolved afterwards.
type adminStepUpIssuePreflight struct {
	service      *AdminStepUpService
	principal    AdminRequestPrincipal
	normalizedIP netip.Addr
	decision     RateLimitDecision
	consumed     atomic.Bool
}

func NewAdminStepUpService(
	store adminStepUpStore,
	limiter AdminMFAChallengeRateLimiter,
	secretResolver AdminMFASecretManagerResolver,
	options AdminStepUpOptions,
) (*AdminStepUpService, error) {
	totp, err := NewTOTP(TOTPOptions{
		Digits: DefaultTOTPDigits,
		Period: DefaultTOTPPeriod,
		Window: 1,
	})
	if err != nil {
		return nil, fmt.Errorf(
			"%w: construct fixed TOTP verifier",
			ErrInvalidAdminStepUpConfig,
		)
	}
	return newAdminStepUpService(
		store,
		limiter,
		secretResolver,
		options,
		totp,
	)
}

func newAdminStepUpService(
	store adminStepUpStore,
	limiter AdminMFAChallengeRateLimiter,
	secretResolver AdminMFASecretManagerResolver,
	options AdminStepUpOptions,
	totp *TOTP,
) (*AdminStepUpService, error) {
	if isNilAuthValue(store) ||
		isNilAuthValue(limiter) ||
		isNilAuthValue(secretResolver) ||
		!fixedAdminMFATOTP(totp) {
		return nil, fmt.Errorf(
			"%w: dependencies are invalid",
			ErrInvalidAdminStepUpConfig,
		)
	}
	if err := validateAdminStepUpOptions(options); err != nil {
		return nil, err
	}
	return &AdminStepUpService{
		store:                store,
		limiter:              limiter,
		secretResolver:       secretResolver,
		totp:                 totp,
		challengeTTLSeconds:  int(options.ChallengeTTL / time.Second),
		grantTTLSeconds:      int(options.GrantTTL / time.Second),
		maxAttempts:          options.MaxAttempts,
		issueUserLimit:       options.IssueUserLimit,
		issueSessionLimit:    options.IssueSessionLimit,
		issueIPLimit:         options.IssueIPLimit,
		verifyChallengeLimit: options.VerifyChallengeLimit,
		verifySessionLimit:   options.VerifySessionLimit,
		verifyIPLimit:        options.VerifyIPLimit,
		globalLimit:          options.GlobalLimit,
		rateLimitWindow:      options.RateLimitWindow,
		mutationTimeout:      options.MutationTimeout,
	}, nil
}

func (service *AdminStepUpService) Issue(
	ctx context.Context,
	principal AdminRequestPrincipal,
	binding AdminStepUpBinding,
	requestIP netip.Addr,
) (AdminStepUpChallenge, RateLimitDecision, error) {
	if !usableAdminStepUpService(service, ctx) {
		return AdminStepUpChallenge{}, RateLimitDecision{},
			ErrAdminStepUpUnavailable
	}
	if !validAdminStepUpPrincipal(principal) ||
		!validAdminStepUpBinding(binding) ||
		!validAdminStepUpRequestIP(requestIP) {
		return AdminStepUpChallenge{}, RateLimitDecision{},
			ErrAdminStepUpRejected
	}

	preflight, decision, err := service.preflightAdminStepUpIssue(
		ctx,
		principal,
		requestIP,
	)
	if err != nil {
		return AdminStepUpChallenge{}, decision, err
	}
	return service.issueAdminStepUpAfterPreflight(
		ctx,
		preflight,
		binding,
	)
}

// preflightAdminStepUpIssue must run before any action resolver performs a
// database lookup. Redis is fail-closed and the returned capability can be
// consumed at most once.
func (service *AdminStepUpService) preflightAdminStepUpIssue(
	ctx context.Context,
	principal AdminRequestPrincipal,
	requestIP netip.Addr,
) (*adminStepUpIssuePreflight, RateLimitDecision, error) {
	if !usableAdminStepUpService(service, ctx) {
		return nil, RateLimitDecision{}, ErrAdminStepUpUnavailable
	}
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !validAdminStepUpPrincipal(principal) || !ipValid {
		return nil, RateLimitDecision{}, ErrAdminStepUpRejected
	}
	decision, err := service.limiter.Check(
		ctx,
		RateLimitPolicy{
			Scope:      adminStepUpIssueUserScope,
			Identifier: principal.UserID,
			Limit:      service.issueUserLimit,
			Window:     service.rateLimitWindow,
		},
		RateLimitPolicy{
			Scope:      adminStepUpIssueSessionScope,
			Identifier: principal.SessionID,
			Limit:      service.issueSessionLimit,
			Window:     service.rateLimitWindow,
		},
		RateLimitPolicy{
			Scope:      adminStepUpIssueIPScope,
			Identifier: normalizedIP.String(),
			Limit:      service.issueIPLimit,
			Window:     service.rateLimitWindow,
		},
		RateLimitPolicy{
			Scope:      adminStepUpIssueGlobalScope,
			Identifier: adminStepUpGlobalIdentifier,
			Limit:      service.globalLimit,
			Window:     service.rateLimitWindow,
		},
	)
	if err != nil ||
		!validAdminMFARateLimitDecision(decision, service.rateLimitWindow) {
		return nil, RateLimitDecision{}, ErrAdminStepUpUnavailable
	}
	if !decision.Allowed {
		return nil, decision, ErrAdminStepUpRateLimited
	}
	return &adminStepUpIssuePreflight{
		service:      service,
		principal:    principal,
		normalizedIP: normalizedIP,
		decision:     decision,
	}, decision, nil
}

// issueAdminStepUpAfterPreflight creates the bound challenge without touching
// Redis again. The capability is service-bound and single-use.
func (service *AdminStepUpService) issueAdminStepUpAfterPreflight(
	ctx context.Context,
	preflight *adminStepUpIssuePreflight,
	binding AdminStepUpBinding,
) (AdminStepUpChallenge, RateLimitDecision, error) {
	if !usableAdminStepUpService(service, ctx) ||
		preflight == nil ||
		preflight.service != service ||
		!validAdminStepUpPrincipal(preflight.principal) ||
		!preflight.normalizedIP.IsValid() ||
		preflight.normalizedIP.Zone() != "" ||
		!preflight.decision.Allowed ||
		!validAdminMFARateLimitDecision(
			preflight.decision,
			service.rateLimitWindow,
		) ||
		!validAdminStepUpBinding(binding) ||
		!preflight.consumed.CompareAndSwap(false, true) {
		return AdminStepUpChallenge{}, RateLimitDecision{},
			ErrAdminStepUpUnavailable
	}
	decision := preflight.decision
	challengeToken, challengeHash, err :=
		GenerateAdminStepUpChallengeToken()
	if err != nil {
		return AdminStepUpChallenge{}, decision, ErrAdminStepUpUnavailable
	}
	browserBindingToken, browserBindingHash, err :=
		GenerateAdminStepUpBrowserBindingToken()
	if err != nil {
		return AdminStepUpChallenge{}, decision, ErrAdminStepUpUnavailable
	}
	result, err := service.store.createAdminStepUpChallenge(
		ctx,
		preflight.principal,
		binding,
		challengeHash,
		browserBindingHash,
		preflight.normalizedIP,
		service.challengeTTLSeconds,
		service.maxAttempts,
	)
	if err != nil || !validAdminStepUpCreateResult(result) {
		return AdminStepUpChallenge{}, decision, ErrAdminStepUpUnavailable
	}
	switch result.Status {
	case adminStepUpCreateStatusCreated:
		return AdminStepUpChallenge{
			ChallengeToken:      challengeToken,
			ExpiresAt:           result.ExpiresAt.UTC(),
			browserBindingToken: browserBindingToken,
		}, decision, nil
	case "REJECTED":
		return AdminStepUpChallenge{}, decision, ErrAdminStepUpRejected
	case "INVALID_INPUT", "CONFLICT":
		return AdminStepUpChallenge{}, decision, ErrAdminStepUpUnavailable
	default:
		return AdminStepUpChallenge{}, decision, ErrAdminStepUpUnavailable
	}
}

func validAdminStepUpRequestIP(requestIP netip.Addr) bool {
	_, valid := normalizeAdminMFARequestIP(requestIP)
	return valid
}

func (service *AdminStepUpService) Verify(
	ctx context.Context,
	principal AdminRequestPrincipal,
	challengeToken string,
	browserBindingToken string,
	code string,
	requestIP netip.Addr,
) (AdminStepUpProof, RateLimitDecision, error) {
	if !usableAdminStepUpService(service, ctx) {
		return AdminStepUpProof{}, RateLimitDecision{},
			ErrAdminStepUpUnavailable
	}
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !validAdminStepUpPrincipal(principal) || !ipValid {
		return AdminStepUpProof{}, RateLimitDecision{},
			ErrAdminStepUpRejected
	}

	challengeHash, challengeHashErr :=
		HashAdminStepUpChallengeToken(challengeToken)
	browserBindingHash, bindingHashErr :=
		HashAdminStepUpBrowserBindingToken(browserBindingToken)
	decision, err := service.limiter.Check(
		ctx,
		RateLimitPolicy{
			Scope:      adminStepUpVerifyChallengeScope,
			Identifier: hex.EncodeToString(challengeHash[:]),
			Limit:      service.verifyChallengeLimit,
			Window:     service.rateLimitWindow,
		},
		RateLimitPolicy{
			Scope:      adminStepUpVerifySessionScope,
			Identifier: principal.SessionID,
			Limit:      service.verifySessionLimit,
			Window:     service.rateLimitWindow,
		},
		RateLimitPolicy{
			Scope:      adminStepUpVerifyIPScope,
			Identifier: normalizedIP.String(),
			Limit:      service.verifyIPLimit,
			Window:     service.rateLimitWindow,
		},
		RateLimitPolicy{
			Scope:      adminStepUpVerifyGlobalScope,
			Identifier: adminStepUpGlobalIdentifier,
			Limit:      service.globalLimit,
			Window:     service.rateLimitWindow,
		},
	)
	if err != nil ||
		!validAdminMFARateLimitDecision(decision, service.rateLimitWindow) {
		return AdminStepUpProof{}, RateLimitDecision{},
			ErrAdminStepUpUnavailable
	}
	if !decision.Allowed {
		return AdminStepUpProof{}, decision, ErrAdminStepUpRateLimited
	}

	loaded, err := service.store.loadAdminStepUpChallenge(
		ctx,
		principal,
		challengeHash,
		browserBindingHash,
		normalizedIP,
	)
	if err != nil {
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
	defer wipeMFAChallengeBytes(loaded.SecretCiphertext)
	defer wipeMFAChallengeBytes(loaded.SecretNonce)
	if !validAdminStepUpLoadResult(loaded) {
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
	if challengeHashErr != nil || bindingHashErr != nil {
		return AdminStepUpProof{}, decision, ErrAdminStepUpRejected
	}
	if loaded.Status != adminStepUpLoadStatusReady {
		if loaded.Status == "REJECTED" {
			return AdminStepUpProof{}, decision, ErrAdminStepUpRejected
		}
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}

	manager, err := service.secretResolver.ResolveMFASecretManager(
		loaded.SecretKeyVersion,
	)
	if err != nil || manager == nil {
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
	secret, err := manager.Decrypt(
		MFASecretEnvelope{
			Ciphertext: loaded.SecretCiphertext,
			Nonce:      loaded.SecretNonce,
			KeyVersion: loaded.SecretKeyVersion,
		},
		MFASecretBinding{
			UserID:      loaded.UserID,
			MFAMethodID: loaded.MFAMethodID,
		},
	)
	if err != nil {
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
	defer wipeMFAChallengeBytes(secret)

	timeStep, verifyErr := service.totp.Verify(secret, code)
	if verifyErr != nil {
		if !errors.Is(verifyErr, ErrInvalidTOTPCode) {
			return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
		}
		return service.recordAdminStepUpWrongTOTP(
			ctx,
			principal,
			challengeHash,
			browserBindingHash,
			normalizedIP,
			decision,
		)
	}

	proofToken, proofHash, err := GenerateAdminStepUpProofToken()
	if err != nil {
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
	result, err := service.store.completeAdminStepUpChallenge(
		ctx,
		principal,
		challengeHash,
		browserBindingHash,
		normalizedIP,
		timeStep,
		proofHash,
		service.grantTTLSeconds,
	)
	if err != nil || !validAdminStepUpCompleteResult(result) {
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
	switch result.Status {
	case adminStepUpCompleteStatusCompleted:
		return AdminStepUpProof{
			ProofToken: proofToken,
			ExpiresAt:  result.ExpiresAt.UTC(),
		}, decision, nil
	case "REJECTED", "TOTP_REPLAY":
		return AdminStepUpProof{}, decision, ErrAdminStepUpRejected
	case "INVALID_INPUT", "CONFLICT":
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	default:
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
}

func (service *AdminStepUpService) recordAdminStepUpWrongTOTP(
	ctx context.Context,
	principal AdminRequestPrincipal,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
	decision RateLimitDecision,
) (AdminStepUpProof, RateLimitDecision, error) {
	mutationContext, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		service.mutationTimeout,
	)
	defer cancel()
	result, err := service.store.recordAdminStepUpFailure(
		mutationContext,
		principal,
		challengeHash,
		browserBindingHash,
		requestIP,
	)
	if err != nil || !validAdminStepUpFailureResult(result) {
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
	switch result.Status {
	case adminStepUpFailureStatusRecorded,
		adminStepUpFailureStatusExhausted,
		"REJECTED":
		return AdminStepUpProof{}, decision, ErrAdminStepUpRejected
	case "INVALID_INPUT":
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	default:
		return AdminStepUpProof{}, decision, ErrAdminStepUpUnavailable
	}
}

// BuildAdminStepUpRequestHash binds a future raw request body digest to the
// exact action, internal resource, HTTP method, and canonical route template.
// Length-prefixed framing prevents concatenation ambiguity.
func BuildAdminStepUpRequestHash(
	actionCode string,
	resourceType string,
	resourceID string,
	method string,
	routeTemplate string,
	rawBodyHash [sha256.Size]byte,
) ([sha256.Size]byte, error) {
	if !validAdminStepUpActionCode(actionCode) ||
		!validAdminStepUpResourceType(resourceType) ||
		!isCanonicalRFCUUID(resourceID) ||
		(method != "POST" && method != "PUT" &&
			method != "PATCH" && method != "DELETE") ||
		len(routeTemplate) < 2 ||
		len(routeTemplate) > maxAdminStepUpRouteTemplateLength ||
		routeTemplate[0] != '/' ||
		isZeroSHA256(rawBodyHash) {
		return [sha256.Size]byte{}, ErrInvalidAdminStepUpBinding
	}

	hasher := sha256.New()
	_, _ = hasher.Write([]byte(adminStepUpRequestHashDomain))
	_, _ = hasher.Write([]byte{0})
	for _, field := range []string{
		actionCode,
		resourceType,
		resourceID,
		method,
		routeTemplate,
	} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		_, _ = hasher.Write(length[:])
		_, _ = hasher.Write([]byte(field))
	}
	var digestLength [4]byte
	binary.BigEndian.PutUint32(digestLength[:], sha256.Size)
	_, _ = hasher.Write(digestLength[:])
	_, _ = hasher.Write(rawBodyHash[:])
	var result [sha256.Size]byte
	copy(result[:], hasher.Sum(nil))
	return result, nil
}

func validateAdminStepUpOptions(options AdminStepUpOptions) error {
	if options.ChallengeTTL < minAdminStepUpChallengeTTL ||
		options.ChallengeTTL > maxAdminStepUpChallengeTTL ||
		options.ChallengeTTL%time.Second != 0 ||
		options.GrantTTL < minAdminStepUpGrantTTL ||
		options.GrantTTL > maxAdminStepUpGrantTTL ||
		options.GrantTTL%time.Second != 0 ||
		options.GrantTTL > options.ChallengeTTL ||
		options.MaxAttempts < minAdminStepUpMaxAttempts ||
		options.MaxAttempts > maxAdminStepUpMaxAttempts ||
		options.IssueUserLimit < int64(options.MaxAttempts) ||
		options.IssueSessionLimit < options.IssueUserLimit ||
		options.IssueIPLimit < options.IssueSessionLimit ||
		options.VerifyChallengeLimit < int64(options.MaxAttempts) ||
		options.VerifySessionLimit < options.VerifyChallengeLimit ||
		options.VerifyIPLimit < options.VerifySessionLimit ||
		options.GlobalLimit < options.IssueIPLimit ||
		options.GlobalLimit < options.VerifyIPLimit ||
		options.GlobalLimit > maxRateLimitRequests ||
		options.RateLimitWindow < minRateLimitWindow ||
		options.RateLimitWindow > maxRateLimitWindow ||
		options.RateLimitWindow%time.Millisecond != 0 ||
		options.MutationTimeout < minAdminStepUpMutationTimeout ||
		options.MutationTimeout > maxAdminStepUpMutationTimeout ||
		options.MutationTimeout%time.Millisecond != 0 {
		return fmt.Errorf(
			"%w: policy values are outside allowed bounds",
			ErrInvalidAdminStepUpConfig,
		)
	}
	return nil
}

func usableAdminStepUpService(
	service *AdminStepUpService,
	ctx context.Context,
) bool {
	return service != nil &&
		ctx != nil &&
		ctx.Err() == nil &&
		!isNilAuthValue(service.store) &&
		!isNilAuthValue(service.limiter) &&
		!isNilAuthValue(service.secretResolver) &&
		fixedAdminMFATOTP(service.totp)
}

func validAdminStepUpPrincipal(principal AdminRequestPrincipal) bool {
	return isCanonicalUUIDv7(principal.UserID) &&
		isCanonicalUUIDv7(principal.SessionID) &&
		principal.Authorization != nil
}

func validAdminStepUpBinding(binding AdminStepUpBinding) bool {
	return validAdminStepUpActionCode(binding.ActionCode) &&
		validAdminStepUpResourceType(binding.ResourceType) &&
		isCanonicalRFCUUID(binding.ResourceID) &&
		!isZeroSHA256(binding.RequestHash)
}

func validAdminStepUpActionCode(value string) bool {
	if len(value) < 3 ||
		len(value) > maxAdminStepUpActionCodeLength ||
		value[0] < 'a' ||
		value[0] > 'z' ||
		value[len(value)-1] == '.' ||
		value[len(value)-1] == '_' {
		return false
	}
	previousSeparator := false
	for _, character := range []byte(value) {
		switch {
		case character >= 'a' && character <= 'z':
			previousSeparator = false
		case character >= '0' && character <= '9':
			previousSeparator = false
		case (character == '.' || character == '_') && !previousSeparator:
			previousSeparator = true
		default:
			return false
		}
	}
	return true
}

func validAdminStepUpResourceType(value string) bool {
	if len(value) < 2 ||
		len(value) > maxAdminStepUpResourceTypeLength ||
		value[0] < 'A' ||
		value[0] > 'Z' ||
		value[len(value)-1] == '_' {
		return false
	}
	previousUnderscore := false
	for _, character := range []byte(value) {
		switch {
		case character >= 'A' && character <= 'Z':
			previousUnderscore = false
		case character >= '0' && character <= '9':
			previousUnderscore = false
		case character == '_' && !previousUnderscore:
			previousUnderscore = true
		default:
			return false
		}
	}
	return true
}

func validAdminStepUpCreateResult(result adminStepUpCreateResult) bool {
	switch result.Status {
	case adminStepUpCreateStatusCreated:
		return result.HasExpiresAt && !result.ExpiresAt.IsZero()
	case "REJECTED", "INVALID_INPUT", "CONFLICT":
		return !result.HasExpiresAt && result.ExpiresAt.IsZero()
	default:
		return false
	}
}

func validAdminStepUpLoadResult(result adminStepUpLoadResult) bool {
	if result.Status == adminStepUpLoadStatusReady {
		return result.HasUserID &&
			result.HasSessionID &&
			result.HasMFAMethodID &&
			result.HasSecretCiphertext &&
			result.HasSecretNonce &&
			result.HasSecretKeyVersion &&
			result.HasExpiresAt &&
			result.HasAttemptCount &&
			result.HasMaxAttempts &&
			result.HasCredentialVersion &&
			isCanonicalUUIDv7(result.UserID) &&
			isCanonicalUUIDv7(result.SessionID) &&
			isCanonicalUUIDv7(result.MFAMethodID) &&
			len(result.SecretCiphertext) >=
				MinTOTPSecretSize+mfaSecretTagSize &&
			len(result.SecretCiphertext) <=
				MaxTOTPSecretSize+mfaSecretTagSize &&
			len(result.SecretNonce) == MFASecretNonceSize &&
			result.SecretKeyVersion >= 1 &&
			!result.ExpiresAt.IsZero() &&
			result.AttemptCount >= 0 &&
			result.AttemptCount < result.MaxAttempts &&
			result.MaxAttempts >= minAdminStepUpMaxAttempts &&
			result.MaxAttempts <= maxAdminStepUpMaxAttempts &&
			result.CredentialVersion >= 1
	}
	if result.Status != "REJECTED" && result.Status != "INVALID_INPUT" {
		return false
	}
	return zeroAdminStepUpLoadResult(result)
}

func zeroAdminStepUpLoadResult(result adminStepUpLoadResult) bool {
	return !result.HasUserID &&
		!result.HasSessionID &&
		!result.HasMFAMethodID &&
		!result.HasSecretCiphertext &&
		!result.HasSecretNonce &&
		!result.HasSecretKeyVersion &&
		!result.HasExpiresAt &&
		!result.HasAttemptCount &&
		!result.HasMaxAttempts &&
		!result.HasCredentialVersion &&
		result.UserID == "" &&
		result.SessionID == "" &&
		result.MFAMethodID == "" &&
		len(result.SecretCiphertext) == 0 &&
		len(result.SecretNonce) == 0 &&
		result.SecretKeyVersion == 0 &&
		result.ExpiresAt.IsZero() &&
		result.AttemptCount == 0 &&
		result.MaxAttempts == 0 &&
		result.CredentialVersion == 0
}

func validAdminStepUpFailureResult(result adminStepUpFailureResult) bool {
	switch result.Status {
	case adminStepUpFailureStatusRecorded,
		adminStepUpFailureStatusExhausted:
		return result.HasAttemptCount &&
			result.AttemptCount >= 1 &&
			result.AttemptCount <= maxAdminStepUpMaxAttempts
	case "REJECTED":
		return !result.HasAttemptCount && result.AttemptCount == 0
	case "INVALID_INPUT":
		return !result.HasAttemptCount && result.AttemptCount == 0
	default:
		return false
	}
}

func validAdminStepUpCompleteResult(result adminStepUpCompleteResult) bool {
	switch result.Status {
	case adminStepUpCompleteStatusCompleted:
		return result.HasExpiresAt && !result.ExpiresAt.IsZero()
	case "REJECTED", "TOTP_REPLAY", "INVALID_INPUT", "CONFLICT":
		return !result.HasExpiresAt && result.ExpiresAt.IsZero()
	default:
		return false
	}
}

func isZeroSHA256(value [sha256.Size]byte) bool {
	return value == ([sha256.Size]byte{})
}
