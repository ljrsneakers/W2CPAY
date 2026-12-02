package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	DefaultAdminMFAChallengeTTL             = 5 * time.Minute
	DefaultAdminMFAChallengeMaxAttempts     = 5
	DefaultAdminMFAChallengeRateLimit       = int64(10)
	DefaultAdminMFAIPRateLimit              = int64(30)
	DefaultAdminMFAGlobalRateLimit          = int64(500)
	DefaultAdminMFARateLimitWindow          = 5 * time.Minute
	DefaultAdminMFADatabaseMutationTimeout  = 3 * time.Second
	minAdminMFADatabaseMutationTimeout      = 100 * time.Millisecond
	maxAdminMFADatabaseMutationTimeout      = 10 * time.Second
	minAdminMFAChallengeTTL                 = time.Minute
	maxAdminMFAChallengeTTL                 = 10 * time.Minute
	minAdminMFAChallengeMaxAttempts         = 1
	maxAdminMFAChallengeMaxAttempts         = 10
	adminMFAGlobalRateIdentifier            = "admin_login_totp"
	adminMFAChallengeRateLimitScope         = "mfa_challenge"
	adminMFAIPRateLimitScope                = "mfa_ip"
	adminMFAGlobalRateLimitScope            = "mfa_global"
	adminMFAChallengeCreateStatusCreated    = "CREATED"
	adminMFAChallengeLoadStatusReady        = "READY"
	adminMFAChallengeFailureStatusRecorded  = "ATTEMPT_RECORDED"
	adminMFAChallengeFailureStatusExhausted = "ATTEMPTS_EXHAUSTED"
	adminMFALoginCompleteStatusCompleted    = "COMPLETED"
)

var (
	// ErrAdminMFAChallengeRejected deliberately covers unknown, expired,
	// consumed, replayed, stale, incorrectly bound, and invalid-code attempts.
	ErrAdminMFAChallengeRejected    = errors.New("administrator MFA challenge rejected")
	ErrAdminMFAChallengeRateLimited = errors.New(
		"administrator MFA challenge rate limited",
	)
	ErrAdminMFAChallengeUnavailable = errors.New(
		"administrator MFA challenge dependency unavailable",
	)
	ErrInvalidAdminMFAChallengeConfig = errors.New(
		"invalid administrator MFA challenge configuration",
	)
)

type AdminMFAChallengeOptions struct {
	ChallengeTTL            time.Duration
	MaxAttempts             int
	ChallengeLimit          int64
	IPLimit                 int64
	GlobalLimit             int64
	RateLimitWindow         time.Duration
	DatabaseMutationTimeout time.Duration
}

func DefaultAdminMFAChallengeOptions() AdminMFAChallengeOptions {
	return AdminMFAChallengeOptions{
		ChallengeTTL:            DefaultAdminMFAChallengeTTL,
		MaxAttempts:             DefaultAdminMFAChallengeMaxAttempts,
		ChallengeLimit:          DefaultAdminMFAChallengeRateLimit,
		IPLimit:                 DefaultAdminMFAIPRateLimit,
		GlobalLimit:             DefaultAdminMFAGlobalRateLimit,
		RateLimitWindow:         DefaultAdminMFARateLimitWindow,
		DatabaseMutationTimeout: DefaultAdminMFADatabaseMutationTimeout,
	}
}

// AdminMFAChallenge contains the only password-stage value intended for the
// browser. PostgreSQL stores only its SHA-256 digest; the UUID challenge ID is
// never returned by this type.
type AdminMFAChallenge struct {
	PreauthToken       string
	ExpiresAt          time.Time
	clientBindingToken string
}

// ClientBindingCookieValue returns the independent high-entropy secret for a
// Secure, HttpOnly, SameSite=Strict, __Host- cookie. It must never be included
// in a JSON response, URL, log field, or audit payload.
func (challenge AdminMFAChallenge) ClientBindingCookieValue() string {
	return challenge.clientBindingToken
}

// adminMFAPreauthVerification never crosses the package boundary. Identity is
// loaded from the digest-bound database row, while the timestep is produced by
// local TOTP verification. The completion function rechecks every binding.
type adminMFAPreauthVerification struct {
	preauthTokenHash  [sha256.Size]byte
	clientBindingHash AdminMFAClientBindingHash
	timeStep          int64
	UserID            string
	CredentialVersion int64
	FailureRecorded   bool
	AttemptsExhausted bool
}

type AdminMFAChallengeRateLimiter interface {
	Check(
		ctx context.Context,
		policies ...RateLimitPolicy,
	) (RateLimitDecision, error)
}

// AdminMFASecretManagerResolver resolves the version-bound manager needed for
// an envelope loaded from PostgreSQL. Rotation code should retain every key
// version that can still appear in an active MFA method.
type AdminMFASecretManagerResolver interface {
	ResolveMFASecretManager(
		keyVersion int32,
	) (*MFASecretManager, error)
}

type AdminMFASecretManagerResolverFunc func(
	keyVersion int32,
) (*MFASecretManager, error)

func (resolver AdminMFASecretManagerResolverFunc) ResolveMFASecretManager(
	keyVersion int32,
) (*MFASecretManager, error) {
	return resolver(keyVersion)
}

type adminMFAChallengeStore interface {
	createAdminMFAChallenge(
		ctx context.Context,
		userID string,
		credentialVersion int64,
		requestIP netip.Addr,
		preauthTokenHash [sha256.Size]byte,
		clientBindingHash AdminMFAClientBindingHash,
		ttlSeconds int,
		maxAttempts int,
	) (adminMFAChallengeCreateResult, error)
	loadAdminMFAChallenge(
		ctx context.Context,
		preauthTokenHash [sha256.Size]byte,
		clientBindingHash AdminMFAClientBindingHash,
		requestIP netip.Addr,
	) (adminMFAChallengeLoadResult, error)
	recordAdminMFAChallengeFailure(
		ctx context.Context,
		preauthTokenHash [sha256.Size]byte,
		clientBindingHash AdminMFAClientBindingHash,
		requestIP netip.Addr,
	) (adminMFAChallengeFailureResult, error)
	completeAdminMFALogin(
		ctx context.Context,
		preauthTokenHash [sha256.Size]byte,
		clientBindingHash AdminMFAClientBindingHash,
		timeStep int64,
		requestIP netip.Addr,
		session AdminMFASessionMaterial,
	) (adminMFALoginCompleteResult, error)
}

type adminMFALoginCompleteResult struct {
	Status               string
	UserID               string
	CredentialVersion    int64
	SessionID            string
	RefreshTokenID       string
	MFASatisfiedAt       time.Time
	HasUserID            bool
	HasCredentialVersion bool
	HasSessionID         bool
	HasRefreshTokenID    bool
	HasMFASatisfiedAt    bool
}

type adminMFAChallengeCreateResult struct {
	Status       string
	ExpiresAt    time.Time
	HasExpiresAt bool
}

type adminMFAChallengeLoadResult struct {
	Status               string
	UserID               string
	MFAMethodID          string
	SecretCiphertext     []byte
	SecretNonce          []byte
	SecretKeyVersion     int32
	ExpiresAt            time.Time
	AttemptCount         int
	MaxAttempts          int
	CredentialVersion    int64
	HasUserID            bool
	HasMFAMethodID       bool
	HasSecretCiphertext  bool
	HasSecretNonce       bool
	HasSecretKeyVersion  bool
	HasExpiresAt         bool
	HasAttemptCount      bool
	HasMaxAttempts       bool
	HasCredentialVersion bool
}

type adminMFAChallengeFailureResult struct {
	Status          string
	AttemptCount    int
	HasAttemptCount bool
}

type AdminMFAChallengeService struct {
	store                   adminMFAChallengeStore
	limiter                 AdminMFAChallengeRateLimiter
	secretResolver          AdminMFASecretManagerResolver
	totp                    *TOTP
	challengeTTLSeconds     int
	maxAttempts             int
	challengeLimit          int64
	ipLimit                 int64
	globalLimit             int64
	rateLimitWindow         time.Duration
	databaseMutationTimeout time.Duration
}

func NewAdminMFAChallengeService(
	store adminMFAChallengeStore,
	limiter AdminMFAChallengeRateLimiter,
	secretResolver AdminMFASecretManagerResolver,
	options AdminMFAChallengeOptions,
) (*AdminMFAChallengeService, error) {
	totp, err := NewTOTP(TOTPOptions{
		Digits: DefaultTOTPDigits,
		Period: DefaultTOTPPeriod,
		Window: 1,
	})
	if err != nil {
		return nil, fmt.Errorf(
			"%w: construct fixed TOTP verifier",
			ErrInvalidAdminMFAChallengeConfig,
		)
	}
	return newAdminMFAChallengeService(
		store,
		limiter,
		secretResolver,
		options,
		totp,
	)
}

func newAdminMFAChallengeService(
	store adminMFAChallengeStore,
	limiter AdminMFAChallengeRateLimiter,
	secretResolver AdminMFASecretManagerResolver,
	options AdminMFAChallengeOptions,
	totp *TOTP,
) (*AdminMFAChallengeService, error) {
	if isNilAuthValue(store) ||
		isNilAuthValue(limiter) ||
		isNilAuthValue(secretResolver) ||
		totp == nil ||
		!fixedAdminMFATOTP(totp) {
		return nil, fmt.Errorf(
			"%w: dependencies are invalid",
			ErrInvalidAdminMFAChallengeConfig,
		)
	}
	if err := validateAdminMFAChallengeOptions(options); err != nil {
		return nil, err
	}

	return &AdminMFAChallengeService{
		store:                   store,
		limiter:                 limiter,
		secretResolver:          secretResolver,
		totp:                    totp,
		challengeTTLSeconds:     int(options.ChallengeTTL / time.Second),
		maxAttempts:             options.MaxAttempts,
		challengeLimit:          options.ChallengeLimit,
		ipLimit:                 options.IPLimit,
		globalLimit:             options.GlobalLimit,
		rateLimitWindow:         options.RateLimitWindow,
		databaseMutationTimeout: options.DatabaseMutationTimeout,
	}, nil
}

// IssueFromPasswordAuthentication accepts the complete result of the password
// authenticator rather than a caller-supplied user ID. HTTP code must call it
// only with the value returned by AuthenticatePassword in the same control
// flow; it must never decode this struct from a request.
func (service *AdminMFAChallengeService) IssueFromPasswordAuthentication(
	ctx context.Context,
	authentication AdminPasswordAuthentication,
	requestIP netip.Addr,
) (AdminMFAChallenge, error) {
	if service == nil || ctx == nil || ctx.Err() != nil {
		return AdminMFAChallenge{}, ErrAdminMFAChallengeUnavailable
	}
	normalizedIP, ok := normalizeAdminMFARequestIP(requestIP)
	if !ok {
		return AdminMFAChallenge{}, ErrAdminMFAChallengeUnavailable
	}
	if authentication.Stage != AdminPasswordStageTOTPRequired ||
		!isCanonicalUUIDv7(authentication.UserID) ||
		authentication.CredentialVersion < 1 {
		return AdminMFAChallenge{}, ErrAdminMFAChallengeRejected
	}

	preauthToken, preauthTokenHash, err := GenerateAdminMFAPreauthToken()
	if err != nil {
		return AdminMFAChallenge{}, ErrAdminMFAChallengeUnavailable
	}
	clientBindingToken, clientBindingHash, err :=
		GenerateAdminMFAClientBindingToken()
	if err != nil {
		return AdminMFAChallenge{}, ErrAdminMFAChallengeUnavailable
	}
	result, err := service.store.createAdminMFAChallenge(
		ctx,
		authentication.UserID,
		authentication.CredentialVersion,
		normalizedIP,
		preauthTokenHash,
		clientBindingHash,
		service.challengeTTLSeconds,
		service.maxAttempts,
	)
	if err != nil || !validAdminMFAChallengeCreateResult(result) {
		return AdminMFAChallenge{}, ErrAdminMFAChallengeUnavailable
	}
	switch result.Status {
	case adminMFAChallengeCreateStatusCreated:
		return AdminMFAChallenge{
			PreauthToken:       preauthToken,
			ExpiresAt:          result.ExpiresAt.UTC(),
			clientBindingToken: clientBindingToken,
		}, nil
	case "USER_NOT_ACTIVE",
		"STALE_CREDENTIAL",
		"MFA_NOT_ENABLED",
		"MFA_METHOD_UNAVAILABLE":
		return AdminMFAChallenge{}, ErrAdminMFAChallengeRejected
	case "INVALID_INPUT", "CONFLICT":
		return AdminMFAChallenge{}, ErrAdminMFAChallengeUnavailable
	default:
		return AdminMFAChallenge{}, ErrAdminMFAChallengeUnavailable
	}
}

// verifyPreauth verifies both independent browser secrets and a TOTP without
// consuming the challenge. The database completion function subsequently
// rechecks and atomically consumes the timestep, challenge, and session. A
// wrong TOTP is durably recorded with a server-owned timeout.
func (service *AdminMFAChallengeService) verifyPreauth(
	ctx context.Context,
	preauthToken string,
	clientBindingToken string,
	code string,
	requestIP netip.Addr,
) (
	adminMFAPreauthVerification,
	RateLimitDecision,
	error,
) {
	if service == nil || ctx == nil || ctx.Err() != nil {
		return adminMFAPreauthVerification{}, RateLimitDecision{},
			ErrAdminMFAChallengeUnavailable
	}
	normalizedIP, ok := normalizeAdminMFARequestIP(requestIP)
	if !ok {
		return adminMFAPreauthVerification{}, RateLimitDecision{},
			ErrAdminMFAChallengeUnavailable
	}

	preauthTokenHash, tokenHashErr := HashAdminMFAPreauthToken(preauthToken)
	clientBindingHash, bindingHashErr :=
		HashAdminMFAClientBindingToken(clientBindingToken)
	challengeIdentifier := hex.EncodeToString(preauthTokenHash[:])
	decision, err := service.limiter.Check(
		ctx,
		RateLimitPolicy{
			Scope:      adminMFAChallengeRateLimitScope,
			Identifier: challengeIdentifier,
			Limit:      service.challengeLimit,
			Window:     service.rateLimitWindow,
		},
		RateLimitPolicy{
			Scope:      adminMFAIPRateLimitScope,
			Identifier: normalizedIP.String(),
			Limit:      service.ipLimit,
			Window:     service.rateLimitWindow,
		},
		RateLimitPolicy{
			Scope:      adminMFAGlobalRateLimitScope,
			Identifier: adminMFAGlobalRateIdentifier,
			Limit:      service.globalLimit,
			Window:     service.rateLimitWindow,
		},
	)
	if err != nil || !validAdminMFARateLimitDecision(decision, service.rateLimitWindow) {
		return adminMFAPreauthVerification{}, RateLimitDecision{},
			ErrAdminMFAChallengeUnavailable
	}
	if !decision.Allowed {
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeRateLimited
	}
	loaded, err := service.store.loadAdminMFAChallenge(
		ctx,
		preauthTokenHash,
		clientBindingHash,
		normalizedIP,
	)
	if err != nil {
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeUnavailable
	}
	defer wipeMFAChallengeBytes(loaded.SecretCiphertext)
	defer wipeMFAChallengeBytes(loaded.SecretNonce)
	if !validAdminMFAChallengeLoadResult(loaded) {
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeUnavailable
	}
	if tokenHashErr != nil || bindingHashErr != nil {
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeRejected
	}
	if loaded.Status != adminMFAChallengeLoadStatusReady {
		if rejectedAdminMFAChallengeLoadStatus(loaded.Status) {
			return adminMFAPreauthVerification{}, decision,
				ErrAdminMFAChallengeRejected
		}
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeUnavailable
	}

	manager, err := service.secretResolver.ResolveMFASecretManager(
		loaded.SecretKeyVersion,
	)
	if err != nil || manager == nil {
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeUnavailable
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
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeUnavailable
	}
	defer wipeMFAChallengeBytes(secret)

	timeStep, verifyErr := service.totp.Verify(secret, code)
	if verifyErr != nil {
		if !errors.Is(verifyErr, ErrInvalidTOTPCode) {
			return adminMFAPreauthVerification{}, decision,
				ErrAdminMFAChallengeUnavailable
		}
		return service.recordWrongTOTP(
			ctx,
			preauthTokenHash,
			clientBindingHash,
			normalizedIP,
			decision,
		)
	}

	return adminMFAPreauthVerification{
		preauthTokenHash:  preauthTokenHash,
		clientBindingHash: clientBindingHash,
		timeStep:          timeStep,
		UserID:            loaded.UserID,
		CredentialVersion: loaded.CredentialVersion,
	}, decision, nil
}

func (service *AdminMFAChallengeService) recordWrongTOTP(
	ctx context.Context,
	preauthTokenHash [sha256.Size]byte,
	clientBindingHash AdminMFAClientBindingHash,
	requestIP netip.Addr,
	decision RateLimitDecision,
) (
	adminMFAPreauthVerification,
	RateLimitDecision,
	error,
) {
	mutationContext, cancel := service.databaseMutationContext(ctx)
	defer cancel()
	result, err := service.store.recordAdminMFAChallengeFailure(
		mutationContext,
		preauthTokenHash,
		clientBindingHash,
		requestIP,
	)
	if err != nil || !validAdminMFAChallengeFailureResult(result) {
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeUnavailable
	}

	verification := adminMFAPreauthVerification{}
	switch result.Status {
	case adminMFAChallengeFailureStatusRecorded:
		verification.FailureRecorded = true
		return verification, decision, ErrAdminMFAChallengeRejected
	case adminMFAChallengeFailureStatusExhausted:
		verification.FailureRecorded = true
		verification.AttemptsExhausted = true
		return verification, decision, ErrAdminMFAChallengeRejected
	case "CHALLENGE_NOT_FOUND",
		"BINDING_MISMATCH",
		"STALE_CREDENTIAL",
		"USER_NOT_ACTIVE",
		"METHOD_NOT_ACTIVE",
		"CHALLENGE_EXPIRED",
		"CHALLENGE_FAILED",
		"CHALLENGE_CONSUMED",
		"CHALLENGE_INVALID_STATE":
		return verification, decision, ErrAdminMFAChallengeRejected
	case "INVALID_INPUT":
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeUnavailable
	default:
		return adminMFAPreauthVerification{}, decision,
			ErrAdminMFAChallengeUnavailable
	}
}

func (service *AdminMFAChallengeService) databaseMutationContext(
	parent context.Context,
) (context.Context, context.CancelFunc) {
	return context.WithTimeout(
		context.WithoutCancel(parent),
		service.databaseMutationTimeout,
	)
}

func validateAdminMFAChallengeOptions(
	options AdminMFAChallengeOptions,
) error {
	if options.ChallengeTTL < minAdminMFAChallengeTTL ||
		options.ChallengeTTL > maxAdminMFAChallengeTTL ||
		options.ChallengeTTL%time.Second != 0 ||
		options.MaxAttempts < minAdminMFAChallengeMaxAttempts ||
		options.MaxAttempts > maxAdminMFAChallengeMaxAttempts ||
		options.ChallengeLimit < int64(options.MaxAttempts) ||
		options.IPLimit < options.ChallengeLimit ||
		options.GlobalLimit < options.IPLimit ||
		options.GlobalLimit > maxRateLimitRequests ||
		options.RateLimitWindow < minRateLimitWindow ||
		options.RateLimitWindow > maxRateLimitWindow ||
		options.RateLimitWindow%time.Millisecond != 0 ||
		options.DatabaseMutationTimeout < minAdminMFADatabaseMutationTimeout ||
		options.DatabaseMutationTimeout > maxAdminMFADatabaseMutationTimeout ||
		options.DatabaseMutationTimeout%time.Millisecond != 0 {
		return fmt.Errorf(
			"%w: policy values are outside allowed bounds",
			ErrInvalidAdminMFAChallengeConfig,
		)
	}
	return nil
}

func fixedAdminMFATOTP(totp *TOTP) bool {
	return totp != nil &&
		totp.digits == DefaultTOTPDigits &&
		totp.periodSeconds == int64(DefaultTOTPPeriod/time.Second) &&
		totp.window == 1 &&
		totp.clock != nil
}

func normalizeAdminMFARequestIP(requestIP netip.Addr) (netip.Addr, bool) {
	normalized := requestIP.Unmap()
	return normalized, normalized.IsValid() && normalized.Zone() == ""
}

func validAdminMFARateLimitDecision(
	decision RateLimitDecision,
	window time.Duration,
) bool {
	if decision.Allowed {
		return decision.RetryAfter == 0
	}
	return decision.RetryAfter > 0 && decision.RetryAfter <= window
}

func validAdminMFAChallengeCreateResult(
	result adminMFAChallengeCreateResult,
) bool {
	switch result.Status {
	case adminMFAChallengeCreateStatusCreated:
		return result.HasExpiresAt &&
			!result.ExpiresAt.IsZero()
	case "INVALID_INPUT",
		"USER_NOT_ACTIVE",
		"STALE_CREDENTIAL",
		"MFA_NOT_ENABLED",
		"MFA_METHOD_UNAVAILABLE",
		"CONFLICT":
		return zeroAdminMFAChallengeCreateResult(result)
	default:
		return false
	}
}

func zeroAdminMFAChallengeCreateResult(
	result adminMFAChallengeCreateResult,
) bool {
	return !result.HasExpiresAt &&
		result.ExpiresAt.IsZero()
}

func validAdminMFAChallengeLoadResult(
	result adminMFAChallengeLoadResult,
) bool {
	if result.Status == adminMFAChallengeLoadStatusReady {
		return result.HasUserID &&
			result.HasMFAMethodID &&
			result.HasSecretCiphertext &&
			result.HasSecretNonce &&
			result.HasSecretKeyVersion &&
			result.HasExpiresAt &&
			result.HasAttemptCount &&
			result.HasMaxAttempts &&
			result.HasCredentialVersion &&
			isCanonicalUUIDv7(result.UserID) &&
			isCanonicalUUIDv7(result.MFAMethodID) &&
			len(result.SecretCiphertext) >=
				MinTOTPSecretSize+mfaSecretTagSize &&
			len(result.SecretCiphertext) <=
				MaxTOTPSecretSize+mfaSecretTagSize &&
			len(result.SecretNonce) == MFASecretNonceSize &&
			result.SecretKeyVersion >= 1 &&
			!result.ExpiresAt.IsZero() &&
			result.AttemptCount >= 0 &&
			result.MaxAttempts >= minAdminMFAChallengeMaxAttempts &&
			result.MaxAttempts <= maxAdminMFAChallengeMaxAttempts &&
			result.AttemptCount < result.MaxAttempts &&
			result.CredentialVersion >= 1
	}
	if rejectedAdminMFAChallengeLoadStatus(result.Status) ||
		result.Status == "INVALID_INPUT" {
		return zeroAdminMFAChallengeLoadResult(result)
	}
	return false
}

func zeroAdminMFAChallengeLoadResult(
	result adminMFAChallengeLoadResult,
) bool {
	return !result.HasUserID &&
		!result.HasMFAMethodID &&
		!result.HasSecretCiphertext &&
		!result.HasSecretNonce &&
		!result.HasSecretKeyVersion &&
		!result.HasExpiresAt &&
		!result.HasAttemptCount &&
		!result.HasMaxAttempts &&
		!result.HasCredentialVersion &&
		result.UserID == "" &&
		result.MFAMethodID == "" &&
		len(result.SecretCiphertext) == 0 &&
		len(result.SecretNonce) == 0 &&
		result.SecretKeyVersion == 0 &&
		result.ExpiresAt.IsZero() &&
		result.AttemptCount == 0 &&
		result.MaxAttempts == 0 &&
		result.CredentialVersion == 0
}

func rejectedAdminMFAChallengeLoadStatus(status string) bool {
	switch status {
	case "CHALLENGE_NOT_FOUND",
		"BINDING_MISMATCH",
		"STALE_CREDENTIAL",
		"USER_NOT_ACTIVE",
		"METHOD_NOT_ACTIVE",
		"CHALLENGE_EXPIRED",
		"CHALLENGE_FAILED",
		"CHALLENGE_CONSUMED",
		"CHALLENGE_INVALID_STATE":
		return true
	default:
		return false
	}
}

func validAdminMFAChallengeFailureResult(
	result adminMFAChallengeFailureResult,
) bool {
	switch result.Status {
	case adminMFAChallengeFailureStatusRecorded,
		adminMFAChallengeFailureStatusExhausted:
		return result.HasAttemptCount &&
			result.AttemptCount >= 1 &&
			result.AttemptCount <= maxAdminMFAChallengeMaxAttempts
	case "CHALLENGE_FAILED", "CHALLENGE_CONSUMED":
		return result.HasAttemptCount &&
			result.AttemptCount >= 0 &&
			result.AttemptCount <= maxAdminMFAChallengeMaxAttempts
	case "INVALID_INPUT",
		"CHALLENGE_NOT_FOUND",
		"BINDING_MISMATCH",
		"STALE_CREDENTIAL",
		"USER_NOT_ACTIVE",
		"METHOD_NOT_ACTIVE",
		"CHALLENGE_EXPIRED",
		"CHALLENGE_INVALID_STATE":
		return !result.HasAttemptCount && result.AttemptCount == 0
	default:
		return false
	}
}

func wipeMFAChallengeBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
