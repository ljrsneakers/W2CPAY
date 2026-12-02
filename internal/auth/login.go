package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxAdminLoginIdentifierBytes = 254
	dummyAdminLoginIdentifier    = "__invalid_login_identifier__"
)

var (
	// ErrAdminAuthenticationFailed is deliberately shared by unknown users,
	// disabled or locked users, and invalid passwords.
	ErrAdminAuthenticationFailed      = errors.New("administrator authentication failed")
	ErrAdminAuthenticationRateLimited = errors.New("administrator authentication rate limited")
	ErrAdminAuthenticationCapacity    = errors.New("administrator authentication capacity exhausted")
	ErrAdminAuthenticationUnavailable = errors.New("administrator authentication dependency unavailable")
	ErrInvalidAdminLoginConfig        = errors.New("invalid administrator login configuration")
)

type AdminLoginCredentialStatus string

const (
	AdminLoginCredentialFound    AdminLoginCredentialStatus = "FOUND"
	AdminLoginCredentialNotFound AdminLoginCredentialStatus = "NOT_FOUND"
	AdminLoginCredentialInactive AdminLoginCredentialStatus = "INACTIVE"
	AdminLoginCredentialLocked   AdminLoginCredentialStatus = "LOCKED"
	AdminLoginCredentialInvalid  AdminLoginCredentialStatus = "INVALID_INPUT"
)

// AdminLoginCredential is returned only by a trusted credential store. A
// non-FOUND result must not carry a user ID, password hash, or MFA state.
type AdminLoginCredential struct {
	Status            AdminLoginCredentialStatus
	UserID            string
	PasswordHash      string
	TwoFactorEnabled  bool
	CredentialVersion int64
}

type AdminLoginFailureResult struct {
	Status           string
	FailedLoginCount int
	LockedUntil      *time.Time
}

const (
	AdminLoginFailureRecorded = "RECORDED"
	AdminLoginFailureLocked   = "LOCKED"
	AdminLoginFailureInactive = "INACTIVE"
	AdminLoginFailureNotFound = "NOT_FOUND"
	AdminLoginFailureInvalid  = "INVALID_INPUT"
)

type AdminLoginSuccessResult struct {
	Status string
	UserID string
}

const (
	AdminLoginSuccessRecorded = "RECORDED"
	AdminLoginSuccessLocked   = "LOCKED"
	AdminLoginSuccessInactive = "INACTIVE"
	AdminLoginSuccessNotFound = "NOT_FOUND"
	AdminLoginSuccessInvalid  = "INVALID_INPUT"
	AdminLoginSuccessStale    = "STALE_CREDENTIAL"
)

// AdminLoginStore is intentionally narrow. Implementations should delegate
// each mutation to database-enforced SECURITY DEFINER functions rather than
// granting the API role arbitrary access to auth.users.
type AdminLoginStore interface {
	LookupAdminLoginCredential(
		ctx context.Context,
		normalizedIdentifier string,
	) (AdminLoginCredential, error)
	RecordAdminLoginFailure(
		ctx context.Context,
		normalizedIdentifier string,
		requestIP netip.Addr,
	) (AdminLoginFailureResult, error)
	RecordAdminLoginSuccess(
		ctx context.Context,
		userID string,
		credentialVersion int64,
		requestIP netip.Addr,
	) (AdminLoginSuccessResult, error)
}

type AdminLoginRateLimiter interface {
	Check(
		ctx context.Context,
		policies ...RateLimitPolicy,
	) (RateLimitDecision, error)
}

type AdminPasswordLoginOptions struct {
	AccountLimit               int64
	IPLimit                    int64
	GlobalLimit                int64
	Window                     time.Duration
	MaxConcurrentVerifications int
}

func DefaultAdminPasswordLoginOptions() AdminPasswordLoginOptions {
	return AdminPasswordLoginOptions{
		AccountLimit:               5,
		IPLimit:                    20,
		GlobalLimit:                200,
		Window:                     15 * time.Minute,
		MaxConcurrentVerifications: 4,
	}
}

type AdminPasswordStage string

const (
	// AdminPasswordStageTOTPRequired means the password was valid, but no
	// authenticated session may be issued until a bound TOTP challenge passes.
	AdminPasswordStageTOTPRequired AdminPasswordStage = "TOTP_REQUIRED"
	// AdminPasswordStageMFAEnrollmentRequired prevents an administrator without
	// an active second factor from receiving an authenticated session.
	AdminPasswordStageMFAEnrollmentRequired AdminPasswordStage = "MFA_ENROLLMENT_REQUIRED"
)

type AdminPasswordAuthentication struct {
	UserID            string
	CredentialVersion int64
	Stage             AdminPasswordStage
}

type adminPasswordVerifier func(password []byte, encodedHash string) (bool, error)

// AdminPasswordAuthenticator performs only the password stage. It never resets
// the failure counter and never creates a session: those actions must happen
// only after MFA (or a separately reviewed enrollment flow) completes.
type AdminPasswordAuthenticator struct {
	store             AdminLoginStore
	limiter           AdminLoginRateLimiter
	verify            adminPasswordVerifier
	dummyHash         string
	accountLimit      int64
	ipLimit           int64
	globalLimit       int64
	window            time.Duration
	verificationSlots chan struct{}
}

func NewAdminPasswordAuthenticator(
	store AdminLoginStore,
	limiter AdminLoginRateLimiter,
	options AdminPasswordLoginOptions,
) (*AdminPasswordAuthenticator, error) {
	dummyPassword := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dummyPassword); err != nil {
		return nil, fmt.Errorf(
			"%w: generate dummy password: %v",
			ErrAdminAuthenticationUnavailable,
			err,
		)
	}
	defer wipeLoginBytes(dummyPassword)

	dummyHash, err := HashPassword(dummyPassword)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: build dummy password hash",
			ErrAdminAuthenticationUnavailable,
		)
	}
	return newAdminPasswordAuthenticator(
		store,
		limiter,
		options,
		VerifyPassword,
		dummyHash,
	)
}

func newAdminPasswordAuthenticator(
	store AdminLoginStore,
	limiter AdminLoginRateLimiter,
	options AdminPasswordLoginOptions,
	verify adminPasswordVerifier,
	dummyHash string,
) (*AdminPasswordAuthenticator, error) {
	if store == nil || limiter == nil || verify == nil || strings.TrimSpace(dummyHash) == "" {
		return nil, fmt.Errorf("%w: dependencies are required", ErrInvalidAdminLoginConfig)
	}
	if options.AccountLimit < 1 ||
		options.IPLimit < options.AccountLimit ||
		options.GlobalLimit < options.IPLimit ||
		options.GlobalLimit > maxRateLimitRequests ||
		options.Window < minRateLimitWindow ||
		options.Window > maxRateLimitWindow ||
		options.Window%time.Millisecond != 0 ||
		options.MaxConcurrentVerifications < 1 ||
		options.MaxConcurrentVerifications > 64 {
		return nil, fmt.Errorf("%w: rate-limit policy is invalid", ErrInvalidAdminLoginConfig)
	}
	return &AdminPasswordAuthenticator{
		store:        store,
		limiter:      limiter,
		verify:       verify,
		dummyHash:    dummyHash,
		accountLimit: options.AccountLimit,
		ipLimit:      options.IPLimit,
		globalLimit:  options.GlobalLimit,
		window:       options.Window,
		verificationSlots: make(
			chan struct{},
			options.MaxConcurrentVerifications,
		),
	}, nil
}

// AuthenticatePassword always rate-limits before credential lookup. All
// ordinary credential failures execute the configured verifier and the
// database failure recorder, including unknown, inactive, and locked users.
func (authenticator *AdminPasswordAuthenticator) AuthenticatePassword(
	ctx context.Context,
	identifier string,
	password []byte,
	requestIP netip.Addr,
) (AdminPasswordAuthentication, RateLimitDecision, error) {
	if authenticator == nil || ctx == nil || ctx.Err() != nil {
		return AdminPasswordAuthentication{}, RateLimitDecision{},
			ErrAdminAuthenticationUnavailable
	}

	normalizedIP := requestIP.Unmap()
	if !normalizedIP.IsValid() {
		return AdminPasswordAuthentication{}, RateLimitDecision{},
			ErrAdminAuthenticationUnavailable
	}
	normalizedIdentifier, identifierValid := normalizeAdminLoginIdentifier(identifier)
	rateLimitIdentifier := normalizedIdentifier
	databaseIdentifier := normalizedIdentifier
	if !identifierValid {
		rateLimitIdentifier = dummyAdminLoginIdentifier
		databaseIdentifier = ""
	}

	decision, err := authenticator.limiter.Check(
		ctx,
		RateLimitPolicy{
			Scope:      "login_account",
			Identifier: rateLimitIdentifier,
			Limit:      authenticator.accountLimit,
			Window:     authenticator.window,
		},
		RateLimitPolicy{
			Scope:      "login_ip",
			Identifier: normalizedIP.String(),
			Limit:      authenticator.ipLimit,
			Window:     authenticator.window,
		},
		RateLimitPolicy{
			Scope:      "login_global",
			Identifier: "all",
			Limit:      authenticator.globalLimit,
			Window:     authenticator.window,
		},
	)
	if err != nil {
		return AdminPasswordAuthentication{}, RateLimitDecision{},
			ErrAdminAuthenticationUnavailable
	}
	if !decision.Allowed {
		return AdminPasswordAuthentication{}, decision,
			ErrAdminAuthenticationRateLimited
	}

	credential, err := authenticator.store.LookupAdminLoginCredential(
		ctx,
		databaseIdentifier,
	)
	if err != nil || !validAdminLoginCredential(credential) {
		return AdminPasswordAuthentication{}, decision,
			ErrAdminAuthenticationUnavailable
	}

	select {
	case authenticator.verificationSlots <- struct{}{}:
		defer func() { <-authenticator.verificationSlots }()
	default:
		return AdminPasswordAuthentication{}, decision,
			ErrAdminAuthenticationCapacity
	}

	passwordOversized := len(password) > maxPasswordBytes
	var passwordCopy []byte
	if !passwordOversized {
		passwordCopy = append([]byte(nil), password...)
	}
	defer wipeLoginBytes(passwordCopy)
	hashToVerify := authenticator.dummyHash
	if credential.Status == AdminLoginCredentialFound {
		hashToVerify = credential.PasswordHash
	}
	passwordMatches, verifyErr := authenticator.verify(passwordCopy, hashToVerify)
	if passwordOversized {
		passwordMatches = false
	}
	if verifyErr != nil {
		if errors.Is(verifyErr, ErrInvalidPassword) {
			passwordMatches = false
		} else {
			return AdminPasswordAuthentication{}, decision,
				ErrAdminAuthenticationUnavailable
		}
	}

	if credential.Status != AdminLoginCredentialFound || !passwordMatches {
		failureResult, recordErr := authenticator.store.RecordAdminLoginFailure(
			ctx,
			databaseIdentifier,
			normalizedIP,
		)
		if recordErr != nil || !validAdminLoginFailureResult(failureResult) {
			return AdminPasswordAuthentication{}, decision,
				ErrAdminAuthenticationUnavailable
		}
		return AdminPasswordAuthentication{}, decision,
			ErrAdminAuthenticationFailed
	}

	stage := AdminPasswordStageMFAEnrollmentRequired
	if credential.TwoFactorEnabled {
		stage = AdminPasswordStageTOTPRequired
	}
	return AdminPasswordAuthentication{
		UserID:            credential.UserID,
		CredentialVersion: credential.CredentialVersion,
		Stage:             stage,
	}, decision, nil
}

func normalizeAdminLoginIdentifier(identifier string) (string, bool) {
	if len(identifier) > maxAdminLoginIdentifierBytes || !utf8.ValidString(identifier) {
		return "", false
	}
	normalized := strings.ToLower(strings.TrimSpace(identifier))
	if len(normalized) < 3 || len(normalized) > maxAdminLoginIdentifierBytes {
		return "", false
	}
	for _, character := range normalized {
		if character == 0 || unicode.IsControl(character) || unicode.IsSpace(character) {
			return "", false
		}
	}
	return normalized, true
}

func validAdminLoginCredential(credential AdminLoginCredential) bool {
	switch credential.Status {
	case AdminLoginCredentialFound:
		return isCanonicalUUIDv7(credential.UserID) &&
			credential.PasswordHash != "" &&
			len(credential.PasswordHash) >= 64 &&
			len(credential.PasswordHash) <= 512 &&
			credential.CredentialVersion >= 1
	case AdminLoginCredentialNotFound,
		AdminLoginCredentialInactive,
		AdminLoginCredentialLocked,
		AdminLoginCredentialInvalid:
		return credential.UserID == "" &&
			credential.PasswordHash == "" &&
			!credential.TwoFactorEnabled &&
			credential.CredentialVersion == 0
	default:
		return false
	}
}

func validAdminLoginFailureResult(result AdminLoginFailureResult) bool {
	switch result.Status {
	case AdminLoginFailureRecorded:
		return result.FailedLoginCount >= 1 &&
			result.FailedLoginCount <= 1_000_000 &&
			(result.LockedUntil == nil || result.FailedLoginCount >= 5)
	case AdminLoginFailureLocked:
		return result.FailedLoginCount >= 1 &&
			result.FailedLoginCount <= 1_000_000 &&
			result.LockedUntil != nil
	case AdminLoginFailureInactive,
		AdminLoginFailureNotFound,
		AdminLoginFailureInvalid:
		return result.FailedLoginCount == 0 && result.LockedUntil == nil
	default:
		return false
	}
}

func validAdminLoginSuccessResult(
	result AdminLoginSuccessResult,
	expectedUserID string,
) bool {
	switch result.Status {
	case AdminLoginSuccessRecorded:
		return isCanonicalUUIDv7(result.UserID) && result.UserID == expectedUserID
	case AdminLoginSuccessLocked,
		AdminLoginSuccessInactive,
		AdminLoginSuccessNotFound,
		AdminLoginSuccessInvalid,
		AdminLoginSuccessStale:
		return result.UserID == ""
	default:
		return false
	}
}

func isCanonicalUUIDv7(value string) bool {
	return isCanonicalRFCUUID(value) && value[14] == '7'
}

func wipeLoginBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
