// Package merchantauth authenticates Store API requests signed with an API
// Secret. PostgreSQL remains authoritative for credential eligibility and
// Nonce consumption; Redis is only an optional replay-denial cache.
package merchantauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
)

const (
	APIKeyHeaderName         = "X-API-Key"
	TimestampHeaderName      = "X-Timestamp"
	NonceHeaderName          = "X-Nonce"
	SignatureHeaderName      = "X-Signature"
	IdempotencyHeaderName    = "Idempotency-Key"
	DefaultMaxBodyBytes      = int64(64 << 10)
	DefaultOperationTimeout  = 5 * time.Second
	DefaultCacheTimeout      = 100 * time.Millisecond
	MaxRawRequestTargetBytes = 8 << 10
)

var (
	ErrInvalidConfiguration       = errors.New("invalid merchant API authentication configuration")
	ErrInvalidAuthHeaders         = errors.New("invalid merchant API authentication headers")
	ErrInvalidAuthRequest         = errors.New("invalid merchant API authentication request")
	ErrRequestBodyTooLarge        = errors.New("merchant API request body is too large")
	ErrAuthenticationFailed       = errors.New("merchant API authentication failed")
	ErrPermissionDenied           = errors.New("merchant API permission denied")
	ErrAuthDependencyUnavailable  = errors.New("merchant API authentication dependency unavailable")
	ErrInvalidRepositoryResult    = errors.New("invalid merchant API authentication repository result")
	ErrInvalidReplayCacheArgument = errors.New("invalid merchant API replay cache argument")
)

// RequestEvidence is the exact, bounded evidence authenticated by the service.
// SigningString is a caller-owned mutable buffer and must be wiped after the
// synchronous request finishes.
type RequestEvidence struct {
	KeyID              string
	Method             string
	RawRequestTarget   string
	TimestampText      string
	Timestamp          int64
	Nonce              string
	NonceHash          [sha256.Size]byte
	Signature          [sha256.Size]byte
	SignatureCanonical bool
	IdempotencyKeyHash [sha256.Size]byte
	BodySHA256         [sha256.Size]byte
	SigningString      []byte
	ClientIP           netip.Addr
}

// CredentialCandidate is returned by the narrow PostgreSQL credential lookup.
// Secret material must be present only when Found and Eligible are both true.
type CredentialCandidate struct {
	Found           bool
	Eligible        bool
	APIKeyID        string
	MerchantID      string
	StoreID         string
	APIKeyVersion   int64
	MerchantVersion int64
	StoreVersion    int64
	KeyID           string
	Permissions     []string
	Envelope        apikey.SecretEnvelope
}

type LookupCommand struct {
	KeyID            string
	ClientIP         netip.Addr
	RequestTimestamp int64
}

type ConsumeNonceCommand struct {
	APIKeyID           string
	MerchantID         string
	StoreID            string
	APIKeyVersion      int64
	MerchantVersion    int64
	StoreVersion       int64
	KeyID              string
	ClientIP           netip.Addr
	RequestTimestamp   int64
	RequiredPermission string
	NonceHash          [sha256.Size]byte
}

type ConsumeNonceStatus string

const (
	ConsumeNonceStatusConsumed   ConsumeNonceStatus = "CONSUMED"
	ConsumeNonceStatusReplay     ConsumeNonceStatus = "REPLAYED"
	ConsumeNonceStatusIneligible ConsumeNonceStatus = "INELIGIBLE"
	ConsumeNonceStatusForbidden  ConsumeNonceStatus = "FORBIDDEN"
)

type ConsumeNonceResult struct {
	Status    ConsumeNonceStatus
	CreatedAt time.Time
	ExpiresAt time.Time
}

// CredentialRepository is deliberately limited to the two SECURITY DEFINER
// operations needed by authentication. It must never expose a table-wide API
// Secret query.
type CredentialRepository interface {
	LookupCredential(
		context.Context,
		LookupCommand,
	) (CredentialCandidate, error)
	ConsumeNonce(
		context.Context,
		ConsumeNonceCommand,
	) (ConsumeNonceResult, error)
}

// SecretMAC is implemented by apikey.SecretKeyring. Authentication never asks
// for a plaintext Secret.
type SecretMAC interface {
	ComputeHMAC(
		apikey.SecretEnvelope,
		apikey.SecretBinding,
		[]byte,
	) ([]byte, error)
	ComputeDummyHMAC([]byte) ([]byte, error)
}

// NonceReplayCache is an optional, non-authoritative accelerator. A miss or
// any cache error must fall through to PostgreSQL.
type NonceReplayCache interface {
	Seen(
		context.Context,
		string,
		[sha256.Size]byte,
	) (bool, error)
	Remember(
		context.Context,
		string,
		[sha256.Size]byte,
		time.Time,
	) error
}

// ClientIPResolver must return an address installed by a trusted transport
// adapter. Implementations must not trust request forwarding headers directly.
type ClientIPResolver interface {
	ResolveMerchantClientIP(*http.Request) (netip.Addr, error)
}

type Principal struct {
	APIKeyID        string
	MerchantID      string
	StoreID         string
	KeyID           string
	APIKeyVersion   int64
	MerchantVersion int64
	StoreVersion    int64
	Permissions     []string
}

// AuthenticatedRequest is the sanitized request context exposed to business
// handlers. It deliberately excludes raw credential carriers and signatures.
type AuthenticatedRequest struct {
	Principal          Principal
	IdempotencyKeyHash [sha256.Size]byte
	BodySHA256         [sha256.Size]byte
	ClientIP           netip.Addr
}

type authenticatedRequestContextKey struct{}

func withAuthenticatedRequest(
	ctx context.Context,
	authenticated AuthenticatedRequest,
) context.Context {
	authenticated.Principal.Permissions = append(
		[]string(nil),
		authenticated.Principal.Permissions...,
	)
	return context.WithValue(
		ctx,
		authenticatedRequestContextKey{},
		authenticated,
	)
}

// AuthenticatedRequestFromContext returns a defensive copy of the sanitized
// authentication result.
func AuthenticatedRequestFromContext(
	ctx context.Context,
) (AuthenticatedRequest, bool) {
	if ctx == nil {
		return AuthenticatedRequest{}, false
	}
	authenticated, ok := ctx.Value(
		authenticatedRequestContextKey{},
	).(AuthenticatedRequest)
	if !ok {
		return AuthenticatedRequest{}, false
	}
	authenticated.Principal.Permissions = append(
		[]string(nil),
		authenticated.Principal.Permissions...,
	)
	return authenticated, true
}

type AuthenticatorOptions struct {
	CacheTimeout time.Duration
}

type HTTPOptions struct {
	MaxBodyBytes     int64
	OperationTimeout time.Duration
}

type HTTPRoutePolicy struct {
	Method             string
	ExactPath          string
	AllowQuery         bool
	RequiredPermission string
}
