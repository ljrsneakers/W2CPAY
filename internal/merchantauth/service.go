package merchantauth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"reflect"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
)

type Authenticator struct {
	repository   CredentialRepository
	secrets      SecretMAC
	cache        NonceReplayCache
	cacheTimeout time.Duration
}

func NewAuthenticator(
	repository CredentialRepository,
	secrets SecretMAC,
	cache NonceReplayCache,
	options AuthenticatorOptions,
) (*Authenticator, error) {
	if isNilDependency(repository) || isNilDependency(secrets) {
		return nil, ErrInvalidConfiguration
	}
	if options.CacheTimeout == 0 {
		options.CacheTimeout = DefaultCacheTimeout
	}
	if options.CacheTimeout < 10*time.Millisecond ||
		options.CacheTimeout > time.Second {
		return nil, ErrInvalidConfiguration
	}
	if cache != nil && isNilDependency(cache) {
		return nil, ErrInvalidConfiguration
	}
	return &Authenticator{
		repository:   repository,
		secrets:      secrets,
		cache:        cache,
		cacheTimeout: options.CacheTimeout,
	}, nil
}

// Authenticate performs exactly one real-or-dummy HMAC. PostgreSQL lookup and
// consume failures are dependency failures; they are never disguised as an
// invalid credential.
func (authenticator *Authenticator) Authenticate(
	ctx context.Context,
	evidence RequestEvidence,
	requiredPermission string,
) (Principal, error) {
	if authenticator == nil ||
		ctx == nil ||
		ctx.Err() != nil ||
		!validRequestEvidence(evidence) ||
		!validPermission(requiredPermission) {
		return Principal{}, ErrAuthDependencyUnavailable
	}

	candidate, err := authenticator.repository.LookupCredential(
		ctx,
		LookupCommand{
			KeyID:            evidence.KeyID,
			ClientIP:         evidence.ClientIP,
			RequestTimestamp: evidence.Timestamp,
		},
	)
	if err != nil || ctx.Err() != nil {
		return Principal{}, ErrAuthDependencyUnavailable
	}
	if !validCredentialCandidate(candidate, evidence.KeyID) {
		return Principal{}, ErrAuthDependencyUnavailable
	}

	var computed []byte
	if candidate.Eligible {
		computed, err = authenticator.secrets.ComputeHMAC(
			candidate.Envelope,
			apikey.SecretBinding{
				MerchantID: candidate.MerchantID,
				StoreID:    candidate.StoreID,
				APIKeyID:   candidate.APIKeyID,
				KeyID:      candidate.KeyID,
			},
			evidence.SigningString,
		)
	} else {
		computed, err = authenticator.secrets.ComputeDummyHMAC(
			evidence.SigningString,
		)
	}
	if err != nil || len(computed) != sha256.Size {
		wipeBytes(computed)
		return Principal{}, ErrAuthDependencyUnavailable
	}
	macEqual := hmac.Equal(computed, evidence.Signature[:])
	signatureValid := evidence.SignatureCanonical && macEqual
	wipeBytes(computed)
	if !candidate.Eligible || !signatureValid {
		return Principal{}, ErrAuthenticationFailed
	}

	if authenticator.cache != nil {
		cacheCtx, cancel := context.WithTimeout(
			ctx,
			authenticator.cacheTimeout,
		)
		seen, cacheErr := authenticator.cache.Seen(
			cacheCtx,
			candidate.APIKeyID,
			evidence.NonceHash,
		)
		cancel()
		if cacheErr == nil && seen {
			return Principal{}, ErrAuthenticationFailed
		}
	}

	consumeResult, err := authenticator.repository.ConsumeNonce(
		ctx,
		ConsumeNonceCommand{
			APIKeyID:           candidate.APIKeyID,
			MerchantID:         candidate.MerchantID,
			StoreID:            candidate.StoreID,
			APIKeyVersion:      candidate.APIKeyVersion,
			MerchantVersion:    candidate.MerchantVersion,
			StoreVersion:       candidate.StoreVersion,
			KeyID:              candidate.KeyID,
			ClientIP:           evidence.ClientIP,
			RequestTimestamp:   evidence.Timestamp,
			RequiredPermission: requiredPermission,
			NonceHash:          evidence.NonceHash,
		},
	)
	if err != nil || ctx.Err() != nil {
		return Principal{}, ErrAuthDependencyUnavailable
	}
	if !validConsumeNonceResult(consumeResult) {
		return Principal{}, ErrAuthDependencyUnavailable
	}

	switch consumeResult.Status {
	case ConsumeNonceStatusConsumed:
		authenticator.rememberNonce(
			ctx,
			candidate.APIKeyID,
			evidence.NonceHash,
			consumeResult.ExpiresAt,
		)
		if !containsPermission(
			candidate.Permissions,
			requiredPermission,
		) {
			return Principal{}, ErrAuthDependencyUnavailable
		}
		return principalFromCandidate(candidate), nil
	case ConsumeNonceStatusForbidden:
		// PostgreSQL consumes the Nonce before returning FORBIDDEN.
		authenticator.rememberNonce(
			ctx,
			candidate.APIKeyID,
			evidence.NonceHash,
			consumeResult.ExpiresAt,
		)
		return Principal{}, ErrPermissionDenied
	case ConsumeNonceStatusReplay:
		// A replay result may include the authoritative expiry, allowing a
		// cold Redis cache to be warmed without making Redis authoritative.
		authenticator.rememberNonce(
			ctx,
			candidate.APIKeyID,
			evidence.NonceHash,
			consumeResult.ExpiresAt,
		)
		return Principal{}, ErrAuthenticationFailed
	case ConsumeNonceStatusIneligible:
		return Principal{}, ErrAuthenticationFailed
	default:
		return Principal{}, ErrAuthDependencyUnavailable
	}
}

func (authenticator *Authenticator) rememberNonce(
	ctx context.Context,
	apiKeyID string,
	nonceHash [sha256.Size]byte,
	expiresAt time.Time,
) {
	if authenticator == nil ||
		authenticator.cache == nil ||
		expiresAt.IsZero() {
		return
	}
	cacheCtx, cancel := context.WithTimeout(
		ctx,
		authenticator.cacheTimeout,
	)
	_ = authenticator.cache.Remember(
		cacheCtx,
		apiKeyID,
		nonceHash,
		expiresAt,
	)
	cancel()
}

func principalFromCandidate(candidate CredentialCandidate) Principal {
	return Principal{
		APIKeyID:        candidate.APIKeyID,
		MerchantID:      candidate.MerchantID,
		StoreID:         candidate.StoreID,
		KeyID:           candidate.KeyID,
		APIKeyVersion:   candidate.APIKeyVersion,
		MerchantVersion: candidate.MerchantVersion,
		StoreVersion:    candidate.StoreVersion,
		Permissions: append(
			[]string(nil),
			candidate.Permissions...,
		),
	}
}

func validRequestEvidence(evidence RequestEvidence) bool {
	if !validPublicKeyID(evidence.KeyID) ||
		evidence.Method == "" ||
		evidence.Method != strings.ToUpper(evidence.Method) ||
		!validRawRequestTargetSyntax(evidence.RawRequestTarget) ||
		evidence.Timestamp < 1 ||
		evidence.TimestampText !=
			strings.TrimSpace(evidence.TimestampText) ||
		evidence.Nonce == "" ||
		len(evidence.SigningString) == 0 ||
		!evidence.ClientIP.IsValid() ||
		evidence.ClientIP.IsUnspecified() ||
		evidence.ClientIP.Zone() != "" {
		return false
	}
	timestamp, ok := parseCanonicalTimestamp(evidence.TimestampText)
	if !ok || timestamp != evidence.Timestamp {
		return false
	}
	nonceHash, ok := parseAndHashCanonicalNonce(evidence.Nonce)
	if !ok || !hmac.Equal(nonceHash[:], evidence.NonceHash[:]) {
		return false
	}
	expectedSigningString := buildSigningString(
		evidence.Method,
		evidence.RawRequestTarget,
		evidence.TimestampText,
		evidence.Nonce,
		evidence.BodySHA256,
	)
	validSigningString := bytes.Equal(
		expectedSigningString,
		evidence.SigningString,
	)
	wipeBytes(expectedSigningString)
	return validSigningString
}

func validCredentialCandidate(
	candidate CredentialCandidate,
	requestKeyID string,
) bool {
	if !candidate.Found {
		return !candidate.Eligible &&
			candidate.APIKeyID == "" &&
			candidate.MerchantID == "" &&
			candidate.StoreID == "" &&
			candidate.APIKeyVersion == 0 &&
			candidate.MerchantVersion == 0 &&
			candidate.StoreVersion == 0 &&
			candidate.KeyID == "" &&
			candidate.Permissions == nil &&
			emptyEnvelope(candidate.Envelope)
	}
	if !candidate.Eligible {
		return candidate.APIKeyID == "" &&
			candidate.MerchantID == "" &&
			candidate.StoreID == "" &&
			candidate.APIKeyVersion == 0 &&
			candidate.MerchantVersion == 0 &&
			candidate.StoreVersion == 0 &&
			candidate.KeyID == "" &&
			candidate.Permissions == nil &&
			emptyEnvelope(candidate.Envelope)
	}
	if candidate.APIKeyID == "" ||
		candidate.MerchantID == "" ||
		candidate.StoreID == "" ||
		candidate.APIKeyVersion < 1 ||
		candidate.MerchantVersion < 1 ||
		candidate.StoreVersion < 1 ||
		candidate.KeyID != requestKeyID ||
		!validPublicKeyID(candidate.KeyID) ||
		len(candidate.Permissions) == 0 ||
		candidate.Envelope.EnvelopeVersion !=
			apikey.SecretEnvelopeVersion ||
		candidate.Envelope.KeyVersion < 1 ||
		len(candidate.Envelope.Ciphertext) == 0 ||
		len(candidate.Envelope.Nonce) != apikey.SecretNonceSize {
		return false
	}
	seen := make(map[string]struct{}, len(candidate.Permissions))
	for _, permission := range candidate.Permissions {
		if !validPermission(permission) {
			return false
		}
		if _, duplicate := seen[permission]; duplicate {
			return false
		}
		seen[permission] = struct{}{}
	}
	return true
}

func emptyEnvelope(envelope apikey.SecretEnvelope) bool {
	return envelope.Ciphertext == nil &&
		envelope.Nonce == nil &&
		envelope.EnvelopeVersion == 0 &&
		envelope.KeyVersion == 0
}

func validPermission(permission string) bool {
	if len(permission) < 3 || len(permission) > 96 {
		return false
	}
	separatorSeen := false
	for index := 0; index < len(permission); index++ {
		character := permission[index]
		if character == '.' {
			if index == 0 ||
				index == len(permission)-1 ||
				permission[index-1] == '.' {
				return false
			}
			separatorSeen = true
			continue
		}
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') &&
			character != '_' {
			return false
		}
	}
	return separatorSeen
}

func containsPermission(permissions []string, required string) bool {
	for _, permission := range permissions {
		if permission == required {
			return true
		}
	}
	return false
}

func validConsumeNonceResult(result ConsumeNonceResult) bool {
	switch result.Status {
	case ConsumeNonceStatusConsumed,
		ConsumeNonceStatusForbidden,
		ConsumeNonceStatusReplay:
		return !result.CreatedAt.IsZero() &&
			!result.ExpiresAt.IsZero() &&
			result.ExpiresAt.After(result.CreatedAt)
	case ConsumeNonceStatusIneligible:
		return result.CreatedAt.IsZero() && result.ExpiresAt.IsZero()
	default:
		return false
	}
}

func isNilDependency(dependency any) bool {
	if dependency == nil {
		return true
	}
	value := reflect.ValueOf(dependency)
	switch value.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
