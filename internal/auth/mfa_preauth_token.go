package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
)

const (
	// AdminMFAPreauthTokenPrefix identifies the only browser carrier version
	// accepted for the password-to-TOTP transition.
	AdminMFAPreauthTokenPrefix = "w2c_pa_1_"

	// AdminMFAPreauthTokenEntropySize provides 256 bits of entropy.
	AdminMFAPreauthTokenEntropySize = 32

	adminMFAPreauthEncodedEntropySize = (AdminMFAPreauthTokenEntropySize*8 + 5) / 6

	// AdminMFAPreauthTokenLength is the exact canonical carrier length.
	AdminMFAPreauthTokenLength = len(AdminMFAPreauthTokenPrefix) +
		adminMFAPreauthEncodedEntropySize

	// AdminMFAClientBindingTokenPrefix identifies the independent secret that
	// must be carried only in a Secure, HttpOnly, SameSite=Strict cookie.
	AdminMFAClientBindingTokenPrefix = "w2c_cb_1_"

	AdminMFAClientBindingTokenEntropySize = 32

	adminMFAClientBindingEncodedEntropySize = (AdminMFAClientBindingTokenEntropySize*8 + 5) / 6

	AdminMFAClientBindingTokenLength = len(AdminMFAClientBindingTokenPrefix) +
		adminMFAClientBindingEncodedEntropySize
)

var (
	// ErrInvalidAdminMFAPreauthToken deliberately covers every malformed
	// prefix, length, encoding, and canonicalization failure.
	ErrInvalidAdminMFAPreauthToken = errors.New(
		"invalid administrator MFA pre-auth token",
	)

	// ErrAdminMFAPreauthTokenEntropy hides entropy-reader implementation
	// errors and prevents an injected reader from returning sensitive text.
	ErrAdminMFAPreauthTokenEntropy = errors.New(
		"administrator MFA pre-auth token entropy unavailable",
	)

	ErrInvalidAdminMFAClientBindingToken = errors.New(
		"invalid administrator MFA client-binding token",
	)
	ErrAdminMFAClientBindingTokenEntropy = errors.New(
		"administrator MFA client-binding token entropy unavailable",
	)
)

// AdminMFAClientBindingHash binds a pre-auth carrier to an independent,
// high-entropy browser cookie secret. PostgreSQL receives only this digest.
type AdminMFAClientBindingHash [sha256.Size]byte

// GenerateAdminMFAClientBindingToken creates the independent high-entropy
// browser-cookie secret and its database digest. It must never share carrier
// bytes with the pre-auth token.
func GenerateAdminMFAClientBindingToken() (
	string,
	AdminMFAClientBindingHash,
	error,
) {
	return GenerateAdminMFAClientBindingTokenWithEntropy(rand.Reader)
}

func GenerateAdminMFAClientBindingTokenWithEntropy(
	entropy io.Reader,
) (
	string,
	AdminMFAClientBindingHash,
	error,
) {
	var (
		randomBytes  [AdminMFAClientBindingTokenEntropySize]byte
		encodedBytes [adminMFAClientBindingEncodedEntropySize]byte
		carrierBytes [AdminMFAClientBindingTokenLength]byte
	)
	defer wipeAdminMFAPreauthBytes(randomBytes[:])
	defer wipeAdminMFAPreauthBytes(encodedBytes[:])
	defer wipeAdminMFAPreauthBytes(carrierBytes[:])

	if isNilAuthValue(entropy) {
		return "", AdminMFAClientBindingHash{},
			ErrAdminMFAClientBindingTokenEntropy
	}
	if _, err := io.ReadFull(entropy, randomBytes[:]); err != nil {
		return "", AdminMFAClientBindingHash{},
			ErrAdminMFAClientBindingTokenEntropy
	}

	base64.RawURLEncoding.Encode(encodedBytes[:], randomBytes[:])
	copy(carrierBytes[:], AdminMFAClientBindingTokenPrefix)
	copy(
		carrierBytes[len(AdminMFAClientBindingTokenPrefix):],
		encodedBytes[:],
	)
	digest := sha256.Sum256(carrierBytes[:])
	return string(carrierBytes[:]), AdminMFAClientBindingHash(digest), nil
}

// HashAdminMFAClientBindingToken strictly validates the cookie carrier.
// Invalid input returns the reserved all-zero digest for a uniform DB lookup.
func HashAdminMFAClientBindingToken(
	carrier string,
) (AdminMFAClientBindingHash, error) {
	digest, valid := parseAndHashAdminMFAClientBindingToken(carrier)
	if valid != 1 {
		return AdminMFAClientBindingHash{},
			ErrInvalidAdminMFAClientBindingToken
	}
	return digest, nil
}

func parseAndHashAdminMFAClientBindingToken(
	carrier string,
) (AdminMFAClientBindingHash, int) {
	var (
		normalized [AdminMFAClientBindingTokenLength]byte
		decoded    [AdminMFAClientBindingTokenEntropySize]byte
		canonical  [adminMFAClientBindingEncodedEntropySize]byte
	)
	defer wipeAdminMFAPreauthBytes(normalized[:])
	defer wipeAdminMFAPreauthBytes(decoded[:])
	defer wipeAdminMFAPreauthBytes(canonical[:])

	valid := constantTimeLengthEqual(
		len(carrier),
		AdminMFAClientBindingTokenLength,
	)
	copy(normalized[:], carrier)
	valid &= subtle.ConstantTimeCompare(
		normalized[:len(AdminMFAClientBindingTokenPrefix)],
		[]byte(AdminMFAClientBindingTokenPrefix),
	)
	for _, value := range normalized[len(AdminMFAClientBindingTokenPrefix):] {
		valid &= constantTimeRawBase64URLByte(value)
	}

	decodedLength, decodeErr := base64.RawURLEncoding.Strict().Decode(
		decoded[:],
		normalized[len(AdminMFAClientBindingTokenPrefix):],
	)
	decodeValid := 0
	if decodeErr == nil {
		decodeValid = constantTimeLengthEqual(
			decodedLength,
			AdminMFAClientBindingTokenEntropySize,
		)
	}
	valid &= decodeValid

	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	valid &= subtle.ConstantTimeCompare(
		normalized[len(AdminMFAClientBindingTokenPrefix):],
		canonical[:],
	)

	digest := sha256.Sum256(normalized[:])
	var selected AdminMFAClientBindingHash
	subtle.ConstantTimeCopy(valid, selected[:], digest[:])
	return selected, valid
}

// GenerateAdminMFAPreauthToken creates a one-time browser carrier and its
// database-safe SHA-256 digest. Only the digest may be persisted.
//
// The carrier is a string because the future HTTP layer will return it in the
// response body or a dedicated header. It must never enter a URL or cookie.
// Strings cannot be wiped, so callers must keep it out of logs and minimize
// its lifetime.
func GenerateAdminMFAPreauthToken() (
	string,
	[sha256.Size]byte,
	error,
) {
	return GenerateAdminMFAPreauthTokenWithEntropy(rand.Reader)
}

// GenerateAdminMFAPreauthTokenWithEntropy is the deterministic-test variant.
// Production callers must use GenerateAdminMFAPreauthToken.
func GenerateAdminMFAPreauthTokenWithEntropy(
	entropy io.Reader,
) (
	string,
	[sha256.Size]byte,
	error,
) {
	var (
		randomBytes  [AdminMFAPreauthTokenEntropySize]byte
		encodedBytes [adminMFAPreauthEncodedEntropySize]byte
		carrierBytes [AdminMFAPreauthTokenLength]byte
	)
	defer wipeAdminMFAPreauthBytes(randomBytes[:])
	defer wipeAdminMFAPreauthBytes(encodedBytes[:])
	defer wipeAdminMFAPreauthBytes(carrierBytes[:])

	if isNilAuthValue(entropy) {
		return "", [sha256.Size]byte{}, ErrAdminMFAPreauthTokenEntropy
	}
	if _, err := io.ReadFull(entropy, randomBytes[:]); err != nil {
		return "", [sha256.Size]byte{}, ErrAdminMFAPreauthTokenEntropy
	}

	base64.RawURLEncoding.Encode(encodedBytes[:], randomBytes[:])
	copy(carrierBytes[:], AdminMFAPreauthTokenPrefix)
	copy(
		carrierBytes[len(AdminMFAPreauthTokenPrefix):],
		encodedBytes[:],
	)

	digest := sha256.Sum256(carrierBytes[:])
	return string(carrierBytes[:]), digest, nil
}

// HashAdminMFAPreauthToken validates and hashes a canonical carrier.
//
// Invalid input returns an all-zero digest plus a uniform error. The database
// constraint forbids storing that digest, so callers can still perform the
// same lookup path without any malformed carrier matching a real challenge.
func HashAdminMFAPreauthToken(
	carrier string,
) ([sha256.Size]byte, error) {
	digest, valid := parseAndHashAdminMFAPreauthToken(carrier)
	if valid != 1 {
		return [sha256.Size]byte{}, ErrInvalidAdminMFAPreauthToken
	}
	return digest, nil
}

func parseAndHashAdminMFAPreauthToken(
	carrier string,
) ([sha256.Size]byte, int) {
	var (
		normalized [AdminMFAPreauthTokenLength]byte
		decoded    [AdminMFAPreauthTokenEntropySize]byte
		canonical  [adminMFAPreauthEncodedEntropySize]byte
	)
	defer wipeAdminMFAPreauthBytes(normalized[:])
	defer wipeAdminMFAPreauthBytes(decoded[:])
	defer wipeAdminMFAPreauthBytes(canonical[:])

	valid := constantTimeLengthEqual(
		len(carrier),
		AdminMFAPreauthTokenLength,
	)
	copy(normalized[:], carrier)
	valid &= subtle.ConstantTimeCompare(
		normalized[:len(AdminMFAPreauthTokenPrefix)],
		[]byte(AdminMFAPreauthTokenPrefix),
	)
	for _, value := range normalized[len(AdminMFAPreauthTokenPrefix):] {
		valid &= constantTimeRawBase64URLByte(value)
	}

	decodedLength, decodeErr := base64.RawURLEncoding.Strict().Decode(
		decoded[:],
		normalized[len(AdminMFAPreauthTokenPrefix):],
	)
	decodeValid := 0
	if decodeErr == nil {
		decodeValid = constantTimeLengthEqual(
			decodedLength,
			AdminMFAPreauthTokenEntropySize,
		)
	}
	valid &= decodeValid

	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	valid &= subtle.ConstantTimeCompare(
		normalized[len(AdminMFAPreauthTokenPrefix):],
		canonical[:],
	)

	digest := sha256.Sum256(normalized[:])
	var selected [sha256.Size]byte
	subtle.ConstantTimeCopy(valid, selected[:], digest[:])
	return selected, valid
}

func validAdminMFAPreauthDigest(digest [sha256.Size]byte) bool {
	var zero [sha256.Size]byte
	return subtle.ConstantTimeCompare(digest[:], zero[:]) != 1
}

func validAdminMFAClientBindingHash(
	digest AdminMFAClientBindingHash,
) bool {
	var zero AdminMFAClientBindingHash
	return subtle.ConstantTimeCompare(digest[:], zero[:]) != 1
}

func wipeAdminMFAPreauthBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
