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
	// RefreshTokenPrefix identifies the only refresh-token carrier version
	// accepted by this package.
	RefreshTokenPrefix = "w2c_rt_1_"

	// RefreshTokenEntropySize provides 256 bits of entropy per token.
	RefreshTokenEntropySize = 32

	refreshTokenEncodedEntropySize = (RefreshTokenEntropySize*8 + 5) / 6

	// RefreshTokenLength is the exact byte length of a canonical carrier.
	RefreshTokenLength = len(RefreshTokenPrefix) + refreshTokenEncodedEntropySize

	// MaxRefreshTokenLength is intentionally equal to RefreshTokenLength.
	// Refresh tokens have no optional or extensible suffix.
	MaxRefreshTokenLength = RefreshTokenLength

	// This carrier uses an unavailable version so its digest cannot be the
	// digest of a syntactically valid token, absent a SHA-256 collision.
	refreshTokenDummyCarrier = "w2c_rt_0_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

var (
	// ErrInvalidRefreshToken deliberately does not distinguish malformed token
	// lengths, prefixes, encodings, or characters.
	ErrInvalidRefreshToken = errors.New("invalid refresh token")

	// ErrRefreshTokenEntropy deliberately hides errors produced by an entropy
	// reader. A caller-supplied reader must not be able to leak sensitive data
	// through an error returned by this package.
	ErrRefreshTokenEntropy = errors.New("refresh token entropy unavailable")
)

// GenerateRefreshToken creates a refresh-token carrier with crypto/rand and
// returns both the plaintext carrier and its database-safe SHA-256 digest.
//
// The carrier is returned as a string because it is intended for a secure,
// HTTP-only cookie. Go strings cannot be wiped, so callers must keep its
// lifetime and exposure as narrow as possible.
func GenerateRefreshToken() (string, [sha256.Size]byte, error) {
	return GenerateRefreshTokenWithEntropy(rand.Reader)
}

// GenerateRefreshTokenWithEntropy is equivalent to GenerateRefreshToken but
// accepts an entropy source for deterministic and failure-path testing.
// Production callers should use GenerateRefreshToken.
func GenerateRefreshTokenWithEntropy(entropy io.Reader) (string, [sha256.Size]byte, error) {
	var (
		randomBytes  [RefreshTokenEntropySize]byte
		encodedBytes [refreshTokenEncodedEntropySize]byte
		carrierBytes [RefreshTokenLength]byte
	)
	defer wipeRefreshTokenBytes(randomBytes[:])
	defer wipeRefreshTokenBytes(encodedBytes[:])
	defer wipeRefreshTokenBytes(carrierBytes[:])

	if isNilAuthValue(entropy) {
		return "", [sha256.Size]byte{}, ErrRefreshTokenEntropy
	}
	if _, err := io.ReadFull(entropy, randomBytes[:]); err != nil {
		return "", [sha256.Size]byte{}, ErrRefreshTokenEntropy
	}

	base64.RawURLEncoding.Encode(encodedBytes[:], randomBytes[:])
	copy(carrierBytes[:], RefreshTokenPrefix)
	copy(carrierBytes[len(RefreshTokenPrefix):], encodedBytes[:])

	digest := sha256.Sum256(carrierBytes[:])
	return string(carrierBytes[:]), digest, nil
}

// HashRefreshToken strictly validates a carrier and returns its SHA-256
// database digest. The digest is stable and can be compared to a stored digest
// without retaining the plaintext token.
//
// Malformed input still goes through fixed-size normalization, decoding,
// canonicalization, and hashing. It returns the digest of a fixed unavailable
// dummy carrier together with ErrInvalidRefreshToken. Callers should perform a
// database lookup with the returned digest before returning a generic
// authentication failure, so malformed and unknown well-formed tokens follow
// the same external request path.
func HashRefreshToken(carrier string) ([sha256.Size]byte, error) {
	digest, valid := parseAndHashRefreshToken(carrier)
	if valid != 1 {
		return digest, ErrInvalidRefreshToken
	}
	return digest, nil
}

func parseAndHashRefreshToken(carrier string) ([sha256.Size]byte, int) {
	var (
		normalized [RefreshTokenLength]byte
		decoded    [RefreshTokenEntropySize]byte
		canonical  [refreshTokenEncodedEntropySize]byte
		hashInput  [RefreshTokenLength]byte
	)
	defer wipeRefreshTokenBytes(normalized[:])
	defer wipeRefreshTokenBytes(decoded[:])
	defer wipeRefreshTokenBytes(canonical[:])
	defer wipeRefreshTokenBytes(hashInput[:])

	copy(normalized[:], refreshTokenDummyCarrier)
	copy(normalized[:], carrier)

	valid := constantTimeLengthEqual(len(carrier), RefreshTokenLength)
	valid &= subtle.ConstantTimeCompare(
		normalized[:len(RefreshTokenPrefix)],
		[]byte(RefreshTokenPrefix),
	)
	for _, value := range normalized[len(RefreshTokenPrefix):] {
		valid &= constantTimeRawBase64URLByte(value)
	}

	decodedLength, decodeErr := base64.RawURLEncoding.Strict().Decode(
		decoded[:],
		normalized[len(RefreshTokenPrefix):],
	)
	decodeValid := 0
	if decodeErr == nil {
		decodeValid = constantTimeLengthEqual(decodedLength, RefreshTokenEntropySize)
	}
	valid &= decodeValid

	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	valid &= subtle.ConstantTimeCompare(
		normalized[len(RefreshTokenPrefix):],
		canonical[:],
	)

	copy(hashInput[:], refreshTokenDummyCarrier)
	subtle.ConstantTimeCopy(valid, hashInput[:], normalized[:])
	return sha256.Sum256(hashInput[:]), valid
}

func constantTimeLengthEqual(actual, expected int) int {
	difference := uint64(actual) ^ uint64(expected)
	return int(1 ^ ((difference | -difference) >> 63))
}

func constantTimeRawBase64URLByte(value byte) int {
	upper := subtle.ConstantTimeLessOrEq(int('A'), int(value)) &
		subtle.ConstantTimeLessOrEq(int(value), int('Z'))
	lower := subtle.ConstantTimeLessOrEq(int('a'), int(value)) &
		subtle.ConstantTimeLessOrEq(int(value), int('z'))
	digit := subtle.ConstantTimeLessOrEq(int('0'), int(value)) &
		subtle.ConstantTimeLessOrEq(int(value), int('9'))
	dash := subtle.ConstantTimeByteEq(value, '-')
	underscore := subtle.ConstantTimeByteEq(value, '_')
	return upper | lower | digit | dash | underscore
}

func wipeRefreshTokenBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
