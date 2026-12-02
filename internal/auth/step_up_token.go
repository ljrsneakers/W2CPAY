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
	// AdminStepUpChallengeTokenPrefix identifies the one-time carrier used to
	// continue an administrator step-up verification flow.
	AdminStepUpChallengeTokenPrefix = "w2c_stc_1_"

	// AdminStepUpBrowserBindingTokenPrefix identifies the independent secret
	// carried only in a Secure, HttpOnly, SameSite=Strict browser cookie.
	AdminStepUpBrowserBindingTokenPrefix = "w2c_stb_1_"

	// AdminStepUpProofTokenPrefix identifies a short-lived, action-bound proof
	// issued only after successful step-up verification.
	AdminStepUpProofTokenPrefix = "w2c_stp_1_"

	// Every step-up carrier contains 256 bits of independent entropy.
	AdminStepUpChallengeTokenEntropySize      = 32
	AdminStepUpBrowserBindingTokenEntropySize = 32
	AdminStepUpProofTokenEntropySize          = 32

	adminStepUpTokenEntropySize        = 32
	adminStepUpTokenEncodedEntropySize = (adminStepUpTokenEntropySize*8 + 5) / 6
	adminStepUpTokenPrefixSize         = len(AdminStepUpChallengeTokenPrefix)
	adminStepUpTokenLength             = adminStepUpTokenPrefixSize + adminStepUpTokenEncodedEntropySize

	// The three versioned prefixes deliberately have equal lengths so every
	// carrier follows the same fixed-size validation path.
	AdminStepUpChallengeTokenLength      = adminStepUpTokenLength
	AdminStepUpBrowserBindingTokenLength = adminStepUpTokenLength
	AdminStepUpProofTokenLength          = adminStepUpTokenLength
)

var (
	// Invalid-carrier errors deliberately do not distinguish malformed
	// lengths, versions, encodings, characters, or canonicalization failures.
	ErrInvalidAdminStepUpChallengeToken = errors.New(
		"invalid administrator step-up challenge token",
	)
	ErrInvalidAdminStepUpBrowserBindingToken = errors.New(
		"invalid administrator step-up browser-binding token",
	)
	ErrInvalidAdminStepUpProofToken = errors.New(
		"invalid administrator step-up proof token",
	)

	// Entropy errors hide the underlying reader error so injected readers
	// cannot leak sensitive implementation details through this package.
	ErrAdminStepUpChallengeTokenEntropy = errors.New(
		"administrator step-up challenge token entropy unavailable",
	)
	ErrAdminStepUpBrowserBindingTokenEntropy = errors.New(
		"administrator step-up browser-binding token entropy unavailable",
	)
	ErrAdminStepUpProofTokenEntropy = errors.New(
		"administrator step-up proof token entropy unavailable",
	)
)

// GenerateAdminStepUpChallengeToken creates a one-time challenge carrier and
// its database-safe SHA-256 digest. Only the digest may be persisted.
func GenerateAdminStepUpChallengeToken() (
	string,
	[sha256.Size]byte,
	error,
) {
	return GenerateAdminStepUpChallengeTokenWithEntropy(rand.Reader)
}

// GenerateAdminStepUpChallengeTokenWithEntropy is the deterministic-test
// variant. Production callers must use GenerateAdminStepUpChallengeToken.
func GenerateAdminStepUpChallengeTokenWithEntropy(
	entropy io.Reader,
) (
	string,
	[sha256.Size]byte,
	error,
) {
	return generateAdminStepUpTokenWithEntropy(
		entropy,
		AdminStepUpChallengeTokenPrefix,
		ErrAdminStepUpChallengeTokenEntropy,
	)
}

// HashAdminStepUpChallengeToken strictly validates and hashes a canonical
// challenge carrier. Malformed input returns an all-zero digest and one
// uniform error.
func HashAdminStepUpChallengeToken(
	carrier string,
) ([sha256.Size]byte, error) {
	return hashAdminStepUpToken(
		carrier,
		AdminStepUpChallengeTokenPrefix,
		ErrInvalidAdminStepUpChallengeToken,
	)
}

// GenerateAdminStepUpBrowserBindingToken creates the independent
// browser-cookie secret used to bind a step-up flow to the initiating browser.
// The plaintext carrier must never be persisted or logged.
func GenerateAdminStepUpBrowserBindingToken() (
	string,
	[sha256.Size]byte,
	error,
) {
	return GenerateAdminStepUpBrowserBindingTokenWithEntropy(rand.Reader)
}

// GenerateAdminStepUpBrowserBindingTokenWithEntropy is the deterministic-test
// variant. Production callers must use GenerateAdminStepUpBrowserBindingToken.
func GenerateAdminStepUpBrowserBindingTokenWithEntropy(
	entropy io.Reader,
) (
	string,
	[sha256.Size]byte,
	error,
) {
	return generateAdminStepUpTokenWithEntropy(
		entropy,
		AdminStepUpBrowserBindingTokenPrefix,
		ErrAdminStepUpBrowserBindingTokenEntropy,
	)
}

// HashAdminStepUpBrowserBindingToken strictly validates and hashes a canonical
// browser-binding carrier. Malformed input returns an all-zero digest and one
// uniform error.
func HashAdminStepUpBrowserBindingToken(
	carrier string,
) ([sha256.Size]byte, error) {
	return hashAdminStepUpToken(
		carrier,
		AdminStepUpBrowserBindingTokenPrefix,
		ErrInvalidAdminStepUpBrowserBindingToken,
	)
}

// GenerateAdminStepUpProofToken creates a short-lived action-bound proof
// carrier and its database-safe SHA-256 digest. Only the digest may be stored.
func GenerateAdminStepUpProofToken() (
	string,
	[sha256.Size]byte,
	error,
) {
	return GenerateAdminStepUpProofTokenWithEntropy(rand.Reader)
}

// GenerateAdminStepUpProofTokenWithEntropy is the deterministic-test variant.
// Production callers must use GenerateAdminStepUpProofToken.
func GenerateAdminStepUpProofTokenWithEntropy(
	entropy io.Reader,
) (
	string,
	[sha256.Size]byte,
	error,
) {
	return generateAdminStepUpTokenWithEntropy(
		entropy,
		AdminStepUpProofTokenPrefix,
		ErrAdminStepUpProofTokenEntropy,
	)
}

// HashAdminStepUpProofToken strictly validates and hashes a canonical proof
// carrier. Malformed input returns an all-zero digest and one uniform error.
func HashAdminStepUpProofToken(
	carrier string,
) ([sha256.Size]byte, error) {
	return hashAdminStepUpToken(
		carrier,
		AdminStepUpProofTokenPrefix,
		ErrInvalidAdminStepUpProofToken,
	)
}

func generateAdminStepUpTokenWithEntropy(
	entropy io.Reader,
	prefix string,
	entropyError error,
) (
	string,
	[sha256.Size]byte,
	error,
) {
	var (
		randomBytes  [adminStepUpTokenEntropySize]byte
		encodedBytes [adminStepUpTokenEncodedEntropySize]byte
		carrierBytes [adminStepUpTokenLength]byte
	)
	defer wipeAdminStepUpTokenBytes(randomBytes[:])
	defer wipeAdminStepUpTokenBytes(encodedBytes[:])
	defer wipeAdminStepUpTokenBytes(carrierBytes[:])

	if isNilAuthValue(entropy) {
		return "", [sha256.Size]byte{}, entropyError
	}
	if _, err := io.ReadFull(entropy, randomBytes[:]); err != nil {
		return "", [sha256.Size]byte{}, entropyError
	}

	base64.RawURLEncoding.Encode(encodedBytes[:], randomBytes[:])
	copy(carrierBytes[:], prefix)
	copy(carrierBytes[len(prefix):], encodedBytes[:])

	digest := sha256.Sum256(carrierBytes[:])
	return string(carrierBytes[:]), digest, nil
}

func hashAdminStepUpToken(
	carrier string,
	prefix string,
	invalidError error,
) ([sha256.Size]byte, error) {
	digest, valid := parseAndHashAdminStepUpToken(carrier, prefix)
	if valid != 1 {
		return [sha256.Size]byte{}, invalidError
	}
	return digest, nil
}

func parseAndHashAdminStepUpToken(
	carrier string,
	prefix string,
) ([sha256.Size]byte, int) {
	var (
		normalized [adminStepUpTokenLength]byte
		decoded    [adminStepUpTokenEntropySize]byte
		canonical  [adminStepUpTokenEncodedEntropySize]byte
	)
	defer wipeAdminStepUpTokenBytes(normalized[:])
	defer wipeAdminStepUpTokenBytes(decoded[:])
	defer wipeAdminStepUpTokenBytes(canonical[:])

	copy(normalized[:], carrier)
	valid := constantTimeLengthEqual(len(carrier), adminStepUpTokenLength)
	valid &= constantTimeLengthEqual(len(prefix), adminStepUpTokenPrefixSize)
	valid &= subtle.ConstantTimeCompare(
		normalized[:adminStepUpTokenPrefixSize],
		[]byte(prefix),
	)
	for _, value := range normalized[adminStepUpTokenPrefixSize:] {
		valid &= constantTimeRawBase64URLByte(value)
	}

	decodedLength, decodeErr := base64.RawURLEncoding.Strict().Decode(
		decoded[:],
		normalized[adminStepUpTokenPrefixSize:],
	)
	decodeValid := 0
	if decodeErr == nil {
		decodeValid = constantTimeLengthEqual(
			decodedLength,
			adminStepUpTokenEntropySize,
		)
	}
	valid &= decodeValid

	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	valid &= subtle.ConstantTimeCompare(
		normalized[adminStepUpTokenPrefixSize:],
		canonical[:],
	)

	digest := sha256.Sum256(normalized[:])
	var selected [sha256.Size]byte
	subtle.ConstantTimeCopy(valid, selected[:], digest[:])
	return selected, valid
}

func wipeAdminStepUpTokenBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
