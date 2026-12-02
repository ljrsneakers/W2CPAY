package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"
)

const (
	// DefaultTOTPSecretSize is the RFC 4226 recommended 160-bit secret size.
	DefaultTOTPSecretSize = 20
	MinTOTPSecretSize     = 20
	MaxTOTPSecretSize     = 64

	DefaultTOTPDigits = 6
	DefaultTOTPPeriod = 30 * time.Second

	MinTOTPPeriod = 15 * time.Second
	MaxTOTPPeriod = 120 * time.Second
	MaxTOTPWindow = 2
)

var (
	ErrInvalidTOTPConfig = errors.New("invalid TOTP configuration")
	ErrInvalidTOTPSecret = errors.New("invalid TOTP secret")
	ErrInvalidTOTPCode   = errors.New("invalid TOTP code")
	ErrInvalidTOTPTime   = errors.New("invalid TOTP time")
	ErrTOTPEntropy       = errors.New("TOTP entropy unavailable")
)

// TOTPClock makes verification deterministic in tests. A custom clock must be
// safe for concurrent calls when a TOTP instance is shared by requests.
type TOTPClock interface {
	Now() time.Time
}

// TOTPClockFunc adapts a function to TOTPClock.
type TOTPClockFunc func() time.Time

func (clock TOTPClockFunc) Now() time.Time {
	return clock()
}

type systemTOTPClock struct{}

func (systemTOTPClock) Now() time.Time {
	return time.Now()
}

// TOTPOptions configures the fixed RFC 6238 HMAC-SHA1 profile. Digits and
// Period use their standard defaults when zero. Window is the number of
// adjacent time steps accepted on each side of the current step; its zero
// value accepts only the current step.
type TOTPOptions struct {
	Digits int
	Period time.Duration
	Window int
	Clock  TOTPClock
}

// TOTP is an immutable, concurrency-safe RFC 6238 verifier. It deliberately
// does not retain user secrets or track replay state. Callers must persist the
// returned time step under a uniqueness constraint before accepting a code.
type TOTP struct {
	digits        int
	periodSeconds int64
	window        int
	clock         TOTPClock
}

// NewTOTP constructs a verifier for the interoperable HMAC-SHA1 profile.
// Only six- and eight-digit codes are accepted. Six digits and a 30-second
// period are compatible with common authenticator applications.
func NewTOTP(options TOTPOptions) (*TOTP, error) {
	digits := options.Digits
	if digits == 0 {
		digits = DefaultTOTPDigits
	}
	if digits != 6 && digits != 8 {
		return nil, ErrInvalidTOTPConfig
	}

	period := options.Period
	if period == 0 {
		period = DefaultTOTPPeriod
	}
	if period < MinTOTPPeriod || period > MaxTOTPPeriod ||
		period%time.Second != 0 {
		return nil, ErrInvalidTOTPConfig
	}
	if options.Window < 0 || options.Window > MaxTOTPWindow {
		return nil, ErrInvalidTOTPConfig
	}

	clock := options.Clock
	if clock == nil {
		clock = systemTOTPClock{}
	}
	if isNilAuthValue(clock) {
		return nil, ErrInvalidTOTPConfig
	}

	return &TOTP{
		digits:        digits,
		periodSeconds: int64(period / time.Second),
		window:        options.Window,
		clock:         clock,
	}, nil
}

// GenerateTOTPSecret returns a fresh 160-bit secret from crypto/rand.
func GenerateTOTPSecret() ([]byte, error) {
	return GenerateTOTPSecretWithSize(DefaultTOTPSecretSize)
}

// GenerateTOTPSecretWithSize returns a fresh secret of the requested size.
func GenerateTOTPSecretWithSize(size int) ([]byte, error) {
	return GenerateTOTPSecretWithEntropy(size, rand.Reader)
}

// GenerateTOTPSecretWithEntropy exists for deterministic and failure-path
// testing. Production callers should use GenerateTOTPSecret or
// GenerateTOTPSecretWithSize.
func GenerateTOTPSecretWithEntropy(size int, entropy io.Reader) ([]byte, error) {
	if size < MinTOTPSecretSize || size > MaxTOTPSecretSize {
		return nil, ErrInvalidTOTPSecret
	}
	if isNilAuthValue(entropy) {
		return nil, ErrTOTPEntropy
	}

	secret := make([]byte, size)
	if _, err := io.ReadFull(entropy, secret); err != nil {
		wipeTOTPBytes(secret)
		return nil, ErrTOTPEntropy
	}
	return secret, nil
}

// EncodeTOTPSecret returns the canonical uppercase, unpadded Base32 form used
// by authenticator enrollment flows.
func EncodeTOTPSecret(secret []byte) (string, error) {
	if !validTOTPSecret(secret) {
		return "", ErrInvalidTOTPSecret
	}
	return rawTOTPBase32Encoding().EncodeToString(secret), nil
}

// DecodeTOTPSecret strictly decodes the canonical representation produced by
// EncodeTOTPSecret. It rejects padding, lowercase input, whitespace, aliases,
// and non-zero trailing bits.
func DecodeTOTPSecret(encoded string) ([]byte, error) {
	encoding := rawTOTPBase32Encoding()
	maximumEncodedSize := encoding.EncodedLen(MaxTOTPSecretSize)
	if encoded == "" || len(encoded) > maximumEncodedSize ||
		strings.Contains(encoded, "=") {
		return nil, ErrInvalidTOTPSecret
	}
	for index := 0; index < len(encoded); index++ {
		value := encoded[index]
		if !((value >= 'A' && value <= 'Z') || (value >= '2' && value <= '7')) {
			return nil, ErrInvalidTOTPSecret
		}
	}

	decodedBuffer := make([]byte, encoding.DecodedLen(len(encoded)))
	decodedLength, err := encoding.Decode(decodedBuffer, []byte(encoded))
	if err != nil || decodedLength < MinTOTPSecretSize ||
		decodedLength > MaxTOTPSecretSize {
		wipeTOTPBytes(decodedBuffer)
		return nil, ErrInvalidTOTPSecret
	}
	decoded := decodedBuffer[:decodedLength]
	if encoding.EncodeToString(decoded) != encoded {
		wipeTOTPBytes(decodedBuffer)
		return nil, ErrInvalidTOTPSecret
	}

	secret := make([]byte, decodedLength)
	copy(secret, decoded)
	wipeTOTPBytes(decodedBuffer)
	return secret, nil
}

// Code generates a code for the configured clock and returns its time step.
func (totp *TOTP) Code(secret []byte) (string, int64, error) {
	if totp == nil || totp.clock == nil {
		return "", 0, ErrInvalidTOTPConfig
	}
	return totp.CodeAt(secret, totp.clock.Now())
}

// CodeAt generates a code for a caller-supplied time and returns its time
// step. This is useful for deterministic enrollment verification and tests.
func (totp *TOTP) CodeAt(secret []byte, at time.Time) (string, int64, error) {
	if totp == nil || !totp.validConfiguration() {
		return "", 0, ErrInvalidTOTPConfig
	}
	if !validTOTPSecret(secret) {
		return "", 0, ErrInvalidTOTPSecret
	}

	timeStep, err := totp.timeStep(at)
	if err != nil {
		return "", 0, err
	}
	codeBytes := generateTOTPCode(secret, uint64(timeStep), totp.digits)
	defer wipeTOTPBytes(codeBytes[:])
	return string(codeBytes[:totp.digits]), timeStep, nil
}

// Verify validates a code against the configured clock. On success it returns
// the exact matched time step so a database uniqueness constraint can prevent
// replay. All malformed and non-matching codes return ErrInvalidTOTPCode.
func (totp *TOTP) Verify(secret []byte, code string) (int64, error) {
	if totp == nil || totp.clock == nil {
		return 0, ErrInvalidTOTPConfig
	}
	return totp.VerifyAt(secret, code, totp.clock.Now())
}

// VerifyAt is equivalent to Verify at a caller-supplied time. It computes and
// compares every configured candidate without returning early on a match.
func (totp *TOTP) VerifyAt(secret []byte, code string, at time.Time) (int64, error) {
	if totp == nil || !totp.validConfiguration() {
		return 0, ErrInvalidTOTPConfig
	}
	if !validTOTPSecret(secret) {
		return 0, ErrInvalidTOTPSecret
	}

	currentStep, err := totp.timeStep(at)
	if err != nil {
		return 0, err
	}

	var supplied [8]byte
	defer wipeTOTPBytes(supplied[:])
	for index := range supplied {
		supplied[index] = '0'
	}
	copy(supplied[:totp.digits], code)

	codeValid := constantTimeLengthEqual(len(code), totp.digits)
	for index := 0; index < totp.digits; index++ {
		codeValid &= subtle.ConstantTimeLessOrEq(int('0'), int(supplied[index]))
		codeValid &= subtle.ConstantTimeLessOrEq(int(supplied[index]), int('9'))
	}

	var (
		found    int
		selected uint64
	)
	for offset := -totp.window; offset <= totp.window; offset++ {
		candidateStep := currentStep + int64(offset)
		candidateValid := 1
		if candidateStep < 0 {
			candidateStep = 0
			candidateValid = 0
		}

		expected := generateTOTPCode(secret, uint64(candidateStep), totp.digits)
		match := subtle.ConstantTimeCompare(
			supplied[:totp.digits],
			expected[:totp.digits],
		)
		wipeTOTPBytes(expected[:])
		match &= codeValid
		match &= candidateValid

		choose := match & (1 - found)
		mask := uint64(0) - uint64(choose)
		selected = (selected &^ mask) | (uint64(candidateStep) & mask)
		found |= match
	}
	if found != 1 {
		return 0, ErrInvalidTOTPCode
	}
	return int64(selected), nil
}

func (totp *TOTP) validConfiguration() bool {
	return (totp.digits == 6 || totp.digits == 8) &&
		totp.periodSeconds >= int64(MinTOTPPeriod/time.Second) &&
		totp.periodSeconds <= int64(MaxTOTPPeriod/time.Second) &&
		totp.window >= 0 && totp.window <= MaxTOTPWindow &&
		totp.clock != nil
}

func (totp *TOTP) timeStep(at time.Time) (int64, error) {
	unixSeconds := at.Unix()
	if unixSeconds < 0 {
		return 0, ErrInvalidTOTPTime
	}
	return unixSeconds / totp.periodSeconds, nil
}

func validTOTPSecret(secret []byte) bool {
	return len(secret) >= MinTOTPSecretSize && len(secret) <= MaxTOTPSecretSize
}

func rawTOTPBase32Encoding() *base32.Encoding {
	return base32.StdEncoding.WithPadding(base32.NoPadding)
}

func generateTOTPCode(secret []byte, timeStep uint64, digits int) [8]byte {
	var counter [8]byte
	defer wipeTOTPBytes(counter[:])
	binary.BigEndian.PutUint64(counter[:], timeStep)

	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(counter[:])
	var digest [sha1.Size]byte
	defer wipeTOTPBytes(digest[:])
	mac.Sum(digest[:0])

	offset := int(digest[len(digest)-1] & 0x0f)
	binaryCode := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	modulus := uint32(1_000_000)
	if digits == 8 {
		modulus = 100_000_000
	}

	var result [8]byte
	value := binaryCode % modulus
	for index := digits - 1; index >= 0; index-- {
		result[index] = byte(value%10) + '0'
		value /= 10
	}
	return result
}

func wipeTOTPBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
