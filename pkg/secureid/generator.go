// Package secureid generates opaque UUIDv7 database identifiers and
// ULID-shaped public resource references from cryptographic entropy.
package secureid

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"reflect"
	"sync"
	"time"
)

const (
	uuidSize       = 16
	ulidSize       = 16
	ulidTextSize   = 26
	maxPrefixBytes = 16
)

const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	ErrInvalidConfiguration = errors.New("invalid secure identifier configuration")
	ErrInvalidPrefix        = errors.New("invalid public identifier prefix")
	ErrEntropyUnavailable   = errors.New("secure identifier entropy unavailable")
	ErrClockOutOfRange      = errors.New("secure identifier clock out of range")
)

// Generator owns its clock and entropy source so production code does not
// depend on global mutable identifier state. Methods are safe for concurrent
// use, including with entropy readers that are not independently concurrent.
type Generator struct {
	mu      sync.Mutex
	entropy io.Reader
	now     func() time.Time
}

// New returns a generator backed by crypto/rand and the system clock.
func New() *Generator {
	return &Generator{
		entropy: rand.Reader,
		now:     time.Now,
	}
}

func newGenerator(
	entropy io.Reader,
	now func() time.Time,
) (*Generator, error) {
	if isNilReader(entropy) || now == nil {
		return nil, ErrInvalidConfiguration
	}
	return &Generator{entropy: entropy, now: now}, nil
}

// UUIDv7 returns a canonical lower-case RFC 9562 UUIDv7. The 74 non-version
// and non-variant bits following the millisecond timestamp are random.
func (generator *Generator) UUIDv7() (string, error) {
	if generator == nil {
		return "", ErrInvalidConfiguration
	}

	generator.mu.Lock()
	defer generator.mu.Unlock()
	if isNilReader(generator.entropy) || generator.now == nil {
		return "", ErrInvalidConfiguration
	}

	milliseconds, ok := unixMilliseconds(generator.now())
	if !ok {
		return "", ErrClockOutOfRange
	}

	var raw [uuidSize]byte
	if _, err := io.ReadFull(generator.entropy, raw[6:]); err != nil {
		wipe(raw[:])
		return "", ErrEntropyUnavailable
	}
	raw[0] = byte(milliseconds >> 40)
	raw[1] = byte(milliseconds >> 32)
	raw[2] = byte(milliseconds >> 24)
	raw[3] = byte(milliseconds >> 16)
	raw[4] = byte(milliseconds >> 8)
	raw[5] = byte(milliseconds)
	raw[6] = (raw[6] & 0x0f) | 0x70
	raw[8] = (raw[8] & 0x3f) | 0x80

	var encoded [36]byte
	hex.Encode(encoded[0:8], raw[0:4])
	encoded[8] = '-'
	hex.Encode(encoded[9:13], raw[4:6])
	encoded[13] = '-'
	hex.Encode(encoded[14:18], raw[6:8])
	encoded[18] = '-'
	hex.Encode(encoded[19:23], raw[8:10])
	encoded[23] = '-'
	hex.Encode(encoded[24:36], raw[10:16])
	wipe(raw[:])
	return string(encoded[:]), nil
}

// PublicID returns prefix followed by a 26-character Crockford Base32 ULID.
// Prefixes are deliberately narrow and must end in an underscore.
func (generator *Generator) PublicID(prefix string) (string, error) {
	if generator == nil {
		return "", ErrInvalidConfiguration
	}
	if !validPrefix(prefix) {
		return "", ErrInvalidPrefix
	}

	generator.mu.Lock()
	defer generator.mu.Unlock()
	if isNilReader(generator.entropy) || generator.now == nil {
		return "", ErrInvalidConfiguration
	}

	milliseconds, ok := unixMilliseconds(generator.now())
	if !ok {
		return "", ErrClockOutOfRange
	}
	var raw [ulidSize]byte
	raw[0] = byte(milliseconds >> 40)
	raw[1] = byte(milliseconds >> 32)
	raw[2] = byte(milliseconds >> 24)
	raw[3] = byte(milliseconds >> 16)
	raw[4] = byte(milliseconds >> 8)
	raw[5] = byte(milliseconds)
	if _, err := io.ReadFull(generator.entropy, raw[6:]); err != nil {
		wipe(raw[:])
		return "", ErrEntropyUnavailable
	}

	encoded := encodeCrockford128(raw)
	wipe(raw[:])
	return prefix + string(encoded[:]), nil
}

func encodeCrockford128(raw [ulidSize]byte) [ulidTextSize]byte {
	// math/big keeps this implementation small and auditable. Identifiers are
	// public references, not secret material.
	value := new(big.Int).SetBytes(raw[:])
	base := big.NewInt(32)
	remainder := new(big.Int)
	var result [ulidTextSize]byte
	for index := ulidTextSize - 1; index >= 0; index-- {
		value.QuoRem(value, base, remainder)
		result[index] = crockfordAlphabet[remainder.Int64()]
	}
	return result
}

func unixMilliseconds(now time.Time) (uint64, bool) {
	milliseconds := now.UTC().UnixMilli()
	if milliseconds < 0 || uint64(milliseconds) >= 1<<48 {
		return 0, false
	}
	return uint64(milliseconds), true
}

func validPrefix(prefix string) bool {
	if len(prefix) < 2 ||
		len(prefix) > maxPrefixBytes ||
		prefix[len(prefix)-1] != '_' ||
		prefix[0] < 'a' ||
		prefix[0] > 'z' {
		return false
	}
	for _, character := range []byte(prefix[:len(prefix)-1]) {
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func isNilReader(reader io.Reader) bool {
	if reader == nil {
		return true
	}
	value := reflect.ValueOf(reader)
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

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
