package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	minPasswordBytes = 12
	maxPasswordBytes = 1024

	minArgon2Memory      = 19 * 1024
	maxArgon2Memory      = 128 * 1024
	maxArgon2Iterations  = 6
	maxArgon2Parallelism = 4
)

var (
	ErrInvalidPassword = errors.New("password does not meet policy")
	ErrInvalidHash     = errors.New("invalid password hash")
)

type Argon2Params struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Memory:      64 * 1024,
		Iterations:  3,
		Parallelism: 2,
		SaltLength:  16,
		KeyLength:   32,
	}
}

func HashPassword(password []byte) (string, error) {
	return HashPasswordWithParams(password, DefaultArgon2Params())
}

func HashPasswordWithParams(password []byte, params Argon2Params) (string, error) {
	if err := validatePassword(password); err != nil {
		return "", err
	}
	if err := validateParams(params); err != nil {
		return "", err
	}

	salt := make([]byte, params.SaltLength)
	defer wipePasswordBytes(salt)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key := argon2.IDKey(password, salt, params.Iterations, params.Memory, params.Parallelism, params.KeyLength)
	defer wipePasswordBytes(key)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.Memory,
		params.Iterations,
		params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword validates an Argon2id PHC string and compares it in constant
// time. Hash parameters are bounded before allocating memory.
func VerifyPassword(password []byte, encoded string) (bool, error) {
	if len(password) > maxPasswordBytes {
		return false, ErrInvalidPassword
	}
	params, salt, expected, err := parseArgon2Hash(encoded)
	if err != nil {
		return false, err
	}
	defer wipePasswordBytes(salt)
	defer wipePasswordBytes(expected)
	actual := argon2.IDKey(password, salt, params.Iterations, params.Memory, params.Parallelism, uint32(len(expected)))
	defer wipePasswordBytes(actual)
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

func parseArgon2Hash(encoded string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}

	var params Argon2Params
	values := strings.Split(parts[3], ",")
	if len(values) != 3 {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	memory, err := parseParam(values[0], "m")
	if err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	iterations, err := parseParam(values[1], "t")
	if err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	parallelism, err := parseParam(values[2], "p")
	if err != nil || parallelism > 255 {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	params.Memory = uint32(memory)
	params.Iterations = uint32(iterations)
	params.Parallelism = uint8(parallelism)

	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	expected, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil {
		wipePasswordBytes(salt)
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	params.SaltLength = uint32(len(salt))
	params.KeyLength = uint32(len(expected))
	if err := validateParams(params); err != nil {
		wipePasswordBytes(salt)
		wipePasswordBytes(expected)
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	return params, salt, expected, nil
}

func parseParam(value, name string) (uint64, error) {
	prefix := name + "="
	if !strings.HasPrefix(value, prefix) {
		return 0, ErrInvalidHash
	}
	return strconv.ParseUint(strings.TrimPrefix(value, prefix), 10, 32)
}

func validatePassword(password []byte) error {
	if len(password) < minPasswordBytes || len(password) > maxPasswordBytes {
		return fmt.Errorf("%w: must be between %d and %d bytes", ErrInvalidPassword, minPasswordBytes, maxPasswordBytes)
	}
	return nil
}

func validateParams(params Argon2Params) error {
	if params.Memory < minArgon2Memory || params.Memory > maxArgon2Memory {
		return fmt.Errorf("%w: Argon2 memory is outside allowed bounds", ErrInvalidHash)
	}
	if params.Iterations < 1 || params.Iterations > maxArgon2Iterations {
		return fmt.Errorf("%w: Argon2 iterations are outside allowed bounds", ErrInvalidHash)
	}
	if params.Parallelism < 1 || params.Parallelism > maxArgon2Parallelism {
		return fmt.Errorf("%w: Argon2 parallelism is outside allowed bounds", ErrInvalidHash)
	}
	if params.SaltLength < 16 || params.SaltLength > 64 || params.KeyLength < 16 || params.KeyLength > 64 {
		return fmt.Errorf("%w: Argon2 salt or key length is outside allowed bounds", ErrInvalidHash)
	}
	return nil
}

func wipePasswordBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
