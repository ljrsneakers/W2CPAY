package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const (
	// MFASecretEncryptionKeySize requires a 256-bit configuration root key.
	// The manager derives a purpose-specific AES-256 subkey and never retains
	// or directly uses this root key for GCM.
	MFASecretEncryptionKeySize = 32
	MFASecretNonceSize         = 12

	mfaSecretTagSize              = 16
	mfaSecretPurpose              = "admin_totp"
	mfaSecretKeyDerivationContext = "w2cpay/mfa-secret/aes-256-gcm/v1"
	mfaSecretAADV1                = "w2cpay:mfa_secret:v1\x00purpose=" + mfaSecretPurpose +
		"\x00user_id="
)

var (
	ErrInvalidMFASecretConfig  = errors.New("invalid MFA secret encryption configuration")
	ErrInvalidMFASecretContext = errors.New("invalid MFA secret encryption context")
	ErrInvalidMFASecret        = errors.New("invalid MFA secret")
	ErrMFASecretEntropy        = errors.New("MFA secret encryption entropy unavailable")
	ErrMFASecretDecryption     = errors.New("MFA secret decryption failed")
	ErrMFASecretManagerClosed  = errors.New("MFA secret manager is closed")
)

// MFASecretBinding identifies the database row that owns a TOTP secret. Both
// identifiers must be lowercase canonical UUIDv7 values.
type MFASecretBinding struct {
	UserID      string
	MFAMethodID string
}

// MFASecretEnvelope maps directly to user_mfa_methods.secret_ciphertext,
// secret_nonce, and secret_key_version. Callers must persist all three values
// together and must not modify them after encryption.
type MFASecretEnvelope struct {
	Ciphertext []byte
	Nonce      []byte
	KeyVersion int32
}

// MFASecretManager encrypts only administrator TOTP secrets under the fixed
// admin_totp purpose. It retains only the derived AES subkey, never the
// configuration root key or a plaintext secret. Its methods and lifecycle
// operations are safe for concurrent use.
type MFASecretManager struct {
	mu         sync.RWMutex
	entropyMu  sync.Mutex
	key        []byte
	keyVersion int32
	entropy    io.Reader
	closed     bool
}

// NewMFASecretManager constructs a version-bound AES-256-GCM manager backed by
// crypto/rand. A separate manager must be loaded for every decryptable key
// version during a controlled rotation.
func NewMFASecretManager(
	rootKey []byte,
	keyVersion int32,
) (*MFASecretManager, error) {
	return newMFASecretManagerWithEntropy(rootKey, keyVersion, rand.Reader)
}

// newMFASecretManagerWithEntropy is an intentionally unexported test seam.
// Production callers cannot replace crypto/rand with a nonce source that may
// repeat values under the same GCM key.
func newMFASecretManagerWithEntropy(
	rootKey []byte,
	keyVersion int32,
	entropy io.Reader,
) (*MFASecretManager, error) {
	if len(rootKey) != MFASecretEncryptionKeySize ||
		keyVersion < 1 ||
		isNilAuthValue(entropy) {
		return nil, ErrInvalidMFASecretConfig
	}

	derivedKey := deriveMFASecretKey(rootKey, keyVersion)
	return &MFASecretManager{
		key:        derivedKey,
		keyVersion: keyVersion,
		entropy:    entropy,
	}, nil
}

// Encrypt encrypts one TOTP secret and authenticates its immutable database
// ownership metadata. The returned version is fixed when the manager is
// constructed and is part of both key derivation and AAD.
func (manager *MFASecretManager) Encrypt(
	secret []byte,
	binding MFASecretBinding,
) (MFASecretEnvelope, error) {
	if manager == nil {
		return MFASecretEnvelope{}, ErrMFASecretManagerClosed
	}
	if !validTOTPSecret(secret) {
		return MFASecretEnvelope{}, ErrInvalidMFASecret
	}
	if !validMFASecretBinding(binding) {
		return MFASecretEnvelope{}, ErrInvalidMFASecretContext
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.closed || len(manager.key) != MFASecretEncryptionKeySize ||
		manager.keyVersion < 1 ||
		isNilAuthValue(manager.entropy) {
		return MFASecretEnvelope{}, ErrMFASecretManagerClosed
	}

	block, err := aes.NewCipher(manager.key)
	if err != nil {
		return MFASecretEnvelope{}, ErrInvalidMFASecretConfig
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || aead.NonceSize() != MFASecretNonceSize ||
		aead.Overhead() != mfaSecretTagSize {
		return MFASecretEnvelope{}, ErrInvalidMFASecretConfig
	}

	var nonce [MFASecretNonceSize]byte
	defer wipeMFASecretBytes(nonce[:])
	if err := manager.readNonce(nonce[:]); err != nil {
		return MFASecretEnvelope{}, ErrMFASecretEntropy
	}

	plaintext := make([]byte, len(secret))
	copy(plaintext, secret)
	defer wipeMFASecretBytes(plaintext)

	aad := makeMFASecretAAD(binding, manager.keyVersion)
	defer wipeMFASecretBytes(aad)

	ciphertext := aead.Seal(nil, nonce[:], plaintext, aad)
	nonceOutput := make([]byte, MFASecretNonceSize)
	copy(nonceOutput, nonce[:])
	return MFASecretEnvelope{
		Ciphertext: ciphertext,
		Nonce:      nonceOutput,
		KeyVersion: manager.keyVersion,
	}, nil
}

// Decrypt authenticates an envelope before returning a defensive plaintext
// copy. Malformed envelopes, authentication failures, invalid identifiers, and
// binding/version substitutions deliberately share ErrMFASecretDecryption.
func (manager *MFASecretManager) Decrypt(
	envelope MFASecretEnvelope,
	binding MFASecretBinding,
) ([]byte, error) {
	if manager == nil {
		return nil, ErrMFASecretManagerClosed
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.closed || len(manager.key) != MFASecretEncryptionKeySize ||
		manager.keyVersion < 1 {
		return nil, ErrMFASecretManagerClosed
	}
	if !validMFASecretBinding(binding) ||
		envelope.KeyVersion != manager.keyVersion ||
		len(envelope.Nonce) != MFASecretNonceSize ||
		len(envelope.Ciphertext) < MinTOTPSecretSize+mfaSecretTagSize ||
		len(envelope.Ciphertext) > MaxTOTPSecretSize+mfaSecretTagSize {
		return nil, ErrMFASecretDecryption
	}

	block, err := aes.NewCipher(manager.key)
	if err != nil {
		return nil, ErrMFASecretDecryption
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || aead.NonceSize() != MFASecretNonceSize ||
		aead.Overhead() != mfaSecretTagSize {
		return nil, ErrMFASecretDecryption
	}

	nonce := make([]byte, len(envelope.Nonce))
	copy(nonce, envelope.Nonce)
	defer wipeMFASecretBytes(nonce)

	ciphertext := make([]byte, len(envelope.Ciphertext))
	copy(ciphertext, envelope.Ciphertext)
	defer wipeMFASecretBytes(ciphertext)

	aad := makeMFASecretAAD(binding, envelope.KeyVersion)
	defer wipeMFASecretBytes(aad)

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil || !validTOTPSecret(plaintext) {
		wipeMFASecretBytes(plaintext)
		return nil, ErrMFASecretDecryption
	}

	secret := make([]byte, len(plaintext))
	copy(secret, plaintext)
	wipeMFASecretBytes(plaintext)
	return secret, nil
}

// Wipe overwrites the manager-owned key and permanently closes the manager.
// It waits for in-flight encryption/decryption and is safe to call repeatedly.
func (manager *MFASecretManager) Wipe() {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return
	}
	wipeMFASecretBytes(manager.key)
	manager.key = nil
	manager.keyVersion = 0
	manager.entropy = nil
	manager.closed = true
}

// Close implements io.Closer-style lifecycle management.
func (manager *MFASecretManager) Close() error {
	manager.Wipe()
	return nil
}

func (manager *MFASecretManager) readNonce(nonce []byte) error {
	manager.entropyMu.Lock()
	defer manager.entropyMu.Unlock()
	_, err := io.ReadFull(manager.entropy, nonce)
	return err
}

func deriveMFASecretKey(rootKey []byte, keyVersion int32) []byte {
	rootCopy := make([]byte, len(rootKey))
	copy(rootCopy, rootKey)
	defer wipeMFASecretBytes(rootCopy)

	mac := hmac.New(sha256.New, rootCopy)
	_, _ = mac.Write([]byte(mfaSecretKeyDerivationContext))
	var encodedVersion [4]byte
	binary.BigEndian.PutUint32(encodedVersion[:], uint32(keyVersion))
	_, _ = mac.Write(encodedVersion[:])
	wipeMFASecretBytes(encodedVersion[:])
	return mac.Sum(nil)
}

func validMFASecretBinding(binding MFASecretBinding) bool {
	return isCanonicalMFAUUIDv7(binding.UserID) &&
		isCanonicalMFAUUIDv7(binding.MFAMethodID)
}

func isCanonicalMFAUUIDv7(value string) bool {
	return isCanonicalRFCUUID(value) && value[14] == '7'
}

func makeMFASecretAAD(binding MFASecretBinding, keyVersion int32) []byte {
	aad := make(
		[]byte,
		0,
		len(mfaSecretAADV1)+len(binding.UserID)+
			len("\x00mfa_method_id=")+len(binding.MFAMethodID)+
			len("\x00key_version=")+4,
	)
	aad = append(aad, mfaSecretAADV1...)
	aad = append(aad, binding.UserID...)
	aad = append(aad, "\x00mfa_method_id="...)
	aad = append(aad, binding.MFAMethodID...)
	aad = append(aad, "\x00key_version="...)
	var encodedVersion [4]byte
	binary.BigEndian.PutUint32(encodedVersion[:], uint32(keyVersion))
	aad = append(aad, encodedVersion[:]...)
	wipeMFASecretBytes(encodedVersion[:])
	return aad
}

func wipeMFASecretBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
