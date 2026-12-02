// Package webhooksecret encrypts Webhook HMAC secrets before persistence.
//
// A secret is bound to one endpoint and one immutable secret version. The
// configuration root key is purpose-derived before use as an AES-GCM key, so
// ciphertext from another W2C Crypto Pay secret domain cannot be substituted.
package webhooksecret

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
	RootKeySize = 32
	NonceSize   = 12
	SecretLen   = 32

	gcmTagSize             = 16
	keyDerivationContext   = "w2cpay/webhook-secret/aes-256-gcm/v1"
	additionalDataPrefixV1 = "w2cpay:webhook_secret:v1\x00endpoint_id="
	additionalDataVersion  = "\x00secret_version="
	additionalDataKey      = "\x00key_version="
)

var (
	ErrInvalidConfig  = errors.New("invalid Webhook secret encryption configuration")
	ErrInvalidBinding = errors.New("invalid Webhook secret binding")
	ErrInvalidSecret  = errors.New("invalid Webhook secret")
	ErrEntropy        = errors.New("Webhook secret encryption entropy unavailable")
	ErrDecryption     = errors.New("Webhook secret decryption failed")
	ErrClosed         = errors.New("Webhook secret manager is closed")
)

// Binding is immutable authenticated metadata for one secret version.
type Binding struct {
	EndpointID    string
	SecretVersion int32
}

// Envelope maps to the ciphertext, nonce, and KEK version persisted for a
// Webhook endpoint secret version.
type Envelope struct {
	Ciphertext []byte
	Nonce      []byte
	KeyVersion int32
}

// Manager retains only a purpose-derived key. It is safe for concurrent use.
type Manager struct {
	mu         sync.RWMutex
	entropyMu  sync.Mutex
	key        []byte
	keyVersion int32
	entropy    io.Reader
	closed     bool
}

// New constructs a version-bound manager backed by crypto/rand.
func New(rootKey []byte, keyVersion int32) (*Manager, error) {
	return newWithEntropy(rootKey, keyVersion, rand.Reader)
}

func newWithEntropy(
	rootKey []byte,
	keyVersion int32,
	entropy io.Reader,
) (*Manager, error) {
	if len(rootKey) != RootKeySize || keyVersion < 1 || entropy == nil {
		return nil, ErrInvalidConfig
	}
	return &Manager{
		key:        deriveKey(rootKey, keyVersion),
		keyVersion: keyVersion,
		entropy:    entropy,
	}, nil
}

// Encrypt returns an authenticated envelope without modifying the caller's
// secret. Callers should wipe their plaintext buffer after this method returns.
func (manager *Manager) Encrypt(
	secret []byte,
	binding Binding,
) (Envelope, error) {
	if manager == nil {
		return Envelope{}, ErrClosed
	}
	if !validSecret(secret) {
		return Envelope{}, ErrInvalidSecret
	}
	if !validBinding(binding) {
		return Envelope{}, ErrInvalidBinding
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.closed || len(manager.key) != RootKeySize ||
		manager.keyVersion < 1 || manager.entropy == nil {
		return Envelope{}, ErrClosed
	}

	aead, err := newGCM(manager.key)
	if err != nil {
		return Envelope{}, ErrInvalidConfig
	}
	var nonce [NonceSize]byte
	defer wipe(nonce[:])
	manager.entropyMu.Lock()
	_, err = io.ReadFull(manager.entropy, nonce[:])
	manager.entropyMu.Unlock()
	if err != nil {
		return Envelope{}, ErrEntropy
	}

	plaintext := append([]byte(nil), secret...)
	defer wipe(plaintext)
	aad := makeAAD(binding, manager.keyVersion)
	defer wipe(aad)

	ciphertext := aead.Seal(nil, nonce[:], plaintext, aad)
	return Envelope{
		Ciphertext: ciphertext,
		Nonce:      append([]byte(nil), nonce[:]...),
		KeyVersion: manager.keyVersion,
	}, nil
}

// Decrypt authenticates the envelope and ownership binding. All malformed,
// substituted, or unauthentic inputs deliberately return ErrDecryption.
func (manager *Manager) Decrypt(
	envelope Envelope,
	binding Binding,
) ([]byte, error) {
	if manager == nil {
		return nil, ErrClosed
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.closed || len(manager.key) != RootKeySize ||
		manager.keyVersion < 1 {
		return nil, ErrClosed
	}
	if !validBinding(binding) ||
		envelope.KeyVersion != manager.keyVersion ||
		len(envelope.Nonce) != NonceSize ||
		len(envelope.Ciphertext) != SecretLen+gcmTagSize {
		return nil, ErrDecryption
	}

	aead, err := newGCM(manager.key)
	if err != nil {
		return nil, ErrDecryption
	}
	nonce := append([]byte(nil), envelope.Nonce...)
	defer wipe(nonce)
	ciphertext := append([]byte(nil), envelope.Ciphertext...)
	defer wipe(ciphertext)
	aad := makeAAD(binding, envelope.KeyVersion)
	defer wipe(aad)

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil || !validSecret(plaintext) {
		wipe(plaintext)
		return nil, ErrDecryption
	}
	return plaintext, nil
}

// Wipe blocks until in-flight operations complete, destroys the derived key,
// and permanently closes the manager.
func (manager *Manager) Wipe() {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return
	}
	wipe(manager.key)
	manager.key = nil
	manager.keyVersion = 0
	manager.entropy = nil
	manager.closed = true
}

// Close implements an io.Closer-style lifecycle.
func (manager *Manager) Close() error {
	manager.Wipe()
	return nil
}

func deriveKey(rootKey []byte, keyVersion int32) []byte {
	rootCopy := append([]byte(nil), rootKey...)
	defer wipe(rootCopy)
	mac := hmac.New(sha256.New, rootCopy)
	_, _ = mac.Write([]byte(keyDerivationContext))
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], uint32(keyVersion))
	_, _ = mac.Write(encoded[:])
	wipe(encoded[:])
	return mac.Sum(nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != RootKeySize {
		return nil, ErrInvalidConfig
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || aead.NonceSize() != NonceSize ||
		aead.Overhead() != gcmTagSize {
		return nil, ErrInvalidConfig
	}
	return aead, nil
}

func makeAAD(binding Binding, keyVersion int32) []byte {
	value := make(
		[]byte,
		0,
		len(additionalDataPrefixV1)+len(binding.EndpointID)+
			len(additionalDataVersion)+10+len(additionalDataKey)+10,
	)
	value = append(value, additionalDataPrefixV1...)
	value = append(value, binding.EndpointID...)
	value = append(value, additionalDataVersion...)
	value = appendInt32(value, binding.SecretVersion)
	value = append(value, additionalDataKey...)
	value = appendInt32(value, keyVersion)
	return value
}

func appendInt32(destination []byte, value int32) []byte {
	if value == 0 {
		return append(destination, '0')
	}
	var digits [10]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte(value%10) + '0'
		value /= 10
	}
	return append(destination, digits[index:]...)
}

func validSecret(secret []byte) bool {
	return len(secret) == SecretLen
}

func validBinding(binding Binding) bool {
	return binding.SecretVersion >= 1 && validCanonicalUUID(binding.EndpointID)
}

func validCanonicalUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range []byte(value) {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
