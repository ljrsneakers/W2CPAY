// Package checkouttoken issues and protects hosted-checkout bearer tokens.
package checkouttoken

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"sync"
)

const (
	RootKeySize       = 32
	NonceSize         = 12
	RandomSize        = 32
	CurrentKeyVersion = int32(1)
	TokenPrefix       = "w2c_ck_"

	tagSize                   = 16
	encodedRandomSize         = 43
	tokenSize                 = len(TokenPrefix) + encodedRandomSize
	keyDerivationContextV1    = "w2cpay/checkout-token/aes-256-gcm/v1"
	authenticatedDataPrefixV1 = "w2cpay:checkout-token:aad:v1\x00merchant_id="
)

var (
	ErrInvalidConfiguration = errors.New("invalid checkout token configuration")
	ErrInvalidBinding       = errors.New("invalid checkout token binding")
	ErrEntropyUnavailable   = errors.New("checkout token entropy unavailable")
	ErrDecryptionFailed     = errors.New("checkout token decryption failed")
	ErrManagerClosed        = errors.New("checkout token manager is closed")
)

// Binding is immutable tenant ownership metadata authenticated with a token.
type Binding struct {
	MerchantID string
	StoreID    string
}

// Envelope maps to invoices.checkout_token_ciphertext, checkout_token_nonce,
// and checkout_token_key_version.
type Envelope struct {
	Ciphertext []byte
	Nonce      []byte
	KeyVersion int32
}

// Issued contains the one-time bearer carrier and its persistence material.
// Callers must call Wipe after the response has been serialized.
type Issued struct {
	Token    []byte
	Hash     [sha256.Size]byte
	Envelope Envelope
}

// Wipe overwrites caller-owned bearer material.
func (issued *Issued) Wipe() {
	if issued == nil {
		return
	}
	wipe(issued.Token)
	issued.Token = nil
	wipe(issued.Hash[:])
}

// Manager retains only a purpose-derived key, never the configuration root.
// Its methods and lifecycle operations are safe for concurrent use.
type Manager struct {
	mu         sync.RWMutex
	entropyMu  sync.Mutex
	key        []byte
	keyVersion int32
	entropy    io.Reader
	closed     bool
}

// NewManager constructs a checkout-token manager backed by crypto/rand.
func NewManager(rootKey []byte, keyVersion int32) (*Manager, error) {
	return newManagerWithEntropy(rootKey, keyVersion, rand.Reader)
}

func newManagerWithEntropy(
	rootKey []byte,
	keyVersion int32,
	entropy io.Reader,
) (*Manager, error) {
	if len(rootKey) != RootKeySize ||
		allZero(rootKey) ||
		keyVersion != CurrentKeyVersion ||
		isNilReader(entropy) {
		return nil, ErrInvalidConfiguration
	}
	return &Manager{
		key:        deriveKey(rootKey, keyVersion),
		keyVersion: keyVersion,
		entropy:    entropy,
	}, nil
}

// Issue creates a random bearer token and an authenticated encrypted copy.
func (manager *Manager) Issue(binding Binding) (Issued, error) {
	if manager == nil {
		return Issued{}, ErrManagerClosed
	}
	if !validBinding(binding) {
		return Issued{}, ErrInvalidBinding
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if !manager.usableLocked() {
		return Issued{}, ErrManagerClosed
	}

	randomMaterial := make([]byte, RandomSize)
	defer wipe(randomMaterial)
	if err := manager.readEntropy(randomMaterial); err != nil {
		return Issued{}, ErrEntropyUnavailable
	}

	token := make([]byte, tokenSize)
	copy(token, TokenPrefix)
	base64.RawURLEncoding.Encode(token[len(TokenPrefix):], randomMaterial)
	tokenHash := sha256.Sum256(token)

	envelope, err := manager.encryptLocked(token, tokenHash, binding)
	if err != nil {
		wipe(token)
		wipe(tokenHash[:])
		return Issued{}, err
	}
	return Issued{
		Token:    token,
		Hash:     tokenHash,
		Envelope: envelope,
	}, nil
}

// Decrypt authenticates the envelope, tenant binding, and stored token hash.
// Every malformed or substituted persistence value has the same failure.
func (manager *Manager) Decrypt(
	envelope Envelope,
	tokenHash [sha256.Size]byte,
	binding Binding,
) ([]byte, error) {
	if manager == nil {
		return nil, ErrManagerClosed
	}

	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if !manager.usableLocked() {
		return nil, ErrManagerClosed
	}
	if !validBinding(binding) ||
		allZero(tokenHash[:]) ||
		envelope.KeyVersion != manager.keyVersion ||
		len(envelope.Nonce) != NonceSize ||
		len(envelope.Ciphertext) != tokenSize+tagSize {
		return nil, ErrDecryptionFailed
	}

	aead, err := newGCM(manager.key)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	nonce := append([]byte(nil), envelope.Nonce...)
	defer wipe(nonce)
	ciphertext := append([]byte(nil), envelope.Ciphertext...)
	defer wipe(ciphertext)
	aad := makeAAD(binding, tokenHash, envelope.KeyVersion)
	defer wipe(aad)

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil || !validToken(plaintext) {
		wipe(plaintext)
		return nil, ErrDecryptionFailed
	}
	computedHash := sha256.Sum256(plaintext)
	hashMatches := subtle.ConstantTimeCompare(
		computedHash[:],
		tokenHash[:],
	) == 1
	wipe(computedHash[:])
	if !hashMatches {
		wipe(plaintext)
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

func (manager *Manager) encryptLocked(
	token []byte,
	tokenHash [sha256.Size]byte,
	binding Binding,
) (Envelope, error) {
	aead, err := newGCM(manager.key)
	if err != nil {
		return Envelope{}, ErrInvalidConfiguration
	}
	nonce := make([]byte, NonceSize)
	if err := manager.readEntropy(nonce); err != nil {
		wipe(nonce)
		return Envelope{}, ErrEntropyUnavailable
	}
	aad := makeAAD(binding, tokenHash, manager.keyVersion)
	defer wipe(aad)
	ciphertext := aead.Seal(nil, nonce, token, aad)
	return Envelope{
		Ciphertext: ciphertext,
		Nonce:      nonce,
		KeyVersion: manager.keyVersion,
	}, nil
}

func (manager *Manager) readEntropy(destination []byte) error {
	manager.entropyMu.Lock()
	defer manager.entropyMu.Unlock()
	_, err := io.ReadFull(manager.entropy, destination)
	return err
}

func (manager *Manager) usableLocked() bool {
	return !manager.closed &&
		len(manager.key) == RootKeySize &&
		manager.keyVersion == CurrentKeyVersion &&
		!isNilReader(manager.entropy)
}

// Close wipes the derived key and permanently closes the manager.
func (manager *Manager) Close() error {
	if manager == nil {
		return nil
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return nil
	}
	wipe(manager.key)
	manager.key = nil
	manager.keyVersion = 0
	manager.entropy = nil
	manager.closed = true
	return nil
}

func deriveKey(rootKey []byte, keyVersion int32) []byte {
	rootCopy := append([]byte(nil), rootKey...)
	defer wipe(rootCopy)
	mac := hmac.New(sha256.New, rootCopy)
	_, _ = mac.Write([]byte(keyDerivationContextV1))
	var encodedVersion [4]byte
	binary.BigEndian.PutUint32(encodedVersion[:], uint32(keyVersion))
	_, _ = mac.Write(encodedVersion[:])
	wipe(encodedVersion[:])
	return mac.Sum(nil)
}

func makeAAD(
	binding Binding,
	tokenHash [sha256.Size]byte,
	keyVersion int32,
) []byte {
	aad := make(
		[]byte,
		0,
		len(authenticatedDataPrefixV1)+len(binding.MerchantID)+
			len("\x00store_id=")+len(binding.StoreID)+
			len("\x00token_hash=")+sha256.Size+
			len("\x00key_version=")+4,
	)
	aad = append(aad, authenticatedDataPrefixV1...)
	aad = append(aad, binding.MerchantID...)
	aad = append(aad, "\x00store_id="...)
	aad = append(aad, binding.StoreID...)
	aad = append(aad, "\x00token_hash="...)
	aad = append(aad, tokenHash[:]...)
	aad = append(aad, "\x00key_version="...)
	var encodedVersion [4]byte
	binary.BigEndian.PutUint32(encodedVersion[:], uint32(keyVersion))
	aad = append(aad, encodedVersion[:]...)
	wipe(encodedVersion[:])
	return aad
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != RootKeySize {
		return nil, ErrInvalidConfiguration
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	aead, err := cipher.NewGCM(block)
	if err != nil ||
		aead.NonceSize() != NonceSize ||
		aead.Overhead() != tagSize {
		return nil, ErrInvalidConfiguration
	}
	return aead, nil
}

func validBinding(binding Binding) bool {
	return isCanonicalUUIDv7(binding.MerchantID) &&
		isCanonicalUUIDv7(binding.StoreID)
}

func isCanonicalUUIDv7(value string) bool {
	if len(value) != 36 ||
		value[8] != '-' ||
		value[13] != '-' ||
		value[18] != '-' ||
		value[23] != '-' ||
		value[14] != '7' ||
		(value[19] != '8' &&
			value[19] != '9' &&
			value[19] != 'a' &&
			value[19] != 'b') {
		return false
	}
	for index := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		character := value[index]
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validToken(token []byte) bool {
	if len(token) != tokenSize ||
		string(token[:len(TokenPrefix)]) != TokenPrefix {
		return false
	}
	decoded := make([]byte, RandomSize)
	n, err := base64.RawURLEncoding.Decode(
		decoded,
		token[len(TokenPrefix):],
	)
	wipe(decoded)
	return err == nil && n == RandomSize
}

func allZero(value []byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined == 0
}

func wipe(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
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
