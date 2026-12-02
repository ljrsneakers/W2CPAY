// Package apikey protects merchant API signing secrets.
package apikey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"reflect"
	"sync"
)

const (
	// SecretEncryptionKeySize is the exact size of every externally supplied
	// KEK. SecretKeyring derives purpose-specific AES-256 keys and never
	// retains or directly uses the KEKs.
	SecretEncryptionKeySize = 32
	SecretNonceSize         = 12
	SecretEnvelopeVersion   = int32(1)
	SecretRandomSize        = 32
	SecretPrefix            = "w2c_sk_live_"
	MaxPublicKeyIDLength    = 48

	secretTagSize        = 16
	secretEncodedSize    = 43
	secretCarrierSize    = len(SecretPrefix) + secretEncodedSize
	secretCiphertextSize = secretCarrierSize + secretTagSize

	secretKeyDerivationContext = "w2cpay/api-key-secret/aes-256-gcm/v1"
	secretAADPurpose           = "w2cpay:api-key-secret:aad:v1"
)

var (
	ErrInvalidSecretKeyringConfig = errors.New("invalid API key secret keyring configuration")
	ErrInvalidSecretContext       = errors.New("invalid API key secret context")
	ErrInvalidSecret              = errors.New("invalid API key secret")
	ErrSecretEntropy              = errors.New("API key secret entropy unavailable")
	ErrSecretDecryption           = errors.New("API key secret decryption failed")
	ErrSecretKeyringClosed        = errors.New("API key secret keyring is closed")
)

// SecretBinding is immutable authenticated metadata for one api_keys row.
// UUID fields must be lowercase canonical UUIDv7 values. KeyID is the public
// API key identifier and is supplied by the caller, not generated here.
type SecretBinding struct {
	MerchantID string
	StoreID    string
	APIKeyID   string
	KeyID      string
}

// SecretEnvelope is persisted with the owning api_keys row. EnvelopeVersion
// identifies the serialization/algorithm contract while KeyVersion identifies
// the external KEK version used to derive the AES key.
type SecretEnvelope struct {
	Ciphertext      []byte
	Nonce           []byte
	EnvelopeVersion int32
	KeyVersion      int32
}

// IssuedSecret contains the one-time plaintext carrier and persistence
// material produced by Issue. Secret and SecretHash are independent mutable
// byte slices. The caller must persist the envelope/hash, disclose Secret at
// most once, and then call Wipe.
type IssuedSecret struct {
	Secret            []byte
	SecretHash        []byte
	SecretFingerprint string
	Envelope          SecretEnvelope
}

// Wipe overwrites and releases the caller-owned plaintext and hash buffers.
// The non-secret envelope and public fingerprint remain available.
func (issued *IssuedSecret) Wipe() {
	if issued == nil {
		return
	}
	wipeBytes(issued.Secret)
	wipeBytes(issued.SecretHash)
	issued.Secret = nil
	issued.SecretHash = nil
}

// SecretKeyring encrypts new API secrets with the active key version and
// decrypts envelopes with any configured version. It retains only
// purpose-derived AES keys and a process-local dummy HMAC secret.
type SecretKeyring struct {
	mu            sync.RWMutex
	entropyMu     sync.Mutex
	keys          map[int32][]byte
	activeVersion int32
	dummySecret   []byte
	entropy       io.Reader
	closed        bool
}

// NewSecretKeyring constructs a multi-version keyring backed by crypto/rand.
// Every KEK must be exactly 32 bytes and the active version must be present.
func NewSecretKeyring(
	keks map[int32][]byte,
	activeVersion int32,
) (*SecretKeyring, error) {
	return newSecretKeyringWithEntropy(keks, activeVersion, rand.Reader)
}

// newSecretKeyringWithEntropy is an unexported test seam. Production callers
// cannot replace crypto/rand with a source that may repeat GCM nonces or API
// secrets.
func newSecretKeyringWithEntropy(
	keks map[int32][]byte,
	activeVersion int32,
	entropy io.Reader,
) (*SecretKeyring, error) {
	if len(keks) == 0 || activeVersion < 1 || isNilReader(entropy) {
		return nil, ErrInvalidSecretKeyringConfig
	}
	if _, exists := keks[activeVersion]; !exists {
		return nil, ErrInvalidSecretKeyringConfig
	}

	derivedKeys := make(map[int32][]byte, len(keks))
	seenKEKs := make([][]byte, 0, len(keks))
	for version, kek := range keks {
		if version < 1 || len(kek) != SecretEncryptionKeySize {
			wipeKeyMap(derivedKeys)
			return nil, ErrInvalidSecretKeyringConfig
		}
		for _, seenKEK := range seenKEKs {
			if subtle.ConstantTimeCompare(kek, seenKEK) == 1 {
				wipeKeyMap(derivedKeys)
				return nil, ErrInvalidSecretKeyringConfig
			}
		}
		seenKEKs = append(seenKEKs, kek)
		derivedKeys[version] = deriveSecretKey(kek, version)
	}

	// Keep the not-found HMAC key exactly as long as a real API Secret
	// carrier. Although HMAC accepts arbitrary key lengths, equal sizing
	// avoids a needless input-shape distinction in the authentication path.
	dummySecret := make([]byte, secretCarrierSize)
	if _, err := io.ReadFull(entropy, dummySecret); err != nil {
		wipeBytes(dummySecret)
		wipeKeyMap(derivedKeys)
		return nil, ErrSecretEntropy
	}

	return &SecretKeyring{
		keys:          derivedKeys,
		activeVersion: activeVersion,
		dummySecret:   dummySecret,
		entropy:       entropy,
	}, nil
}

// Issue creates a 256-bit random API Secret carrier, encrypts the complete
// carrier, and returns its SHA-256 hash and 16-character public fingerprint.
func (keyring *SecretKeyring) Issue(
	binding SecretBinding,
) (IssuedSecret, error) {
	if keyring == nil {
		return IssuedSecret{}, ErrSecretKeyringClosed
	}
	if !validSecretBinding(binding) {
		return IssuedSecret{}, ErrInvalidSecretContext
	}

	keyring.mu.RLock()
	defer keyring.mu.RUnlock()
	if !keyring.usableLocked() {
		return IssuedSecret{}, ErrSecretKeyringClosed
	}

	randomMaterial := make([]byte, SecretRandomSize)
	defer wipeBytes(randomMaterial)
	if err := keyring.readEntropy(randomMaterial); err != nil {
		return IssuedSecret{}, ErrSecretEntropy
	}

	carrier := make([]byte, secretCarrierSize)
	copy(carrier, SecretPrefix)
	base64.RawURLEncoding.Encode(carrier[len(SecretPrefix):], randomMaterial)

	envelope, err := keyring.encryptLocked(carrier, binding)
	if err != nil {
		wipeBytes(carrier)
		return IssuedSecret{}, err
	}

	hashArray := sha256.Sum256(carrier)
	hashBytes := make([]byte, sha256.Size)
	copy(hashBytes, hashArray[:])
	fingerprint := hex.EncodeToString(hashArray[:8])
	wipeBytes(hashArray[:])

	return IssuedSecret{
		Secret:            carrier,
		SecretHash:        hashBytes,
		SecretFingerprint: fingerprint,
		Envelope:          envelope,
	}, nil
}

// Encrypt encrypts one already generated API Secret carrier with the active
// key. It never modifies the caller-owned secret.
func (keyring *SecretKeyring) Encrypt(
	secret []byte,
	binding SecretBinding,
) (SecretEnvelope, error) {
	if keyring == nil {
		return SecretEnvelope{}, ErrSecretKeyringClosed
	}
	if !validSecretCarrier(secret) {
		return SecretEnvelope{}, ErrInvalidSecret
	}
	if !validSecretBinding(binding) {
		return SecretEnvelope{}, ErrInvalidSecretContext
	}

	keyring.mu.RLock()
	defer keyring.mu.RUnlock()
	if !keyring.usableLocked() {
		return SecretEnvelope{}, ErrSecretKeyringClosed
	}
	return keyring.encryptLocked(secret, binding)
}

// Decrypt authenticates an envelope and returns a defensive plaintext copy.
// Unknown key/envelope versions, malformed input, AAD substitutions, and GCM
// authentication failures deliberately share ErrSecretDecryption.
func (keyring *SecretKeyring) Decrypt(
	envelope SecretEnvelope,
	binding SecretBinding,
) ([]byte, error) {
	if keyring == nil {
		return nil, ErrSecretKeyringClosed
	}

	keyring.mu.RLock()
	defer keyring.mu.RUnlock()
	if !keyring.usableLocked() {
		return nil, ErrSecretKeyringClosed
	}
	return keyring.decryptLocked(envelope, binding)
}

// ComputeHMAC decrypts a persisted API Secret only for the duration of one
// HMAC-SHA256 calculation. The temporary plaintext is wiped before return.
func (keyring *SecretKeyring) ComputeHMAC(
	envelope SecretEnvelope,
	binding SecretBinding,
	payload []byte,
) ([]byte, error) {
	if keyring == nil {
		return nil, ErrSecretKeyringClosed
	}

	keyring.mu.RLock()
	defer keyring.mu.RUnlock()
	if !keyring.usableLocked() {
		return nil, ErrSecretKeyringClosed
	}

	secret, err := keyring.decryptLocked(envelope, binding)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(secret)
	return computeHMAC(secret, payload), nil
}

// ComputeDummyHMAC performs the same HMAC algorithm with an independent
// process-local dummy secret. It supports a bounded not-found authentication
// path without exposing the dummy plaintext.
func (keyring *SecretKeyring) ComputeDummyHMAC(payload []byte) ([]byte, error) {
	if keyring == nil {
		return nil, ErrSecretKeyringClosed
	}

	keyring.mu.RLock()
	defer keyring.mu.RUnlock()
	if !keyring.usableLocked() {
		return nil, ErrSecretKeyringClosed
	}
	return computeHMAC(keyring.dummySecret, payload), nil
}

// SupportsKeyVersions reports whether every persisted envelope key version can
// be decrypted by this live keyring. It exposes version coverage only, never
// key material, and is intended for a fail-closed startup compatibility check.
func (keyring *SecretKeyring) SupportsKeyVersions(versions []int32) bool {
	if keyring == nil {
		return false
	}
	keyring.mu.RLock()
	defer keyring.mu.RUnlock()
	if !keyring.usableLocked() {
		return false
	}
	for _, version := range versions {
		if version < 1 {
			return false
		}
		if key, exists := keyring.keys[version]; !exists ||
			len(key) != SecretEncryptionKeySize {
			return false
		}
	}
	return true
}

// Wipe waits for in-flight operations, overwrites all derived keys and the
// dummy secret, and permanently closes the keyring. It is idempotent.
func (keyring *SecretKeyring) Wipe() {
	if keyring == nil {
		return
	}
	keyring.mu.Lock()
	defer keyring.mu.Unlock()
	if keyring.closed {
		return
	}
	wipeKeyMap(keyring.keys)
	wipeBytes(keyring.dummySecret)
	keyring.keys = nil
	keyring.activeVersion = 0
	keyring.dummySecret = nil
	keyring.entropy = nil
	keyring.closed = true
}

// Close implements io.Closer-style lifecycle management.
func (keyring *SecretKeyring) Close() error {
	keyring.Wipe()
	return nil
}

func (keyring *SecretKeyring) encryptLocked(
	secret []byte,
	binding SecretBinding,
) (SecretEnvelope, error) {
	key := keyring.keys[keyring.activeVersion]
	aead, err := newSecretGCM(key)
	if err != nil {
		return SecretEnvelope{}, ErrInvalidSecretKeyringConfig
	}

	var nonce [SecretNonceSize]byte
	defer wipeBytes(nonce[:])
	if err := keyring.readEntropy(nonce[:]); err != nil {
		return SecretEnvelope{}, ErrSecretEntropy
	}

	plaintext := make([]byte, len(secret))
	copy(plaintext, secret)
	defer wipeBytes(plaintext)

	aad := makeSecretAAD(
		binding,
		SecretEnvelopeVersion,
		keyring.activeVersion,
	)
	defer wipeBytes(aad)

	ciphertext := aead.Seal(nil, nonce[:], plaintext, aad)
	nonceOutput := make([]byte, SecretNonceSize)
	copy(nonceOutput, nonce[:])
	return SecretEnvelope{
		Ciphertext:      ciphertext,
		Nonce:           nonceOutput,
		EnvelopeVersion: SecretEnvelopeVersion,
		KeyVersion:      keyring.activeVersion,
	}, nil
}

func (keyring *SecretKeyring) decryptLocked(
	envelope SecretEnvelope,
	binding SecretBinding,
) ([]byte, error) {
	key, exists := keyring.keys[envelope.KeyVersion]
	if !exists ||
		envelope.EnvelopeVersion != SecretEnvelopeVersion ||
		!validSecretBinding(binding) ||
		len(envelope.Nonce) != SecretNonceSize ||
		len(envelope.Ciphertext) != secretCiphertextSize {
		return nil, ErrSecretDecryption
	}

	aead, err := newSecretGCM(key)
	if err != nil {
		return nil, ErrSecretDecryption
	}

	nonce := make([]byte, len(envelope.Nonce))
	copy(nonce, envelope.Nonce)
	defer wipeBytes(nonce)
	ciphertext := make([]byte, len(envelope.Ciphertext))
	copy(ciphertext, envelope.Ciphertext)
	defer wipeBytes(ciphertext)

	aad := makeSecretAAD(
		binding,
		envelope.EnvelopeVersion,
		envelope.KeyVersion,
	)
	defer wipeBytes(aad)

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil || !validSecretCarrier(plaintext) {
		wipeBytes(plaintext)
		return nil, ErrSecretDecryption
	}
	return plaintext, nil
}

func (keyring *SecretKeyring) usableLocked() bool {
	if keyring.closed ||
		keyring.activeVersion < 1 ||
		len(keyring.keys) == 0 ||
		len(keyring.dummySecret) != secretCarrierSize ||
		isNilReader(keyring.entropy) {
		return false
	}
	activeKey, exists := keyring.keys[keyring.activeVersion]
	return exists && len(activeKey) == SecretEncryptionKeySize
}

func (keyring *SecretKeyring) readEntropy(target []byte) error {
	keyring.entropyMu.Lock()
	defer keyring.entropyMu.Unlock()
	_, err := io.ReadFull(keyring.entropy, target)
	return err
}

func newSecretGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != SecretEncryptionKeySize {
		return nil, ErrInvalidSecretKeyringConfig
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if aead.NonceSize() != SecretNonceSize || aead.Overhead() != secretTagSize {
		return nil, ErrInvalidSecretKeyringConfig
	}
	return aead, nil
}

func deriveSecretKey(kek []byte, version int32) []byte {
	kekCopy := make([]byte, len(kek))
	copy(kekCopy, kek)
	defer wipeBytes(kekCopy)

	mac := hmac.New(sha256.New, kekCopy)
	_, _ = mac.Write([]byte(secretKeyDerivationContext))
	var encodedVersion [4]byte
	binary.BigEndian.PutUint32(encodedVersion[:], uint32(version))
	_, _ = mac.Write(encodedVersion[:])
	wipeBytes(encodedVersion[:])
	return mac.Sum(nil)
}

func computeHMAC(secret, payload []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

func validSecretCarrier(secret []byte) bool {
	if len(secret) != secretCarrierSize ||
		!bytes.Equal(secret[:len(SecretPrefix)], []byte(SecretPrefix)) {
		return false
	}
	encoded := secret[len(SecretPrefix):]
	var decoded [SecretRandomSize]byte
	count, err := base64.RawURLEncoding.Decode(decoded[:], encoded)
	if err != nil || count != SecretRandomSize {
		wipeBytes(decoded[:])
		return false
	}
	var canonical [secretEncodedSize]byte
	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	valid := bytes.Equal(canonical[:], encoded)
	wipeBytes(canonical[:])
	wipeBytes(decoded[:])
	return valid
}

func validSecretBinding(binding SecretBinding) bool {
	return isCanonicalUUIDv7(binding.MerchantID) &&
		isCanonicalUUIDv7(binding.StoreID) &&
		isCanonicalUUIDv7(binding.APIKeyID) &&
		validPublicKeyID(binding.KeyID)
}

func validPublicKeyID(value string) bool {
	if len(value) == 0 || len(value) > MaxPublicKeyIDLength {
		return false
	}
	for index := range len(value) {
		character := value[index]
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func isCanonicalUUIDv7(value string) bool {
	if len(value) != 36 ||
		value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' ||
		value[14] != '7' {
		return false
	}

	var decoded [16]byte
	sourceIndex := 0
	for decodedIndex := range len(decoded) {
		if sourceIndex == 8 || sourceIndex == 13 ||
			sourceIndex == 18 || sourceIndex == 23 {
			sourceIndex++
		}
		high, highOK := lowercaseHexValue(value[sourceIndex])
		low, lowOK := lowercaseHexValue(value[sourceIndex+1])
		if !highOK || !lowOK {
			return false
		}
		decoded[decodedIndex] = high<<4 | low
		sourceIndex += 2
	}
	return decoded[8]&0xc0 == 0x80 && decoded != [16]byte{}
}

func lowercaseHexValue(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	default:
		return 0, false
	}
}

func makeSecretAAD(
	binding SecretBinding,
	envelopeVersion int32,
	keyVersion int32,
) []byte {
	aad := make([]byte, 0, 192)
	aad = appendAADField(aad, 0, []byte(secretAADPurpose))

	var encodedEnvelopeVersion [4]byte
	binary.BigEndian.PutUint32(
		encodedEnvelopeVersion[:],
		uint32(envelopeVersion),
	)
	aad = appendAADField(aad, 1, encodedEnvelopeVersion[:])
	wipeBytes(encodedEnvelopeVersion[:])

	var encodedKeyVersion [4]byte
	binary.BigEndian.PutUint32(encodedKeyVersion[:], uint32(keyVersion))
	aad = appendAADField(aad, 2, encodedKeyVersion[:])
	wipeBytes(encodedKeyVersion[:])

	aad = appendAADField(aad, 3, []byte(binding.MerchantID))
	aad = appendAADField(aad, 4, []byte(binding.StoreID))
	aad = appendAADField(aad, 5, []byte(binding.APIKeyID))
	aad = appendAADField(aad, 6, []byte(binding.KeyID))
	return aad
}

func appendAADField(destination []byte, tag byte, value []byte) []byte {
	destination = append(destination, tag)
	var encodedLength [4]byte
	binary.BigEndian.PutUint32(encodedLength[:], uint32(len(value)))
	destination = append(destination, encodedLength[:]...)
	destination = append(destination, value...)
	wipeBytes(encodedLength[:])
	return destination
}

func wipeKeyMap(keys map[int32][]byte) {
	for version, key := range keys {
		wipeBytes(key)
		delete(keys, version)
	}
}

func wipeBytes(buffer []byte) {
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
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
