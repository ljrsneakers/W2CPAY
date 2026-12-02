// Package webhookchallenge protects short-lived endpoint verification challenges.
package webhookchallenge

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

const (
	KeySize       = 32
	NonceSize     = 12
	ChallengeSize = 32
	purpose       = "w2cpay/webhook-verification-challenge/aes-256-gcm/v1"
)

var ErrDecryption = errors.New("webhook verification challenge decryption failed")

type Binding struct {
	AttemptID             string
	EndpointID            string
	EndpointConfigVersion int64
	KeyVersion            uint32
}

type Envelope struct {
	Ciphertext, Nonce []byte
	KeyVersion        uint32
}

type Manager struct {
	mu         sync.RWMutex
	key        []byte
	keyVersion uint32
	closed     bool
}

func New(root []byte, version uint32) (*Manager, error) {
	if len(root) != KeySize || version == 0 {
		return nil, errors.New("invalid webhook challenge encryption configuration")
	}
	mac := hmac.New(sha256.New, root)
	_, _ = mac.Write([]byte(purpose))
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], version)
	_, _ = mac.Write(encoded[:])
	return &Manager{key: mac.Sum(nil), keyVersion: version}, nil
}

func (m *Manager) Seal(plaintext []byte, binding Binding) (Envelope, error) {
	if m == nil || len(plaintext) != ChallengeSize || !valid(binding) {
		return Envelope{}, errors.New("invalid webhook challenge")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed || binding.KeyVersion != m.keyVersion {
		return Envelope{}, errors.New("webhook challenge manager closed")
	}
	block, e := aes.NewCipher(m.key)
	if e != nil {
		return Envelope{}, e
	}
	gcm, e := cipher.NewGCM(block)
	if e != nil {
		return Envelope{}, e
	}
	nonce := make([]byte, NonceSize)
	if _, e = rand.Read(nonce); e != nil {
		return Envelope{}, e
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad(binding))
	return Envelope{Ciphertext: ciphertext, Nonce: nonce, KeyVersion: m.keyVersion}, nil
}

func (m *Manager) Open(ciphertext, nonce []byte, binding Binding) ([]byte, error) {
	if m == nil {
		return nil, ErrDecryption
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed || binding.KeyVersion != m.keyVersion || len(nonce) != NonceSize || len(ciphertext) != ChallengeSize+16 || !valid(binding) {
		return nil, ErrDecryption
	}
	block, err := aes.NewCipher(m.key)
	if err != nil {
		return nil, ErrDecryption
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryption
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, aad(binding))
	if err != nil || len(plain) != ChallengeSize {
		wipe(plain)
		return nil, ErrDecryption
	}
	return plain, nil
}

func (m *Manager) Wipe() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	wipe(m.key)
	m.key = nil
	m.closed = true
}

func aad(b Binding) []byte {
	return []byte("w2cpay:webhook_verification_challenge:v1\x00attempt_id=" + b.AttemptID + "\x00endpoint_id=" + b.EndpointID + "\x00endpoint_config_version=" + itoa(b.EndpointConfigVersion) + "\x00key_version=" + itoa(int64(b.KeyVersion)))
}
func valid(b Binding) bool {
	return b.AttemptID != "" && b.EndpointID != "" && b.EndpointConfigVersion > 0 && b.KeyVersion > 0
}
func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var d [20]byte
	i := len(d)
	for v > 0 {
		i--
		d[i] = byte(v%10) + '0'
		v /= 10
	}
	return string(d[i:])
}
func wipe(v []byte) {
	for i := range v {
		v[i] = 0
	}
}
