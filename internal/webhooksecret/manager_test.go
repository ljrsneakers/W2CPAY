package webhooksecret

import (
	"bytes"
	"errors"
	"testing"
)

var testBinding = Binding{
	EndpointID:    "019fa772-0af4-7b43-88fe-f7befa9b827f",
	SecretVersion: 3,
}

func TestManagerRoundTripAndBinding(t *testing.T) {
	root := bytes.Repeat([]byte{0x31}, RootKeySize)
	manager, err := New(root, 2)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer manager.Wipe()

	secret := bytes.Repeat([]byte{0x52}, SecretLen)
	original := bytes.Clone(secret)
	envelope, err := manager.Encrypt(secret, testBinding)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	if !bytes.Equal(secret, original) {
		t.Fatal("Encrypt modified caller-owned plaintext")
	}
	if bytes.Contains(envelope.Ciphertext, secret) ||
		len(envelope.Nonce) != NonceSize ||
		envelope.KeyVersion != 2 {
		t.Fatalf("invalid envelope = %#v", envelope)
	}

	plaintext, err := manager.Decrypt(envelope, testBinding)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if !bytes.Equal(plaintext, secret) {
		t.Fatal("Decrypt returned the wrong secret")
	}
	wipe(plaintext)

	wrong := testBinding
	wrong.SecretVersion++
	if plaintext, decryptErr := manager.Decrypt(envelope, wrong); plaintext != nil ||
		!errors.Is(decryptErr, ErrDecryption) {
		t.Fatalf("binding substitution = %x, %v", plaintext, decryptErr)
	}
}

func TestManagerPurposeDerivationAndKeyVersion(t *testing.T) {
	root := bytes.Repeat([]byte{0x41}, RootKeySize)
	first, err := New(root, 1)
	if err != nil {
		t.Fatalf("New(first) error = %v", err)
	}
	defer first.Wipe()
	second, err := New(root, 2)
	if err != nil {
		t.Fatalf("New(second) error = %v", err)
	}
	defer second.Wipe()
	if bytes.Equal(first.key, root) || bytes.Equal(first.key, second.key) {
		t.Fatal("purpose/key-version derivation did not isolate keys")
	}

	envelope, err := first.Encrypt(
		bytes.Repeat([]byte{0x61}, SecretLen),
		testBinding,
	)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	if plaintext, decryptErr := second.Decrypt(
		envelope,
		testBinding,
	); plaintext != nil || !errors.Is(decryptErr, ErrDecryption) {
		t.Fatalf("cross-version Decrypt = %x, %v", plaintext, decryptErr)
	}
}

func TestManagerRejectsMalformedInputsAndWipes(t *testing.T) {
	if _, err := New(make([]byte, RootKeySize-1), 1); !errors.Is(
		err,
		ErrInvalidConfig,
	) {
		t.Fatalf("short root error = %v", err)
	}
	manager, err := New(bytes.Repeat([]byte{0x71}, RootKeySize), 1)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if _, err := manager.Encrypt(
		make([]byte, SecretLen-1),
		testBinding,
	); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("short secret error = %v", err)
	}
	invalidBinding := testBinding
	invalidBinding.EndpointID = "NOT-A-UUID"
	if _, err := manager.Encrypt(
		make([]byte, SecretLen),
		invalidBinding,
	); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("invalid binding error = %v", err)
	}

	keyAlias := manager.key
	manager.Wipe()
	if !allZero(keyAlias) {
		t.Fatal("Wipe did not destroy the derived key")
	}
	if _, err := manager.Encrypt(
		make([]byte, SecretLen),
		testBinding,
	); !errors.Is(err, ErrClosed) {
		t.Fatalf("Encrypt after Wipe error = %v", err)
	}
}

func TestDecryptTamperReturnsUniformFailure(t *testing.T) {
	manager, err := New(bytes.Repeat([]byte{0x81}, RootKeySize), 1)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer manager.Wipe()
	envelope, err := manager.Encrypt(
		bytes.Repeat([]byte{0x91}, SecretLen),
		testBinding,
	)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	envelope.Ciphertext[0] ^= 0xff
	if plaintext, decryptErr := manager.Decrypt(
		envelope,
		testBinding,
	); plaintext != nil || decryptErr != ErrDecryption {
		t.Fatalf("tampered Decrypt = %x, %v", plaintext, decryptErr)
	}
}

func allZero(value []byte) bool {
	for _, character := range value {
		if character != 0 {
			return false
		}
	}
	return true
}
