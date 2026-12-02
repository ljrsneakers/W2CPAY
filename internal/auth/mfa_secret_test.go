package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testMFASecretUserID   = "019fa801-1234-7123-8123-1234567890ab"
	testMFASecretMethodID = "019fa802-1234-7123-8123-1234567890ab"
	testMFASecretOtherID  = "019fa803-1234-7123-8123-1234567890ab"
)

func TestMFASecretRoundTripAndEnvelopeShape(t *testing.T) {
	key := bytes.Repeat([]byte{0x31}, MFASecretEncryptionKeySize)
	for _, secretSize := range []int{
		MinTOTPSecretSize,
		DefaultTOTPSecretSize + 12,
		MaxTOTPSecretSize,
	} {
		t.Run(strconv.Itoa(secretSize), func(t *testing.T) {
			nonce := bytes.Repeat([]byte{byte(secretSize)}, MFASecretNonceSize)
			manager, err := newMFASecretManagerWithEntropy(
				key,
				7,
				bytes.NewReader(nonce),
			)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(manager.Wipe)

			secret := bytes.Repeat([]byte{0x5a}, secretSize)
			originalSecret := bytes.Clone(secret)
			envelope, err := manager.Encrypt(
				secret,
				testMFASecretBinding(),
			)
			if err != nil {
				t.Fatalf("Encrypt() error = %v", err)
			}
			if !bytes.Equal(secret, originalSecret) {
				t.Fatal("Encrypt modified the caller-owned secret")
			}
			if !bytes.Equal(envelope.Nonce, nonce) {
				t.Fatalf("nonce = %x; want %x", envelope.Nonce, nonce)
			}
			if len(envelope.Ciphertext) != secretSize+mfaSecretTagSize {
				t.Fatalf(
					"ciphertext length = %d; want %d",
					len(envelope.Ciphertext),
					secretSize+mfaSecretTagSize,
				)
			}
			if envelope.KeyVersion != 7 {
				t.Fatalf("key version = %d; want 7", envelope.KeyVersion)
			}
			ciphertextBefore := bytes.Clone(envelope.Ciphertext)
			nonceBefore := bytes.Clone(envelope.Nonce)
			decrypted, err := manager.Decrypt(
				envelope,
				testMFASecretBinding(),
			)
			if err != nil {
				t.Fatalf("Decrypt() error = %v", err)
			}
			if !bytes.Equal(decrypted, originalSecret) {
				t.Fatalf("decrypted secret = %x; want %x", decrypted, originalSecret)
			}
			if !bytes.Equal(envelope.Ciphertext, ciphertextBefore) ||
				!bytes.Equal(envelope.Nonce, nonceBefore) {
				t.Fatal("Decrypt modified the caller-owned envelope")
			}

			decrypted[0] ^= 0xff
			again, err := manager.Decrypt(envelope, testMFASecretBinding())
			if err != nil {
				t.Fatalf("second Decrypt() error = %v", err)
			}
			if !bytes.Equal(again, originalSecret) {
				t.Fatal("returned plaintext shared mutable manager state")
			}
			wipeMFASecretBytes(decrypted)
			wipeMFASecretBytes(again)
			wipeMFASecretBytes(secret)
			wipeMFASecretBytes(originalSecret)
		})
	}
}

func TestMFASecretManagerCopiesConfigurationKey(t *testing.T) {
	sourceKey := bytes.Repeat([]byte{0x42}, MFASecretEncryptionKeySize)
	originalSourceKey := bytes.Clone(sourceKey)
	manager, err := newMFASecretManagerWithEntropy(
		sourceKey,
		1,
		bytes.NewReader(bytes.Repeat([]byte{0x11}, MFASecretNonceSize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)
	if &manager.key[0] == &sourceKey[0] ||
		bytes.Equal(manager.key, sourceKey) {
		t.Fatal("manager retained or directly used the configuration root key")
	}
	if !bytes.Equal(sourceKey, originalSourceKey) {
		t.Fatal("constructor modified the caller-owned configuration root key")
	}

	wipeMFASecretBytes(sourceKey)
	wipeMFASecretBytes(originalSourceKey)
	secret := bytes.Repeat([]byte{0x73}, DefaultTOTPSecretSize)
	envelope, err := manager.Encrypt(secret, testMFASecretBinding())
	if err != nil {
		t.Fatalf("source-key mutation affected Encrypt(): %v", err)
	}
	decrypted, err := manager.Decrypt(envelope, testMFASecretBinding())
	if err != nil {
		t.Fatalf("source-key mutation affected Decrypt(): %v", err)
	}
	if !bytes.Equal(decrypted, secret) {
		t.Fatal("decrypted secret mismatch")
	}
	wipeMFASecretBytes(secret)
	wipeMFASecretBytes(decrypted)
}

func TestMFASecretDerivesPurposeSpecificAESKey(t *testing.T) {
	rootKey := bytes.Repeat([]byte{0x4d}, MFASecretEncryptionKeySize)
	defer wipeMFASecretBytes(rootKey)
	manager, err := newMFASecretManagerWithEntropy(
		rootKey,
		4,
		bytes.NewReader(bytes.Repeat([]byte{0x5e}, MFASecretNonceSize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)

	binding := testMFASecretBinding()
	secret := bytes.Repeat([]byte{0x6f}, DefaultTOTPSecretSize)
	envelope, err := manager.Encrypt(secret, binding)
	if err != nil {
		t.Fatal(err)
	}

	// A caller that accidentally uses the shared configuration root directly
	// as an AES key must not enter the MFA secret key/nonce domain.
	directRootBlock, err := aes.NewCipher(rootKey)
	if err != nil {
		t.Fatal(err)
	}
	directRootGCM, err := cipher.NewGCM(directRootBlock)
	if err != nil {
		t.Fatal(err)
	}
	aad := makeMFASecretAAD(binding, envelope.KeyVersion)
	directPlaintext, directErr := directRootGCM.Open(
		nil,
		envelope.Nonce,
		envelope.Ciphertext,
		aad,
	)
	if directErr == nil || directPlaintext != nil {
		wipeMFASecretBytes(directPlaintext)
		t.Fatal("direct use of the configuration root decrypted MFA ciphertext")
	}

	decrypted, err := manager.Decrypt(envelope, binding)
	if err != nil {
		t.Fatalf("derived-key Decrypt() error = %v", err)
	}
	if !bytes.Equal(decrypted, secret) {
		t.Fatal("derived-key plaintext mismatch")
	}
	wipeMFASecretBytes(aad)
	wipeMFASecretBytes(secret)
	wipeMFASecretBytes(decrypted)
}

func TestMFASecretKeyVersionsDeriveDistinctKeysAndCannotCrossDecrypt(t *testing.T) {
	rootKey := bytes.Repeat([]byte{0x70}, MFASecretEncryptionKeySize)
	defer wipeMFASecretBytes(rootKey)
	nonce := bytes.Repeat([]byte{0x71}, MFASecretNonceSize)
	first, err := newMFASecretManagerWithEntropy(
		rootKey,
		1,
		bytes.NewReader(nonce),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Wipe)
	second, err := newMFASecretManagerWithEntropy(
		rootKey,
		2,
		bytes.NewReader(nonce),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Wipe)

	if bytes.Equal(first.key, second.key) {
		t.Fatal("different key versions derived the same AES subkey")
	}

	binding := testMFASecretBinding()
	secret := bytes.Repeat([]byte{0x72}, DefaultTOTPSecretSize)
	firstEnvelope, err := first.Encrypt(secret, binding)
	if err != nil {
		t.Fatal(err)
	}
	secondEnvelope, err := second.Encrypt(secret, binding)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstEnvelope.Nonce, secondEnvelope.Nonce) {
		t.Fatal("test managers did not receive the same deterministic nonce")
	}
	if bytes.Equal(firstEnvelope.Ciphertext, secondEnvelope.Ciphertext) {
		t.Fatal("different key versions produced identical ciphertext")
	}
	if firstEnvelope.KeyVersion != 1 || secondEnvelope.KeyVersion != 2 {
		t.Fatalf(
			"envelope versions = %d, %d; want 1, 2",
			firstEnvelope.KeyVersion,
			secondEnvelope.KeyVersion,
		)
	}

	if plaintext, decryptErr := second.Decrypt(
		firstEnvelope,
		binding,
	); plaintext != nil || decryptErr != ErrMFASecretDecryption {
		wipeMFASecretBytes(plaintext)
		t.Fatalf("cross-version Decrypt() = %x, %v", plaintext, decryptErr)
	}

	forgedVersion := cloneMFASecretEnvelope(firstEnvelope)
	forgedVersion.KeyVersion = 2
	if plaintext, decryptErr := second.Decrypt(
		forgedVersion,
		binding,
	); plaintext != nil || decryptErr != ErrMFASecretDecryption {
		wipeMFASecretBytes(plaintext)
		t.Fatalf(
			"forged-version Decrypt() = %x, %v",
			plaintext,
			decryptErr,
		)
	}

	if plaintext, decryptErr := first.Decrypt(
		secondEnvelope,
		binding,
	); plaintext != nil || decryptErr != ErrMFASecretDecryption {
		wipeMFASecretBytes(plaintext)
		t.Fatalf("reverse cross-version Decrypt() = %x, %v", plaintext, decryptErr)
	}
	wipeMFASecretBytes(secret)
}

func TestMFASecretDecryptFailuresAreUniform(t *testing.T) {
	key := bytes.Repeat([]byte{0x51}, MFASecretEncryptionKeySize)
	manager, err := newMFASecretManagerWithEntropy(
		key,
		3,
		bytes.NewReader(bytes.Repeat([]byte{0xa1}, MFASecretNonceSize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)

	secret := bytes.Repeat([]byte{0x61}, DefaultTOTPSecretSize)
	valid, err := manager.Encrypt(secret, testMFASecretBinding())
	if err != nil {
		t.Fatal(err)
	}

	tamperedCiphertext := cloneMFASecretEnvelope(valid)
	tamperedCiphertext.Ciphertext[0] ^= 0x80
	tamperedTag := cloneMFASecretEnvelope(valid)
	tamperedTag.Ciphertext[len(tamperedTag.Ciphertext)-1] ^= 0x01
	tamperedNonce := cloneMFASecretEnvelope(valid)
	tamperedNonce.Nonce[0] ^= 0x01
	wrongVersion := cloneMFASecretEnvelope(valid)
	wrongVersion.KeyVersion++

	tests := []struct {
		name     string
		envelope MFASecretEnvelope
		binding  MFASecretBinding
	}{
		{name: "empty envelope", binding: testMFASecretBinding()},
		{name: "tampered ciphertext", envelope: tamperedCiphertext, binding: testMFASecretBinding()},
		{name: "tampered tag", envelope: tamperedTag, binding: testMFASecretBinding()},
		{name: "tampered nonce", envelope: tamperedNonce, binding: testMFASecretBinding()},
		{name: "nil ciphertext", envelope: MFASecretEnvelope{Nonce: valid.Nonce, KeyVersion: 3}, binding: testMFASecretBinding()},
		{name: "short ciphertext", envelope: MFASecretEnvelope{Ciphertext: make([]byte, MinTOTPSecretSize+mfaSecretTagSize-1), Nonce: valid.Nonce, KeyVersion: 3}, binding: testMFASecretBinding()},
		{name: "long ciphertext", envelope: MFASecretEnvelope{Ciphertext: make([]byte, MaxTOTPSecretSize+mfaSecretTagSize+1), Nonce: valid.Nonce, KeyVersion: 3}, binding: testMFASecretBinding()},
		{name: "short nonce", envelope: MFASecretEnvelope{Ciphertext: valid.Ciphertext, Nonce: valid.Nonce[:MFASecretNonceSize-1], KeyVersion: 3}, binding: testMFASecretBinding()},
		{name: "long nonce", envelope: MFASecretEnvelope{Ciphertext: valid.Ciphertext, Nonce: make([]byte, MFASecretNonceSize+1), KeyVersion: 3}, binding: testMFASecretBinding()},
		{name: "zero version", envelope: MFASecretEnvelope{Ciphertext: valid.Ciphertext, Nonce: valid.Nonce}, binding: testMFASecretBinding()},
		{name: "negative version", envelope: MFASecretEnvelope{Ciphertext: valid.Ciphertext, Nonce: valid.Nonce, KeyVersion: -1}, binding: testMFASecretBinding()},
		{name: "wrong version", envelope: wrongVersion, binding: testMFASecretBinding()},
		{name: "wrong user", envelope: valid, binding: MFASecretBinding{UserID: testMFASecretOtherID, MFAMethodID: testMFASecretMethodID}},
		{name: "wrong method", envelope: valid, binding: MFASecretBinding{UserID: testMFASecretUserID, MFAMethodID: testMFASecretOtherID}},
		{name: "malformed user", envelope: valid, binding: MFASecretBinding{UserID: "not-a-uuid", MFAMethodID: testMFASecretMethodID}},
		{name: "non-v7 method", envelope: valid, binding: MFASecretBinding{UserID: testMFASecretUserID, MFAMethodID: "019fa802-1234-6123-8123-1234567890ab"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decrypted, decryptErr := manager.Decrypt(test.envelope, test.binding)
			if decrypted != nil {
				wipeMFASecretBytes(decrypted)
				t.Fatal("failed decryption returned plaintext")
			}
			if decryptErr != ErrMFASecretDecryption ||
				!errors.Is(decryptErr, ErrMFASecretDecryption) {
				t.Fatalf(
					"Decrypt() error = %v; want uniform ErrMFASecretDecryption",
					decryptErr,
				)
			}
		})
	}
}

func TestMFASecretRejectsCiphertextFromOtherPurpose(t *testing.T) {
	key := bytes.Repeat([]byte{0x6b}, MFASecretEncryptionKeySize)
	defer wipeMFASecretBytes(key)
	manager, err := NewMFASecretManager(key, 9)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)

	binding := testMFASecretBinding()
	keyVersion := int32(9)
	nonce := bytes.Repeat([]byte{0x29}, MFASecretNonceSize)
	secret := bytes.Repeat([]byte{0x7c}, DefaultTOTPSecretSize)
	aad := makeMFASecretAAD(binding, keyVersion)
	wrongAAD := bytes.Replace(aad, []byte(mfaSecretPurpose), []byte("other_totp"), 1)
	if bytes.Equal(aad, wrongAAD) {
		t.Fatal("test did not replace the purpose")
	}

	block, err := aes.NewCipher(manager.key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	envelope := MFASecretEnvelope{
		Ciphertext: aead.Seal(nil, nonce, secret, wrongAAD),
		Nonce:      bytes.Clone(nonce),
		KeyVersion: keyVersion,
	}
	if plaintext, decryptErr := manager.Decrypt(envelope, binding); plaintext != nil ||
		decryptErr != ErrMFASecretDecryption {
		wipeMFASecretBytes(plaintext)
		t.Fatalf(
			"cross-purpose Decrypt() = %x, %v; want uniform failure",
			plaintext,
			decryptErr,
		)
	}
	wipeMFASecretBytes(aad)
	wipeMFASecretBytes(wrongAAD)
	wipeMFASecretBytes(secret)
}

func TestMFASecretRejectsWrongEncryptionKey(t *testing.T) {
	first, err := newMFASecretManagerWithEntropy(
		bytes.Repeat([]byte{0x10}, MFASecretEncryptionKeySize),
		1,
		bytes.NewReader(bytes.Repeat([]byte{0x20}, MFASecretNonceSize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Wipe)
	second, err := NewMFASecretManager(
		bytes.Repeat([]byte{0x11}, MFASecretEncryptionKeySize),
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Wipe)

	envelope, err := first.Encrypt(
		bytes.Repeat([]byte{0x30}, DefaultTOTPSecretSize),
		testMFASecretBinding(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, decryptErr := second.Decrypt(
		envelope,
		testMFASecretBinding(),
	); plaintext != nil || decryptErr != ErrMFASecretDecryption {
		wipeMFASecretBytes(plaintext)
		t.Fatalf("wrong-key Decrypt() = %x, %v", plaintext, decryptErr)
	}
}

func TestMFASecretConfigurationValidation(t *testing.T) {
	for _, keyLength := range []int{
		0,
		MFASecretEncryptionKeySize - 1,
		MFASecretEncryptionKeySize + 1,
		64,
	} {
		manager, err := NewMFASecretManager(make([]byte, keyLength), 1)
		if manager != nil || !errors.Is(err, ErrInvalidMFASecretConfig) {
			t.Fatalf(
				"NewMFASecretManager(key length %d) = %#v, %v",
				keyLength,
				manager,
				err,
			)
		}
	}

	validKey := make([]byte, MFASecretEncryptionKeySize)
	for _, keyVersion := range []int32{0, -1} {
		manager, err := NewMFASecretManager(validKey, keyVersion)
		if manager != nil || err != ErrInvalidMFASecretConfig {
			t.Fatalf(
				"NewMFASecretManager(key version %d) = %#v, %v",
				keyVersion,
				manager,
				err,
			)
		}
	}

	var typedNil *bytes.Reader
	for name, entropy := range map[string]io.Reader{
		"nil":       nil,
		"typed nil": typedNil,
	} {
		t.Run(name, func(t *testing.T) {
			manager, err := newMFASecretManagerWithEntropy(
				validKey,
				1,
				entropy,
			)
			if manager != nil || err != ErrInvalidMFASecretConfig {
				t.Fatalf("constructor = %#v, %v; want invalid config", manager, err)
			}
		})
	}
}

func TestMFASecretEncryptValidation(t *testing.T) {
	manager, err := NewMFASecretManager(bytes.Repeat(
		[]byte{0x41},
		MFASecretEncryptionKeySize,
	), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)

	for _, size := range []int{0, MinTOTPSecretSize - 1, MaxTOTPSecretSize + 1} {
		envelope, encryptErr := manager.Encrypt(
			make([]byte, size),
			testMFASecretBinding(),
		)
		if !isZeroMFASecretEnvelope(envelope) ||
			encryptErr != ErrInvalidMFASecret {
			t.Fatalf(
				"Encrypt(secret length %d) = %#v, %v; want invalid secret",
				size,
				envelope,
				encryptErr,
			)
		}
	}

	secret := make([]byte, DefaultTOTPSecretSize)
	tests := []struct {
		name    string
		binding MFASecretBinding
	}{
		{name: "empty binding"},
		{name: "uppercase user", binding: MFASecretBinding{UserID: strings.ToUpper(testMFASecretUserID), MFAMethodID: testMFASecretMethodID}},
		{name: "v6 user", binding: MFASecretBinding{UserID: "019fa801-1234-6123-8123-1234567890ab", MFAMethodID: testMFASecretMethodID}},
		{name: "v8 method", binding: MFASecretBinding{UserID: testMFASecretUserID, MFAMethodID: "019fa802-1234-8123-8123-1234567890ab"}},
		{name: "bad variant", binding: MFASecretBinding{UserID: testMFASecretUserID, MFAMethodID: "019fa802-1234-7123-7123-1234567890ab"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			envelope, encryptErr := manager.Encrypt(
				secret,
				test.binding,
			)
			if !isZeroMFASecretEnvelope(envelope) ||
				encryptErr != ErrInvalidMFASecretContext {
				t.Fatalf(
					"Encrypt() = %#v, %v; want invalid context",
					envelope,
					encryptErr,
				)
			}
		})
	}
}

func TestMFASecretMaximumKeyVersionIsAuthenticated(t *testing.T) {
	manager, err := newMFASecretManagerWithEntropy(
		bytes.Repeat([]byte{0x44}, MFASecretEncryptionKeySize),
		int32(1<<31-1),
		bytes.NewReader(bytes.Repeat([]byte{0x55}, 2*MFASecretNonceSize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)

	secret := bytes.Repeat([]byte{0x66}, DefaultTOTPSecretSize)
	envelope, err := manager.Encrypt(
		secret,
		testMFASecretBinding(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Decrypt(envelope, testMFASecretBinding()); err != nil {
		t.Fatalf("Decrypt(max key version) error = %v", err)
	}
	envelope.KeyVersion = int32(1<<31 - 2)
	if plaintext, err := manager.Decrypt(
		envelope,
		testMFASecretBinding(),
	); plaintext != nil || err != ErrMFASecretDecryption {
		wipeMFASecretBytes(plaintext)
		t.Fatalf("version substitution = %x, %v", plaintext, err)
	}
}

func TestMFASecretEntropyFailureIsUniformAndWiped(t *testing.T) {
	entropy := &capturingMFASecretErrorReader{}
	manager, err := newMFASecretManagerWithEntropy(
		bytes.Repeat([]byte{0x77}, MFASecretEncryptionKeySize),
		1,
		entropy,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)

	envelope, encryptErr := manager.Encrypt(
		bytes.Repeat([]byte{0x22}, DefaultTOTPSecretSize),
		testMFASecretBinding(),
	)
	if !isZeroMFASecretEnvelope(envelope) ||
		encryptErr != ErrMFASecretEntropy ||
		!errors.Is(encryptErr, ErrMFASecretEntropy) {
		t.Fatalf("Encrypt() = %#v, %v; want uniform entropy error", envelope, encryptErr)
	}
	if strings.Contains(encryptErr.Error(), "SHOULD_NOT_ESCAPE") {
		t.Fatalf("entropy error leaked its source: %v", encryptErr)
	}
	for index, value := range entropy.captured {
		if value != 0 {
			t.Fatalf("nonce buffer byte %d was not wiped", index)
		}
	}
}

func TestMFASecretConcurrentRoundTrips(t *testing.T) {
	manager, err := NewMFASecretManager(bytes.Repeat(
		[]byte{0x92},
		MFASecretEncryptionKeySize,
	), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)

	const goroutines = 48
	const iterations = 20
	failures := make(chan error, goroutines)
	var waitGroup sync.WaitGroup
	for worker := 0; worker < goroutines; worker++ {
		waitGroup.Add(1)
		go func(worker int) {
			defer waitGroup.Done()
			for iteration := 0; iteration < iterations; iteration++ {
				secret := bytes.Repeat(
					[]byte{byte(worker + iteration + 1)},
					DefaultTOTPSecretSize,
				)
				envelope, encryptErr := manager.Encrypt(
					secret,
					testMFASecretBinding(),
				)
				if encryptErr != nil {
					failures <- encryptErr
					return
				}
				decrypted, decryptErr := manager.Decrypt(
					envelope,
					testMFASecretBinding(),
				)
				if decryptErr != nil {
					failures <- decryptErr
					return
				}
				if !bytes.Equal(decrypted, secret) {
					failures <- errors.New("concurrent plaintext mismatch")
					wipeMFASecretBytes(decrypted)
					return
				}
				wipeMFASecretBytes(secret)
				wipeMFASecretBytes(decrypted)
			}
		}(worker)
	}
	waitGroup.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
}

func TestMFASecretSerializesCustomEntropyReader(t *testing.T) {
	entropy := &reentryDetectingMFASecretReader{}
	manager, err := newMFASecretManagerWithEntropy(
		bytes.Repeat([]byte{0x93}, MFASecretEncryptionKeySize),
		1,
		entropy,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)

	const goroutines = 24
	start := make(chan struct{})
	failures := make(chan error, goroutines)
	var waitGroup sync.WaitGroup
	for worker := 0; worker < goroutines; worker++ {
		waitGroup.Add(1)
		go func(worker int) {
			defer waitGroup.Done()
			<-start
			_, encryptErr := manager.Encrypt(
				bytes.Repeat([]byte{byte(worker + 1)}, DefaultTOTPSecretSize),
				testMFASecretBinding(),
			)
			if encryptErr != nil {
				failures <- encryptErr
			}
		}(worker)
	}
	close(start)
	waitGroup.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	if entropy.maximumActive != 1 {
		t.Fatalf(
			"custom entropy reader maximum concurrent calls = %d; want 1",
			entropy.maximumActive,
		)
	}
}

func TestMFASecretWipeWaitsForInflightEncryption(t *testing.T) {
	entropy := &blockingMFASecretReader{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	manager, err := newMFASecretManagerWithEntropy(
		bytes.Repeat([]byte{0x83}, MFASecretEncryptionKeySize),
		1,
		entropy,
	)
	if err != nil {
		t.Fatal(err)
	}
	ownedKey := manager.key

	encryptDone := make(chan error, 1)
	go func() {
		_, encryptErr := manager.Encrypt(
			bytes.Repeat([]byte{0x84}, DefaultTOTPSecretSize),
			testMFASecretBinding(),
		)
		encryptDone <- encryptErr
	}()
	<-entropy.started

	wipeDone := make(chan struct{})
	go func() {
		manager.Wipe()
		close(wipeDone)
	}()
	select {
	case <-wipeDone:
		t.Fatal("Wipe returned while Encrypt was in flight")
	case <-time.After(25 * time.Millisecond):
	}

	close(entropy.release)
	if encryptErr := <-encryptDone; encryptErr != nil {
		t.Fatalf("in-flight Encrypt() error = %v", encryptErr)
	}
	select {
	case <-wipeDone:
	case <-time.After(time.Second):
		t.Fatal("Wipe did not return after Encrypt completed")
	}
	for index, value := range ownedKey {
		if value != 0 {
			t.Fatalf("owned key byte %d was not wiped", index)
		}
	}
	if manager.key != nil || manager.keyVersion != 0 ||
		manager.entropy != nil || !manager.closed {
		t.Fatal("Wipe did not close and release manager state")
	}
}

func TestMFASecretManagerClosedBehavior(t *testing.T) {
	manager, err := NewMFASecretManager(bytes.Repeat(
		[]byte{0x71},
		MFASecretEncryptionKeySize,
	), 1)
	if err != nil {
		t.Fatal(err)
	}
	manager.Wipe()
	manager.Wipe()
	if err := manager.Close(); err != nil {
		t.Fatalf("idempotent Close() error = %v", err)
	}

	if envelope, err := manager.Encrypt(
		make([]byte, DefaultTOTPSecretSize),
		testMFASecretBinding(),
	); !isZeroMFASecretEnvelope(envelope) ||
		err != ErrMFASecretManagerClosed {
		t.Fatalf("post-Wipe Encrypt() = %#v, %v", envelope, err)
	}
	if plaintext, err := manager.Decrypt(
		MFASecretEnvelope{},
		testMFASecretBinding(),
	); plaintext != nil || err != ErrMFASecretManagerClosed {
		t.Fatalf("post-Wipe Decrypt() = %x, %v", plaintext, err)
	}

	var nilManager *MFASecretManager
	if _, err := nilManager.Encrypt(
		make([]byte, DefaultTOTPSecretSize),
		testMFASecretBinding(),
	); err != ErrMFASecretManagerClosed {
		t.Fatalf("nil Encrypt() error = %v", err)
	}
	if _, err := nilManager.Decrypt(
		MFASecretEnvelope{},
		testMFASecretBinding(),
	); err != ErrMFASecretManagerClosed {
		t.Fatalf("nil Decrypt() error = %v", err)
	}
	nilManager.Wipe()
	if err := nilManager.Close(); err != nil {
		t.Fatalf("nil Close() error = %v", err)
	}
}

func TestMFASecretAADIsDeterministicAndUnambiguous(t *testing.T) {
	binding := testMFASecretBinding()
	first := makeMFASecretAAD(binding, 1)
	second := makeMFASecretAAD(binding, 1)
	if !bytes.Equal(first, second) {
		t.Fatal("identical metadata produced different AAD")
	}
	if !bytes.Contains(first, []byte("purpose="+mfaSecretPurpose)) ||
		!bytes.Contains(first, []byte(binding.UserID)) ||
		!bytes.Contains(first, []byte(binding.MFAMethodID)) {
		t.Fatalf("AAD did not bind required metadata: %q", first)
	}

	variants := [][]byte{
		makeMFASecretAAD(MFASecretBinding{
			UserID:      testMFASecretOtherID,
			MFAMethodID: binding.MFAMethodID,
		}, 1),
		makeMFASecretAAD(MFASecretBinding{
			UserID:      binding.UserID,
			MFAMethodID: testMFASecretOtherID,
		}, 1),
		makeMFASecretAAD(binding, 2),
	}
	for index, variant := range variants {
		if bytes.Equal(first, variant) {
			t.Fatalf("metadata variant %d collided with the original AAD", index)
		}
		wipeMFASecretBytes(variant)
	}
	wipeMFASecretBytes(first)
	wipeMFASecretBytes(second)
}

func testMFASecretBinding() MFASecretBinding {
	return MFASecretBinding{
		UserID:      testMFASecretUserID,
		MFAMethodID: testMFASecretMethodID,
	}
}

func cloneMFASecretEnvelope(source MFASecretEnvelope) MFASecretEnvelope {
	return MFASecretEnvelope{
		Ciphertext: bytes.Clone(source.Ciphertext),
		Nonce:      bytes.Clone(source.Nonce),
		KeyVersion: source.KeyVersion,
	}
}

func isZeroMFASecretEnvelope(envelope MFASecretEnvelope) bool {
	return envelope.Ciphertext == nil &&
		envelope.Nonce == nil &&
		envelope.KeyVersion == 0
}

type capturingMFASecretErrorReader struct {
	captured []byte
}

func (reader *capturingMFASecretErrorReader) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = 0xee
	}
	reader.captured = buffer
	return len(buffer) - 1, errors.New("entropy SHOULD_NOT_ESCAPE")
}

type blockingMFASecretReader struct {
	once    sync.Once
	started chan struct{}
	release chan struct{}
}

func (reader *blockingMFASecretReader) Read(buffer []byte) (int, error) {
	reader.once.Do(func() {
		close(reader.started)
		<-reader.release
	})
	for index := range buffer {
		buffer[index] = byte(index + 1)
	}
	return len(buffer), nil
}

type reentryDetectingMFASecretReader struct {
	mu            sync.Mutex
	active        int
	maximumActive int
}

func (reader *reentryDetectingMFASecretReader) Read(buffer []byte) (int, error) {
	reader.mu.Lock()
	reader.active++
	if reader.active > reader.maximumActive {
		reader.maximumActive = reader.active
	}
	reader.mu.Unlock()

	time.Sleep(time.Millisecond)
	for index := range buffer {
		buffer[index] = byte(index + 1)
	}

	reader.mu.Lock()
	reader.active--
	reader.mu.Unlock()
	return len(buffer), nil
}
