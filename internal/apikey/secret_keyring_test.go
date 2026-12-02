package apikey

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testMerchantID = "019fa801-1234-7123-8123-1234567890ab"
	testStoreID    = "019fa802-1234-7123-8123-1234567890ab"
	testAPIKeyID   = "019fa803-1234-7123-8123-1234567890ab"
	testOtherID    = "019fa804-1234-7123-8123-1234567890ab"
	testKeyID      = "key_live_019fa805"
)

func TestSecretKeyringIssueRoundTripAndPersistenceMaterial(t *testing.T) {
	kek := bytes.Repeat([]byte{0x31}, SecretEncryptionKeySize)
	kekBefore := bytes.Clone(kek)
	dummy := bytes.Repeat([]byte{0x41}, secretCarrierSize)
	randomMaterial := bytes.Repeat([]byte{0x51}, SecretRandomSize)
	nonce := bytes.Repeat([]byte{0x61}, SecretNonceSize)
	entropy := bytes.NewReader(joinBytes(dummy, randomMaterial, nonce))

	keyring, err := newSecretKeyringWithEntropy(
		map[int32][]byte{7: kek},
		7,
		entropy,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keyring.Wipe)

	if !bytes.Equal(kek, kekBefore) {
		t.Fatal("constructor modified caller-owned KEK")
	}
	if bytes.Equal(keyring.keys[7], kek) {
		t.Fatal("keyring retained or directly used the external KEK")
	}

	issued, err := keyring.Issue(testSecretBinding())
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if len(issued.Secret) != secretCarrierSize ||
		!bytes.HasPrefix(issued.Secret, []byte(SecretPrefix)) {
		t.Fatalf("issued Secret = %q", issued.Secret)
	}
	expectedSecret := makeTestSecret(0x51)
	if !bytes.Equal(issued.Secret, expectedSecret) {
		t.Fatalf("issued Secret = %q; want %q", issued.Secret, expectedSecret)
	}
	if len(issued.SecretHash) != sha256.Size {
		t.Fatalf("hash size = %d; want %d", len(issued.SecretHash), sha256.Size)
	}
	expectedHash := sha256.Sum256(expectedSecret)
	if !bytes.Equal(issued.SecretHash, expectedHash[:]) {
		t.Fatalf("hash = %x; want %x", issued.SecretHash, expectedHash)
	}
	expectedFingerprint := hex.EncodeToString(expectedHash[:8])
	if issued.SecretFingerprint != expectedFingerprint {
		t.Fatalf(
			"fingerprint = %q; want %q",
			issued.SecretFingerprint,
			expectedFingerprint,
		)
	}
	if issued.Envelope.EnvelopeVersion != SecretEnvelopeVersion ||
		issued.Envelope.KeyVersion != 7 ||
		!bytes.Equal(issued.Envelope.Nonce, nonce) ||
		len(issued.Envelope.Ciphertext) != secretCiphertextSize {
		t.Fatalf("unexpected envelope = %#v", issued.Envelope)
	}
	if bytes.Contains(issued.Envelope.Ciphertext, issued.Secret) {
		t.Fatal("ciphertext contains the plaintext carrier")
	}

	decrypted, err := keyring.Decrypt(issued.Envelope, testSecretBinding())
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if !bytes.Equal(decrypted, issued.Secret) {
		t.Fatal("decrypted Secret mismatch")
	}
	decrypted[0] ^= 0xff
	again, err := keyring.Decrypt(issued.Envelope, testSecretBinding())
	if err != nil {
		t.Fatalf("second Decrypt() error = %v", err)
	}
	if !bytes.Equal(again, issued.Secret) {
		t.Fatal("Decrypt returned shared mutable state")
	}

	secretStorage := issued.Secret
	hashStorage := issued.SecretHash
	issued.Wipe()
	if issued.Secret != nil || issued.SecretHash != nil {
		t.Fatal("IssuedSecret.Wipe did not release plaintext material")
	}
	assertZeroed(t, "issued Secret", secretStorage)
	assertZeroed(t, "issued hash", hashStorage)

	wipeBytes(kek)
	wipeBytes(kekBefore)
	wipeBytes(expectedSecret)
	wipeBytes(expectedHash[:])
	wipeBytes(decrypted)
	wipeBytes(again)
}

func TestSecretKeyringEncryptRoundTripDoesNotModifyInputs(t *testing.T) {
	entropy := bytes.NewReader(joinBytes(
		bytes.Repeat([]byte{0x10}, secretCarrierSize),
		bytes.Repeat([]byte{0x20}, SecretNonceSize),
	))
	keyring, err := newSecretKeyringWithEntropy(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0x30}, SecretEncryptionKeySize),
		},
		1,
		entropy,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keyring.Wipe)

	secret := makeTestSecret(0x40)
	secretBefore := bytes.Clone(secret)
	envelope, err := keyring.Encrypt(secret, testSecretBinding())
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	if !bytes.Equal(secret, secretBefore) {
		t.Fatal("Encrypt modified caller-owned plaintext")
	}

	ciphertextBefore := bytes.Clone(envelope.Ciphertext)
	nonceBefore := bytes.Clone(envelope.Nonce)
	decrypted, err := keyring.Decrypt(envelope, testSecretBinding())
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if !bytes.Equal(decrypted, secret) {
		t.Fatal("round-trip plaintext mismatch")
	}
	if !bytes.Equal(envelope.Ciphertext, ciphertextBefore) ||
		!bytes.Equal(envelope.Nonce, nonceBefore) {
		t.Fatal("Decrypt modified caller-owned envelope")
	}

	wipeBytes(secret)
	wipeBytes(secretBefore)
	wipeBytes(decrypted)
}

func TestSecretKeyringSupportsHistoricalVersions(t *testing.T) {
	keks := map[int32][]byte{
		1: bytes.Repeat([]byte{0x11}, SecretEncryptionKeySize),
		2: bytes.Repeat([]byte{0x22}, SecretEncryptionKeySize),
	}
	first, err := newSecretKeyringWithEntropy(
		keks,
		1,
		bytes.NewReader(joinBytes(
			bytes.Repeat([]byte{0x31}, secretCarrierSize),
			bytes.Repeat([]byte{0x41}, SecretNonceSize),
		)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Wipe)
	second, err := newSecretKeyringWithEntropy(
		keks,
		2,
		bytes.NewReader(joinBytes(
			bytes.Repeat([]byte{0x32}, secretCarrierSize),
			bytes.Repeat([]byte{0x41}, SecretNonceSize),
		)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Wipe)

	if bytes.Equal(first.keys[1], second.keys[2]) {
		t.Fatal("different KEK versions derived the same key")
	}

	secret := makeTestSecret(0x51)
	versionOne, err := first.Encrypt(secret, testSecretBinding())
	if err != nil {
		t.Fatal(err)
	}
	versionTwo, err := second.Encrypt(secret, testSecretBinding())
	if err != nil {
		t.Fatal(err)
	}
	if versionOne.KeyVersion != 1 || versionTwo.KeyVersion != 2 {
		t.Fatalf(
			"key versions = %d, %d; want 1, 2",
			versionOne.KeyVersion,
			versionTwo.KeyVersion,
		)
	}
	if bytes.Equal(versionOne.Ciphertext, versionTwo.Ciphertext) {
		t.Fatal("different versions produced identical ciphertext")
	}

	for name, envelope := range map[string]SecretEnvelope{
		"historical": versionOne,
		"active":     versionTwo,
	} {
		t.Run(name, func(t *testing.T) {
			plaintext, decryptErr := second.Decrypt(
				envelope,
				testSecretBinding(),
			)
			if decryptErr != nil {
				t.Fatalf("Decrypt() error = %v", decryptErr)
			}
			if !bytes.Equal(plaintext, secret) {
				t.Fatal("decrypted Secret mismatch")
			}
			wipeBytes(plaintext)
		})
	}

	forged := cloneEnvelope(versionOne)
	forged.KeyVersion = 2
	assertUniformDecryptionFailure(
		t,
		second,
		forged,
		testSecretBinding(),
	)
	wipeBytes(secret)
}

func TestSecretKeyringReportsPersistedVersionCoverage(t *testing.T) {
	keyring, err := newSecretKeyringWithEntropy(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0x11}, SecretEncryptionKeySize),
			4: bytes.Repeat([]byte{0x44}, SecretEncryptionKeySize),
		},
		4,
		bytes.NewReader(bytes.Repeat([]byte{0x31}, secretCarrierSize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !keyring.SupportsKeyVersions(nil) ||
		!keyring.SupportsKeyVersions([]int32{1, 4, 1}) {
		t.Fatal("configured active and historical versions were not covered")
	}
	for _, versions := range [][]int32{{0}, {-1}, {2}, {1, 2}} {
		if keyring.SupportsKeyVersions(versions) {
			t.Fatalf("unsupported versions accepted: %#v", versions)
		}
	}
	keyring.Wipe()
	if keyring.SupportsKeyVersions(nil) {
		t.Fatal("closed keyring reported usable version coverage")
	}
	var nilKeyring *SecretKeyring
	if nilKeyring.SupportsKeyVersions(nil) {
		t.Fatal("nil keyring reported usable version coverage")
	}
}

func TestSecretKeyringAADSubstitutionsFailUniformly(t *testing.T) {
	keyring := newTestSecretKeyring(t)
	secret := makeTestSecret(0x61)
	envelope, err := keyring.Encrypt(secret, testSecretBinding())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		envelope SecretEnvelope
		binding  SecretBinding
	}{
		{
			name:     "merchant",
			envelope: cloneEnvelope(envelope),
			binding: SecretBinding{
				MerchantID: testOtherID,
				StoreID:    testStoreID,
				APIKeyID:   testAPIKeyID,
				KeyID:      testKeyID,
			},
		},
		{
			name:     "store",
			envelope: cloneEnvelope(envelope),
			binding: SecretBinding{
				MerchantID: testMerchantID,
				StoreID:    testOtherID,
				APIKeyID:   testAPIKeyID,
				KeyID:      testKeyID,
			},
		},
		{
			name:     "api key UUID",
			envelope: cloneEnvelope(envelope),
			binding: SecretBinding{
				MerchantID: testMerchantID,
				StoreID:    testStoreID,
				APIKeyID:   testOtherID,
				KeyID:      testKeyID,
			},
		},
		{
			name:     "public key ID",
			envelope: cloneEnvelope(envelope),
			binding: SecretBinding{
				MerchantID: testMerchantID,
				StoreID:    testStoreID,
				APIKeyID:   testAPIKeyID,
				KeyID:      "key_live_other",
			},
		},
	}

	envelopeVersion := cloneEnvelope(envelope)
	envelopeVersion.EnvelopeVersion++
	tests = append(tests, struct {
		name     string
		envelope SecretEnvelope
		binding  SecretBinding
	}{
		name:     "envelope version",
		envelope: envelopeVersion,
		binding:  testSecretBinding(),
	})
	keyVersion := cloneEnvelope(envelope)
	keyVersion.KeyVersion = 999
	tests = append(tests, struct {
		name     string
		envelope SecretEnvelope
		binding  SecretBinding
	}{
		name:     "unknown key version",
		envelope: keyVersion,
		binding:  testSecretBinding(),
	})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertUniformDecryptionFailure(
				t,
				keyring,
				test.envelope,
				test.binding,
			)
		})
	}
	wipeBytes(secret)
}

func TestSecretKeyringMalformedEnvelopesFailUniformly(t *testing.T) {
	keyring := newTestSecretKeyring(t)
	envelope, err := keyring.Encrypt(
		makeTestSecret(0x62),
		testSecretBinding(),
	)
	if err != nil {
		t.Fatal(err)
	}

	tamperedCiphertext := cloneEnvelope(envelope)
	tamperedCiphertext.Ciphertext[0] ^= 0x80
	tamperedTag := cloneEnvelope(envelope)
	tamperedTag.Ciphertext[len(tamperedTag.Ciphertext)-1] ^= 1
	tamperedNonce := cloneEnvelope(envelope)
	tamperedNonce.Nonce[0] ^= 1

	tests := []SecretEnvelope{
		{},
		tamperedCiphertext,
		tamperedTag,
		tamperedNonce,
		{
			Ciphertext:      envelope.Ciphertext[:len(envelope.Ciphertext)-1],
			Nonce:           envelope.Nonce,
			EnvelopeVersion: SecretEnvelopeVersion,
			KeyVersion:      1,
		},
		{
			Ciphertext:      append(bytes.Clone(envelope.Ciphertext), 0),
			Nonce:           envelope.Nonce,
			EnvelopeVersion: SecretEnvelopeVersion,
			KeyVersion:      1,
		},
		{
			Ciphertext:      envelope.Ciphertext,
			Nonce:           envelope.Nonce[:SecretNonceSize-1],
			EnvelopeVersion: SecretEnvelopeVersion,
			KeyVersion:      1,
		},
		{
			Ciphertext:      envelope.Ciphertext,
			Nonce:           append(bytes.Clone(envelope.Nonce), 0),
			EnvelopeVersion: SecretEnvelopeVersion,
			KeyVersion:      1,
		},
	}
	for index, malformed := range tests {
		t.Run(string(rune('a'+index)), func(t *testing.T) {
			assertUniformDecryptionFailure(
				t,
				keyring,
				malformed,
				testSecretBinding(),
			)
		})
	}
}

func TestSecretKeyringRejectsAuthenticatedInvalidCarrier(t *testing.T) {
	keyring := newTestSecretKeyring(t)
	binding := testSecretBinding()
	key := keyring.keys[1]
	aead, err := newSecretGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x71}, SecretNonceSize)
	invalidCarrier := bytes.Repeat([]byte{'x'}, secretCarrierSize)
	aad := makeSecretAAD(binding, SecretEnvelopeVersion, 1)
	envelope := SecretEnvelope{
		Ciphertext:      aead.Seal(nil, nonce, invalidCarrier, aad),
		Nonce:           bytes.Clone(nonce),
		EnvelopeVersion: SecretEnvelopeVersion,
		KeyVersion:      1,
	}
	assertUniformDecryptionFailure(t, keyring, envelope, binding)
	wipeBytes(invalidCarrier)
	wipeBytes(aad)
}

func TestSecretKeyringConfigurationValidation(t *testing.T) {
	validKey := bytes.Repeat([]byte{0x71}, SecretEncryptionKeySize)
	tests := []struct {
		name          string
		keks          map[int32][]byte
		activeVersion int32
	}{
		{name: "nil map", activeVersion: 1},
		{name: "empty map", keks: map[int32][]byte{}, activeVersion: 1},
		{name: "zero active", keks: map[int32][]byte{1: validKey}},
		{name: "negative active", keks: map[int32][]byte{1: validKey}, activeVersion: -1},
		{name: "active missing", keks: map[int32][]byte{1: validKey}, activeVersion: 2},
		{name: "zero version", keks: map[int32][]byte{0: validKey}, activeVersion: 1},
		{name: "negative version", keks: map[int32][]byte{-1: validKey, 1: validKey}, activeVersion: 1},
		{name: "short key", keks: map[int32][]byte{1: make([]byte, SecretEncryptionKeySize-1)}, activeVersion: 1},
		{name: "long key", keks: map[int32][]byte{1: make([]byte, SecretEncryptionKeySize+1)}, activeVersion: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			keyring, err := NewSecretKeyring(test.keks, test.activeVersion)
			if keyring != nil ||
				!errors.Is(err, ErrInvalidSecretKeyringConfig) {
				t.Fatalf(
					"NewSecretKeyring() = %#v, %v; want invalid config",
					keyring,
					err,
				)
			}
		})
	}

	var typedNil *bytes.Reader
	for name, entropy := range map[string]io.Reader{
		"nil":       nil,
		"typed nil": typedNil,
	} {
		t.Run(name+" entropy", func(t *testing.T) {
			keyring, err := newSecretKeyringWithEntropy(
				map[int32][]byte{1: validKey},
				1,
				entropy,
			)
			if keyring != nil ||
				!errors.Is(err, ErrInvalidSecretKeyringConfig) {
				t.Fatalf("constructor = %#v, %v", keyring, err)
			}
		})
	}
}

func TestSecretKeyringRejectsDuplicateRawKEKAcrossVersions(t *testing.T) {
	first := bytes.Repeat([]byte{0x72}, SecretEncryptionKeySize)
	second := bytes.Clone(first)
	firstBefore := bytes.Clone(first)
	secondBefore := bytes.Clone(second)

	keyring, err := NewSecretKeyring(
		map[int32][]byte{
			1: first,
			2: second,
		},
		2,
	)
	if keyring != nil || !errors.Is(err, ErrInvalidSecretKeyringConfig) {
		t.Fatalf(
			"NewSecretKeyring(duplicate KEKs) = %#v, %v; want invalid config",
			keyring,
			err,
		)
	}
	if !bytes.Equal(first, firstBefore) ||
		!bytes.Equal(second, secondBefore) {
		t.Fatal("duplicate-KEK rejection modified caller-owned keys")
	}
	wipeBytes(first)
	wipeBytes(second)
	wipeBytes(firstBefore)
	wipeBytes(secondBefore)
}

func TestSecretKeyringEntropyFailuresDoNotLeakSources(t *testing.T) {
	keyring, err := newSecretKeyringWithEntropy(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0x81}, SecretEncryptionKeySize),
		},
		1,
		&secretErrorReader{},
	)
	if keyring != nil || err != ErrSecretEntropy ||
		strings.Contains(err.Error(), "SHOULD_NOT_ESCAPE") {
		t.Fatalf("constructor = %#v, %v; want uniform entropy failure", keyring, err)
	}

	t.Run("Issue random material", func(t *testing.T) {
		entropy := io.MultiReader(
			bytes.NewReader(bytes.Repeat([]byte{0x82}, secretCarrierSize)),
			&secretErrorReader{},
		)
		ring, ringErr := newSecretKeyringWithEntropy(
			map[int32][]byte{
				1: bytes.Repeat([]byte{0x83}, SecretEncryptionKeySize),
			},
			1,
			entropy,
		)
		if ringErr != nil {
			t.Fatal(ringErr)
		}
		t.Cleanup(ring.Wipe)
		issued, issueErr := ring.Issue(testSecretBinding())
		if issueErr != ErrSecretEntropy || !isZeroIssuedSecret(issued) ||
			strings.Contains(issueErr.Error(), "SHOULD_NOT_ESCAPE") {
			t.Fatalf("Issue() = %#v, %v", issued, issueErr)
		}
	})

	t.Run("Encrypt nonce", func(t *testing.T) {
		entropy := io.MultiReader(
			bytes.NewReader(bytes.Repeat([]byte{0x84}, secretCarrierSize)),
			&secretErrorReader{},
		)
		ring, ringErr := newSecretKeyringWithEntropy(
			map[int32][]byte{
				1: bytes.Repeat([]byte{0x85}, SecretEncryptionKeySize),
			},
			1,
			entropy,
		)
		if ringErr != nil {
			t.Fatal(ringErr)
		}
		t.Cleanup(ring.Wipe)
		envelope, encryptErr := ring.Encrypt(
			makeTestSecret(0x86),
			testSecretBinding(),
		)
		if encryptErr != ErrSecretEntropy ||
			!isZeroEnvelope(envelope) ||
			strings.Contains(encryptErr.Error(), "SHOULD_NOT_ESCAPE") {
			t.Fatalf("Encrypt() = %#v, %v", envelope, encryptErr)
		}
	})
}

func TestSecretKeyringEncryptValidation(t *testing.T) {
	keyring := newTestSecretKeyring(t)
	validSecret := makeTestSecret(0x91)
	invalidSecrets := [][]byte{
		nil,
		validSecret[:len(validSecret)-1],
		append(bytes.Clone(validSecret), 0),
		append([]byte("bad_prefix__"), validSecret[len(SecretPrefix):]...),
		bytes.Repeat([]byte{'!'}, secretCarrierSize),
	}
	for index, secret := range invalidSecrets {
		t.Run(string(rune('a'+index)), func(t *testing.T) {
			envelope, err := keyring.Encrypt(secret, testSecretBinding())
			if !isZeroEnvelope(envelope) || err != ErrInvalidSecret {
				t.Fatalf("Encrypt() = %#v, %v; want invalid Secret", envelope, err)
			}
		})
	}

	invalidBindings := []SecretBinding{
		{},
		{
			MerchantID: strings.ToUpper(testMerchantID),
			StoreID:    testStoreID,
			APIKeyID:   testAPIKeyID,
			KeyID:      testKeyID,
		},
		{
			MerchantID: "019fa801-1234-6123-8123-1234567890ab",
			StoreID:    testStoreID,
			APIKeyID:   testAPIKeyID,
			KeyID:      testKeyID,
		},
		{
			MerchantID: testMerchantID,
			StoreID:    "019fa802-1234-7123-7123-1234567890ab",
			APIKeyID:   testAPIKeyID,
			KeyID:      testKeyID,
		},
		{
			MerchantID: testMerchantID,
			StoreID:    testStoreID,
			APIKeyID:   testAPIKeyID,
			KeyID:      "key id with spaces",
		},
		{
			MerchantID: testMerchantID,
			StoreID:    testStoreID,
			APIKeyID:   testAPIKeyID,
			KeyID:      strings.Repeat("a", MaxPublicKeyIDLength+1),
		},
	}
	for index, binding := range invalidBindings {
		t.Run("binding "+string(rune('a'+index)), func(t *testing.T) {
			envelope, err := keyring.Encrypt(validSecret, binding)
			if !isZeroEnvelope(envelope) ||
				err != ErrInvalidSecretContext {
				t.Fatalf("Encrypt() = %#v, %v; want invalid context", envelope, err)
			}
		})
	}
	wipeBytes(validSecret)
}

func TestSecretKeyringHMACAndIndependentDummy(t *testing.T) {
	keyring := newTestSecretKeyring(t)
	if len(keyring.dummySecret) != secretCarrierSize {
		t.Fatalf(
			"dummy HMAC key size = %d; want real carrier size %d",
			len(keyring.dummySecret),
			secretCarrierSize,
		)
	}
	secret := makeTestSecret(0xa1)
	envelope, err := keyring.Encrypt(secret, testSecretBinding())
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("POST\n/api/v1/payment-intents\n123\nnonce\nbodyhash")

	actual, err := keyring.ComputeHMAC(
		envelope,
		testSecretBinding(),
		payload,
	)
	if err != nil {
		t.Fatalf("ComputeHMAC() error = %v", err)
	}
	expected := computeTestHMAC(secret, payload)
	if !hmac.Equal(actual, expected) {
		t.Fatalf("HMAC = %x; want %x", actual, expected)
	}

	dummyFirst, err := keyring.ComputeDummyHMAC(payload)
	if err != nil {
		t.Fatalf("ComputeDummyHMAC() error = %v", err)
	}
	dummySecond, err := keyring.ComputeDummyHMAC(payload)
	if err != nil {
		t.Fatalf("second ComputeDummyHMAC() error = %v", err)
	}
	if !hmac.Equal(dummyFirst, dummySecond) {
		t.Fatal("dummy HMAC is not stable for one process")
	}
	if hmac.Equal(dummyFirst, actual) {
		t.Fatal("dummy Secret is not independent from the real Secret")
	}
	dummyFirst[0] ^= 0xff
	dummyThird, err := keyring.ComputeDummyHMAC(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(dummySecond, dummyThird) {
		t.Fatal("returned dummy HMAC shared mutable keyring state")
	}

	wipeBytes(secret)
	wipeBytes(actual)
	wipeBytes(expected)
	wipeBytes(dummyFirst)
	wipeBytes(dummySecond)
	wipeBytes(dummyThird)
}

func TestSecretKeyringAADIsLengthPrefixedAndOrdered(t *testing.T) {
	aad := makeSecretAAD(
		testSecretBinding(),
		SecretEnvelopeVersion,
		9,
	)
	defer wipeBytes(aad)

	fields := parseAADFields(t, aad)
	if len(fields) != 7 {
		t.Fatalf("AAD field count = %d; want 7", len(fields))
	}
	expected := [][]byte{
		[]byte(secretAADPurpose),
		{0, 0, 0, 1},
		{0, 0, 0, 9},
		[]byte(testMerchantID),
		[]byte(testStoreID),
		[]byte(testAPIKeyID),
		[]byte(testKeyID),
	}
	for index := range expected {
		if fields[index].tag != byte(index) ||
			!bytes.Equal(fields[index].value, expected[index]) {
			t.Fatalf(
				"AAD field %d = tag %d value %x; want tag %d value %x",
				index,
				fields[index].tag,
				fields[index].value,
				index,
				expected[index],
			)
		}
	}
}

func TestSecretKeyringConcurrentRoundTrips(t *testing.T) {
	keyring, err := NewSecretKeyring(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0xb1}, SecretEncryptionKeySize),
		},
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keyring.Wipe)

	const goroutines = 32
	const iterations = 20
	failures := make(chan error, goroutines)
	var waitGroup sync.WaitGroup
	for worker := 0; worker < goroutines; worker++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for range iterations {
				issued, issueErr := keyring.Issue(testSecretBinding())
				if issueErr != nil {
					failures <- issueErr
					return
				}
				plaintext, decryptErr := keyring.Decrypt(
					issued.Envelope,
					testSecretBinding(),
				)
				if decryptErr != nil {
					issued.Wipe()
					failures <- decryptErr
					return
				}
				if !bytes.Equal(plaintext, issued.Secret) {
					issued.Wipe()
					wipeBytes(plaintext)
					failures <- errors.New("concurrent plaintext mismatch")
					return
				}
				issued.Wipe()
				wipeBytes(plaintext)
			}
		}()
	}
	waitGroup.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
}

func TestSecretKeyringWipeWaitsAndClearsOwnedSecrets(t *testing.T) {
	entropy := &blockingSecretEntropy{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	keyring, err := newSecretKeyringWithEntropy(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0xc1}, SecretEncryptionKeySize),
			2: bytes.Repeat([]byte{0xc2}, SecretEncryptionKeySize),
		},
		2,
		entropy,
	)
	if err != nil {
		t.Fatal(err)
	}
	ownedKeys := [][]byte{keyring.keys[1], keyring.keys[2]}
	ownedDummy := keyring.dummySecret

	issueDone := make(chan error, 1)
	go func() {
		issued, issueErr := keyring.Issue(testSecretBinding())
		issued.Wipe()
		issueDone <- issueErr
	}()
	<-entropy.started

	wipeDone := make(chan struct{})
	go func() {
		keyring.Wipe()
		close(wipeDone)
	}()
	select {
	case <-wipeDone:
		t.Fatal("Wipe returned while Issue was in flight")
	case <-time.After(25 * time.Millisecond):
	}

	close(entropy.release)
	if issueErr := <-issueDone; issueErr != nil {
		t.Fatalf("in-flight Issue() error = %v", issueErr)
	}
	select {
	case <-wipeDone:
	case <-time.After(time.Second):
		t.Fatal("Wipe did not return after Issue completed")
	}

	for index, key := range ownedKeys {
		assertZeroed(t, "derived key "+string(rune('1'+index)), key)
	}
	assertZeroed(t, "dummy Secret", ownedDummy)
	if keyring.keys != nil || keyring.activeVersion != 0 ||
		keyring.dummySecret != nil || keyring.entropy != nil ||
		!keyring.closed {
		t.Fatal("Wipe did not release keyring-owned state")
	}
}

func TestSecretKeyringClosedBehavior(t *testing.T) {
	keyring := newTestSecretKeyring(t)
	keyring.Wipe()
	keyring.Wipe()
	if err := keyring.Close(); err != nil {
		t.Fatalf("idempotent Close() error = %v", err)
	}

	if issued, err := keyring.Issue(testSecretBinding()); err != ErrSecretKeyringClosed ||
		!isZeroIssuedSecret(issued) {
		t.Fatalf("Issue after close = %#v, %v", issued, err)
	}
	if envelope, err := keyring.Encrypt(
		makeTestSecret(0xd1),
		testSecretBinding(),
	); err != ErrSecretKeyringClosed || !isZeroEnvelope(envelope) {
		t.Fatalf("Encrypt after close = %#v, %v", envelope, err)
	}
	if plaintext, err := keyring.Decrypt(
		SecretEnvelope{},
		SecretBinding{},
	); err != ErrSecretKeyringClosed || plaintext != nil {
		t.Fatalf("Decrypt after close = %x, %v", plaintext, err)
	}
	if mac, err := keyring.ComputeDummyHMAC(nil); err != ErrSecretKeyringClosed ||
		mac != nil {
		t.Fatalf("dummy HMAC after close = %x, %v", mac, err)
	}

	var nilKeyring *SecretKeyring
	nilKeyring.Wipe()
	if err := nilKeyring.Close(); err != nil {
		t.Fatalf("nil Close() error = %v", err)
	}
	if _, err := nilKeyring.Issue(testSecretBinding()); err != ErrSecretKeyringClosed {
		t.Fatalf("nil Issue() error = %v", err)
	}
}

func newTestSecretKeyring(t *testing.T) *SecretKeyring {
	t.Helper()
	entropy := bytes.NewReader(joinBytes(
		bytes.Repeat([]byte{0xe1}, secretCarrierSize),
		bytes.Repeat([]byte{0xe2}, 64*SecretNonceSize),
	))
	keyring, err := newSecretKeyringWithEntropy(
		map[int32][]byte{
			1: bytes.Repeat([]byte{0xe3}, SecretEncryptionKeySize),
		},
		1,
		entropy,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keyring.Wipe)
	return keyring
}

func testSecretBinding() SecretBinding {
	return SecretBinding{
		MerchantID: testMerchantID,
		StoreID:    testStoreID,
		APIKeyID:   testAPIKeyID,
		KeyID:      testKeyID,
	}
}

func makeTestSecret(fill byte) []byte {
	randomMaterial := bytes.Repeat([]byte{fill}, SecretRandomSize)
	defer wipeBytes(randomMaterial)
	secret := make([]byte, secretCarrierSize)
	copy(secret, SecretPrefix)
	base64.RawURLEncoding.Encode(
		secret[len(SecretPrefix):],
		randomMaterial,
	)
	return secret
}

func cloneEnvelope(envelope SecretEnvelope) SecretEnvelope {
	return SecretEnvelope{
		Ciphertext:      bytes.Clone(envelope.Ciphertext),
		Nonce:           bytes.Clone(envelope.Nonce),
		EnvelopeVersion: envelope.EnvelopeVersion,
		KeyVersion:      envelope.KeyVersion,
	}
}

func isZeroEnvelope(envelope SecretEnvelope) bool {
	return envelope.Ciphertext == nil &&
		envelope.Nonce == nil &&
		envelope.EnvelopeVersion == 0 &&
		envelope.KeyVersion == 0
}

func isZeroIssuedSecret(issued IssuedSecret) bool {
	return issued.Secret == nil &&
		issued.SecretHash == nil &&
		issued.SecretFingerprint == "" &&
		isZeroEnvelope(issued.Envelope)
}

func assertUniformDecryptionFailure(
	t *testing.T,
	keyring *SecretKeyring,
	envelope SecretEnvelope,
	binding SecretBinding,
) {
	t.Helper()
	plaintext, err := keyring.Decrypt(envelope, binding)
	if plaintext != nil {
		wipeBytes(plaintext)
		t.Fatal("failed Decrypt returned plaintext")
	}
	if err != ErrSecretDecryption ||
		!errors.Is(err, ErrSecretDecryption) {
		t.Fatalf(
			"Decrypt() error = %v; want uniform ErrSecretDecryption",
			err,
		)
	}
}

func assertZeroed(t *testing.T, name string, value []byte) {
	t.Helper()
	for index, item := range value {
		if item != 0 {
			t.Fatalf("%s byte %d was not wiped", name, index)
		}
	}
}

func computeTestHMAC(secret, payload []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

func joinBytes(values ...[]byte) []byte {
	var output []byte
	for _, value := range values {
		output = append(output, value...)
	}
	return output
}

type aadField struct {
	tag   byte
	value []byte
}

func parseAADFields(t *testing.T, aad []byte) []aadField {
	t.Helper()
	var fields []aadField
	for offset := 0; offset < len(aad); {
		if len(aad)-offset < 5 {
			t.Fatal("truncated AAD field header")
		}
		tag := aad[offset]
		length := int(binary.BigEndian.Uint32(aad[offset+1 : offset+5]))
		offset += 5
		if length < 0 || length > len(aad)-offset {
			t.Fatal("invalid AAD field length")
		}
		fields = append(fields, aadField{
			tag:   tag,
			value: bytes.Clone(aad[offset : offset+length]),
		})
		offset += length
	}
	return fields
}

type secretErrorReader struct{}

func (*secretErrorReader) Read([]byte) (int, error) {
	return 0, errors.New("SHOULD_NOT_ESCAPE")
}

type blockingSecretEntropy struct {
	mu      sync.Mutex
	calls   int
	started chan struct{}
	release chan struct{}
}

func (entropy *blockingSecretEntropy) Read(target []byte) (int, error) {
	entropy.mu.Lock()
	entropy.calls++
	call := entropy.calls
	entropy.mu.Unlock()

	if call == 1 {
		for index := range target {
			target[index] = 0xf1
		}
		return len(target), nil
	}
	if call == 2 {
		close(entropy.started)
		<-entropy.release
	}
	for index := range target {
		target[index] = byte(0xf0 + call)
	}
	return len(target), nil
}
