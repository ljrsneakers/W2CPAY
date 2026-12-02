package checkouttoken

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"
)

var testBinding = Binding{
	MerchantID: "00000000-0000-7000-8000-000000000001",
	StoreID:    "00000000-0000-7000-8000-000000000002",
}

func TestManagerIssueDecryptRoundTrip(t *testing.T) {
	root := bytes.Repeat([]byte{0x31}, RootKeySize)
	manager, err := NewManager(root, CurrentKeyVersion)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer func() { _ = manager.Close() }()
	root[0] ^= 0xff

	issued, err := manager.Issue(testBinding)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	defer issued.Wipe()
	if len(issued.Token) != tokenSize ||
		len(issued.Envelope.Ciphertext) != tokenSize+tagSize ||
		len(issued.Envelope.Nonce) != NonceSize ||
		issued.Envelope.KeyVersion != CurrentKeyVersion {
		t.Fatalf("unexpected issued token shape: %#v", issued)
	}
	if got := sha256.Sum256(issued.Token); got != issued.Hash {
		t.Fatal("issued token hash does not match its carrier")
	}

	plaintext, err := manager.Decrypt(
		issued.Envelope,
		issued.Hash,
		testBinding,
	)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	defer wipe(plaintext)
	if !bytes.Equal(plaintext, issued.Token) {
		t.Fatal("decrypted token differs from issued token")
	}
	plaintext[0] ^= 0xff
	again, err := manager.Decrypt(
		issued.Envelope,
		issued.Hash,
		testBinding,
	)
	if err != nil {
		t.Fatalf("second Decrypt() error = %v", err)
	}
	defer wipe(again)
	if bytes.Equal(plaintext, again) {
		t.Fatal("Decrypt returned shared mutable state")
	}
}

func TestManagerRejectsPersistenceSubstitution(t *testing.T) {
	manager, err := NewManager(
		bytes.Repeat([]byte{0x41}, RootKeySize),
		CurrentKeyVersion,
	)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer func() { _ = manager.Close() }()
	issued, err := manager.Issue(testBinding)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	defer issued.Wipe()

	tests := []struct {
		name     string
		envelope Envelope
		hash     [sha256.Size]byte
		binding  Binding
	}{
		{
			name:     "different merchant",
			envelope: issued.Envelope,
			hash:     issued.Hash,
			binding: Binding{
				MerchantID: "00000000-0000-7000-8000-000000000003",
				StoreID:    testBinding.StoreID,
			},
		},
		{
			name:     "different store",
			envelope: issued.Envelope,
			hash:     issued.Hash,
			binding: Binding{
				MerchantID: testBinding.MerchantID,
				StoreID:    "00000000-0000-7000-8000-000000000004",
			},
		},
		{
			name:     "different hash",
			envelope: issued.Envelope,
			hash:     sha256.Sum256([]byte("different")),
			binding:  testBinding,
		},
		{
			name: "different key version",
			envelope: Envelope{
				Ciphertext: issued.Envelope.Ciphertext,
				Nonce:      issued.Envelope.Nonce,
				KeyVersion: CurrentKeyVersion + 1,
			},
			hash:    issued.Hash,
			binding: testBinding,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plaintext, decryptErr := manager.Decrypt(
				test.envelope,
				test.hash,
				test.binding,
			)
			if plaintext != nil ||
				!errors.Is(decryptErr, ErrDecryptionFailed) {
				t.Fatalf(
					"Decrypt() = %x, %v; want uniform failure",
					plaintext,
					decryptErr,
				)
			}
		})
	}
}

func TestManagerEntropyFailureLeavesNoIssuedMaterial(t *testing.T) {
	manager, err := newManagerWithEntropy(
		bytes.Repeat([]byte{0x51}, RootKeySize),
		CurrentKeyVersion,
		io.LimitReader(bytes.NewReader(make([]byte, RandomSize)), RandomSize),
	)
	if err != nil {
		t.Fatalf("newManagerWithEntropy() error = %v", err)
	}
	defer func() { _ = manager.Close() }()

	issued, issueErr := manager.Issue(testBinding)
	if issueErr == nil ||
		!errors.Is(issueErr, ErrEntropyUnavailable) ||
		issued.Token != nil ||
		issued.Hash != [sha256.Size]byte{} ||
		issued.Envelope.Ciphertext != nil ||
		issued.Envelope.Nonce != nil {
		t.Fatalf("Issue() = %#v, %v; want empty entropy failure", issued, issueErr)
	}
}

func TestManagerLifecycleAndValidation(t *testing.T) {
	validRoot := bytes.Repeat([]byte{0x61}, RootKeySize)
	for _, test := range []struct {
		name    string
		root    []byte
		version int32
	}{
		{name: "short root", root: validRoot[:RootKeySize-1], version: 1},
		{name: "zero root", root: make([]byte, RootKeySize), version: 1},
		{name: "future version", root: validRoot, version: 2},
		{name: "zero version", root: validRoot, version: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, err := NewManager(test.root, test.version)
			if manager != nil || !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("NewManager() = %#v, %v", manager, err)
			}
		})
	}

	manager, err := NewManager(validRoot, CurrentKeyVersion)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	if issued, issueErr := manager.Issue(Binding{}); issued.Token != nil ||
		!errors.Is(issueErr, ErrInvalidBinding) {
		t.Fatalf("Issue(invalid binding) = %#v, %v", issued, issueErr)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if issued, issueErr := manager.Issue(testBinding); issued.Token != nil ||
		!errors.Is(issueErr, ErrManagerClosed) {
		t.Fatalf("Issue(after close) = %#v, %v", issued, issueErr)
	}
	if plaintext, decryptErr := manager.Decrypt(
		Envelope{},
		[sha256.Size]byte{},
		testBinding,
	); plaintext != nil || !errors.Is(decryptErr, ErrManagerClosed) {
		t.Fatalf("Decrypt(after close) = %x, %v", plaintext, decryptErr)
	}
}
