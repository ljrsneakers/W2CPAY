package paymentintentruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"sync"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/checkouttoken"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

var runtimeTestBinding = paymentintent.CheckoutTokenBinding{
	MerchantID: "00000000-0000-7000-8000-000000000101",
	StoreID:    "00000000-0000-7000-8000-000000000102",
}

func TestCheckoutTokenIssuerRoundTripAndLifecycle(t *testing.T) {
	root := bytes.Repeat([]byte{0x31}, checkouttoken.RootKeySize)
	manager, err := checkouttoken.NewManager(
		root,
		checkouttoken.CurrentKeyVersion,
	)
	wipeBytes(root)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	issuer, err := NewCheckoutTokenIssuer(manager)
	if err != nil {
		t.Fatalf("NewCheckoutTokenIssuer() error = %v", err)
	}

	issued, err := issuer.Issue(context.Background(), runtimeTestBinding)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	defer wipeIssuedDomainToken(&issued)
	if issued.Envelope.Hash != sha256.Sum256(issued.Carrier) ||
		issued.Envelope.KeyVersion !=
			int(checkouttoken.CurrentKeyVersion) ||
		len(issued.Envelope.Nonce) != checkouttoken.NonceSize ||
		len(issued.Envelope.Ciphertext) == 0 {
		t.Fatalf("unexpected Issue() result: %#v", issued)
	}

	envelopeBefore := cloneDomainEnvelope(issued.Envelope)
	defer wipeDomainEnvelope(&envelopeBefore)
	recovered, err := issuer.Recover(
		context.Background(),
		runtimeTestBinding,
		issued.Envelope,
	)
	if err != nil {
		t.Fatalf("Recover() error = %v", err)
	}
	defer wipeBytes(recovered)
	if !bytes.Equal(recovered, issued.Carrier) {
		t.Fatal("Recover() carrier differs from Issue() carrier")
	}
	if !equalDomainEnvelope(issued.Envelope, envelopeBefore) {
		t.Fatal("Recover() mutated its caller-owned envelope")
	}

	if err := issuer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := issuer.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if result, issueErr := issuer.Issue(
		context.Background(),
		runtimeTestBinding,
	); !errors.Is(issueErr, checkouttoken.ErrManagerClosed) ||
		result.Carrier != nil {
		t.Fatalf("Issue(after Close) = %#v, %v", result, issueErr)
	}
	if result, recoverErr := issuer.Recover(
		context.Background(),
		runtimeTestBinding,
		issued.Envelope,
	); !errors.Is(recoverErr, checkouttoken.ErrManagerClosed) ||
		result != nil {
		t.Fatalf(
			"Recover(after Close) = %x, %v",
			result,
			recoverErr,
		)
	}
	if managerResult, managerErr := manager.Issue(
		checkouttoken.Binding{
			MerchantID: runtimeTestBinding.MerchantID,
			StoreID:    runtimeTestBinding.StoreID,
		},
	); !errors.Is(managerErr, checkouttoken.ErrManagerClosed) ||
		managerResult.Token != nil {
		t.Fatal("Close() did not close the owned manager")
	}
}

func TestCheckoutTokenIssuerConstructorNilReceiverAndBinding(t *testing.T) {
	if issuer, err := NewCheckoutTokenIssuer(nil); issuer != nil ||
		!errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("NewCheckoutTokenIssuer(nil) = %#v, %v", issuer, err)
	}

	var nilIssuer *CheckoutTokenIssuer
	if err := nilIssuer.Close(); err != nil {
		t.Fatalf("nil Close() error = %v", err)
	}
	if issued, err := nilIssuer.Issue(
		context.Background(),
		runtimeTestBinding,
	); issued.Carrier != nil ||
		!errors.Is(err, checkouttoken.ErrManagerClosed) {
		t.Fatalf("nil Issue() = %#v, %v", issued, err)
	}
	if recovered, err := nilIssuer.Recover(
		context.Background(),
		runtimeTestBinding,
		paymentintent.CheckoutTokenEnvelope{KeyVersion: 1},
	); recovered != nil ||
		!errors.Is(err, checkouttoken.ErrManagerClosed) {
		t.Fatalf("nil Recover() = %x, %v", recovered, err)
	}

	manager, err := checkouttoken.NewManager(
		bytes.Repeat([]byte{0x41}, checkouttoken.RootKeySize),
		checkouttoken.CurrentKeyVersion,
	)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	issuer, err := NewCheckoutTokenIssuer(manager)
	if err != nil {
		t.Fatalf("NewCheckoutTokenIssuer() error = %v", err)
	}
	defer func() { _ = issuer.Close() }()
	if issued, issueErr := issuer.Issue(
		context.Background(),
		paymentintent.CheckoutTokenBinding{},
	); issued.Carrier != nil ||
		!errors.Is(issueErr, checkouttoken.ErrInvalidBinding) {
		t.Fatalf("Issue(invalid binding) = %#v, %v", issued, issueErr)
	}
}

func TestCheckoutTokenIssuerContextsAndTemporaryWiping(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	backend := &checkoutBackendStub{}
	issuer := newCheckoutTokenIssuer(backend)

	if issued, err := issuer.Issue(nil, runtimeTestBinding); issued.Carrier != nil ||
		!errors.Is(err, ErrInvalidContext) {
		t.Fatalf("Issue(nil context) = %#v, %v", issued, err)
	}
	if recovered, err := issuer.Recover(
		cancelled,
		runtimeTestBinding,
		paymentintent.CheckoutTokenEnvelope{KeyVersion: 1},
	); recovered != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Recover(cancelled) = %x, %v", recovered, err)
	}
	if backend.issueCalls != 0 || backend.decryptCalls != 0 {
		t.Fatal("invalid contexts reached the cryptographic manager")
	}

	token := []byte(
		"w2c_ck_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	)
	ciphertext := bytes.Repeat([]byte{0x51}, 66)
	nonce := bytes.Repeat([]byte{0x52}, checkouttoken.NonceSize)
	hash := sha256.Sum256(token)
	backend.issued = checkouttoken.Issued{
		Token: token,
		Hash:  hash,
		Envelope: checkouttoken.Envelope{
			Ciphertext: ciphertext,
			Nonce:      nonce,
			KeyVersion: checkouttoken.CurrentKeyVersion,
		},
	}
	issued, err := issuer.Issue(context.Background(), runtimeTestBinding)
	if err != nil {
		t.Fatalf("Issue(stub) error = %v", err)
	}
	defer wipeIssuedDomainToken(&issued)
	if !bytes.Equal(issued.Carrier, []byte(
		"w2c_ck_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	)) ||
		issued.Envelope.Hash != hash ||
		issued.Envelope.KeyVersion != 1 {
		t.Fatalf("Issue(stub) mapping = %#v", issued)
	}
	if !allZero(token) || !allZero(ciphertext) || !allZero(nonce) {
		t.Fatal("Issue() did not wipe manager-owned temporary buffers")
	}
	if allZero(issued.Carrier) ||
		allZero(issued.Envelope.Ciphertext) ||
		allZero(issued.Envelope.Nonce) {
		t.Fatal("Issue() returned aliases of wiped manager buffers")
	}

	callerEnvelope := cloneDomainEnvelope(issued.Envelope)
	defer wipeDomainEnvelope(&callerEnvelope)
	backend.plaintext = append([]byte(nil), issued.Carrier...)
	recovered, err := issuer.Recover(
		context.Background(),
		runtimeTestBinding,
		callerEnvelope,
	)
	if err != nil {
		t.Fatalf("Recover(stub) error = %v", err)
	}
	defer wipeBytes(recovered)
	if !bytes.Equal(recovered, issued.Carrier) ||
		allZero(recovered) {
		t.Fatal("Recover() did not return an independent carrier copy")
	}
	if !allZero(backend.plaintext) ||
		!allZero(backend.capturedCiphertext) ||
		!allZero(backend.capturedNonce) {
		t.Fatal("Recover() did not wipe manager temporary buffers")
	}
	if !equalDomainEnvelope(callerEnvelope, issued.Envelope) {
		t.Fatal("Recover() wiped its caller-owned envelope")
	}
}

func TestCheckoutTokenIssuerFailureAndLateCancellationWiping(
	t *testing.T,
) {
	partialToken := bytes.Repeat([]byte{0x61}, 50)
	partialCiphertext := bytes.Repeat([]byte{0x62}, 66)
	partialNonce := bytes.Repeat([]byte{0x63}, checkouttoken.NonceSize)
	backend := &checkoutBackendStub{
		issued: checkouttoken.Issued{
			Token: partialToken,
			Hash:  sha256.Sum256(partialToken),
			Envelope: checkouttoken.Envelope{
				Ciphertext: partialCiphertext,
				Nonce:      partialNonce,
				KeyVersion: 1,
			},
		},
		issueErr: errors.New("synthetic issue failure"),
	}
	issuer := newCheckoutTokenIssuer(backend)
	if issued, err := issuer.Issue(
		context.Background(),
		runtimeTestBinding,
	); err == nil || issued.Carrier != nil {
		t.Fatalf("Issue(partial failure) = %#v, %v", issued, err)
	}
	if !allZero(partialToken) ||
		!allZero(partialCiphertext) ||
		!allZero(partialNonce) {
		t.Fatal("Issue failure retained partial sensitive material")
	}

	backend.issueErr = nil
	backend.issued = checkouttoken.Issued{
		Token: append(
			[]byte(nil),
			[]byte(
				"w2c_ck_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
			)...,
		),
		Envelope: checkouttoken.Envelope{
			Ciphertext: bytes.Repeat([]byte{0x64}, 66),
			Nonce:      bytes.Repeat([]byte{0x65}, 12),
			KeyVersion: 1,
		},
	}
	backend.issued.Hash = sha256.Sum256(backend.issued.Token)
	ctx, cancel := context.WithCancel(context.Background())
	backend.cancel = cancel
	if issued, err := issuer.Issue(
		ctx,
		runtimeTestBinding,
	); !errors.Is(err, context.Canceled) || issued.Carrier != nil {
		t.Fatalf("Issue(late cancellation) = %#v, %v", issued, err)
	}
	if !allZero(backend.issued.Token) ||
		!allZero(backend.issued.Envelope.Ciphertext) ||
		!allZero(backend.issued.Envelope.Nonce) {
		t.Fatal("late-cancelled Issue retained sensitive material")
	}

	backend.cancel = nil
	backend.decryptErr = errors.New("synthetic decrypt failure")
	backend.plaintext = bytes.Repeat([]byte{0x66}, 50)
	envelope := paymentintent.CheckoutTokenEnvelope{
		Hash:       sha256.Sum256([]byte("hash")),
		Ciphertext: bytes.Repeat([]byte{0x67}, 66),
		Nonce:      bytes.Repeat([]byte{0x68}, 12),
		KeyVersion: 1,
	}
	defer wipeDomainEnvelope(&envelope)
	if recovered, err := issuer.Recover(
		context.Background(),
		runtimeTestBinding,
		envelope,
	); err == nil || recovered != nil {
		t.Fatalf("Recover(partial failure) = %x, %v", recovered, err)
	}
	if !allZero(backend.plaintext) {
		t.Fatal("Recover failure retained partial plaintext")
	}

	backend.decryptCalls = 0
	envelope.KeyVersion = int(math.MaxInt32) + 1
	if recovered, err := issuer.Recover(
		context.Background(),
		runtimeTestBinding,
		envelope,
	); recovered != nil ||
		!errors.Is(err, checkouttoken.ErrDecryptionFailed) {
		t.Fatalf("Recover(overflow version) = %x, %v", recovered, err)
	}
	if backend.decryptCalls != 0 {
		t.Fatal("overflowed key version reached the manager")
	}
}

func TestCheckoutTokenIssuerCloseErrorIsStable(t *testing.T) {
	closeErr := errors.New("synthetic close failure")
	backend := &checkoutBackendStub{closeErr: closeErr}
	issuer := newCheckoutTokenIssuer(backend)
	if err := issuer.Close(); !errors.Is(err, closeErr) {
		t.Fatalf("Close() error = %v", err)
	}
	if err := issuer.Close(); !errors.Is(err, closeErr) {
		t.Fatalf("second Close() error = %v", err)
	}
	if backend.closeCalls != 1 {
		t.Fatalf("backend Close calls = %d; want 1", backend.closeCalls)
	}
	if issued, err := issuer.Issue(
		context.Background(),
		runtimeTestBinding,
	); issued.Carrier != nil ||
		!errors.Is(err, checkouttoken.ErrManagerClosed) {
		t.Fatalf("Issue(after failed Close) = %#v, %v", issued, err)
	}
}

func TestCheckoutTokenIssuerConcurrentClose(t *testing.T) {
	manager, err := checkouttoken.NewManager(
		bytes.Repeat([]byte{0x71}, checkouttoken.RootKeySize),
		checkouttoken.CurrentKeyVersion,
	)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	issuer, err := NewCheckoutTokenIssuer(manager)
	if err != nil {
		t.Fatalf("NewCheckoutTokenIssuer() error = %v", err)
	}

	seed, err := issuer.Issue(context.Background(), runtimeTestBinding)
	if err != nil {
		t.Fatalf("seed Issue() error = %v", err)
	}
	defer wipeIssuedDomainToken(&seed)

	var wait sync.WaitGroup
	for range 24 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			issued, issueErr := issuer.Issue(
				context.Background(),
				runtimeTestBinding,
			)
			wipeIssuedDomainToken(&issued)
			if issueErr != nil &&
				!errors.Is(
					issueErr,
					checkouttoken.ErrManagerClosed,
				) {
				t.Errorf("concurrent Issue() error = %v", issueErr)
			}
		}()
		wait.Add(1)
		go func() {
			defer wait.Done()
			recovered, recoverErr := issuer.Recover(
				context.Background(),
				runtimeTestBinding,
				seed.Envelope,
			)
			wipeBytes(recovered)
			if recoverErr != nil &&
				!errors.Is(
					recoverErr,
					checkouttoken.ErrManagerClosed,
				) {
				t.Errorf(
					"concurrent Recover() error = %v",
					recoverErr,
				)
			}
		}()
	}
	wait.Add(1)
	go func() {
		defer wait.Done()
		if closeErr := issuer.Close(); closeErr != nil {
			t.Errorf("concurrent Close() error = %v", closeErr)
		}
	}()
	wait.Wait()
	if err := issuer.Close(); err != nil {
		t.Fatalf("final Close() error = %v", err)
	}
}

type checkoutBackendStub struct {
	mu sync.Mutex

	issued     checkouttoken.Issued
	plaintext  []byte
	issueErr   error
	decryptErr error
	closeErr   error
	cancel     context.CancelFunc

	issueCalls         int
	decryptCalls       int
	closeCalls         int
	capturedCiphertext []byte
	capturedNonce      []byte
}

func (backend *checkoutBackendStub) Issue(
	checkouttoken.Binding,
) (checkouttoken.Issued, error) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.issueCalls++
	if backend.cancel != nil {
		backend.cancel()
	}
	return backend.issued, backend.issueErr
}

func (backend *checkoutBackendStub) Decrypt(
	envelope checkouttoken.Envelope,
	_ [sha256.Size]byte,
	_ checkouttoken.Binding,
) ([]byte, error) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.decryptCalls++
	backend.capturedCiphertext = envelope.Ciphertext
	backend.capturedNonce = envelope.Nonce
	if backend.cancel != nil {
		backend.cancel()
	}
	return backend.plaintext, backend.decryptErr
}

func (backend *checkoutBackendStub) Close() error {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.closeCalls++
	return backend.closeErr
}

func cloneDomainEnvelope(
	value paymentintent.CheckoutTokenEnvelope,
) paymentintent.CheckoutTokenEnvelope {
	value.Ciphertext = append([]byte(nil), value.Ciphertext...)
	value.Nonce = append([]byte(nil), value.Nonce...)
	return value
}

func equalDomainEnvelope(
	left paymentintent.CheckoutTokenEnvelope,
	right paymentintent.CheckoutTokenEnvelope,
) bool {
	return left.Hash == right.Hash &&
		left.KeyVersion == right.KeyVersion &&
		bytes.Equal(left.Ciphertext, right.Ciphertext) &&
		bytes.Equal(left.Nonce, right.Nonce)
}

func wipeDomainEnvelope(value *paymentintent.CheckoutTokenEnvelope) {
	if value == nil {
		return
	}
	wipeBytes(value.Hash[:])
	wipeBytes(value.Ciphertext)
	wipeBytes(value.Nonce)
	*value = paymentintent.CheckoutTokenEnvelope{}
}

func wipeIssuedDomainToken(value *paymentintent.IssuedCheckoutToken) {
	if value == nil {
		return
	}
	wipeBytes(value.Carrier)
	wipeDomainEnvelope(&value.Envelope)
	*value = paymentintent.IssuedCheckoutToken{}
}

func allZero(value []byte) bool {
	for _, item := range value {
		if item != 0 {
			return false
		}
	}
	return true
}
