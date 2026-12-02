// Package paymentintentruntime adapts process-owned runtime dependencies to
// the Payment Intent domain interfaces.
package paymentintentruntime

import (
	"context"
	"errors"
	"math"
	"runtime"
	"sync"

	"github.com/w2cpay/w2c-crypto-pay/internal/checkouttoken"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

var (
	ErrInvalidConfiguration = errors.New(
		"invalid Payment Intent runtime configuration",
	)
	ErrInvalidContext         = errors.New("invalid Payment Intent runtime context")
	ErrInvalidCheckoutBaseURL = errors.New(
		"invalid checkout base URL",
	)
	ErrInvalidCheckoutCarrier = errors.New(
		"invalid checkout token carrier",
	)
)

type checkoutTokenManager interface {
	Issue(checkouttoken.Binding) (checkouttoken.Issued, error)
	Decrypt(
		checkouttoken.Envelope,
		[32]byte,
		checkouttoken.Binding,
	) ([]byte, error)
	Close() error
}

// CheckoutTokenIssuer maps checkouttoken.Manager values to the Payment Intent
// domain contract. The constructor transfers lifecycle ownership of manager to
// the issuer; Close permanently closes both.
type CheckoutTokenIssuer struct {
	mu       sync.RWMutex
	manager  checkoutTokenManager
	closed   bool
	closeErr error
}

var _ paymentintent.CheckoutTokenIssuer = (*CheckoutTokenIssuer)(nil)

// NewCheckoutTokenIssuer constructs a process-owned checkout-token adapter.
func NewCheckoutTokenIssuer(
	manager *checkouttoken.Manager,
) (*CheckoutTokenIssuer, error) {
	if manager == nil {
		return nil, ErrInvalidConfiguration
	}
	return newCheckoutTokenIssuer(manager), nil
}

func newCheckoutTokenIssuer(
	manager checkoutTokenManager,
) *CheckoutTokenIssuer {
	return &CheckoutTokenIssuer{manager: manager}
}

// Issue creates one carrier and returns caller-owned copies of all persistence
// material. Temporary buffers returned by the cryptographic manager are wiped.
func (issuer *CheckoutTokenIssuer) Issue(
	ctx context.Context,
	binding paymentintent.CheckoutTokenBinding,
) (paymentintent.IssuedCheckoutToken, error) {
	if err := usableContext(ctx); err != nil {
		return paymentintent.IssuedCheckoutToken{}, err
	}
	if issuer == nil {
		return paymentintent.IssuedCheckoutToken{},
			checkouttoken.ErrManagerClosed
	}

	issuer.mu.RLock()
	defer issuer.mu.RUnlock()
	if err := usableContext(ctx); err != nil {
		return paymentintent.IssuedCheckoutToken{}, err
	}
	if issuer.closed || issuer.manager == nil {
		return paymentintent.IssuedCheckoutToken{},
			checkouttoken.ErrManagerClosed
	}

	issued, err := issuer.manager.Issue(checkouttoken.Binding{
		MerchantID: binding.MerchantID,
		StoreID:    binding.StoreID,
	})
	defer wipeManagerIssued(&issued)
	if contextErr := ctx.Err(); contextErr != nil {
		return paymentintent.IssuedCheckoutToken{}, contextErr
	}
	if err != nil {
		return paymentintent.IssuedCheckoutToken{}, err
	}

	return paymentintent.IssuedCheckoutToken{
		Carrier: append([]byte(nil), issued.Token...),
		Envelope: paymentintent.CheckoutTokenEnvelope{
			Hash: issued.Hash,
			Ciphertext: append(
				[]byte(nil),
				issued.Envelope.Ciphertext...,
			),
			Nonce:      append([]byte(nil), issued.Envelope.Nonce...),
			KeyVersion: int(issued.Envelope.KeyVersion),
		},
	}, nil
}

// Recover authenticates a persisted envelope and returns a caller-owned
// carrier. It never mutates or retains the caller's envelope buffers.
func (issuer *CheckoutTokenIssuer) Recover(
	ctx context.Context,
	binding paymentintent.CheckoutTokenBinding,
	envelope paymentintent.CheckoutTokenEnvelope,
) ([]byte, error) {
	if err := usableContext(ctx); err != nil {
		return nil, err
	}
	if issuer == nil {
		return nil, checkouttoken.ErrManagerClosed
	}
	if envelope.KeyVersion < 1 ||
		int64(envelope.KeyVersion) > int64(math.MaxInt32) {
		return nil, checkouttoken.ErrDecryptionFailed
	}

	temporaryEnvelope := checkouttoken.Envelope{
		Ciphertext: append([]byte(nil), envelope.Ciphertext...),
		Nonce:      append([]byte(nil), envelope.Nonce...),
		KeyVersion: int32(envelope.KeyVersion),
	}
	defer wipeManagerEnvelope(&temporaryEnvelope)
	temporaryHash := envelope.Hash
	defer wipeBytes(temporaryHash[:])

	issuer.mu.RLock()
	defer issuer.mu.RUnlock()
	if err := usableContext(ctx); err != nil {
		return nil, err
	}
	if issuer.closed || issuer.manager == nil {
		return nil, checkouttoken.ErrManagerClosed
	}

	plaintext, err := issuer.manager.Decrypt(
		temporaryEnvelope,
		temporaryHash,
		checkouttoken.Binding{
			MerchantID: binding.MerchantID,
			StoreID:    binding.StoreID,
		},
	)
	defer wipeBytes(plaintext)
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, contextErr
	}
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), plaintext...), nil
}

// Close waits for active Issue and Recover calls, closes the owned manager
// exactly once, and is safe to call repeatedly or on a nil receiver.
func (issuer *CheckoutTokenIssuer) Close() error {
	if issuer == nil {
		return nil
	}
	issuer.mu.Lock()
	defer issuer.mu.Unlock()
	if issuer.closed {
		return issuer.closeErr
	}
	issuer.closed = true
	manager := issuer.manager
	issuer.manager = nil
	if manager != nil {
		issuer.closeErr = manager.Close()
	}
	return issuer.closeErr
}

func usableContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidContext
	}
	return ctx.Err()
}

func wipeManagerIssued(issued *checkouttoken.Issued) {
	if issued == nil {
		return
	}
	issued.Wipe()
	wipeManagerEnvelope(&issued.Envelope)
	*issued = checkouttoken.Issued{}
}

func wipeManagerEnvelope(envelope *checkouttoken.Envelope) {
	if envelope == nil {
		return
	}
	wipeBytes(envelope.Ciphertext)
	wipeBytes(envelope.Nonce)
	*envelope = checkouttoken.Envelope{}
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
	runtime.KeepAlive(value)
}
