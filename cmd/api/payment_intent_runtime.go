package main

import (
	"errors"
	"net/http"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkouttoken"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintentpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintentquote"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintentruntime"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
)

var ErrInvalidPaymentIntentRuntime = errors.New(
	"invalid Payment Intent runtime",
)

type paymentIntentRuntime struct {
	closeMu sync.Mutex
	handler http.Handler
	tokens  *paymentintentruntime.CheckoutTokenIssuer
}

func newPaymentIntentRuntime(
	pool *pgxpool.Pool,
	runtimeConfig config.PaymentIntentConfig,
	encryptionRoot []byte,
) (*paymentIntentRuntime, error) {
	if pool == nil ||
		len(encryptionRoot) != checkouttoken.RootKeySize {
		return nil, ErrInvalidPaymentIntentRuntime
	}

	repository, err := paymentintentpg.New(
		pool,
		paymentintentpg.Options{
			ClaimLease: runtimeConfig.ClaimLease,
		},
	)
	if err != nil {
		return nil, errors.Join(
			ErrInvalidPaymentIntentRuntime,
			err,
		)
	}
	quotes, err := paymentintentquote.New(
		pool,
		paymentintentquote.Options{},
	)
	if err != nil {
		return nil, errors.Join(
			ErrInvalidPaymentIntentRuntime,
			err,
		)
	}
	manager, err := checkouttoken.NewManager(
		encryptionRoot,
		checkouttoken.CurrentKeyVersion,
	)
	if err != nil {
		return nil, errors.Join(
			ErrInvalidPaymentIntentRuntime,
			err,
		)
	}
	tokens, err := paymentintentruntime.NewCheckoutTokenIssuer(manager)
	if err != nil {
		_ = manager.Close()
		return nil, errors.Join(
			ErrInvalidPaymentIntentRuntime,
			err,
		)
	}
	checkout, err := paymentintentruntime.NewCheckoutURLBuilder(
		runtimeConfig.CheckoutBaseURL,
	)
	if err != nil {
		_ = tokens.Close()
		return nil, errors.Join(
			ErrInvalidPaymentIntentRuntime,
			err,
		)
	}
	service, err := paymentintent.NewService(
		repository,
		quotes,
		tokens,
		checkout,
	)
	if err != nil {
		_ = tokens.Close()
		return nil, errors.Join(
			ErrInvalidPaymentIntentRuntime,
			err,
		)
	}
	handler, err := paymentintent.NewHTTPHandler(
		service,
		paymentintent.MerchantAuthContextResolver{},
		paymentintent.HTTPOptions{
			MaxBodyBytes:   paymentintent.DefaultMaxBodyBytes,
			RequestTimeout: runtimeConfig.RequestTimeout,
		},
	)
	if err != nil {
		_ = tokens.Close()
		return nil, errors.Join(
			ErrInvalidPaymentIntentRuntime,
			err,
		)
	}
	return &paymentIntentRuntime{
		handler: handler,
		tokens:  tokens,
	}, nil
}

func (runtime *paymentIntentRuntime) Close() error {
	if runtime == nil {
		return nil
	}

	runtime.closeMu.Lock()
	defer runtime.closeMu.Unlock()

	if runtime.tokens == nil {
		return nil
	}
	err := runtime.tokens.Close()
	runtime.tokens = nil
	runtime.handler = nil
	return err
}
