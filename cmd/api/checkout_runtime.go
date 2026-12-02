package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkoutview"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkoutviewpg"
)

var ErrInvalidCheckoutRuntime = errors.New("invalid checkout runtime")

type checkoutRuntime struct {
	handler http.Handler
	limiter *auth.SlidingWindowRateLimiter
}

func newCheckoutRuntime(pool *pgxpool.Pool, redisClient *redis.Client, rateLimitKey []byte, timeout time.Duration) (*checkoutRuntime, error) {
	if pool == nil || redisClient == nil || len(rateLimitKey) < 32 {
		return nil, ErrInvalidCheckoutRuntime
	}
	repository, err := checkoutviewpg.New(pool)
	if err != nil {
		return nil, errors.Join(ErrInvalidCheckoutRuntime, err)
	}
	service, err := checkoutview.NewService(repository)
	if err != nil {
		return nil, errors.Join(ErrInvalidCheckoutRuntime, err)
	}
	store, err := auth.NewRedisRateLimitScriptStore(redisClient)
	if err != nil {
		return nil, errors.Join(ErrInvalidCheckoutRuntime, err)
	}
	core, err := auth.NewSlidingWindowRateLimiter(store, rateLimitKey, "w2cpay_checkout")
	if err != nil {
		return nil, errors.Join(ErrInvalidCheckoutRuntime, err)
	}
	limiter, err := checkoutview.NewSlidingWindowLimiter(core)
	if err != nil {
		_ = core.Close()
		return nil, errors.Join(ErrInvalidCheckoutRuntime, err)
	}
	handler, err := checkoutview.NewHandler(service, limiter, timeout)
	if err != nil {
		_ = core.Close()
		return nil, errors.Join(ErrInvalidCheckoutRuntime, err)
	}
	return &checkoutRuntime{handler: handler, limiter: core}, nil
}

func (r *checkoutRuntime) Close() error {
	if r == nil || r.limiter == nil {
		return nil
	}
	err := r.limiter.Close()
	r.limiter = nil
	r.handler = nil
	return err
}
