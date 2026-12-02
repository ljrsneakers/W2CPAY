package checkoutview

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

type SlidingWindowLimiter struct {
	limiter *auth.SlidingWindowRateLimiter
}

func NewSlidingWindowLimiter(limiter *auth.SlidingWindowRateLimiter) (*SlidingWindowLimiter, error) {
	if limiter == nil {
		return nil, ErrInvalidConfiguration
	}
	return &SlidingWindowLimiter{limiter: limiter}, nil
}

func (l *SlidingWindowLimiter) Allow(ctx context.Context, ip string, token [32]byte) (bool, time.Duration, error) {
	if l == nil || l.limiter == nil {
		return false, 0, ErrUnavailable
	}
	d, err := l.limiter.Check(ctx,
		auth.RateLimitPolicy{Scope: "checkout_ip", Identifier: ip, Limit: 120, Window: time.Minute},
		auth.RateLimitPolicy{Scope: "checkout_token", Identifier: hex.EncodeToString(token[:]), Limit: 180, Window: time.Minute},
	)
	if err != nil {
		return false, 0, ErrUnavailable
	}
	return d.Allowed, d.RetryAfter, nil
}
