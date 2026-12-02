package auth

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

func TestSlidingWindowRateLimiterRedisIntegration(t *testing.T) {
	address := os.Getenv("W2CPAY_TEST_REDIS_ADDR")
	if address == "" {
		t.Skip("W2CPAY_TEST_REDIS_ADDR is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := goredis.NewClient(&goredis.Options{
		Addr:         address,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatalf("ping test Redis: %v", err)
	}

	store, err := NewRedisRateLimitScriptStore(client)
	if err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf("w2cpay_test_%d", time.Now().UnixNano())
	limiter, err := NewSlidingWindowRateLimiter(
		store,
		bytes.Repeat([]byte{0x6c}, 32),
		prefix,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limiter.Wipe)
	t.Cleanup(func() {
		keys, scanErr := client.Keys(context.Background(), prefix+":*").Result()
		if scanErr == nil && len(keys) > 0 {
			_ = client.Del(context.Background(), keys...).Err()
		}
	})

	policy := RateLimitPolicy{
		Scope:      "login_account",
		Identifier: "integration-admin@example.invalid",
		Limit:      2,
		Window:     time.Second,
	}
	for attempt := 1; attempt <= 2; attempt++ {
		decision, checkErr := limiter.Check(ctx, policy)
		if checkErr != nil {
			t.Fatalf("allowed attempt %d: %v", attempt, checkErr)
		}
		if !decision.Allowed || decision.RetryAfter != 0 {
			t.Fatalf("allowed attempt %d decision = %+v", attempt, decision)
		}
	}

	denied, err := limiter.Check(ctx, policy)
	if err != nil {
		t.Fatal(err)
	}
	if denied.Allowed ||
		denied.RetryAfter <= 0 ||
		denied.RetryAfter > policy.Window {
		t.Fatalf("denied decision = %+v", denied)
	}

	keys, err := client.Keys(ctx, prefix+":*").Result()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 ||
		strings.Contains(keys[0], policy.Identifier) ||
		!strings.Contains(keys[0], ":{auth}:") {
		t.Fatalf("unexpected private rate-limit keys: %q", keys)
	}

	time.Sleep(policy.Window + 100*time.Millisecond)
	afterWindow, err := limiter.Check(ctx, policy)
	if err != nil {
		t.Fatal(err)
	}
	if !afterWindow.Allowed {
		t.Fatalf("window did not recover: %+v", afterWindow)
	}
}

func TestSlidingWindowRateLimiterRedisAtomicDimensions(t *testing.T) {
	address := os.Getenv("W2CPAY_TEST_REDIS_ADDR")
	if address == "" {
		t.Skip("W2CPAY_TEST_REDIS_ADDR is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := goredis.NewClient(&goredis.Options{
		Addr:         address,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatalf("ping test Redis: %v", err)
	}

	store, err := NewRedisRateLimitScriptStore(client)
	if err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf("w2cpay_atomic_%d", time.Now().UnixNano())
	limiter, err := NewSlidingWindowRateLimiter(
		store,
		bytes.Repeat([]byte{0x6d}, 32),
		prefix,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limiter.Wipe)
	t.Cleanup(func() {
		keys, scanErr := client.Keys(context.Background(), prefix+":*").Result()
		if scanErr == nil && len(keys) > 0 {
			_ = client.Del(context.Background(), keys...).Err()
		}
	})

	exhausted := RateLimitPolicy{
		Scope:      "atomic_account",
		Identifier: "same-account",
		Limit:      1,
		Window:     time.Minute,
	}
	unexhausted := RateLimitPolicy{
		Scope:      "atomic_ip",
		Identifier: "192.0.2.44",
		Limit:      2,
		Window:     time.Minute,
	}
	first, err := limiter.Check(ctx, exhausted, unexhausted)
	if err != nil || !first.Allowed {
		t.Fatalf("first decision = %+v, error = %v", first, err)
	}
	second, err := limiter.Check(ctx, exhausted, unexhausted)
	if err != nil || second.Allowed {
		t.Fatalf("second decision = %+v, error = %v", second, err)
	}

	// The denied all-dimensions decision must not consume capacity in the
	// otherwise available IP dimension.
	third, err := limiter.Check(ctx, unexhausted)
	if err != nil || !third.Allowed {
		t.Fatalf("third decision = %+v, error = %v", third, err)
	}
	fourth, err := limiter.Check(ctx, unexhausted)
	if err != nil || fourth.Allowed {
		t.Fatalf("fourth decision = %+v, error = %v", fourth, err)
	}
}
