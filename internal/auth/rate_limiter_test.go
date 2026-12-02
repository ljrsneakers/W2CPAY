package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fakeRateLimitStore struct {
	result any
	err    error
	script string
	keys   []string
	args   []any
	calls  int
}

func (store *fakeRateLimitStore) Eval(
	_ context.Context,
	script string,
	keys []string,
	args ...any,
) (any, error) {
	store.calls++
	store.script = script
	store.keys = append([]string(nil), keys...)
	store.args = append([]any(nil), args...)
	return store.result, store.err
}

type cancelingRateLimitStore struct {
	cancel context.CancelFunc
}

func (store cancelingRateLimitStore) Eval(
	_ context.Context,
	_ string,
	_ []string,
	_ ...any,
) (any, error) {
	store.cancel()
	return []any{int64(1), int64(0)}, nil
}

type blockingRateLimitStore struct {
	entered chan struct{}
	release chan struct{}
}

func (store blockingRateLimitStore) Eval(
	_ context.Context,
	_ string,
	_ []string,
	_ ...any,
) (any, error) {
	close(store.entered)
	<-store.release
	return []any{int64(1), int64(0)}, nil
}

func TestSlidingWindowRateLimiterBuildsPrivateAtomicRequest(t *testing.T) {
	store := &fakeRateLimitStore{result: []any{int64(1), int64(0)}}
	limiter, err := newSlidingWindowRateLimiter(
		store,
		bytes.Repeat([]byte{0x41}, 32),
		"w2cpay_rate",
		bytes.NewReader(bytes.Repeat([]byte{0x24}, rateLimitMemberBytes)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limiter.Wipe)

	decision, err := limiter.Check(
		context.Background(),
		RateLimitPolicy{
			Scope:      "login_account",
			Identifier: "admin@example.com",
			Limit:      5,
			Window:     time.Minute,
		},
		RateLimitPolicy{
			Scope:      "login_ip",
			Identifier: "203.0.113.8",
			Limit:      20,
			Window:     time.Minute,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed || decision.RetryAfter != 0 {
		t.Fatalf("decision = %+v", decision)
	}
	if store.script != slidingWindowRateLimitScript ||
		!strings.Contains(store.script, `redis.call("TIME")`) {
		t.Fatal("limiter did not use the reviewed atomic server-time script")
	}
	if len(store.keys) != 2 || len(store.args) != 5 {
		t.Fatalf("keys = %d, args = %d", len(store.keys), len(store.args))
	}
	for _, key := range store.keys {
		if !strings.Contains(key, ":{auth}:") {
			t.Fatalf("key has no Redis cluster hash tag: %q", key)
		}
		if strings.Contains(key, "admin@example.com") ||
			strings.Contains(key, "203.0.113.8") {
			t.Fatalf("raw identifier leaked into key: %q", key)
		}
	}
	for _, argument := range store.args {
		encoded := fmt.Sprint(argument)
		if strings.Contains(encoded, "admin@example.com") ||
			strings.Contains(encoded, "203.0.113.8") {
			t.Fatalf("raw identifier leaked into Redis argument: %q", encoded)
		}
	}
	if store.keys[0] == store.keys[1] {
		t.Fatal("independent dimensions produced the same Redis key")
	}
}

func TestSlidingWindowRateLimiterReturnsLongestRetry(t *testing.T) {
	store := &fakeRateLimitStore{
		result: []any{int64(0), int64(12_345)},
	}
	limiter, err := newSlidingWindowRateLimiter(
		store,
		bytes.Repeat([]byte{0x51}, 32),
		"w2cpay_rate",
		bytes.NewReader(bytes.Repeat([]byte{0x31}, rateLimitMemberBytes)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limiter.Wipe)

	decision, err := limiter.Check(context.Background(), RateLimitPolicy{
		Scope:      "refresh_session",
		Identifier: "019fa772-0af4-7b43-88fe-f7befa9b827f",
		Limit:      10,
		Window:     time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed || decision.RetryAfter != 12_345*time.Millisecond {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestSlidingWindowRateLimiterFailsClosed(t *testing.T) {
	tests := []struct {
		name   string
		store  *fakeRateLimitStore
		random []byte
	}{
		{
			name:   "redis error",
			store:  &fakeRateLimitStore{err: errors.New("redis password leaked?")},
			random: bytes.Repeat([]byte{0x21}, rateLimitMemberBytes),
		},
		{
			name:   "malformed response",
			store:  &fakeRateLimitStore{result: []any{int64(1)}},
			random: bytes.Repeat([]byte{0x21}, rateLimitMemberBytes),
		},
		{
			name:   "denied response without retry delay",
			store:  &fakeRateLimitStore{result: []any{int64(0), int64(0)}},
			random: bytes.Repeat([]byte{0x21}, rateLimitMemberBytes),
		},
		{
			name:   "entropy failure",
			store:  &fakeRateLimitStore{result: []any{int64(1), int64(0)}},
			random: []byte{0x21},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			limiter, err := newSlidingWindowRateLimiter(
				test.store,
				bytes.Repeat([]byte{0x61}, 32),
				"w2cpay_rate",
				bytes.NewReader(test.random),
			)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(limiter.Wipe)

			decision, err := limiter.Check(
				context.Background(),
				RateLimitPolicy{
					Scope:      "login_ip",
					Identifier: "198.51.100.10",
					Limit:      5,
					Window:     time.Minute,
				},
			)
			if !errors.Is(err, ErrRateLimitUnavailable) {
				t.Fatalf("error = %v", err)
			}
			if decision.Allowed {
				t.Fatal("dependency failure was allowed")
			}
			if strings.Contains(err.Error(), "password") {
				t.Fatalf("dependency detail leaked: %v", err)
			}
		})
	}
}

func TestSlidingWindowRateLimiterFailsClosedForInvalidContext(t *testing.T) {
	store := &fakeRateLimitStore{result: []any{int64(1), int64(0)}}
	limiter, err := newSlidingWindowRateLimiter(
		store,
		bytes.Repeat([]byte{0x63}, 32),
		"w2cpay_rate",
		bytes.NewReader(bytes.Repeat([]byte{0x26}, 2*rateLimitMemberBytes)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limiter.Wipe)

	policy := RateLimitPolicy{
		Scope:      "login_ip",
		Identifier: "192.0.2.1",
		Limit:      5,
		Window:     time.Minute,
	}
	if decision, checkErr := limiter.Check(nil, policy); !errors.Is(
		checkErr,
		ErrRateLimitUnavailable,
	) || decision.Allowed {
		t.Fatalf("nil-context decision = %+v, error = %v", decision, checkErr)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if decision, checkErr := limiter.Check(canceledCtx, policy); !errors.Is(
		checkErr,
		ErrRateLimitUnavailable,
	) || decision.Allowed {
		t.Fatalf(
			"pre-canceled decision = %+v, error = %v",
			decision,
			checkErr,
		)
	}
	if store.calls != 0 {
		t.Fatalf("invalid contexts reached Redis %d times", store.calls)
	}

	evalCtx, cancelDuringEval := context.WithCancel(context.Background())
	cancelingLimiter, err := newSlidingWindowRateLimiter(
		cancelingRateLimitStore{cancel: cancelDuringEval},
		bytes.Repeat([]byte{0x64}, 32),
		"w2cpay_rate",
		bytes.NewReader(bytes.Repeat([]byte{0x27}, rateLimitMemberBytes)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancelingLimiter.Wipe)
	if decision, checkErr := cancelingLimiter.Check(
		evalCtx,
		policy,
	); !errors.Is(checkErr, ErrRateLimitUnavailable) || decision.Allowed {
		t.Fatalf(
			"canceled-during-eval decision = %+v, error = %v",
			decision,
			checkErr,
		)
	}
}

func TestSlidingWindowRateLimiterRejectsInvalidPoliciesBeforeRedis(t *testing.T) {
	store := &fakeRateLimitStore{result: []any{int64(1), int64(0)}}
	limiter, err := newSlidingWindowRateLimiter(
		store,
		bytes.Repeat([]byte{0x71}, 32),
		"w2cpay_rate",
		bytes.NewReader(bytes.Repeat([]byte{0x22}, 128)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limiter.Wipe)

	invalid := []RateLimitPolicy{
		{},
		{Scope: "Login", Identifier: "x", Limit: 1, Window: time.Minute},
		{Scope: "login", Identifier: " x", Limit: 1, Window: time.Minute},
		{Scope: "login", Identifier: "x", Limit: 0, Window: time.Minute},
		{Scope: "login", Identifier: "x", Limit: 1, Window: time.Second - time.Millisecond},
	}
	for _, policy := range invalid {
		if _, err := limiter.Check(context.Background(), policy); !errors.Is(
			err,
			ErrInvalidRateLimitPolicy,
		) {
			t.Fatalf("policy %+v error = %v", policy, err)
		}
	}
	if store.script != "" {
		t.Fatal("invalid policy reached Redis")
	}

	policy := RateLimitPolicy{
		Scope:      "login",
		Identifier: "same",
		Limit:      1,
		Window:     time.Minute,
	}
	differentPolicy := policy
	differentPolicy.Limit = 2
	if _, err := limiter.Check(
		context.Background(),
		policy,
		differentPolicy,
	); !errors.Is(err, ErrInvalidRateLimitPolicy) {
		t.Fatalf("duplicate policy error = %v", err)
	}
}

func TestSlidingWindowRateLimiterWipeClosesAndClearsKey(t *testing.T) {
	store := &fakeRateLimitStore{result: []any{int64(1), int64(0)}}
	originalKey := bytes.Repeat([]byte{0x7a}, 32)
	limiter, err := newSlidingWindowRateLimiter(
		store,
		originalKey,
		"w2cpay_rate",
		bytes.NewReader(bytes.Repeat([]byte{0x33}, rateLimitMemberBytes)),
	)
	if err != nil {
		t.Fatal(err)
	}
	originalKey[0] = 0
	if limiter.key[0] != 0x7a {
		t.Fatal("limiter retained the caller-owned key slice")
	}
	ownedKey := limiter.key

	limiter.Wipe()
	for index, value := range ownedKey {
		if value != 0 {
			t.Fatalf("owned key byte %d was not wiped", index)
		}
	}
	if _, err := limiter.Check(context.Background(), RateLimitPolicy{
		Scope:      "login",
		Identifier: "admin",
		Limit:      1,
		Window:     time.Minute,
	}); !errors.Is(err, ErrRateLimitUnavailable) {
		t.Fatalf("closed limiter error = %v", err)
	}
	limiter.Wipe()
}

func TestSlidingWindowRateLimiterWipeWaitsForInflightCheck(t *testing.T) {
	store := blockingRateLimitStore{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	limiter, err := newSlidingWindowRateLimiter(
		store,
		bytes.Repeat([]byte{0x7b}, 32),
		"w2cpay_rate",
		bytes.NewReader(bytes.Repeat([]byte{0x34}, rateLimitMemberBytes)),
	)
	if err != nil {
		t.Fatal(err)
	}

	policy := RateLimitPolicy{
		Scope:      "login",
		Identifier: "admin",
		Limit:      1,
		Window:     time.Minute,
	}
	checkDone := make(chan error, 1)
	go func() {
		_, checkErr := limiter.Check(context.Background(), policy)
		checkDone <- checkErr
	}()
	<-store.entered

	wipeStarted := make(chan struct{})
	wipeDone := make(chan struct{})
	go func() {
		close(wipeStarted)
		limiter.Wipe()
		close(wipeDone)
	}()
	<-wipeStarted
	select {
	case <-wipeDone:
		t.Fatal("Wipe returned while Check was in flight")
	case <-time.After(50 * time.Millisecond):
	}

	close(store.release)
	if checkErr := <-checkDone; checkErr != nil {
		t.Fatalf("in-flight Check error = %v", checkErr)
	}
	select {
	case <-wipeDone:
	case <-time.After(time.Second):
		t.Fatal("Wipe did not return after Check completed")
	}
	if _, checkErr := limiter.Check(context.Background(), policy); !errors.Is(
		checkErr,
		ErrRateLimitUnavailable,
	) {
		t.Fatalf("post-Wipe Check error = %v", checkErr)
	}
}

func TestRateLimitKeyIsStableAndDomainSeparated(t *testing.T) {
	store := &fakeRateLimitStore{result: []any{int64(1), int64(0)}}
	limiter, err := newSlidingWindowRateLimiter(
		store,
		bytes.Repeat([]byte{0x44}, 32),
		"w2cpay_rate",
		bytes.NewReader(bytes.Repeat([]byte{0x55}, rateLimitMemberBytes)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limiter.Wipe)

	policy := RateLimitPolicy{
		Scope:      "login_account",
		Identifier: "value",
		Limit:      5,
		Window:     time.Minute,
	}
	first := limiter.redisKey(policy)
	second := limiter.redisKey(policy)
	otherScopePolicy := policy
	otherScopePolicy.Scope = "login_ip"
	otherScope := limiter.redisKey(otherScopePolicy)
	otherValuePolicy := policy
	otherValuePolicy.Identifier = "other"
	otherValue := limiter.redisKey(otherValuePolicy)
	otherLimitPolicy := policy
	otherLimitPolicy.Limit++
	otherLimit := limiter.redisKey(otherLimitPolicy)
	otherWindowPolicy := policy
	otherWindowPolicy.Window += time.Second
	otherWindow := limiter.redisKey(otherWindowPolicy)
	if first != second ||
		first == otherScope ||
		first == otherValue ||
		first == otherLimit ||
		first == otherWindow {
		t.Fatal(
			"rate-limit key derivation is unstable or not policy-separated",
		)
	}
}
