package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

const (
	maxRateLimitPolicies  = 8
	maxRateLimitScopeSize = 64
	maxRateLimitIDSize    = 512
	maxRateLimitPrefix    = 64
	minRateLimitWindow    = time.Second
	maxRateLimitWindow    = 24 * time.Hour
	maxRateLimitRequests  = int64(1_000_000)
	rateLimitMemberBytes  = 16
)

var (
	ErrInvalidRateLimiterConfig = errors.New("invalid rate limiter configuration")
	ErrInvalidRateLimitPolicy   = errors.New("invalid rate limit policy")
	ErrRateLimitUnavailable     = errors.New("rate limit dependency unavailable")
)

// The hash tag keeps all dimensions in one Redis Cluster slot. Redis TIME is
// used inside the script so callers cannot extend or bypass a window by
// manipulating their local clock.
const slidingWindowRateLimitScript = `
local server_time = redis.call("TIME")
local now_ms = (tonumber(server_time[1]) * 1000) +
    math.floor(tonumber(server_time[2]) / 1000)
local member = ARGV[1]
local allowed = 1
local retry_after_ms = 0

for index, key in ipairs(KEYS) do
    local limit = tonumber(ARGV[2 + ((index - 1) * 2)])
    local window_ms = tonumber(ARGV[3 + ((index - 1) * 2)])
    redis.call("ZREMRANGEBYSCORE", key, "-inf", now_ms - window_ms)
    local count = redis.call("ZCARD", key)
    if count >= limit then
        allowed = 0
        local oldest = redis.call("ZRANGE", key, 0, 0, "WITHSCORES")
        if #oldest == 2 then
            local wait_ms = math.max(
                1,
                math.floor(tonumber(oldest[2]) + window_ms - now_ms)
            )
            if wait_ms > retry_after_ms then
                retry_after_ms = wait_ms
            end
        end
    end
end

if allowed == 1 then
    for index, key in ipairs(KEYS) do
        local window_ms = tonumber(ARGV[3 + ((index - 1) * 2)])
        redis.call("ZADD", key, now_ms, member)
        redis.call("PEXPIRE", key, window_ms)
    end
end

return {allowed, retry_after_ms}
`

// RateLimitPolicy represents one independently bounded request dimension,
// such as a normalized account identifier, source IP, device, or challenge.
// Every supplied policy must allow a request before it may proceed.
type RateLimitPolicy struct {
	Scope      string
	Identifier string
	Limit      int64
	Window     time.Duration
}

type RateLimitDecision struct {
	Allowed    bool
	RetryAfter time.Duration
}

// RateLimitScriptStore is intentionally small so the limiter can be tested
// without a live Redis server.
type RateLimitScriptStore interface {
	Eval(
		ctx context.Context,
		script string,
		keys []string,
		args ...any,
	) (any, error)
}

// RedisRateLimitScriptStore adapts go-redis without exposing its command types
// to the authentication package's rate-limiter core.
type RedisRateLimitScriptStore struct {
	client goredis.Scripter
}

func NewRedisRateLimitScriptStore(
	client goredis.Scripter,
) (*RedisRateLimitScriptStore, error) {
	if client == nil {
		return nil, fmt.Errorf(
			"%w: Redis client is required",
			ErrInvalidRateLimiterConfig,
		)
	}
	return &RedisRateLimitScriptStore{client: client}, nil
}

func (store *RedisRateLimitScriptStore) Eval(
	ctx context.Context,
	script string,
	keys []string,
	args ...any,
) (any, error) {
	if store == nil || store.client == nil {
		return nil, ErrRateLimitUnavailable
	}
	return store.client.Eval(ctx, script, keys, args...).Result()
}

// SlidingWindowRateLimiter performs one atomic all-dimensions decision. Raw
// identifiers never become Redis keys: they are HMACed with a caller-owned key.
type SlidingWindowRateLimiter struct {
	mu      sync.RWMutex
	store   RateLimitScriptStore
	key     []byte
	prefix  string
	entropy io.Reader
	closed  bool
}

func NewSlidingWindowRateLimiter(
	store RateLimitScriptStore,
	key []byte,
	prefix string,
) (*SlidingWindowRateLimiter, error) {
	return newSlidingWindowRateLimiter(store, key, prefix, rand.Reader)
}

func newSlidingWindowRateLimiter(
	store RateLimitScriptStore,
	key []byte,
	prefix string,
	entropy io.Reader,
) (*SlidingWindowRateLimiter, error) {
	if store == nil {
		return nil, fmt.Errorf(
			"%w: script store is required",
			ErrInvalidRateLimiterConfig,
		)
	}
	if len(key) < sha256.Size {
		return nil, fmt.Errorf(
			"%w: key must contain at least %d bytes",
			ErrInvalidRateLimiterConfig,
			sha256.Size,
		)
	}
	if !isValidRateLimitName(prefix, maxRateLimitPrefix) {
		return nil, fmt.Errorf(
			"%w: prefix is invalid",
			ErrInvalidRateLimiterConfig,
		)
	}
	if isNilAuthValue(entropy) {
		return nil, fmt.Errorf(
			"%w: entropy source is required",
			ErrInvalidRateLimiterConfig,
		)
	}

	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &SlidingWindowRateLimiter{
		store:   store,
		key:     keyCopy,
		prefix:  prefix,
		entropy: entropy,
	}, nil
}

// Check records an allowed attempt and returns a single retry delay when any
// dimension is exhausted. Storage, entropy, cancellation, and malformed Redis
// responses all fail closed as ErrRateLimitUnavailable.
func (limiter *SlidingWindowRateLimiter) Check(
	ctx context.Context,
	policies ...RateLimitPolicy,
) (RateLimitDecision, error) {
	if limiter == nil {
		return RateLimitDecision{}, ErrRateLimitUnavailable
	}
	if ctx == nil || ctx.Err() != nil {
		return RateLimitDecision{}, ErrRateLimitUnavailable
	}
	if err := validateRateLimitPolicies(policies); err != nil {
		return RateLimitDecision{}, err
	}

	limiter.mu.RLock()
	defer limiter.mu.RUnlock()
	if limiter.closed || limiter.store == nil || len(limiter.key) == 0 {
		return RateLimitDecision{}, ErrRateLimitUnavailable
	}

	var memberBytes [rateLimitMemberBytes]byte
	defer wipeRateLimitBytes(memberBytes[:])
	if _, err := io.ReadFull(limiter.entropy, memberBytes[:]); err != nil {
		return RateLimitDecision{}, ErrRateLimitUnavailable
	}
	if ctx.Err() != nil {
		return RateLimitDecision{}, ErrRateLimitUnavailable
	}
	member := base64.RawURLEncoding.EncodeToString(memberBytes[:])

	keys := make([]string, 0, len(policies))
	args := make([]any, 0, 1+(len(policies)*2))
	args = append(args, member)
	seenDimensions := make(map[string]struct{}, len(policies))
	for _, policy := range policies {
		dimension := policy.Scope + "\x00" + policy.Identifier
		if _, duplicate := seenDimensions[dimension]; duplicate {
			return RateLimitDecision{}, fmt.Errorf(
				"%w: duplicate scope and identifier",
				ErrInvalidRateLimitPolicy,
			)
		}
		seenDimensions[dimension] = struct{}{}
		keys = append(keys, limiter.redisKey(policy))
		args = append(args, policy.Limit, policy.Window.Milliseconds())
	}

	result, err := limiter.store.Eval(
		ctx,
		slidingWindowRateLimitScript,
		keys,
		args...,
	)
	if err != nil {
		return RateLimitDecision{}, ErrRateLimitUnavailable
	}
	if ctx.Err() != nil {
		return RateLimitDecision{}, ErrRateLimitUnavailable
	}
	allowed, retryMilliseconds, ok := parseRateLimitResult(result)
	if !ok {
		return RateLimitDecision{}, ErrRateLimitUnavailable
	}
	return RateLimitDecision{
		Allowed:    allowed,
		RetryAfter: time.Duration(retryMilliseconds) * time.Millisecond,
	}, nil
}

// Wipe closes the limiter and overwrites its identifier-HMAC key. It waits for
// an in-flight Check call before returning and is safe to call repeatedly.
func (limiter *SlidingWindowRateLimiter) Wipe() {
	if limiter == nil {
		return
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.closed {
		return
	}
	wipeRateLimitBytes(limiter.key)
	limiter.key = nil
	limiter.store = nil
	limiter.entropy = nil
	limiter.closed = true
}

func (limiter *SlidingWindowRateLimiter) Close() error {
	limiter.Wipe()
	return nil
}

func (limiter *SlidingWindowRateLimiter) redisKey(policy RateLimitPolicy) string {
	mac := hmac.New(sha256.New, limiter.key)
	_, _ = mac.Write([]byte("w2cpay-auth-rate-limit-v2\x00"))
	_, _ = mac.Write([]byte(policy.Scope))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(policy.Identifier))
	var policyParameters [16]byte
	binary.BigEndian.PutUint64(
		policyParameters[:8],
		uint64(policy.Limit),
	)
	binary.BigEndian.PutUint64(
		policyParameters[8:],
		uint64(policy.Window.Milliseconds()),
	)
	_, _ = mac.Write(policyParameters[:])
	digest := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return limiter.prefix + ":{auth}:" + policy.Scope + ":" + digest
}

func validateRateLimitPolicies(policies []RateLimitPolicy) error {
	if len(policies) == 0 || len(policies) > maxRateLimitPolicies {
		return fmt.Errorf(
			"%w: policy count must be between 1 and %d",
			ErrInvalidRateLimitPolicy,
			maxRateLimitPolicies,
		)
	}
	for _, policy := range policies {
		if !isValidRateLimitName(policy.Scope, maxRateLimitScopeSize) {
			return fmt.Errorf(
				"%w: scope is invalid",
				ErrInvalidRateLimitPolicy,
			)
		}
		if policy.Identifier == "" ||
			len(policy.Identifier) > maxRateLimitIDSize ||
			strings.TrimSpace(policy.Identifier) != policy.Identifier {
			return fmt.Errorf(
				"%w: identifier is invalid",
				ErrInvalidRateLimitPolicy,
			)
		}
		if policy.Limit < 1 || policy.Limit > maxRateLimitRequests {
			return fmt.Errorf(
				"%w: limit is invalid",
				ErrInvalidRateLimitPolicy,
			)
		}
		if policy.Window < minRateLimitWindow ||
			policy.Window > maxRateLimitWindow ||
			policy.Window%time.Millisecond != 0 {
			return fmt.Errorf(
				"%w: window is invalid",
				ErrInvalidRateLimitPolicy,
			)
		}
	}
	return nil
}

func isValidRateLimitName(value string, maximum int) bool {
	if len(value) == 0 || len(value) > maximum ||
		value[0] < 'a' || value[0] > 'z' ||
		value[len(value)-1] == '_' {
		return false
	}
	previousUnderscore := false
	for _, character := range []byte(value) {
		switch {
		case character >= 'a' && character <= 'z':
			previousUnderscore = false
		case character >= '0' && character <= '9':
			previousUnderscore = false
		case character == '_' && !previousUnderscore:
			previousUnderscore = true
		default:
			return false
		}
	}
	return true
}

func parseRateLimitResult(result any) (bool, int64, bool) {
	values, ok := result.([]any)
	if !ok || len(values) != 2 {
		return false, 0, false
	}
	allowed, ok := rateLimitInteger(values[0])
	if !ok || (allowed != 0 && allowed != 1) {
		return false, 0, false
	}
	retryMilliseconds, ok := rateLimitInteger(values[1])
	if !ok || retryMilliseconds < 0 ||
		retryMilliseconds > maxRateLimitWindow.Milliseconds() {
		return false, 0, false
	}
	if allowed == 1 && retryMilliseconds != 0 {
		return false, 0, false
	}
	if allowed == 0 && retryMilliseconds == 0 {
		return false, 0, false
	}
	return allowed == 1, retryMilliseconds, true
}

func rateLimitInteger(value any) (int64, bool) {
	switch converted := value.(type) {
	case int64:
		return converted, true
	case int:
		return int64(converted), true
	case string:
		parsed, err := strconv.ParseInt(converted, 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func wipeRateLimitBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
