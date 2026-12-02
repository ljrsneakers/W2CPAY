package merchantauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"reflect"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

const (
	redisNonceKeyPrefix = "w2cpay_api_nonce:v1:"
	redisNonceKeyDomain = "w2cpay-api-nonce-cache-key-v1\x00"
)

type redisNonceCommands interface {
	Exists(context.Context, ...string) *goredis.IntCmd
	SetArgs(
		context.Context,
		string,
		any,
		goredis.SetArgs,
	) *goredis.StatusCmd
}

type RedisNonceReplayCache struct {
	commands redisNonceCommands
}

func NewRedisNonceReplayCache(
	client goredis.Cmdable,
) (*RedisNonceReplayCache, error) {
	if isNilRedisDependency(client) {
		return nil, ErrInvalidConfiguration
	}
	return &RedisNonceReplayCache{commands: client}, nil
}

func newRedisNonceReplayCache(
	commands redisNonceCommands,
) (*RedisNonceReplayCache, error) {
	if isNilRedisDependency(commands) {
		return nil, ErrInvalidConfiguration
	}
	return &RedisNonceReplayCache{commands: commands}, nil
}

func (cache *RedisNonceReplayCache) Seen(
	ctx context.Context,
	apiKeyID string,
	nonceHash [sha256.Size]byte,
) (bool, error) {
	if cache == nil ||
		isNilRedisDependency(cache.commands) ||
		ctx == nil ||
		ctx.Err() != nil ||
		apiKeyID == "" ||
		allZero(nonceHash[:]) {
		return false, ErrInvalidReplayCacheArgument
	}
	count, err := cache.commands.Exists(
		ctx,
		redisNonceKey(apiKeyID, nonceHash),
	).Result()
	if err != nil {
		return false, err
	}
	if count != 0 && count != 1 {
		return false, ErrInvalidReplayCacheArgument
	}
	return count == 1, nil
}

func (cache *RedisNonceReplayCache) Remember(
	ctx context.Context,
	apiKeyID string,
	nonceHash [sha256.Size]byte,
	expiresAt time.Time,
) error {
	if cache == nil ||
		isNilRedisDependency(cache.commands) ||
		ctx == nil ||
		ctx.Err() != nil ||
		apiKeyID == "" ||
		allZero(nonceHash[:]) ||
		expiresAt.IsZero() {
		return ErrInvalidReplayCacheArgument
	}
	_, err := cache.commands.SetArgs(
		ctx,
		redisNonceKey(apiKeyID, nonceHash),
		"1",
		goredis.SetArgs{
			Mode:     "NX",
			ExpireAt: expiresAt.UTC(),
		},
	).Result()
	if errors.Is(err, goredis.Nil) {
		return nil
	}
	return err
}

func redisNonceKey(
	apiKeyID string,
	nonceHash [sha256.Size]byte,
) string {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(redisNonceKeyDomain))
	_, _ = hasher.Write([]byte(apiKeyID))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(nonceHash[:])
	digest := hasher.Sum(nil)
	encoded := base64.RawURLEncoding.EncodeToString(digest)
	wipeBytes(digest)
	return redisNonceKeyPrefix + encoded
}

func isNilRedisDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

var _ NonceReplayCache = (*RedisNonceReplayCache)(nil)
