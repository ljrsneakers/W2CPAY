package merchantauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

type redisCommandsStub struct {
	existsResult int64
	existsErr    error
	setResult    string
	setErr       error
	existsCalls  int
	setCalls     int
	key          string
	value        any
	setArgs      goredis.SetArgs
}

func (stub *redisCommandsStub) Exists(
	_ context.Context,
	keys ...string,
) *goredis.IntCmd {
	stub.existsCalls++
	if len(keys) == 1 {
		stub.key = keys[0]
	}
	return goredis.NewIntResult(stub.existsResult, stub.existsErr)
}

func (stub *redisCommandsStub) SetArgs(
	_ context.Context,
	key string,
	value any,
	args goredis.SetArgs,
) *goredis.StatusCmd {
	stub.setCalls++
	stub.key = key
	stub.value = value
	stub.setArgs = args
	return goredis.NewStatusResult(stub.setResult, stub.setErr)
}

func TestRedisNonceReplayCacheUsesPrivateDeterministicKeys(t *testing.T) {
	nonceHash := sha256.Sum256([]byte("canonical-nonce"))
	key := redisNonceKey(testAPIKeyID, nonceHash)
	if !strings.HasPrefix(key, redisNonceKeyPrefix) ||
		strings.Contains(key, testAPIKeyID) ||
		strings.Contains(key, "canonical-nonce") ||
		key != redisNonceKey(testAPIKeyID, nonceHash) ||
		key == redisNonceKey(testStoreID, nonceHash) {
		t.Fatalf("unsafe cache key %q", key)
	}
	otherNonce := nonceHash
	otherNonce[0] ^= 1
	if key == redisNonceKey(testAPIKeyID, otherNonce) {
		t.Fatal("different Nonces share one Redis key")
	}
}

func TestRedisNonceReplayCacheSeenAndRemember(t *testing.T) {
	nonceHash := sha256.Sum256([]byte("canonical-nonce"))
	commands := &redisCommandsStub{existsResult: 1, setResult: "OK"}
	cache, err := newRedisNonceReplayCache(commands)
	if err != nil {
		t.Fatal(err)
	}
	seen, err := cache.Seen(
		context.Background(),
		testAPIKeyID,
		nonceHash,
	)
	if err != nil || !seen || commands.existsCalls != 1 {
		t.Fatalf("seen=%t calls=%d error=%v", seen, commands.existsCalls, err)
	}
	expiresAt := time.Date(
		2026,
		7,
		30,
		12,
		11,
		0,
		123456000,
		time.FixedZone("test", 8*60*60),
	)
	if err := cache.Remember(
		context.Background(),
		testAPIKeyID,
		nonceHash,
		expiresAt,
	); err != nil {
		t.Fatal(err)
	}
	if commands.setCalls != 1 ||
		commands.value != "1" ||
		commands.setArgs.Mode != "NX" ||
		!commands.setArgs.ExpireAt.Equal(expiresAt.UTC()) ||
		commands.key != redisNonceKey(testAPIKeyID, nonceHash) {
		t.Fatalf(
			"calls=%d value=%v args=%#v key=%s",
			commands.setCalls,
			commands.value,
			commands.setArgs,
			commands.key,
		)
	}
}

func TestRedisNonceReplayCacheFailuresRemainObservableToService(
	t *testing.T,
) {
	nonceHash := sha256.Sum256([]byte("canonical-nonce"))
	tests := []struct {
		name     string
		commands *redisCommandsStub
		seenErr  bool
		setErr   bool
	}{
		{
			name: "read error",
			commands: &redisCommandsStub{
				existsErr: errTestDependency,
			},
			seenErr: true,
		},
		{
			name: "invalid count",
			commands: &redisCommandsStub{
				existsResult: 2,
			},
			seenErr: true,
		},
		{
			name: "write error",
			commands: &redisCommandsStub{
				setErr: errTestDependency,
			},
			setErr: true,
		},
		{
			name: "NX already exists",
			commands: &redisCommandsStub{
				setErr: goredis.Nil,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cache, err := newRedisNonceReplayCache(test.commands)
			if err != nil {
				t.Fatal(err)
			}
			_, seenErr := cache.Seen(
				context.Background(),
				testAPIKeyID,
				nonceHash,
			)
			if (seenErr != nil) != test.seenErr {
				t.Fatalf("seen error=%v", seenErr)
			}
			setErr := cache.Remember(
				context.Background(),
				testAPIKeyID,
				nonceHash,
				testExpiresAt,
			)
			if (setErr != nil) != test.setErr {
				t.Fatalf("set error=%v", setErr)
			}
		})
	}
}

func TestRedisNonceReplayCacheRejectsInvalidArguments(t *testing.T) {
	cache, err := newRedisNonceReplayCache(&redisCommandsStub{})
	if err != nil {
		t.Fatal(err)
	}
	var zero [sha256.Size]byte
	if _, err := cache.Seen(
		context.Background(),
		testAPIKeyID,
		zero,
	); !errors.Is(err, ErrInvalidReplayCacheArgument) {
		t.Fatalf("Seen error=%v", err)
	}
	hash := sha256.Sum256([]byte("nonce"))
	if err := cache.Remember(
		context.Background(),
		testAPIKeyID,
		hash,
		time.Time{},
	); !errors.Is(err, ErrInvalidReplayCacheArgument) {
		t.Fatalf("Remember error=%v", err)
	}
}
