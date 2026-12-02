package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

func TestNewAdminAuthRuntimeOwnsSecretMaterialAfterConfigWipe(t *testing.T) {
	cfg := validAdminAuthRuntimeConfig()
	pool := disconnectedAdminAuthTestPool(t)
	redisClient := goredis.NewClient(&goredis.Options{
		Addr: "127.0.0.1:1",
	})
	t.Cleanup(func() { _ = redisClient.Close() })

	runtime, err := newAdminAuthRuntime(
		cfg,
		pool,
		pool,
		redisClient,
	)
	if err != nil {
		t.Fatalf("newAdminAuthRuntime() error = %v", err)
	}
	accessTokens := runtime.accessTokens
	mfaSecrets := runtime.mfaSecrets
	browser := runtime.browser
	t.Cleanup(func() { _ = runtime.Close() })

	for name, handler := range map[string]any{
		"csrf":    runtime.handlers.CSRF,
		"login":   runtime.handlers.Login,
		"mfa":     runtime.handlers.MFA,
		"refresh": runtime.handlers.Refresh,
		"logout":  runtime.handlers.Logout,
		"access":  runtime.protected.Authenticate,
		"me":      runtime.protected.Me,
		"browser": browser,
	} {
		if handler == nil {
			t.Fatalf("%s handler is nil", name)
		}
	}

	cfg.WipeSecrets()
	for _, secret := range [][]byte{
		cfg.Secrets.JWTSigningKey,
		cfg.Secrets.ConfigEncryptionKey,
		cfg.Secrets.AuthRateLimitKey,
	} {
		if secret != nil {
			t.Fatal("configuration retained a secret after WipeSecrets")
		}
	}

	subject, err := id.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := id.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	tokenID, err := id.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := accessTokens.Issue(auth.AccessTokenIdentity{
		Subject:   subject,
		SessionID: sessionID,
		TokenID:   tokenID,
	}); err != nil {
		t.Fatalf("access manager did not retain its private key copy: %v", err)
	}

	methodID, err := id.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := bytes.Repeat([]byte{0x42}, 20)
	envelope, err := mfaSecrets.Encrypt(
		plaintext,
		auth.MFASecretBinding{
			UserID:      subject,
			MFAMethodID: methodID,
		},
	)
	if err != nil {
		t.Fatalf("MFA manager did not retain its derived key: %v", err)
	}
	decrypted, err := mfaSecrets.Decrypt(
		envelope,
		auth.MFASecretBinding{
			UserID:      subject,
			MFAMethodID: methodID,
		},
	)
	if err != nil {
		t.Fatalf("decrypt after config wipe: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatal("decrypted MFA secret mismatch")
	}
	for index := range decrypted {
		decrypted[index] = 0
	}
	for index := range envelope.Ciphertext {
		envelope.Ciphertext[index] = 0
	}
	for index := range envelope.Nonce {
		envelope.Nonce[index] = 0
	}
	for index := range plaintext {
		plaintext[index] = 0
	}

	if err := runtime.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := runtime.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if runtime.handlers != (AdminAuthHTTPHandlers{}) {
		t.Fatal("Close retained HTTP handlers")
	}
	if runtime.protected.Authenticate != nil ||
		runtime.protected.Me != nil {
		t.Fatal("Close retained protected HTTP handlers")
	}
	if runtime.browser != nil {
		t.Fatal("Close retained browser security policy")
	}
	if _, _, err := accessTokens.Issue(auth.AccessTokenIdentity{
		Subject:   subject,
		SessionID: sessionID,
		TokenID:   tokenID,
	}); !errors.Is(err, auth.ErrAccessTokenManagerClosed) {
		t.Fatalf("access manager after Close error = %v", err)
	}
	if _, err := mfaSecrets.Encrypt(
		bytes.Repeat([]byte{0x55}, 20),
		auth.MFASecretBinding{
			UserID:      subject,
			MFAMethodID: methodID,
		},
	); !errors.Is(err, auth.ErrMFASecretManagerClosed) {
		t.Fatalf("MFA manager after Close error = %v", err)
	}
}

func TestNewAdminAuthRuntimeRejectsInvalidComposition(t *testing.T) {
	cfg := validAdminAuthRuntimeConfig()
	pool := disconnectedAdminAuthTestPool(t)
	redisClient := goredis.NewClient(&goredis.Options{
		Addr: "127.0.0.1:1",
	})
	t.Cleanup(func() { _ = redisClient.Close() })

	testCases := []struct {
		name     string
		cfg      config.Config
		apiPool  *pgxpool.Pool
		authPool *pgxpool.Pool
		redis    *goredis.Client
	}{
		{name: "wrong component", cfg: func() config.Config {
			invalid := cfg
			invalid.Component = config.ComponentWorker
			return invalid
		}(), apiPool: pool, authPool: pool, redis: redisClient},
		{
			name:     "nil API pool",
			cfg:      cfg,
			authPool: pool,
			redis:    redisClient,
		},
		{
			name:    "nil auth pool",
			cfg:     cfg,
			apiPool: pool,
			redis:   redisClient,
		},
		{
			name:     "nil redis",
			cfg:      cfg,
			apiPool:  pool,
			authPool: pool,
		},
		{name: "short JWT key", cfg: func() config.Config {
			invalid := cfg
			invalid.Secrets.JWTSigningKey = []byte("short")
			return invalid
		}(), apiPool: pool, authPool: pool, redis: redisClient},
		{name: "missing MFA key version", cfg: func() config.Config {
			invalid := cfg
			invalid.MFA.ActiveSecretKeyVersion = 0
			return invalid
		}(), apiPool: pool, authPool: pool, redis: redisClient},
		{name: "unsupported MFA key version", cfg: func() config.Config {
			invalid := cfg
			invalid.MFA.ActiveSecretKeyVersion = 2
			return invalid
		}(), apiPool: pool, authPool: pool, redis: redisClient},
		{name: "session shorter than refresh", cfg: func() config.Config {
			invalid := cfg
			invalid.AdminAuth.SessionTTL = time.Hour
			return invalid
		}(), apiPool: pool, authPool: pool, redis: redisClient},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			runtime, err := newAdminAuthRuntime(
				testCase.cfg,
				testCase.apiPool,
				testCase.authPool,
				testCase.redis,
			)
			if runtime != nil || !errors.Is(err, ErrInvalidAdminAuthRuntime) {
				t.Fatalf("runtime = %#v, error = %v", runtime, err)
			}
		})
	}
}

func validAdminAuthRuntimeConfig() config.Config {
	return config.Config{
		Component:         config.ComponentAPI,
		DependencyTimeout: 3 * time.Second,
		Secrets: config.SecretsConfig{
			JWTSigningKey:       bytes.Repeat([]byte{0x11}, 32),
			ConfigEncryptionKey: bytes.Repeat([]byte{0x22}, 32),
			AuthRateLimitKey:    bytes.Repeat([]byte{0x33}, 32),
		},
		MFA: config.MFAConfig{
			ActiveSecretKeyVersion: 1,
		},
		AdminAuth: config.AdminAuthConfig{
			AllowedOrigins: []string{"https://admin.example.test"},
			AccessTTL:      10 * time.Minute,
			RefreshTTL:     24 * time.Hour,
			SessionTTL:     24 * time.Hour,
			Issuer:         config.AdminAccessTokenIssuer,
			Audience:       config.AdminAccessTokenAudience,
		},
	}
}

func disconnectedAdminAuthTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(
		context.Background(),
		"postgres://test:test@127.0.0.1:1/test?sslmode=disable",
	)
	if err != nil {
		t.Fatalf("pgxpool.New() error = %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}
