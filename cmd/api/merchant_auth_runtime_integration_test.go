package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const (
	merchantAuthIntegrationBody           = "{}"
	merchantAuthIntegrationPermission     = "payment_intent.create"
	merchantAuthIntegrationRedisKeyPrefix = "w2cpay_api_nonce:v1:"
	merchantAuthIntegrationRedisKeyDomain = "w2cpay-api-nonce-cache-key-v1\x00"
)

type merchantAuthIntegrationFixture struct {
	currencyID string
	merchantID string
	storeID    string
	apiKeyID   string
	issuanceID string
	keyID      string
	secret     []byte
}

type merchantAuthIntegrationRequest struct {
	keyID          string
	timestamp      int64
	nonce          string
	idempotencyKey string
	signature      string
}

type merchantAuthIntegrationConcurrentResult struct {
	status int
	err    error
}

func TestMerchantAuthRuntimeHTTPPostgresRedisEndToEnd(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	apiURL := os.Getenv("W2CPAY_TEST_DATABASE_API_URL")
	redisAddress := os.Getenv("W2CPAY_TEST_REDIS_ADDR")
	if adminURL == "" || apiURL == "" || redisAddress == "" {
		t.Skip(
			"W2CPAY_TEST_DATABASE_ADMIN_URL, " +
				"W2CPAY_TEST_DATABASE_API_URL, and " +
				"W2CPAY_TEST_REDIS_ADDR are required",
		)
	}

	testCtx, cancel := context.WithTimeout(
		context.Background(),
		90*time.Second,
	)
	defer cancel()

	adminPool := openMerchantAuthIntegrationPool(
		t,
		testCtx,
		adminURL,
		"administrator",
	)
	apiPool := openMerchantAuthIntegrationPool(
		t,
		testCtx,
		apiURL,
		"API runtime",
	)

	redisClient := goredis.NewClient(&goredis.Options{
		Addr:         redisAddress,
		DialTimeout:  3 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	t.Cleanup(func() {
		if err := redisClient.Close(); err != nil {
			t.Errorf("close merchant authentication Redis client: %v", err)
		}
	})
	if err := redisClient.Ping(testCtx).Err(); err != nil {
		t.Fatalf("ping merchant authentication Redis dependency: %v", err)
	}

	testServer := httptest.NewUnstartedServer(http.NotFoundHandler())
	clientIP := merchantAuthIntegrationListenerIP(t, testServer.Listener)

	keyEncryptionKey := make([]byte, apikey.SecretEncryptionKeySize)
	if _, err := io.ReadFull(rand.Reader, keyEncryptionKey); err != nil {
		t.Fatalf("generate API key KEK: %v", err)
	}
	keyring, err := apikey.NewSecretKeyring(
		map[int32][]byte{1: keyEncryptionKey},
		1,
	)
	wipeMerchantAuthIntegrationBytes(keyEncryptionKey)
	if err != nil {
		t.Fatalf("construct API key Secret keyring: %v", err)
	}
	t.Cleanup(func() {
		if err := keyring.Close(); err != nil {
			t.Errorf("close API key Secret keyring: %v", err)
		}
	})

	fixture := seedMerchantAuthIntegrationFixture(
		t,
		testCtx,
		adminPool,
		keyring,
	)
	t.Cleanup(func() {
		wipeMerchantAuthIntegrationBytes(fixture.secret)
	})

	var redisKeysMu sync.Mutex
	redisKeys := make(map[string]struct{})
	rememberRedisKey := func(nonce string) string {
		key := merchantAuthIntegrationRedisKey(
			fixture.apiKeyID,
			nonce,
		)
		redisKeysMu.Lock()
		redisKeys[key] = struct{}{}
		redisKeysMu.Unlock()
		return key
	}

	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			15*time.Second,
		)
		defer cleanupCancel()

		redisKeysMu.Lock()
		keys := make([]string, 0, len(redisKeys))
		for key := range redisKeys {
			keys = append(keys, key)
		}
		redisKeysMu.Unlock()
		if len(keys) != 0 {
			if err := redisClient.Del(cleanupCtx, keys...).Err(); err != nil {
				t.Errorf(
					"delete merchant authentication Redis keys: %v",
					err,
				)
			}
		}
		cleanupMerchantAuthIntegrationFixture(
			t,
			cleanupCtx,
			adminPool,
			fixture,
		)
	})

	runtime, err := newMerchantAuthRuntime(
		apiPool,
		redisClient,
		keyring,
		3*time.Second,
	)
	if err != nil {
		t.Fatalf("construct merchant authentication runtime: %v", err)
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.RedirectTrailingSlash = false
	router.RedirectFixedPath = false
	router.RemoveExtraSlash = false
	router.UseRawPath = true
	router.UnescapePathValues = false
	if err := router.SetTrustedProxies(nil); err != nil {
		t.Fatalf("disable trusted proxies for integration client: %v", err)
	}
	if err := RegisterMerchantAuthRoutes(
		router,
		runtime.handlers,
	); err != nil {
		t.Fatalf("register merchant authentication routes: %v", err)
	}
	testServer.Config.Handler = router
	testServer.StartTLS()
	t.Cleanup(testServer.Close)

	client := testServer.Client()
	target := testServer.URL + MerchantAPIAuthProbePath

	t.Run("valid request and PostgreSQL replay floor", func(t *testing.T) {
		nonce := merchantAuthIntegrationNonce("valid-replay")
		redisKey := rememberRedisKey(nonce)
		request := newMerchantAuthIntegrationRequest(
			fixture,
			time.Now().Unix(),
			nonce,
			"merchant-auth-valid-replay",
		)

		requireMerchantAuthIntegrationSuccess(
			t,
			client,
			target,
			request,
		)
		requireMerchantAuthIntegrationRedisExists(
			t,
			testCtx,
			redisClient,
			redisKey,
			true,
		)
		requireMerchantAuthIntegrationNonceCount(
			t,
			testCtx,
			adminPool,
			fixture.apiKeyID,
			nonce,
			1,
		)

		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusUnauthorized,
		)

		deleted, err := redisClient.Del(testCtx, redisKey).Result()
		if err != nil {
			t.Fatalf("delete exact replay cache key: %v", err)
		}
		if deleted != 1 {
			t.Fatalf(
				"deleted exact replay cache keys = %d; want 1",
				deleted,
			)
		}
		requireMerchantAuthIntegrationRedisExists(
			t,
			testCtx,
			redisClient,
			redisKey,
			false,
		)

		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusUnauthorized,
		)
		requireMerchantAuthIntegrationRedisExists(
			t,
			testCtx,
			redisClient,
			redisKey,
			true,
		)
		requireMerchantAuthIntegrationNonceCount(
			t,
			testCtx,
			adminPool,
			fixture.apiKeyID,
			nonce,
			1,
		)
	})

	t.Run("wrong signature does not consume nonce", func(t *testing.T) {
		nonce := merchantAuthIntegrationNonce("wrong-signature")
		rememberRedisKey(nonce)
		request := newMerchantAuthIntegrationRequest(
			fixture,
			time.Now().Unix(),
			nonce,
			"merchant-auth-wrong-signature",
		)
		request.signature = "v1=" + strings.Repeat("0", sha256.Size*2)

		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusUnauthorized,
		)
		requireMerchantAuthIntegrationNonceCount(
			t,
			testCtx,
			adminPool,
			fixture.apiKeyID,
			nonce,
			0,
		)

		request.signature = merchantAuthIntegrationSignature(
			fixture.secret,
			request.timestamp,
			request.nonce,
		)
		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusOK,
		)
	})

	t.Run("expired timestamp does not consume nonce", func(t *testing.T) {
		nonce := merchantAuthIntegrationNonce("expired-timestamp")
		rememberRedisKey(nonce)
		request := newMerchantAuthIntegrationRequest(
			fixture,
			time.Now().Add(-10*time.Minute).Unix(),
			nonce,
			"merchant-auth-expired-timestamp",
		)

		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusUnauthorized,
		)
		requireMerchantAuthIntegrationNonceCount(
			t,
			testCtx,
			adminPool,
			fixture.apiKeyID,
			nonce,
			0,
		)

		request.timestamp = time.Now().Unix()
		request.signature = merchantAuthIntegrationSignature(
			fixture.secret,
			request.timestamp,
			request.nonce,
		)
		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusOK,
		)
	})

	t.Run("ineligible parent does not consume nonce", func(t *testing.T) {
		nonce := merchantAuthIntegrationNonce("parent-ineligible")
		rememberRedisKey(nonce)
		request := newMerchantAuthIntegrationRequest(
			fixture,
			time.Now().Unix(),
			nonce,
			"merchant-auth-parent-ineligible",
		)

		if _, err := adminPool.Exec(testCtx, `
			UPDATE merchant.merchants
			SET status = 'DISABLED', updated_at = clock_timestamp()
			WHERE id = $1::uuid
		`, fixture.merchantID); err != nil {
			t.Fatalf("disable fixture Merchant: %v", err)
		}
		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusUnauthorized,
		)
		requireMerchantAuthIntegrationNonceCount(
			t,
			testCtx,
			adminPool,
			fixture.apiKeyID,
			nonce,
			0,
		)

		if _, err := adminPool.Exec(testCtx, `
			UPDATE merchant.merchants
			SET status = 'ACTIVE', updated_at = clock_timestamp()
			WHERE id = $1::uuid
		`, fixture.merchantID); err != nil {
			t.Fatalf("restore fixture Merchant: %v", err)
		}
		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusOK,
		)
	})

	t.Run("ineligible source IP does not consume nonce", func(t *testing.T) {
		nonce := merchantAuthIntegrationNonce("ip-ineligible")
		rememberRedisKey(nonce)
		request := newMerchantAuthIntegrationRequest(
			fixture,
			time.Now().Unix(),
			nonce,
			"merchant-auth-ip-ineligible",
		)
		ruleID := newMerchantAuthIntegrationID(t)
		mismatchingCIDR := "203.0.113.0/24"
		if clientIP.Is6() {
			mismatchingCIDR = "2001:db8::/32"
		}
		if _, err := adminPool.Exec(testCtx, `
			INSERT INTO merchant.store_ip_rules (
				id, store_id, cidr, action, description
			)
			VALUES (
				$1::uuid, $2::uuid, $3::cidr, 'ALLOW',
				'merchant authentication integration mismatch'
			)
		`, ruleID, fixture.storeID, mismatchingCIDR); err != nil {
			t.Fatalf("insert mismatching Store IP rule: %v", err)
		}
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)
			defer cleanupCancel()
			_, _ = adminPool.Exec(cleanupCtx, `
				DELETE FROM merchant.store_ip_rules
				WHERE id = $1::uuid
			`, ruleID)
		})

		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusUnauthorized,
		)
		requireMerchantAuthIntegrationNonceCount(
			t,
			testCtx,
			adminPool,
			fixture.apiKeyID,
			nonce,
			0,
		)

		if _, err := adminPool.Exec(testCtx, `
			DELETE FROM merchant.store_ip_rules
			WHERE id = $1::uuid
		`, ruleID); err != nil {
			t.Fatalf("delete mismatching Store IP rule: %v", err)
		}
		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusOK,
		)
	})

	t.Run("unknown key is rejected", func(t *testing.T) {
		nonce := merchantAuthIntegrationNonce("unknown-key")
		request := newMerchantAuthIntegrationRequest(
			fixture,
			time.Now().Unix(),
			nonce,
			"merchant-auth-unknown-key",
		)
		request.keyID = merchantAuthIntegrationKeyID(
			fixture.apiKeyID + "-unknown",
		)
		request.signature = merchantAuthIntegrationSignature(
			fixture.secret,
			request.timestamp,
			request.nonce,
		)

		requireMerchantAuthIntegrationStatus(
			t,
			client,
			target,
			request,
			http.StatusUnauthorized,
		)
		requireMerchantAuthIntegrationNonceCount(
			t,
			testCtx,
			adminPool,
			fixture.apiKeyID,
			nonce,
			0,
		)
	})

	t.Run("concurrent same nonce has exactly one success", func(t *testing.T) {
		const requestCount = 16

		nonce := merchantAuthIntegrationNonce("concurrent")
		rememberRedisKey(nonce)
		request := newMerchantAuthIntegrationRequest(
			fixture,
			time.Now().Unix(),
			nonce,
			"merchant-auth-concurrent",
		)
		start := make(chan struct{})
		results := make(
			chan merchantAuthIntegrationConcurrentResult,
			requestCount,
		)
		var waitGroup sync.WaitGroup
		waitGroup.Add(requestCount)
		for range requestCount {
			go func() {
				defer waitGroup.Done()
				<-start
				status, body, err := doMerchantAuthIntegrationRequest(
					testCtx,
					client,
					target,
					request,
				)
				if err != nil {
					results <- merchantAuthIntegrationConcurrentResult{
						err: err,
					}
					return
				}
				if status != http.StatusOK &&
					status != http.StatusUnauthorized {
					results <- merchantAuthIntegrationConcurrentResult{
						err: fmt.Errorf(
							"concurrent status = %d, body = %s",
							status,
							body,
						),
					}
					return
				}
				results <- merchantAuthIntegrationConcurrentResult{
					status: status,
				}
			}()
		}
		close(start)
		waitGroup.Wait()
		close(results)

		successes := 0
		unauthorized := 0
		for result := range results {
			if result.err != nil {
				t.Fatal(result.err)
			}
			switch result.status {
			case http.StatusOK:
				successes++
			case http.StatusUnauthorized:
				unauthorized++
			default:
				t.Fatalf(
					"concurrent result unexpectedly omitted status: %d",
					result.status,
				)
			}
		}
		if successes != 1 || unauthorized != requestCount-1 {
			t.Fatalf(
				"concurrent results: success=%d unauthorized=%d; want 1/%d",
				successes,
				unauthorized,
				requestCount-1,
			)
		}
		requireMerchantAuthIntegrationNonceCount(
			t,
			testCtx,
			adminPool,
			fixture.apiKeyID,
			nonce,
			1,
		)
	})
}

func seedMerchantAuthIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	keyring *apikey.SecretKeyring,
) merchantAuthIntegrationFixture {
	t.Helper()

	fixture := merchantAuthIntegrationFixture{
		currencyID: newMerchantAuthIntegrationID(t),
		merchantID: newMerchantAuthIntegrationID(t),
		storeID:    newMerchantAuthIntegrationID(t),
		apiKeyID:   newMerchantAuthIntegrationID(t),
		issuanceID: newMerchantAuthIntegrationID(t),
	}
	suffix := strings.ReplaceAll(fixture.merchantID, "-", "")
	fixture.keyID = merchantAuthIntegrationKeyID(fixture.apiKeyID)

	issued, err := keyring.Issue(apikey.SecretBinding{
		MerchantID: fixture.merchantID,
		StoreID:    fixture.storeID,
		APIKeyID:   fixture.apiKeyID,
		KeyID:      fixture.keyID,
	})
	if err != nil {
		t.Fatalf("issue persisted merchant API Secret: %v", err)
	}
	defer issued.Wipe()
	fixture.secret = bytes.Clone(issued.Secret)

	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin merchant authentication fixture: %v", err)
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()

	if _, err := transaction.Exec(ctx, `
		INSERT INTO pricing.currencies (
			id, code, kind, name, display_decimals, calculation_decimals
		)
		VALUES (
			$1::uuid, $2, 'CRYPTO',
			'Merchant authentication integration currency', 6, 18
		)
	`, fixture.currencyID, "MA"+strings.ToUpper(suffix[:18])); err != nil {
		t.Fatalf("insert merchant authentication currency: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO merchant.merchants (
			id, merchant_no, name, status, timezone,
			default_pricing_currency_id
		)
		VALUES (
			$1::uuid, $2,
			'Merchant Authentication Integration Merchant',
			'ACTIVE', 'UTC', $3::uuid
		)
	`,
		fixture.merchantID,
		"m_auth_"+suffix[:20],
		fixture.currencyID,
	); err != nil {
		t.Fatalf("insert merchant authentication Merchant: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO merchant.stores (
			id, merchant_id, store_no, name, domain, status,
			default_pricing_currency_id
		)
		VALUES (
			$1::uuid, $2::uuid, $3,
			'Merchant Authentication Integration Store',
			$4, 'ACTIVE', $5::uuid
		)
	`,
		fixture.storeID,
		fixture.merchantID,
		"s_auth_"+suffix[:20],
		"s-"+suffix[:20]+".example.invalid",
		fixture.currencyID,
	); err != nil {
		t.Fatalf("insert merchant authentication Store: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO merchant.api_keys (
			id, issuance_id, merchant_id, store_id, key_id,
			secret_envelope_version, secret_ciphertext, secret_nonce,
			secret_key_version, secret_hash, secret_fingerprint,
			permissions, allowed_ips, status
		)
		VALUES (
			$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5,
			$6, $7, $8, $9, $10, $11,
			ARRAY[$12]::text[], '{}'::cidr[], 'ACTIVE'
		)
	`,
		fixture.apiKeyID,
		fixture.issuanceID,
		fixture.merchantID,
		fixture.storeID,
		fixture.keyID,
		issued.Envelope.EnvelopeVersion,
		issued.Envelope.Ciphertext,
		issued.Envelope.Nonce,
		issued.Envelope.KeyVersion,
		issued.SecretHash,
		issued.SecretFingerprint,
		merchantAuthIntegrationPermission,
	); err != nil {
		t.Fatalf("insert merchant authentication API Key: %v", err)
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit merchant authentication fixture: %v", err)
	}
	return fixture
}

func cleanupMerchantAuthIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	fixture merchantAuthIntegrationFixture,
) {
	t.Helper()

	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		t.Errorf("begin merchant authentication cleanup: %v", err)
		return
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()

	for _, cleanup := range []struct {
		name  string
		query string
		value string
	}{
		{
			name: "API Nonces",
			query: `
				DELETE FROM auth.api_nonces
				WHERE api_key_id = $1::uuid
			`,
			value: fixture.apiKeyID,
		},
		{
			name: "Store IP rules",
			query: `
				DELETE FROM merchant.store_ip_rules
				WHERE store_id = $1::uuid
			`,
			value: fixture.storeID,
		},
		{
			name: "API Key",
			query: `
				DELETE FROM merchant.api_keys
				WHERE id = $1::uuid
			`,
			value: fixture.apiKeyID,
		},
		{
			name: "Store",
			query: `
				DELETE FROM merchant.stores
				WHERE id = $1::uuid
			`,
			value: fixture.storeID,
		},
		{
			name: "Merchant",
			query: `
				DELETE FROM merchant.merchants
				WHERE id = $1::uuid
			`,
			value: fixture.merchantID,
		},
		{
			name: "currency",
			query: `
				DELETE FROM pricing.currencies
				WHERE id = $1::uuid
			`,
			value: fixture.currencyID,
		},
	} {
		if _, err := transaction.Exec(ctx, cleanup.query, cleanup.value); err != nil {
			t.Errorf(
				"delete merchant authentication %s: %v",
				cleanup.name,
				err,
			)
			return
		}
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Errorf("commit merchant authentication cleanup: %v", err)
	}
}

func openMerchantAuthIntegrationPool(
	t *testing.T,
	ctx context.Context,
	databaseURL string,
	label string,
) *pgxpool.Pool {
	t.Helper()

	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatalf("parse %s database URL: %v", label, err)
	}
	config.MaxConns = 20
	config.MinConns = 0
	config.MaxConnLifetime = 2 * time.Minute
	config.MaxConnIdleTime = 30 * time.Second
	config.HealthCheckPeriod = 10 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("open %s database pool: %v", label, err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping %s database: %v", label, err)
	}
	return pool
}

func newMerchantAuthIntegrationRequest(
	fixture merchantAuthIntegrationFixture,
	timestamp int64,
	nonce string,
	idempotencyKey string,
) merchantAuthIntegrationRequest {
	return merchantAuthIntegrationRequest{
		keyID:          fixture.keyID,
		timestamp:      timestamp,
		nonce:          nonce,
		idempotencyKey: idempotencyKey,
		signature: merchantAuthIntegrationSignature(
			fixture.secret,
			timestamp,
			nonce,
		),
	}
}

func merchantAuthIntegrationSignature(
	secret []byte,
	timestamp int64,
	nonce string,
) string {
	bodyHash := sha256.Sum256([]byte(merchantAuthIntegrationBody))
	signingString := fmt.Sprintf(
		"%s\n%s\n%d\n%s\n%s",
		http.MethodPost,
		MerchantAPIAuthProbePath,
		timestamp,
		nonce,
		hex.EncodeToString(bodyHash[:]),
	)
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, signingString)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

func requireMerchantAuthIntegrationSuccess(
	t *testing.T,
	client *http.Client,
	target string,
	request merchantAuthIntegrationRequest,
) {
	t.Helper()

	requestCtx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()
	status, body, header, err := doMerchantAuthIntegrationDetailedRequest(
		requestCtx,
		client,
		target,
		request,
	)
	if err != nil {
		t.Fatalf("perform successful merchant authentication request: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf(
			"merchant authentication status = %d, body = %s; want %d",
			status,
			body,
			http.StatusOK,
		)
	}
	if string(body) != merchantAPIProbeSuccess {
		t.Fatalf(
			"merchant authentication success body = %q; want %q",
			body,
			merchantAPIProbeSuccess,
		)
	}
	if header.Get("Cache-Control") != "no-store" {
		t.Fatalf(
			"merchant authentication Cache-Control = %q; want no-store",
			header.Get("Cache-Control"),
		)
	}
	if header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf(
			"merchant authentication X-Content-Type-Options = %q; "+
				"want nosniff",
			header.Get("X-Content-Type-Options"),
		)
	}
}

func requireMerchantAuthIntegrationStatus(
	t *testing.T,
	client *http.Client,
	target string,
	request merchantAuthIntegrationRequest,
	expected int,
) {
	t.Helper()

	requestCtx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()
	status, body, err := doMerchantAuthIntegrationRequest(
		requestCtx,
		client,
		target,
		request,
	)
	if err != nil {
		t.Fatalf("perform merchant authentication request: %v", err)
	}
	if status != expected {
		t.Fatalf(
			"merchant authentication status = %d, body = %s; want %d",
			status,
			body,
			expected,
		)
	}
}

func doMerchantAuthIntegrationRequest(
	ctx context.Context,
	client *http.Client,
	target string,
	input merchantAuthIntegrationRequest,
) (int, []byte, error) {
	status, body, _, err := doMerchantAuthIntegrationDetailedRequest(
		ctx,
		client,
		target,
		input,
	)
	return status, body, err
}

func doMerchantAuthIntegrationDetailedRequest(
	ctx context.Context,
	client *http.Client,
	target string,
	input merchantAuthIntegrationRequest,
) (int, []byte, http.Header, error) {
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		target,
		strings.NewReader(merchantAuthIntegrationBody),
	)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("construct request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-API-Key", input.keyID)
	request.Header.Set("X-Timestamp", fmt.Sprintf("%d", input.timestamp))
	request.Header.Set("X-Nonce", input.nonce)
	request.Header.Set("X-Signature", input.signature)
	request.Header.Set("Idempotency-Key", input.idempotencyKey)

	response, err := client.Do(request)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("send request: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read response: %w", err)
	}
	return response.StatusCode, body, response.Header.Clone(), nil
}

func requireMerchantAuthIntegrationNonceCount(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	apiKeyID string,
	nonce string,
	expected int,
) {
	t.Helper()

	nonceHash := sha256.Sum256([]byte(nonce))
	var count int
	if err := adminPool.QueryRow(ctx, `
		SELECT count(*)::integer
		FROM auth.api_nonces
		WHERE api_key_id = $1::uuid
		  AND nonce_hash = $2::bytea
	`, apiKeyID, nonceHash[:]).Scan(&count); err != nil {
		t.Fatalf("count authoritative API Nonce evidence: %v", err)
	}
	if count != expected {
		t.Fatalf(
			"authoritative API Nonce count = %d; want %d",
			count,
			expected,
		)
	}
}

func requireMerchantAuthIntegrationRedisExists(
	t *testing.T,
	ctx context.Context,
	redisClient *goredis.Client,
	key string,
	expected bool,
) {
	t.Helper()

	count, err := redisClient.Exists(ctx, key).Result()
	if err != nil {
		t.Fatalf("query exact replay cache key: %v", err)
	}
	if (count == 1) != expected {
		t.Fatalf(
			"exact replay cache key count = %d; existence want %t",
			count,
			expected,
		)
	}
}

func merchantAuthIntegrationRedisKey(
	apiKeyID string,
	nonce string,
) string {
	nonceHash := sha256.Sum256([]byte(nonce))
	hasher := sha256.New()
	_, _ = io.WriteString(hasher, merchantAuthIntegrationRedisKeyDomain)
	_, _ = io.WriteString(hasher, apiKeyID)
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(nonceHash[:])
	return merchantAuthIntegrationRedisKeyPrefix +
		base64.RawURLEncoding.EncodeToString(hasher.Sum(nil))
}

func merchantAuthIntegrationNonce(label string) string {
	value := sha256.Sum256([]byte("w2cpay-merchant-auth-integration/" + label))
	return base64.RawURLEncoding.EncodeToString(value[:])
}

func merchantAuthIntegrationKeyID(label string) string {
	value := sha256.Sum256([]byte("w2cpay-merchant-key-id/" + label))
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).
		EncodeToString(value[:20])
	return "w2c_pk_live_" + strings.ToLower(encoded)
}

func merchantAuthIntegrationListenerIP(
	t *testing.T,
	listener net.Listener,
) netip.Addr {
	t.Helper()

	host, _, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("split integration listener address: %v", err)
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		t.Fatalf("parse integration listener address: %v", err)
	}
	address = address.Unmap()
	if !address.IsValid() ||
		address.IsUnspecified() ||
		address.Zone() != "" {
		t.Fatalf("invalid integration listener address: %q", address)
	}
	return address
}

func newMerchantAuthIntegrationID(t *testing.T) string {
	t.Helper()

	value, err := id.NewUUIDv7()
	if err != nil {
		t.Fatalf("generate merchant authentication UUIDv7: %v", err)
	}
	return value
}

func wipeMerchantAuthIntegrationBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
