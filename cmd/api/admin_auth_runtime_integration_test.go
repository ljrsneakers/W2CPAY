package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const adminAuthHTTPIntegrationUserAgent = "w2cpay-admin-auth-integration/1"

func TestAdminAuthRuntimeHTTPPostgresRedisEndToEnd(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	apiURL := os.Getenv("W2CPAY_TEST_DATABASE_API_URL")
	authURL := os.Getenv("W2CPAY_TEST_DATABASE_AUTH_URL")
	redisAddress := os.Getenv("W2CPAY_TEST_REDIS_ADDR")
	if adminURL == "" ||
		apiURL == "" ||
		authURL == "" ||
		redisAddress == "" {
		t.Skip(
			"W2CPAY_TEST_DATABASE_ADMIN_URL, " +
				"W2CPAY_TEST_DATABASE_API_URL, " +
				"W2CPAY_TEST_DATABASE_AUTH_URL, and " +
				"W2CPAY_TEST_REDIS_ADDR are required",
		)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	adminPool := openAdminAuthHTTPIntegrationPool(t, ctx, adminURL)
	apiPool := openAdminAuthHTTPIntegrationPool(t, ctx, apiURL)
	authPool := openAdminAuthHTTPIntegrationPool(t, ctx, authURL)
	assertAdminAuthHTTPIntegrationDatabaseBoundary(
		t,
		ctx,
		adminPool,
		apiPool,
		authPool,
	)

	redisClient := goredis.NewClient(&goredis.Options{
		Addr:         redisAddress,
		DialTimeout:  3 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	t.Cleanup(func() { _ = redisClient.Close() })
	if err := redisClient.Ping(ctx).Err(); err != nil {
		t.Fatalf("ping Redis integration dependency: %v", err)
	}

	testServer := httptest.NewUnstartedServer(http.NotFoundHandler())
	origin := "https://" + testServer.Listener.Addr().String()
	clientIP := adminAuthHTTPIntegrationListenerIP(t, testServer.Listener)

	cfg := newAdminAuthHTTPIntegrationConfig(t, origin)
	rateLimitKey := bytes.Clone(cfg.Secrets.AuthRateLimitKey)
	t.Cleanup(func() { wipeAdminAuthHTTPIntegrationBytes(rateLimitKey) })

	fixture := seedAdminAuthHTTPIntegrationFixture(
		t,
		ctx,
		adminPool,
		cfg.Secrets.ConfigEncryptionKey,
		cfg.MFA.ActiveSecretKeyVersion,
	)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			15*time.Second,
		)
		defer cleanupCancel()
		cleanupAdminAuthHTTPIntegrationFixture(
			t,
			cleanupCtx,
			adminPool,
			fixture.userID,
		)
	})
	t.Cleanup(func() {
		wipeAdminAuthHTTPIntegrationBytes(fixture.totpSecret)
	})
	tenantFixture := seedAdminTenantHTTPIntegrationFixture(
		t,
		ctx,
		adminPool,
	)
	writeAuthFixture := seedAdminAuthHTTPIntegrationFixture(
		t,
		ctx,
		adminPool,
		cfg.Secrets.ConfigEncryptionKey,
		cfg.MFA.ActiveSecretKeyVersion,
	)
	mutationAuthFixtures := [3]adminAuthHTTPIntegrationFixture{}
	for index := range mutationAuthFixtures {
		mutationAuthFixtures[index] = seedAdminAuthHTTPIntegrationFixture(
			t,
			ctx,
			adminPool,
			cfg.Secrets.ConfigEncryptionKey,
			cfg.MFA.ActiveSecretKeyVersion,
		)
	}
	apiKeyAuthFixtures := [2]adminAuthHTTPIntegrationFixture{}
	for index := range apiKeyAuthFixtures {
		apiKeyAuthFixtures[index] = seedAdminAuthHTTPIntegrationFixture(
			t,
			ctx,
			adminPool,
			cfg.Secrets.ConfigEncryptionKey,
			cfg.MFA.ActiveSecretKeyVersion,
		)
	}
	t.Cleanup(func() {
		wipeAdminAuthHTTPIntegrationBytes(writeAuthFixture.totpSecret)
		for index := range mutationAuthFixtures {
			wipeAdminAuthHTTPIntegrationBytes(
				mutationAuthFixtures[index].totpSecret,
			)
		}
		for index := range apiKeyAuthFixtures {
			wipeAdminAuthHTTPIntegrationBytes(
				apiKeyAuthFixtures[index].totpSecret,
			)
		}
	})
	// Tenant command receipts, response snapshots, Audit rows, Step-up
	// evidence, and their referenced resources are deliberately immutable in
	// schema v20. This E2E therefore requires a disposable database and leaves
	// its write fixture intact for the database to destroy as one unit.

	redisKeys := adminAuthHTTPIntegrationLoginRateLimitKeys(
		rateLimitKey,
		fixture.username,
		clientIP,
	)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cleanupCancel()
		cleanupAdminAuthHTTPIntegrationRedisKeys(
			t,
			cleanupCtx,
			redisClient,
			redisKeys,
		)
	})

	runtime, err := newAdminAuthRuntime(
		cfg,
		apiPool,
		authPool,
		redisClient,
	)
	if err != nil {
		t.Fatalf("construct administrator authentication runtime: %v", err)
	}
	t.Cleanup(func() {
		if err := runtime.Close(); err != nil {
			t.Errorf("close administrator authentication runtime: %v", err)
		}
	})
	apiKeySecretKeyring, err := apikey.NewSecretKeyring(
		cfg.Secrets.APIKeyKEKs,
		cfg.APIKeySecrets.ActiveKEKVersion,
	)
	if err != nil {
		t.Fatalf("construct API key Secret keyring: %v", err)
	}
	t.Cleanup(func() {
		if err := apiKeySecretKeyring.Close(); err != nil {
			t.Errorf("close API key Secret keyring: %v", err)
		}
	})
	tenantRuntime, err := newAdminTenantRuntime(
		apiPool,
		runtime.protected.Authenticate,
		runtime.browser,
		cfg.DependencyTimeout,
		apiKeySecretKeyring,
	)
	if err != nil {
		t.Fatalf("construct administrator tenant runtime: %v", err)
	}
	cfg.WipeSecrets()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	if err := router.SetTrustedProxies(nil); err != nil {
		t.Fatalf("disable trusted proxies for direct integration client: %v", err)
	}
	if err := RegisterAdminAuthRoutes(router, runtime.handlers); err != nil {
		t.Fatalf("register administrator authentication routes: %v", err)
	}
	if err := RegisterAdminProtectedRoutes(
		router,
		runtime.protected,
	); err != nil {
		t.Fatalf("register administrator protected routes: %v", err)
	}
	if err := RegisterAdminStepUpRoutes(
		router,
		runtime.stepUp,
	); err != nil {
		t.Fatalf("register administrator step-up routes: %v", err)
	}
	if err := RegisterAdminTenantRoutes(
		router,
		tenantRuntime.handlers,
	); err != nil {
		t.Fatalf("register administrator tenant routes: %v", err)
	}
	testServer.Config.Handler = router
	testServer.StartTLS()
	t.Cleanup(testServer.Close)
	if testServer.URL != origin {
		t.Fatalf("test server origin changed from %q to %q", origin, testServer.URL)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create browser cookie jar: %v", err)
	}
	browserClient := testServer.Client()
	browserClient.Jar = jar
	browserClient.Timeout = 15 * time.Second
	bareClient := &http.Client{
		Transport: browserClient.Transport,
		Timeout:   15 * time.Second,
	}
	writeJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create tenant write browser cookie jar: %v", err)
	}
	writeBrowserClient := &http.Client{
		Transport: browserClient.Transport,
		Jar:       writeJar,
		Timeout:   15 * time.Second,
	}
	mutationBrowserClients := [3]*http.Client{}
	for index := range mutationBrowserClients {
		mutationJar, jarErr := cookiejar.New(nil)
		if jarErr != nil {
			t.Fatalf(
				"create tenant mutation browser cookie jar %d: %v",
				index+1,
				jarErr,
			)
		}
		mutationBrowserClients[index] = &http.Client{
			Transport: browserClient.Transport,
			Jar:       mutationJar,
			Timeout:   15 * time.Second,
		}
	}
	apiKeyBrowserClients := [2]*http.Client{}
	for index := range apiKeyBrowserClients {
		apiKeyJar, jarErr := cookiejar.New(nil)
		if jarErr != nil {
			t.Fatalf(
				"create API key lifecycle browser cookie jar %d: %v",
				index+1,
				jarErr,
			)
		}
		apiKeyBrowserClients[index] = &http.Client{
			Transport: browserClient.Transport,
			Jar:       apiKeyJar,
			Timeout:   15 * time.Second,
		}
	}
	apiKeyRateLimitKeys :=
		requireAdminAPIKeyHTTPIntegrationLifecycle(
			t,
			ctx,
			apiKeyBrowserClients,
			testServer.URL,
			origin,
			adminPool,
			rateLimitKey,
			clientIP,
			apiKeyAuthFixtures,
			tenantFixture,
			apiKeySecretKeyring,
		)
	writeResult := requireAdminTenantHTTPIntegrationWrites(
		t,
		ctx,
		writeBrowserClient,
		bareClient,
		testServer.URL,
		origin,
		adminPool,
		rateLimitKey,
		clientIP,
		writeAuthFixture,
		tenantFixture,
		mutationAuthFixtures,
		mutationBrowserClients,
	)
	redisKeys = append(redisKeys, apiKeyRateLimitKeys...)
	redisKeys = append(redisKeys, writeResult.rateLimitKeys...)

	csrfResponse := doAdminAuthHTTPIntegrationRequest(
		t,
		browserClient,
		http.MethodGet,
		testServer.URL+AdminAuthCSRFPath,
		origin,
		"",
		"",
		true,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		csrfResponse,
		http.StatusOK,
	)
	var csrfPayload struct {
		Token string `json:"token"`
	}
	decodeAdminAuthHTTPIntegrationJSON(t, csrfResponse.body, &csrfPayload)
	csrfCookie := requireAdminAuthHTTPIntegrationCookie(
		t,
		csrfResponse.response,
		auth.AdminCSRFCookieName,
	)
	requireAdminAuthHTTPIntegrationCookiePolicy(
		t,
		csrfCookie,
		false,
		false,
	)
	if csrfPayload.Token == "" || csrfCookie.Value != csrfPayload.Token {
		t.Fatal("CSRF bootstrap body and readable cookie do not match")
	}

	firstLogin := performAdminAuthHTTPIntegrationPasswordLogin(
		t,
		browserClient,
		testServer.URL,
		origin,
		csrfPayload.Token,
		fixture.username,
		fixture.password,
	)
	redisKeys = append(
		redisKeys,
		adminAuthHTTPIntegrationMFARateLimitKeys(
			rateLimitKey,
			firstLogin.preauthToken,
			clientIP,
		)...,
	)

	totp, err := auth.NewTOTP(auth.TOTPOptions{Window: 1})
	if err != nil {
		t.Fatalf("construct integration TOTP: %v", err)
	}
	firstCode, firstTimeStep, err := totp.Code(fixture.totpSecret)
	if err != nil {
		t.Fatalf("generate first TOTP code: %v", err)
	}
	wrongCode := adminAuthHTTPIntegrationWrongTOTPCode(
		t,
		totp,
		fixture.totpSecret,
	)
	wrongMFA := doAdminAuthHTTPIntegrationRequest(
		t,
		browserClient,
		http.MethodPost,
		testServer.URL+AdminAuthMFAPath,
		origin,
		csrfPayload.Token,
		`{"preauth_token":"`+firstLogin.preauthToken+
			`","code":"`+wrongCode+`"}`,
		false,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		wrongMFA,
		http.StatusUnauthorized,
	)
	for _, cookie := range wrongMFA.response.Cookies() {
		if cookie.Name == auth.AdminMFABindingCookieName {
			t.Fatal("durably retryable wrong TOTP unexpectedly changed binding cookie")
		}
	}
	browserURL, err := url.Parse(testServer.URL)
	if err != nil {
		t.Fatalf("parse integration server URL: %v", err)
	}
	bindingPreserved := false
	for _, cookie := range browserClient.Jar.Cookies(browserURL) {
		if cookie.Name == auth.AdminMFABindingCookieName &&
			cookie.Value == firstLogin.bindingToken {
			bindingPreserved = true
		}
	}
	if !bindingPreserved {
		t.Fatal("durably retryable wrong TOTP discarded browser binding")
	}
	assertAdminAuthHTTPIntegrationWrongTOTPRecorded(
		t,
		ctx,
		adminPool,
		firstLogin.preauthToken,
	)

	firstMFA := performAdminAuthHTTPIntegrationMFA(
		t,
		browserClient,
		testServer.URL,
		origin,
		csrfPayload.Token,
		firstLogin,
		firstCode,
	)
	if firstMFA.accessToken == "" {
		t.Fatal("MFA success did not return an access token")
	}
	unauthenticatedMe := doAdminAuthHTTPIntegrationRequest(
		t,
		browserClient,
		http.MethodGet,
		testServer.URL+AdminMePath,
		origin,
		"",
		"",
		false,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		unauthenticatedMe,
		http.StatusUnauthorized,
	)
	if unauthenticatedMe.response.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("unauthenticated /me response lacks Bearer challenge")
	}
	firstMe := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		browserClient,
		testServer.URL+AdminMePath,
		firstMFA.accessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(t, firstMe, http.StatusOK)
	requireAdminAuthHTTPIntegrationMeSnapshot(t, firstMe, fixture, true)
	requireAdminTenantHTTPIntegrationReads(
		t,
		browserClient,
		testServer.URL,
		firstMFA.accessToken,
		tenantFixture,
	)

	// Replaying the consumed pre-auth carrier with its original independent
	// browser binding must reach the database boundary and remain a uniform
	// authentication failure.
	mfaReplay := doAdminAuthHTTPIntegrationRequest(
		t,
		bareClient,
		http.MethodPost,
		testServer.URL+AdminAuthMFAPath,
		origin,
		firstMFA.csrfToken,
		`{"preauth_token":"`+firstLogin.preauthToken+
			`","code":"`+firstCode+`"}`,
		false,
		[]*http.Cookie{
			{
				Name:  auth.AdminCSRFCookieName,
				Value: firstMFA.csrfToken,
				Path:  "/",
			},
			{
				Name:  auth.AdminMFABindingCookieName,
				Value: firstLogin.bindingToken,
				Path:  "/",
			},
		},
	)
	requireAdminAuthHTTPIntegrationStatus(t, mfaReplay, http.StatusUnauthorized)
	requireAdminAuthHTTPIntegrationClearedCookie(
		t,
		mfaReplay.response,
		auth.AdminMFABindingCookieName,
	)

	firstRefresh := doAdminAuthHTTPIntegrationRequest(
		t,
		browserClient,
		http.MethodPost,
		testServer.URL+AdminAuthRefreshPath,
		origin,
		firstMFA.csrfToken,
		"",
		false,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(t, firstRefresh, http.StatusOK)
	var firstRefreshPayload struct {
		AccessToken string `json:"access_token"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		firstRefresh.body,
		&firstRefreshPayload,
	)
	firstRotatedRefreshCookie := requireAdminAuthHTTPIntegrationCookie(
		t,
		firstRefresh.response,
		auth.AdminRefreshCookieName,
	)
	requireAdminAuthHTTPIntegrationCookiePolicy(
		t,
		firstRotatedRefreshCookie,
		true,
		false,
	)
	if firstRotatedRefreshCookie.Value == firstMFA.refreshToken ||
		firstRefreshPayload.AccessToken == "" ||
		firstRefreshPayload.AccessToken == firstMFA.accessToken {
		t.Fatal("refresh did not rotate both carriers")
	}
	bumpAdminAuthHTTPIntegrationCredentialVersion(
		t,
		ctx,
		adminPool,
		fixture.userID,
	)
	staleAccess := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		browserClient,
		testServer.URL+AdminMePath,
		firstRefreshPayload.AccessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		staleAccess,
		http.StatusUnauthorized,
	)
	staleRefresh := doAdminAuthHTTPIntegrationRequest(
		t,
		browserClient,
		http.MethodPost,
		testServer.URL+AdminAuthRefreshPath,
		origin,
		firstMFA.csrfToken,
		"",
		false,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		staleRefresh,
		http.StatusUnauthorized,
	)
	requireAdminAuthHTTPIntegrationClearedCookie(
		t,
		staleRefresh.response,
		auth.AdminRefreshCookieName,
	)

	oldRefreshReplay := doAdminAuthHTTPIntegrationRequest(
		t,
		bareClient,
		http.MethodPost,
		testServer.URL+AdminAuthRefreshPath,
		origin,
		firstMFA.csrfToken,
		"",
		false,
		[]*http.Cookie{
			{
				Name:  auth.AdminCSRFCookieName,
				Value: firstMFA.csrfToken,
				Path:  "/",
			},
			{
				Name:  auth.AdminRefreshCookieName,
				Value: firstMFA.refreshToken,
				Path:  "/",
			},
		},
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		oldRefreshReplay,
		http.StatusUnauthorized,
	)
	requireAdminAuthHTTPIntegrationClearedCookie(
		t,
		oldRefreshReplay.response,
		auth.AdminRefreshCookieName,
	)
	assertAdminAuthHTTPIntegrationRefreshReuse(
		t,
		ctx,
		adminPool,
		fixture.userID,
	)

	secondLogin := performAdminAuthHTTPIntegrationPasswordLogin(
		t,
		browserClient,
		testServer.URL,
		origin,
		firstMFA.csrfToken,
		fixture.username,
		fixture.password,
	)
	redisKeys = append(
		redisKeys,
		adminAuthHTTPIntegrationMFARateLimitKeys(
			rateLimitKey,
			secondLogin.preauthToken,
			clientIP,
		)...,
	)
	secondCode := adminAuthHTTPIntegrationUnusedTOTPCode(
		t,
		totp,
		fixture.totpSecret,
		firstTimeStep,
	)
	secondMFA := performAdminAuthHTTPIntegrationMFA(
		t,
		browserClient,
		testServer.URL,
		origin,
		firstMFA.csrfToken,
		secondLogin,
		secondCode,
	)
	if secondMFA.refreshToken == firstRotatedRefreshCookie.Value ||
		secondMFA.accessToken == "" {
		t.Fatal("second MFA login did not create an independent session")
	}
	secondMe := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		browserClient,
		testServer.URL+AdminMePath,
		secondMFA.accessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(t, secondMe, http.StatusOK)
	requireAdminAuthHTTPIntegrationMeSnapshot(t, secondMe, fixture, true)
	removeAdminAuthHTTPIntegrationRoleBindings(
		t,
		ctx,
		adminPool,
		fixture.userID,
	)
	zeroGrantMe := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		browserClient,
		testServer.URL+AdminMePath,
		secondMFA.accessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(t, zeroGrantMe, http.StatusOK)
	requireAdminAuthHTTPIntegrationMeSnapshot(
		t,
		zeroGrantMe,
		fixture,
		false,
	)

	logout := doAdminAuthHTTPIntegrationRequest(
		t,
		browserClient,
		http.MethodPost,
		testServer.URL+AdminAuthLogoutPath,
		origin,
		secondMFA.csrfToken,
		"",
		false,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(t, logout, http.StatusNoContent)
	requireAdminAuthHTTPIntegrationClearedCookie(
		t,
		logout.response,
		auth.AdminRefreshCookieName,
	)
	assertAdminAuthHTTPIntegrationActiveLogout(
		t,
		ctx,
		adminPool,
		fixture.userID,
	)
	loggedOutAccess := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		browserClient,
		testServer.URL+AdminMePath,
		secondMFA.accessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		loggedOutAccess,
		http.StatusUnauthorized,
	)

	refreshAfterLogout := doAdminAuthHTTPIntegrationRequest(
		t,
		bareClient,
		http.MethodPost,
		testServer.URL+AdminAuthRefreshPath,
		origin,
		secondMFA.csrfToken,
		"",
		false,
		[]*http.Cookie{
			{
				Name:  auth.AdminCSRFCookieName,
				Value: secondMFA.csrfToken,
				Path:  "/",
			},
			{
				Name:  auth.AdminRefreshCookieName,
				Value: secondMFA.refreshToken,
				Path:  "/",
			},
		},
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		refreshAfterLogout,
		http.StatusUnauthorized,
	)
	requireAdminAuthHTTPIntegrationClearedCookie(
		t,
		refreshAfterLogout.response,
		auth.AdminRefreshCookieName,
	)
	assertAdminAuthHTTPIntegrationFinalState(
		t,
		ctx,
		adminPool,
		fixture.userID,
		clientIP,
	)
}

type adminAuthHTTPIntegrationFixture struct {
	userID      string
	mfaMethodID string
	username    string
	password    string
	totpSecret  []byte
}

type adminAuthHTTPIntegrationResponse struct {
	response *http.Response
	body     []byte
}

type adminAuthHTTPIntegrationLogin struct {
	preauthToken string
	bindingToken string
}

type adminAuthHTTPIntegrationMFA struct {
	accessToken  string
	refreshToken string
	csrfToken    string
}

func openAdminAuthHTTPIntegrationPool(
	t *testing.T,
	ctx context.Context,
	databaseURL string,
) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open PostgreSQL integration pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping PostgreSQL integration pool: %v", err)
	}
	return pool
}

func assertAdminAuthHTTPIntegrationDatabaseBoundary(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	apiPool *pgxpool.Pool,
	authPool *pgxpool.Pool,
) {
	t.Helper()
	var (
		version int
		dirty   bool
	)
	if err := adminPool.QueryRow(
		ctx,
		`SELECT version, dirty FROM public.schema_migrations`,
	).Scan(&version, &dirty); err != nil {
		t.Fatalf("read schema migration state: %v", err)
	}
	if version != 20 || dirty {
		t.Fatalf(
			"administrator HTTP integration requires clean schema v20, got version=%d dirty=%t",
			version,
			dirty,
		)
	}

	var apiSessionUser, apiCurrentUser string
	if err := apiPool.QueryRow(
		ctx,
		`SELECT session_user::text, current_user::text`,
	).Scan(&apiSessionUser, &apiCurrentUser); err != nil {
		t.Fatalf("identify API database principal: %v", err)
	}
	if apiSessionUser != "w2cpay_api_login" ||
		apiCurrentUser != "w2cpay_api_login" {
		t.Fatalf(
			"integration requires w2cpay_api_login, got session=%q current=%q",
			apiSessionUser,
			apiCurrentUser,
		)
	}

	var sessionUser, currentUser string
	if err := authPool.QueryRow(
		ctx,
		`SELECT session_user::text, current_user::text`,
	).Scan(&sessionUser, &currentUser); err != nil {
		t.Fatalf("identify authentication database principal: %v", err)
	}
	if sessionUser != "w2cpay_auth_login" ||
		currentUser != "w2cpay_auth_login" {
		t.Fatalf(
			"integration requires w2cpay_auth_login, got session=%q current=%q",
			sessionUser,
			currentUser,
		)
	}
}

func newAdminAuthHTTPIntegrationConfig(
	t *testing.T,
	origin string,
) config.Config {
	t.Helper()
	newKey := func() []byte {
		key := make([]byte, sha256.Size)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			t.Fatalf("generate integration key: %v", err)
		}
		return key
	}
	jwtKey := newKey()
	encryptionKey := newKey()
	rateLimitKey := newKey()
	apiKeyKEK := newKey()
	return config.Config{
		Component:         config.ComponentAPI,
		DependencyTimeout: 3 * time.Second,
		Secrets: config.SecretsConfig{
			JWTSigningKey:       jwtKey,
			ConfigEncryptionKey: encryptionKey,
			AuthRateLimitKey:    rateLimitKey,
			APIKeyKEKs:          map[int32][]byte{1: apiKeyKEK},
		},
		MFA:           config.MFAConfig{ActiveSecretKeyVersion: 1},
		APIKeySecrets: config.APIKeySecretConfig{ActiveKEKVersion: 1},
		AdminAuth: config.AdminAuthConfig{
			AllowedOrigins: []string{origin},
			AccessTTL:      2 * time.Minute,
			RefreshTTL:     10 * time.Minute,
			SessionTTL:     20 * time.Minute,
			Issuer:         config.AdminAccessTokenIssuer,
			Audience:       config.AdminAccessTokenAudience,
		},
	}
}

func seedAdminAuthHTTPIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	encryptionKey []byte,
	keyVersion int32,
) adminAuthHTTPIntegrationFixture {
	t.Helper()
	userID := newAdminAuthHTTPIntegrationID(t)
	mfaMethodID := newAdminAuthHTTPIntegrationID(t)
	suffix := strings.ReplaceAll(userID, "-", "")[:16]
	username := "http_auth_" + suffix
	password := "Integration-admin-password-" + suffix

	passwordBytes := []byte(password)
	passwordHash, err := auth.HashPasswordWithParams(
		passwordBytes,
		auth.Argon2Params{
			Memory:      19 * 1024,
			Iterations:  2,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		},
	)
	wipeAdminAuthHTTPIntegrationBytes(passwordBytes)
	if err != nil {
		t.Fatalf("hash integration administrator password: %v", err)
	}

	totpSecret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate integration TOTP secret: %v", err)
	}
	manager, err := auth.NewMFASecretManager(encryptionKey, keyVersion)
	if err != nil {
		wipeAdminAuthHTTPIntegrationBytes(totpSecret)
		t.Fatalf("construct fixture MFA secret manager: %v", err)
	}
	envelope, err := manager.Encrypt(
		totpSecret,
		auth.MFASecretBinding{
			UserID:      userID,
			MFAMethodID: mfaMethodID,
		},
	)
	_ = manager.Close()
	if err != nil {
		wipeAdminAuthHTTPIntegrationBytes(totpSecret)
		t.Fatalf("encrypt integration TOTP secret: %v", err)
	}
	defer wipeAdminAuthHTTPIntegrationBytes(envelope.Ciphertext)
	defer wipeAdminAuthHTTPIntegrationBytes(envelope.Nonce)

	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		wipeAdminAuthHTTPIntegrationBytes(totpSecret)
		t.Fatalf("begin administrator fixture transaction: %v", err)
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	if _, err := transaction.Exec(ctx, `
		INSERT INTO auth.users (
			id,
			username,
			email,
			password_hash,
			role,
			status,
			two_factor_enabled,
			credential_version,
			failed_login_count,
			locked_until,
			created_at,
			updated_at
		)
		VALUES (
			$1::uuid,
			$2,
			$3,
			$4,
			'SUPER_ADMIN',
			'ACTIVE',
			true,
			1,
			0,
			NULL,
			clock_timestamp(),
			clock_timestamp()
		)
	`,
		userID,
		username,
		username+"@example.invalid",
		passwordHash,
	); err != nil {
		wipeAdminAuthHTTPIntegrationBytes(totpSecret)
		t.Fatalf("insert integration administrator: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO auth.user_mfa_methods (
			id,
			user_id,
			method_type,
			secret_ciphertext,
			secret_nonce,
			secret_key_version,
			status,
			verified_at,
			created_at,
			updated_at
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			'TOTP',
			$3::bytea,
			$4::bytea,
			$5::integer,
			'ACTIVE',
			clock_timestamp(),
			clock_timestamp(),
			clock_timestamp()
		)
	`,
		mfaMethodID,
		userID,
		envelope.Ciphertext,
		envelope.Nonce,
		envelope.KeyVersion,
	); err != nil {
		wipeAdminAuthHTTPIntegrationBytes(totpSecret)
		t.Fatalf("insert integration TOTP method: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO auth.user_role_bindings (
			user_id,
			role_id,
			merchant_id,
			scope
		)
		SELECT
			$1::uuid,
			role.id,
			NULL,
			'{}'::jsonb
		FROM auth.roles AS role
		WHERE role.code = 'SUPER_ADMIN'
		  AND role.scope_type = 'PLATFORM'
	`, userID); err != nil {
		wipeAdminAuthHTTPIntegrationBytes(totpSecret)
		t.Fatalf("insert integration administrator role binding: %v", err)
	}
	if err := transaction.Commit(ctx); err != nil {
		wipeAdminAuthHTTPIntegrationBytes(totpSecret)
		t.Fatalf("commit administrator fixture transaction: %v", err)
	}

	return adminAuthHTTPIntegrationFixture{
		userID:      userID,
		mfaMethodID: mfaMethodID,
		username:    username,
		password:    password,
		totpSecret:  totpSecret,
	}
}

func cleanupAdminAuthHTTPIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) {
	t.Helper()
	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		t.Errorf("begin administrator HTTP integration cleanup: %v", err)
		return
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	statements := []string{
		`DELETE FROM audit.audit_logs WHERE user_id = $1::uuid`,
		`DELETE FROM infra.admin_command_idempotency
		 WHERE actor_user_id = $1::uuid`,
		`DELETE FROM auth.auth_security_events WHERE user_id = $1::uuid`,
		`DELETE FROM auth.admin_step_up_grants WHERE user_id = $1::uuid`,
		`DELETE FROM auth.mfa_used_timesteps WHERE user_id = $1::uuid`,
		`DELETE FROM auth.auth_refresh_tokens
		 WHERE session_id IN (
			SELECT id FROM auth.auth_sessions WHERE user_id = $1::uuid
		 )`,
		`DELETE FROM auth.mfa_challenges WHERE user_id = $1::uuid`,
		`DELETE FROM auth.auth_sessions WHERE user_id = $1::uuid`,
		`DELETE FROM auth.user_mfa_methods WHERE user_id = $1::uuid`,
		`DELETE FROM auth.user_role_bindings WHERE user_id = $1::uuid`,
		`DELETE FROM auth.users WHERE id = $1::uuid`,
	}
	for _, statement := range statements {
		if _, err := transaction.Exec(ctx, statement, userID); err != nil {
			t.Errorf("clean administrator HTTP integration fixture: %v", err)
			return
		}
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Errorf("commit administrator HTTP integration cleanup: %v", err)
		return
	}

	var count int
	if err := adminPool.QueryRow(
		ctx,
		`SELECT count(*) FROM auth.users WHERE id = $1::uuid`,
		userID,
	).Scan(&count); err != nil {
		t.Errorf("verify administrator HTTP integration cleanup: %v", err)
	} else if count != 0 {
		t.Errorf("administrator HTTP integration cleanup left %d user rows", count)
	}
}

func performAdminAuthHTTPIntegrationPasswordLogin(
	t *testing.T,
	client *http.Client,
	baseURL string,
	origin string,
	csrfToken string,
	username string,
	password string,
) adminAuthHTTPIntegrationLogin {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"identifier": username,
		"password":   password,
	})
	if err != nil {
		t.Fatalf("encode password-login request: %v", err)
	}
	response := doAdminAuthHTTPIntegrationRequest(
		t,
		client,
		http.MethodPost,
		baseURL+AdminAuthLoginPath,
		origin,
		csrfToken,
		string(payload),
		false,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(t, response, http.StatusOK)
	var result struct {
		PreauthToken string `json:"preauth_token"`
	}
	decodeAdminAuthHTTPIntegrationJSON(t, response.body, &result)
	bindingCookie := requireAdminAuthHTTPIntegrationCookie(
		t,
		response.response,
		auth.AdminMFABindingCookieName,
	)
	requireAdminAuthHTTPIntegrationCookiePolicy(
		t,
		bindingCookie,
		true,
		false,
	)
	if result.PreauthToken == "" || bindingCookie.Value == "" {
		t.Fatal("password stage did not return both independent MFA carriers")
	}
	return adminAuthHTTPIntegrationLogin{
		preauthToken: result.PreauthToken,
		bindingToken: bindingCookie.Value,
	}
}

func performAdminAuthHTTPIntegrationMFA(
	t *testing.T,
	client *http.Client,
	baseURL string,
	origin string,
	csrfToken string,
	login adminAuthHTTPIntegrationLogin,
	code string,
) adminAuthHTTPIntegrationMFA {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"preauth_token": login.preauthToken,
		"code":          code,
	})
	if err != nil {
		t.Fatalf("encode MFA-login request: %v", err)
	}
	response := doAdminAuthHTTPIntegrationRequest(
		t,
		client,
		http.MethodPost,
		baseURL+AdminAuthMFAPath,
		origin,
		csrfToken,
		string(payload),
		false,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(t, response, http.StatusOK)
	var result struct {
		AccessToken string `json:"access_token"`
		CSRFToken   string `json:"csrf_token"`
	}
	decodeAdminAuthHTTPIntegrationJSON(t, response.body, &result)
	refreshCookie := requireAdminAuthHTTPIntegrationCookie(
		t,
		response.response,
		auth.AdminRefreshCookieName,
	)
	csrfCookie := requireAdminAuthHTTPIntegrationCookie(
		t,
		response.response,
		auth.AdminCSRFCookieName,
	)
	requireAdminAuthHTTPIntegrationCookiePolicy(
		t,
		refreshCookie,
		true,
		false,
	)
	requireAdminAuthHTTPIntegrationCookiePolicy(t, csrfCookie, false, false)
	requireAdminAuthHTTPIntegrationClearedCookie(
		t,
		response.response,
		auth.AdminMFABindingCookieName,
	)
	if result.AccessToken == "" ||
		result.CSRFToken == "" ||
		result.CSRFToken != csrfCookie.Value ||
		refreshCookie.Value == "" {
		t.Fatal("MFA success returned inconsistent access, refresh, or CSRF carriers")
	}
	return adminAuthHTTPIntegrationMFA{
		accessToken:  result.AccessToken,
		refreshToken: refreshCookie.Value,
		csrfToken:    result.CSRFToken,
	}
}

func doAdminAuthHTTPIntegrationAuthorizedRequest(
	t *testing.T,
	client *http.Client,
	target string,
	accessToken string,
) adminAuthHTTPIntegrationResponse {
	t.Helper()
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		target,
		nil,
	)
	if err != nil {
		t.Fatalf("construct authorized administrator request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("User-Agent", adminAuthHTTPIntegrationUserAgent)

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("execute authorized administrator request: %v", err)
	}
	responseBody, readErr := io.ReadAll(
		io.LimitReader(response.Body, 64<<10),
	)
	closeErr := response.Body.Close()
	if readErr != nil {
		t.Fatalf("read authorized administrator response: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("close authorized administrator response: %v", closeErr)
	}
	requireAdminAuthHTTPIntegrationNoStoreHeaders(t, response)
	return adminAuthHTTPIntegrationResponse{
		response: response,
		body:     responseBody,
	}
}

func requireAdminAuthHTTPIntegrationMeSnapshot(
	t *testing.T,
	response adminAuthHTTPIntegrationResponse,
	fixture adminAuthHTTPIntegrationFixture,
	expectGrants bool,
) {
	t.Helper()
	var payload struct {
		User struct {
			ID       string `json:"id"`
			Username string `json:"username"`
			Email    string `json:"email"`
		} `json:"user"`
		Session struct {
			ID string `json:"id"`
		} `json:"session"`
		Roles []struct {
			Code       string  `json:"code"`
			Scope      string  `json:"scope"`
			MerchantID *string `json:"merchant_id"`
		} `json:"roles"`
		Permissions []struct {
			Code       string  `json:"code"`
			Scope      string  `json:"scope"`
			MerchantID *string `json:"merchant_id"`
		} `json:"permissions"`
	}
	decodeAdminAuthHTTPIntegrationJSON(t, response.body, &payload)
	if payload.User.ID != fixture.userID ||
		payload.User.Username != fixture.username ||
		payload.User.Email != fixture.username+"@example.invalid" ||
		payload.Session.ID == "" {
		t.Fatalf("unexpected /me identity snapshot: %#v", payload)
	}
	for _, forbidden := range [][]byte{
		[]byte(`"family`),
		[]byte(`"token`),
		[]byte(`"mfa`),
		[]byte(`"credential`),
	} {
		if bytes.Contains(bytes.ToLower(response.body), forbidden) {
			t.Fatalf("/me exposed forbidden field fragment %q", forbidden)
		}
	}

	if !expectGrants {
		if len(payload.Roles) != 0 ||
			len(payload.Permissions) != 0 {
			t.Fatalf("revoked live grants remained visible: %#v", payload)
		}
		return
	}
	if len(payload.Roles) != 1 ||
		payload.Roles[0].Code != "SUPER_ADMIN" ||
		payload.Roles[0].Scope != "PLATFORM" ||
		payload.Roles[0].MerchantID != nil {
		t.Fatalf("unexpected live roles: %#v", payload.Roles)
	}
	expectedPermissions := map[string]struct{}{
		"api_key.create":         {},
		"api_key.read":           {},
		"api_key.revoke":         {},
		"audit.read":             {},
		"invoice.cancel":         {},
		"invoice.manual_confirm": {},
		"invoice.read":           {},
		"merchant.read":          {},
		"merchant.write":         {},
		"setting.read":           {},
		"setting.write":          {},
		"store.read":             {},
		"store.write":            {},
		"wallet.read":            {},
		"wallet.write":           {},
		"webhook.read":           {},
		"webhook.retry":          {},
	}
	for _, permission := range payload.Permissions {
		if permission.Scope != "PLATFORM" ||
			permission.MerchantID != nil {
			t.Fatalf("unexpected platform permission: %#v", permission)
		}
		if _, expected := expectedPermissions[permission.Code]; !expected {
			t.Fatalf(
				"SUPER_ADMIN snapshot contains unexpected or duplicate permission %q",
				permission.Code,
			)
		}
		delete(expectedPermissions, permission.Code)
	}
	if len(expectedPermissions) != 0 {
		t.Fatalf(
			"SUPER_ADMIN snapshot lacks permissions: %#v",
			expectedPermissions,
		)
	}
}

func bumpAdminAuthHTTPIntegrationCredentialVersion(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) {
	t.Helper()
	command, err := adminPool.Exec(ctx, `
		UPDATE auth.users
		SET
			credential_version = credential_version + 1,
			updated_at = clock_timestamp()
		WHERE id = $1::uuid
	`, userID)
	if err != nil {
		t.Fatalf("bump integration credential version: %v", err)
	}
	if command.RowsAffected() != 1 {
		t.Fatalf(
			"credential version bump affected %d rows",
			command.RowsAffected(),
		)
	}
}

func removeAdminAuthHTTPIntegrationRoleBindings(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) {
	t.Helper()
	command, err := adminPool.Exec(
		ctx,
		`DELETE FROM auth.user_role_bindings WHERE user_id = $1::uuid`,
		userID,
	)
	if err != nil {
		t.Fatalf("remove integration role bindings: %v", err)
	}
	if command.RowsAffected() != 1 {
		t.Fatalf(
			"role-binding removal affected %d rows",
			command.RowsAffected(),
		)
	}
}

func doAdminAuthHTTPIntegrationRequest(
	t *testing.T,
	client *http.Client,
	method string,
	target string,
	origin string,
	csrfToken string,
	body string,
	csrfBootstrap bool,
	cookies []*http.Cookie,
) adminAuthHTTPIntegrationResponse {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequestWithContext(
		context.Background(),
		method,
		target,
		reader,
	)
	if err != nil {
		t.Fatalf("construct administrator authentication request: %v", err)
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("User-Agent", adminAuthHTTPIntegrationUserAgent)
	if csrfBootstrap {
		request.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if csrfToken != "" {
		request.Header.Set(auth.AdminCSRFHeaderName, csrfToken)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("execute administrator authentication request: %v", err)
	}
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	closeErr := response.Body.Close()
	if readErr != nil {
		t.Fatalf("read administrator authentication response: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("close administrator authentication response: %v", closeErr)
	}
	requireAdminAuthHTTPIntegrationNoStoreHeaders(t, response)
	return adminAuthHTTPIntegrationResponse{
		response: response,
		body:     responseBody,
	}
}

func requireAdminAuthHTTPIntegrationStatus(
	t *testing.T,
	response adminAuthHTTPIntegrationResponse,
	want int,
) {
	t.Helper()
	if response.response.StatusCode != want {
		t.Fatalf(
			"administrator authentication status = %d, want %d (body bytes=%d)",
			response.response.StatusCode,
			want,
			len(response.body),
		)
	}
}

func decodeAdminAuthHTTPIntegrationJSON(
	t *testing.T,
	body []byte,
	target any,
) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(target); err != nil {
		t.Fatalf("decode administrator authentication response: %v", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		t.Fatalf("administrator authentication response has trailing JSON")
	}
}

func requireAdminAuthHTTPIntegrationNoStoreHeaders(
	t *testing.T,
	response *http.Response,
) {
	t.Helper()
	if response.Header.Get("Cache-Control") != "no-store" ||
		response.Header.Get("Pragma") != "no-cache" ||
		response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("administrator authentication response lacks no-store headers")
	}
}

func requireAdminAuthHTTPIntegrationCookie(
	t *testing.T,
	response *http.Response,
	name string,
) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("response did not set %s", name)
	return nil
}

func requireAdminAuthHTTPIntegrationCookiePolicy(
	t *testing.T,
	cookie *http.Cookie,
	httpOnly bool,
	cleared bool,
) {
	t.Helper()
	if cookie.Path != "/" ||
		cookie.Domain != "" ||
		!cookie.Secure ||
		cookie.HttpOnly != httpOnly ||
		cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %s has an unsafe browser policy", cookie.Name)
	}
	if cleared {
		if cookie.Value != "" || cookie.MaxAge >= 0 {
			t.Fatalf("cookie %s was not cleared", cookie.Name)
		}
		return
	}
	if cookie.Value == "" || cookie.MaxAge <= 0 || cookie.Expires.IsZero() {
		t.Fatalf("cookie %s is not a bounded persistent carrier", cookie.Name)
	}
}

func requireAdminAuthHTTPIntegrationClearedCookie(
	t *testing.T,
	response *http.Response,
	name string,
) {
	t.Helper()
	cookie := requireAdminAuthHTTPIntegrationCookie(t, response, name)
	httpOnly := name != auth.AdminCSRFCookieName
	requireAdminAuthHTTPIntegrationCookiePolicy(t, cookie, httpOnly, true)
}

func adminAuthHTTPIntegrationUnusedTOTPCode(
	t *testing.T,
	totp *auth.TOTP,
	secret []byte,
	usedTimeStep int64,
) string {
	t.Helper()
	now := time.Now()
	code, currentTimeStep, err := totp.CodeAt(secret, now)
	if err != nil {
		t.Fatalf("generate current TOTP code: %v", err)
	}
	if currentTimeStep != usedTimeStep {
		return code
	}
	// The fixed verifier accepts a +1 window. Choosing the next step is stable
	// even if the wall clock crosses a 30-second boundary before the request.
	code, nextTimeStep, err := totp.CodeAt(
		secret,
		now.Add(auth.DefaultTOTPPeriod),
	)
	if err != nil {
		t.Fatalf("generate next-window TOTP code: %v", err)
	}
	if nextTimeStep == usedTimeStep {
		t.Fatal("next-window TOTP code reused the consumed timestep")
	}
	return code
}

func adminAuthHTTPIntegrationWrongTOTPCode(
	t *testing.T,
	totp *auth.TOTP,
	secret []byte,
) string {
	t.Helper()
	// Exclude a wider range than the fixed verifier's -1/+1 window so a wall
	// clock boundary during this local request cannot make the chosen negative
	// code valid.
	forbidden := make(map[string]struct{}, 7)
	now := time.Now()
	for offset := -3; offset <= 3; offset++ {
		code, _, err := totp.CodeAt(
			secret,
			now.Add(time.Duration(offset)*auth.DefaultTOTPPeriod),
		)
		if err != nil {
			t.Fatalf("generate forbidden TOTP window: %v", err)
		}
		forbidden[code] = struct{}{}
	}
	for candidate := 0; candidate < 1_000_000; candidate++ {
		code := fmt.Sprintf("%06d", candidate)
		if _, exists := forbidden[code]; !exists {
			return code
		}
	}
	t.Fatal("could not choose a negative TOTP code")
	return ""
}

func assertAdminAuthHTTPIntegrationWrongTOTPRecorded(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	preauthToken string,
) {
	t.Helper()
	preauthHash, err := auth.HashAdminMFAPreauthToken(preauthToken)
	if err != nil {
		t.Fatalf("hash pre-auth token after wrong TOTP: %v", err)
	}
	var (
		status       string
		attemptCount int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT status, attempt_count
		FROM auth.mfa_challenges
		WHERE preauth_token_hash = $1::bytea
	`, preauthHash[:]).Scan(&status, &attemptCount); err != nil {
		t.Fatalf("read wrong-TOTP challenge state: %v", err)
	}
	if status != "PENDING" || attemptCount != 1 {
		t.Fatalf(
			"wrong TOTP persisted status=%q attempts=%d; want PENDING/1",
			status,
			attemptCount,
		)
	}
}

func assertAdminAuthHTTPIntegrationRefreshReuse(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) {
	t.Helper()
	var (
		compromisedSessions int
		activeTokens        int
		reuseEvents         int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			(
				SELECT count(*)::integer
				FROM auth.auth_sessions
				WHERE user_id = $1::uuid
				  AND status = 'COMPROMISED'
			),
			(
				SELECT count(*)::integer
				FROM auth.auth_refresh_tokens AS token
				JOIN auth.auth_sessions AS session
				  ON session.id = token.session_id
				WHERE session.user_id = $1::uuid
				  AND token.status = 'ACTIVE'
			),
			(
				SELECT count(*)::integer
				FROM auth.auth_security_events
				WHERE user_id = $1::uuid
				  AND event_type = 'auth.refresh_token.reuse_detected'
			)
	`, userID).Scan(
		&compromisedSessions,
		&activeTokens,
		&reuseEvents,
	); err != nil {
		t.Fatalf("verify old-refresh replay outcome: %v", err)
	}
	if compromisedSessions != 1 || activeTokens != 0 || reuseEvents != 1 {
		t.Fatalf(
			"old-refresh replay persisted compromised=%d active_tokens=%d reuse_events=%d",
			compromisedSessions,
			activeTokens,
			reuseEvents,
		)
	}
}

func assertAdminAuthHTTPIntegrationFinalState(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
	clientIP string,
) {
	t.Helper()
	var (
		compromisedSessions int
		revokedSessions     int
		activeTokens        int
		lastLoginIP         string
		failedLoginCount    int
		usedTimesteps       int
		reuseEvents         int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (
				WHERE session.status = 'COMPROMISED'
			)::integer,
			count(*) FILTER (
				WHERE session.status = 'REVOKED'
			)::integer,
			(
				SELECT count(*)::integer
				FROM auth.auth_refresh_tokens AS token
				JOIN auth.auth_sessions AS token_session
				  ON token_session.id = token.session_id
				WHERE token_session.user_id = $1::uuid
				  AND token.status = 'ACTIVE'
			),
			host(users.last_login_ip),
			users.failed_login_count,
			(
				SELECT count(*)::integer
				FROM auth.mfa_used_timesteps
				WHERE user_id = $1::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.auth_security_events
				WHERE user_id = $1::uuid
				  AND event_type = 'auth.refresh_token.reuse_detected'
			)
		FROM auth.users AS users
		JOIN auth.auth_sessions AS session
		  ON session.user_id = users.id
		WHERE users.id = $1::uuid
		GROUP BY users.id
	`, userID).Scan(
		&compromisedSessions,
		&revokedSessions,
		&activeTokens,
		&lastLoginIP,
		&failedLoginCount,
		&usedTimesteps,
		&reuseEvents,
	); err != nil {
		t.Fatalf("verify final administrator authentication state: %v", err)
	}
	// PostgreSQL intentionally upgrades even an already-revoked Session to
	// COMPROMISED when its revoked refresh carrier is presented. The assertion
	// above proves logout first persisted REVOKED; this final assertion proves
	// the post-logout replay received the stronger durable response.
	if compromisedSessions != 2 ||
		revokedSessions != 0 ||
		activeTokens != 0 ||
		lastLoginIP != clientIP ||
		failedLoginCount != 0 ||
		usedTimesteps != 2 ||
		reuseEvents != 2 {
		t.Fatalf(
			"final auth state compromised=%d revoked=%d active_tokens=%d ip=%q failures=%d timesteps=%d reuse_events=%d",
			compromisedSessions,
			revokedSessions,
			activeTokens,
			lastLoginIP,
			failedLoginCount,
			usedTimesteps,
			reuseEvents,
		)
	}
}

func assertAdminAuthHTTPIntegrationActiveLogout(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) {
	t.Helper()
	var (
		compromisedSessions int
		revokedSessions     int
		activeTokens        int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (WHERE status = 'COMPROMISED')::integer,
			count(*) FILTER (WHERE status = 'REVOKED')::integer,
			(
				SELECT count(*)::integer
				FROM auth.auth_refresh_tokens AS token
				JOIN auth.auth_sessions AS token_session
				  ON token_session.id = token.session_id
				WHERE token_session.user_id = $1::uuid
				  AND token.status = 'ACTIVE'
			)
		FROM auth.auth_sessions
		WHERE user_id = $1::uuid
	`, userID).Scan(
		&compromisedSessions,
		&revokedSessions,
		&activeTokens,
	); err != nil {
		t.Fatalf("verify active logout outcome: %v", err)
	}
	if compromisedSessions != 1 ||
		revokedSessions != 1 ||
		activeTokens != 0 {
		t.Fatalf(
			"active logout persisted compromised=%d revoked=%d active_tokens=%d",
			compromisedSessions,
			revokedSessions,
			activeTokens,
		)
	}
}

func adminAuthHTTPIntegrationListenerIP(
	t *testing.T,
	listener net.Listener,
) string {
	t.Helper()
	host, _, err := net.SplitHostPort(listener.Addr().String())
	if err != nil || net.ParseIP(host) == nil {
		t.Fatalf("test server listener is not an IP endpoint: %v", err)
	}
	return net.ParseIP(host).String()
}

func adminAuthHTTPIntegrationLoginRateLimitKeys(
	key []byte,
	username string,
	clientIP string,
) []string {
	options := auth.DefaultAdminPasswordLoginOptions()
	return []string{
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"login_account",
			strings.ToLower(strings.TrimSpace(username)),
			options.AccountLimit,
			options.Window,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"login_ip",
			clientIP,
			options.IPLimit,
			options.Window,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"login_global",
			"all",
			options.GlobalLimit,
			options.Window,
		),
	}
}

func adminAuthHTTPIntegrationMFARateLimitKeys(
	key []byte,
	preauthToken string,
	clientIP string,
) []string {
	preauthHash, _ := auth.HashAdminMFAPreauthToken(preauthToken)
	challengeIdentifier := hex.EncodeToString(preauthHash[:])
	options := auth.DefaultAdminMFAChallengeOptions()
	return []string{
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"mfa_challenge",
			challengeIdentifier,
			options.ChallengeLimit,
			options.RateLimitWindow,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"mfa_ip",
			clientIP,
			options.IPLimit,
			options.RateLimitWindow,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"mfa_global",
			"admin_login_totp",
			options.GlobalLimit,
			options.RateLimitWindow,
		),
	}
}

func adminAuthHTTPIntegrationRateLimitKey(
	key []byte,
	scope string,
	identifier string,
	limit int64,
	window time.Duration,
) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("w2cpay-auth-rate-limit-v2\x00"))
	_, _ = mac.Write([]byte(scope))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(identifier))
	var parameters [16]byte
	binary.BigEndian.PutUint64(parameters[:8], uint64(limit))
	binary.BigEndian.PutUint64(
		parameters[8:],
		uint64(window.Milliseconds()),
	)
	_, _ = mac.Write(parameters[:])
	digest := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return adminAuthRateLimitPrefix + ":{auth}:" + scope + ":" + digest
}

func cleanupAdminAuthHTTPIntegrationRedisKeys(
	t *testing.T,
	ctx context.Context,
	redisClient *goredis.Client,
	keys []string,
) {
	t.Helper()
	unique := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		unique[key] = struct{}{}
	}
	exactKeys := make([]string, 0, len(unique))
	for key := range unique {
		exactKeys = append(exactKeys, key)
	}
	if len(exactKeys) == 0 {
		return
	}
	count, err := redisClient.Exists(ctx, exactKeys...).Result()
	if err != nil {
		t.Errorf("inspect administrator HTTP integration Redis keys: %v", err)
	} else if count != int64(len(exactKeys)) {
		t.Errorf(
			"administrator HTTP integration created %d of %d expected Redis keys",
			count,
			len(exactKeys),
		)
	}
	if err := redisClient.Del(ctx, exactKeys...).Err(); err != nil {
		t.Errorf("delete administrator HTTP integration Redis keys: %v", err)
		return
	}
	count, err = redisClient.Exists(ctx, exactKeys...).Result()
	if err != nil {
		t.Errorf("verify administrator HTTP integration Redis cleanup: %v", err)
	} else if count != 0 {
		t.Errorf(
			"administrator HTTP integration cleanup left %d Redis keys",
			count,
		)
	}
}

func newAdminAuthHTTPIntegrationID(t *testing.T) string {
	t.Helper()
	value, err := id.NewUUIDv7()
	if err != nil {
		t.Fatalf("generate integration UUIDv7: %v", err)
	}
	return value
}

func wipeAdminAuthHTTPIntegrationBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
