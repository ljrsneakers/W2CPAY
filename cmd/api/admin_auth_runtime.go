package main

import (
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
)

const adminAuthRateLimitPrefix = "w2cpay_admin_auth"

var (
	ErrInvalidAdminAuthRuntime = errors.New(
		"invalid administrator authentication runtime",
	)
	ErrAdminAuthMFAKeyUnavailable = errors.New(
		"administrator MFA secret key version is unavailable",
	)
)

// adminAuthRuntime owns the in-process authentication dependencies that retain
// derived or copied secret material. PostgreSQL and Redis clients remain owned
// by run(), so Close only wipes the authentication-layer keys and detaches the
// HTTP handlers.
type adminAuthRuntime struct {
	mu sync.Mutex

	handlers     AdminAuthHTTPHandlers
	protected    AdminProtectedHTTPHandlers
	stepUp       AdminStepUpHTTPHandlers
	browser      *auth.BrowserSecurity
	accessTokens *auth.AccessTokenManager
	mfaSecrets   *auth.MFASecretManager
	rateLimiter  *auth.SlidingWindowRateLimiter
	closed       bool
}

func newAdminAuthRuntime(
	cfg config.Config,
	apiPool *pgxpool.Pool,
	authPool *pgxpool.Pool,
	redisClient *goredis.Client,
	// readonlyInvoicePool, when supplied (production), routes only the step-up
	// invoice-resolution read to the read-only pool. Optional so existing test
	// call sites keep the current single-pool behavior unchanged.
	readonlyInvoicePool ...*pgxpool.Pool,
) (*adminAuthRuntime, error) {
	if cfg.Component != config.ComponentAPI ||
		apiPool == nil ||
		authPool == nil ||
		redisClient == nil ||
		cfg.MFA.ActiveSecretKeyVersion != config.CurrentMFASecretKeyVersion {
		return nil, ErrInvalidAdminAuthRuntime
	}

	runtime := &adminAuthRuntime{}
	fail := func(stage string, cause error) (*adminAuthRuntime, error) {
		constructionErr := fmt.Errorf(
			"%w: %s: %w",
			ErrInvalidAdminAuthRuntime,
			stage,
			cause,
		)
		return nil, errors.Join(constructionErr, runtime.Close())
	}

	browser, err := auth.NewBrowserSecurity(auth.BrowserSecurityOptions{
		RefreshTTL:     cfg.AdminAuth.RefreshTTL,
		AllowedOrigins: cfg.AdminAuth.AllowedOrigins,
	})
	if err != nil {
		return fail("browser policy", err)
	}
	runtime.browser = browser

	runtime.accessTokens, err = auth.NewAccessTokenManager(
		cfg.Secrets.JWTSigningKey,
		auth.AccessTokenOptions{
			Issuer:   cfg.AdminAuth.Issuer,
			Audience: cfg.AdminAuth.Audience,
			TTL:      cfg.AdminAuth.AccessTTL,
		},
	)
	if err != nil {
		return fail("access-token manager", err)
	}

	rateLimitStore, err := auth.NewRedisRateLimitScriptStore(redisClient)
	if err != nil {
		return fail("rate-limit store", err)
	}
	runtime.rateLimiter, err = auth.NewSlidingWindowRateLimiter(
		rateLimitStore,
		cfg.Secrets.AuthRateLimitKey,
		adminAuthRateLimitPrefix,
	)
	if err != nil {
		return fail("rate limiter", err)
	}

	activeMFAKeyVersion := cfg.MFA.ActiveSecretKeyVersion
	runtime.mfaSecrets, err = auth.NewMFASecretManager(
		cfg.Secrets.ConfigEncryptionKey,
		activeMFAKeyVersion,
	)
	if err != nil {
		return fail("MFA secret manager", err)
	}
	mfaSecrets := runtime.mfaSecrets
	secretResolver := auth.AdminMFASecretManagerResolverFunc(
		func(keyVersion int32) (*auth.MFASecretManager, error) {
			if keyVersion != activeMFAKeyVersion {
				return nil, ErrAdminAuthMFAKeyUnavailable
			}
			return mfaSecrets, nil
		},
	)

	loginStore, err := auth.NewPostgresAdminLoginStore(authPool)
	if err != nil {
		return fail("password-login store", err)
	}
	passwordAuthenticator, err := auth.NewAdminPasswordAuthenticator(
		loginStore,
		runtime.rateLimiter,
		auth.DefaultAdminPasswordLoginOptions(),
	)
	if err != nil {
		return fail("password authenticator", err)
	}

	mfaStore, err := auth.NewPostgresAdminMFAChallengeStore(authPool)
	if err != nil {
		return fail("MFA challenge store", err)
	}
	mfaOptions := auth.DefaultAdminMFAChallengeOptions()
	mfaChallenges, err := auth.NewAdminMFAChallengeService(
		mfaStore,
		runtime.rateLimiter,
		secretResolver,
		mfaOptions,
	)
	if err != nil {
		return fail("MFA challenge service", err)
	}
	mfaCoordinator, err := auth.NewPostgresAdminMFALoginCoordinator(
		authPool,
		runtime.rateLimiter,
		secretResolver,
		mfaOptions,
		auth.DefaultAdminMFALoginCoordinatorOptions(),
	)
	if err != nil {
		return fail("MFA login coordinator", err)
	}

	sessionStore, err := auth.NewPostgresAdminSessionStore(authPool)
	if err != nil {
		return fail("session store", err)
	}
	clientIPs := AdminClientIPContextResolver{}

	csrfHandler, err := auth.NewAdminCSRFBootstrapHTTPHandler(browser)
	if err != nil {
		return fail("CSRF bootstrap handler", err)
	}
	loginHandler, err := auth.NewAdminPasswordLoginHTTPHandler(
		browser,
		passwordAuthenticator,
		mfaChallenges,
		clientIPs,
	)
	if err != nil {
		return fail("password-login handler", err)
	}
	mfaHandler, err := auth.NewAdminMFALoginHTTPHandlerWithOptions(
		browser,
		mfaCoordinator,
		runtime.accessTokens,
		clientIPs,
		auth.AdminMFALoginHTTPOptions{
			SessionTTL:       cfg.AdminAuth.SessionTTL,
			OperationTimeout: auth.DefaultAdminMFALoginOperationTimeout,
		},
	)
	if err != nil {
		return fail("MFA-login handler", err)
	}
	refreshHandler, err := auth.NewAdminRefreshHTTPHandler(
		browser,
		sessionStore,
		runtime.accessTokens,
		clientIPs,
	)
	if err != nil {
		return fail("refresh handler", err)
	}
	logoutHandler, err := auth.NewAdminLogoutHTTPHandler(
		browser,
		sessionStore,
		clientIPs,
	)
	if err != nil {
		return fail("logout handler", err)
	}

	accessSessionStore, err := auth.NewPostgresAdminSessionStore(apiPool)
	if err != nil {
		return fail("access-session store", err)
	}
	accessAuthenticator, err := auth.NewAdminAccessAuthenticator(
		runtime.accessTokens,
		accessSessionStore,
	)
	if err != nil {
		return fail("access authenticator", err)
	}
	authorizationResolver, err :=
		auth.NewPostgresAdminAuthorizationResolver(apiPool)
	if err != nil {
		return fail("authorization resolver", err)
	}
	accessOperationTimeout := cfg.DependencyTimeout
	if accessOperationTimeout > maxAdminAccessOperationTimeout {
		accessOperationTimeout = maxAdminAccessOperationTimeout
	}
	accessMiddleware, err := NewAdminAccessMiddlewareWithOptions(
		accessAuthenticator,
		authorizationResolver,
		AdminAccessMiddlewareOptions{
			OperationTimeout: accessOperationTimeout,
		},
	)
	if err != nil {
		return fail("access middleware", err)
	}
	authenticateHandler, err := accessMiddleware.Authenticate()
	if err != nil {
		return fail("access middleware handler", err)
	}
	meHandler, err := auth.NewAdminMeHTTPHandler(
		AdminRequestPrincipalContextResolver{},
	)
	if err != nil {
		return fail("current-principal handler", err)
	}

	stepUpStore, err := auth.NewPostgresAdminStepUpStore(authPool)
	if err != nil {
		return fail("step-up store", err)
	}
	stepUpService, err := auth.NewAdminStepUpService(
		stepUpStore,
		runtime.rateLimiter,
		secretResolver,
		auth.DefaultAdminStepUpOptions(),
	)
	if err != nil {
		return fail("step-up service", err)
	}
	// Route only the step-up invoice-resolution read to the read-only pool when
	// one is provided; every other read on this resolver stays on apiPool.
	var stepUpInvoiceQueryer adminStepUpActionRowQuerier = apiPool
	if len(readonlyInvoicePool) > 0 && readonlyInvoicePool[0] != nil {
		stepUpInvoiceQueryer = readonlyInvoicePool[0]
	}
	stepUpActions, err := newPostgresAdminStepUpActionResolver(apiPool, stepUpInvoiceQueryer)
	if err != nil {
		return fail("step-up action registry", err)
	}
	stepUpChallengeHandler, err :=
		auth.NewAdminStepUpChallengeHTTPHandler(
			browser,
			stepUpService,
			stepUpActions,
			AdminRequestPrincipalContextResolver{},
			clientIPs,
			auth.DefaultAdminStepUpHTTPOptions(),
		)
	if err != nil {
		return fail("step-up challenge handler", err)
	}
	stepUpVerifyHandler, err := auth.NewAdminStepUpVerifyHTTPHandler(
		browser,
		stepUpService,
		AdminRequestPrincipalContextResolver{},
		clientIPs,
		auth.DefaultAdminStepUpHTTPOptions(),
	)
	if err != nil {
		return fail("step-up verification handler", err)
	}

	runtime.handlers = AdminAuthHTTPHandlers{
		CSRF:    csrfHandler,
		Login:   loginHandler,
		MFA:     mfaHandler,
		Refresh: refreshHandler,
		Logout:  logoutHandler,
	}
	runtime.protected = AdminProtectedHTTPHandlers{
		Authenticate: authenticateHandler,
		Me:           meHandler,
	}
	runtime.stepUp = AdminStepUpHTTPHandlers{
		Authenticate: authenticateHandler,
		Challenge:    stepUpChallengeHandler,
		Verify:       stepUpVerifyHandler,
	}
	return runtime, nil
}

// Close is idempotent. It must run only after http.Server.Shutdown has drained
// active requests, because handlers share these managers.
func (runtime *adminAuthRuntime) Close() error {
	if runtime == nil {
		return nil
	}

	runtime.mu.Lock()
	if runtime.closed {
		runtime.mu.Unlock()
		return nil
	}
	runtime.closed = true
	accessTokens := runtime.accessTokens
	mfaSecrets := runtime.mfaSecrets
	rateLimiter := runtime.rateLimiter
	runtime.handlers = AdminAuthHTTPHandlers{}
	runtime.protected = AdminProtectedHTTPHandlers{}
	runtime.stepUp = AdminStepUpHTTPHandlers{}
	runtime.browser = nil
	runtime.accessTokens = nil
	runtime.mfaSecrets = nil
	runtime.rateLimiter = nil
	runtime.mu.Unlock()

	var closeErrors []error
	if accessTokens != nil {
		closeErrors = append(closeErrors, accessTokens.Close())
	}
	if mfaSecrets != nil {
		closeErrors = append(closeErrors, mfaSecrets.Close())
	}
	if rateLimiter != nil {
		closeErrors = append(closeErrors, rateLimiter.Close())
	}
	return errors.Join(closeErrors...)
}
