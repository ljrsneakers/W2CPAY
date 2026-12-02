package main

import (
	"errors"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/tenant"
)

type adminTenantAPIKeyIssuerStub struct{}

func (adminTenantAPIKeyIssuerStub) Issue(
	apikey.SecretBinding,
) (apikey.IssuedSecret, error) {
	return apikey.IssuedSecret{}, errors.New("not used by runtime construction")
}

func TestNewAdminTenantRuntimeBuildsCompleteComposition(t *testing.T) {
	pool := disconnectedAdminAuthTestPool(t)
	authenticate := func(context *gin.Context) { context.Next() }
	browser := newAdminTenantTestBrowser(t)

	runtime, err := newAdminTenantRuntime(
		pool,
		authenticate,
		browser,
		3*time.Second,
		adminTenantAPIKeyIssuerStub{},
	)
	if err != nil {
		t.Fatalf("newAdminTenantRuntime() error=%v", err)
	}
	if runtime == nil {
		t.Fatal("newAdminTenantRuntime() returned nil")
	}
	handlers := runtime.handlers
	if handlers.Authenticate == nil ||
		isNilHTTPHandler(handlers.ListMerchants) ||
		isNilHTTPHandler(handlers.CreateMerchant) ||
		isNilHTTPHandler(handlers.UpdateMerchant) ||
		isNilHTTPHandler(handlers.ActivateMerchant) ||
		isNilHTTPHandler(handlers.GetMerchant) ||
		isNilHTTPHandler(handlers.ListStores) ||
		isNilHTTPHandler(handlers.CreateStore) ||
		isNilHTTPHandler(handlers.UpdateStore) ||
		isNilHTTPHandler(handlers.ActivateStore) ||
		isNilHTTPHandler(handlers.GetStore) ||
		isNilHTTPHandler(handlers.ListAPIKeys) ||
		isNilHTTPHandler(handlers.CreateAPIKey) ||
		isNilHTTPHandler(handlers.GetAPIKey) ||
		isNilHTTPHandler(handlers.RevokeAPIKey) {
		t.Fatalf("incomplete handlers: %#v", handlers)
	}
}

func TestNewAdminTenantRuntimeRejectsInvalidComposition(t *testing.T) {
	pool := disconnectedAdminAuthTestPool(t)
	authenticate := func(context *gin.Context) { context.Next() }
	browser := newAdminTenantTestBrowser(t)
	tests := []struct {
		name         string
		poolNil      bool
		authenticate gin.HandlerFunc
		browser      *auth.BrowserSecurity
		timeout      time.Duration
		secrets      tenant.AdminAPIKeySecretIssuer
	}{
		{
			name:         "nil pool",
			poolNil:      true,
			authenticate: authenticate,
			browser:      browser,
			timeout:      time.Second,
			secrets:      adminTenantAPIKeyIssuerStub{},
		},
		{
			name:    "nil authenticate",
			browser: browser,
			timeout: time.Second,
			secrets: adminTenantAPIKeyIssuerStub{},
		},
		{
			name:         "nil browser",
			authenticate: authenticate,
			timeout:      time.Second,
			secrets:      adminTenantAPIKeyIssuerStub{},
		},
		{
			name:         "zero timeout",
			authenticate: authenticate,
			browser:      browser,
			secrets:      adminTenantAPIKeyIssuerStub{},
		},
		{
			name:         "timeout below minimum",
			authenticate: authenticate,
			browser:      browser,
			timeout:      time.Millisecond,
			secrets:      adminTenantAPIKeyIssuerStub{},
		},
		{
			name:         "timeout above maximum",
			authenticate: authenticate,
			browser:      browser,
			timeout:      16 * time.Second,
			secrets:      adminTenantAPIKeyIssuerStub{},
		},
		{
			name:         "sub-millisecond timeout",
			authenticate: authenticate,
			browser:      browser,
			timeout:      1500 * time.Microsecond,
			secrets:      adminTenantAPIKeyIssuerStub{},
		},
		{
			name:         "nil API key secrets",
			authenticate: authenticate,
			browser:      browser,
			timeout:      time.Second,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			testPool := pool
			if test.poolNil {
				testPool = nil
			}
			runtime, err := newAdminTenantRuntime(
				testPool,
				test.authenticate,
				test.browser,
				test.timeout,
				test.secrets,
			)
			if runtime != nil ||
				!errors.Is(err, ErrInvalidAdminTenantRuntime) {
				t.Fatalf("runtime=%#v error=%v", runtime, err)
			}
		})
	}
}

func newAdminTenantTestBrowser(t *testing.T) *auth.BrowserSecurity {
	t.Helper()
	browser, err := auth.NewBrowserSecurity(auth.BrowserSecurityOptions{
		RefreshTTL:     24 * time.Hour,
		AllowedOrigins: []string{"https://admin.example.test"},
	})
	if err != nil {
		t.Fatalf("NewBrowserSecurity() error=%v", err)
	}
	return browser
}
