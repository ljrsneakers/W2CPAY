package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

func TestPostgresTenantReaderIsolationIntegration(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	apiURL := os.Getenv("W2CPAY_TEST_DATABASE_API_URL")
	if adminURL == "" || apiURL == "" {
		t.Skip(
			"W2CPAY_TEST_DATABASE_ADMIN_URL and " +
				"W2CPAY_TEST_DATABASE_API_URL are required",
		)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminPool, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatalf("open administrator fixture pool: %v", err)
	}
	t.Cleanup(adminPool.Close)
	apiPool, err := pgxpool.New(ctx, apiURL)
	if err != nil {
		t.Fatalf("open API reader pool: %v", err)
	}
	t.Cleanup(apiPool.Close)
	if err := adminPool.Ping(ctx); err != nil {
		t.Fatalf("ping administrator fixture pool: %v", err)
	}
	if err := apiPool.Ping(ctx); err != nil {
		t.Fatalf("ping API reader pool: %v", err)
	}

	var (
		currentUser   string
		schemaVersion int
		schemaDirty   bool
	)
	if err := apiPool.QueryRow(
		ctx,
		"SELECT current_user",
	).Scan(&currentUser); err != nil {
		t.Fatalf("read API database principal: %v", err)
	}
	if currentUser != "w2cpay_api_login" {
		t.Fatalf("integration requires w2cpay_api_login, got %q", currentUser)
	}
	if err := adminPool.QueryRow(
		ctx,
		"SELECT version, dirty FROM public.schema_migrations",
	).Scan(&schemaVersion, &schemaDirty); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if schemaVersion != 19 || schemaDirty {
		t.Fatalf(
			"integration requires clean schema v19, got version=%d dirty=%t",
			schemaVersion,
			schemaDirty,
		)
	}

	fixture := newTenantIntegrationFixture(t)
	insertTenantIntegrationFixture(t, ctx, adminPool, fixture)
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cleanupCancel()
		cleanupTx, cleanupErr := adminPool.Begin(cleanupContext)
		if cleanupErr != nil {
			t.Errorf("begin tenant integration cleanup: %v", cleanupErr)
			return
		}
		defer func() { _ = cleanupTx.Rollback(cleanupContext) }()
		if _, cleanupErr = cleanupTx.Exec(
			cleanupContext,
			"DELETE FROM merchant.api_keys WHERE id = ANY($1::uuid[])",
			[]string{fixture.keyAID, fixture.keyBID},
		); cleanupErr != nil {
			t.Errorf("cleanup tenant integration fixture: %v", cleanupErr)
			return
		}
		if _, cleanupErr = cleanupTx.Exec(
			cleanupContext,
			"DELETE FROM merchant.stores WHERE id = ANY($1::uuid[])",
			[]string{fixture.storeAID, fixture.storeBID},
		); cleanupErr != nil {
			t.Errorf("cleanup tenant integration fixture: %v", cleanupErr)
			return
		}
		if _, cleanupErr = cleanupTx.Exec(
			cleanupContext,
			"DELETE FROM merchant.merchants WHERE id = ANY($1::uuid[])",
			[]string{fixture.merchantAID, fixture.merchantBID},
		); cleanupErr != nil {
			t.Errorf("cleanup tenant integration fixture: %v", cleanupErr)
			return
		}
		if _, cleanupErr = cleanupTx.Exec(
			cleanupContext,
			"DELETE FROM pricing.currencies WHERE id = ANY($1::uuid[])",
			[]string{fixture.fiatCurrencyID, fixture.cryptoCurrencyID},
		); cleanupErr != nil {
			t.Errorf("cleanup tenant integration fixture: %v", cleanupErr)
			return
		}
		if cleanupErr = cleanupTx.Commit(cleanupContext); cleanupErr != nil {
			t.Errorf("commit tenant integration cleanup: %v", cleanupErr)
		}
	})

	repository, err := NewPostgresRepository(apiPool)
	if err != nil {
		t.Fatalf("new PostgreSQL repository: %v", err)
	}
	service, err := NewService(repository)
	if err != nil {
		t.Fatalf("new tenant service: %v", err)
	}
	merchantAAuth := tenantIntegrationAuthorization(
		t,
		auth.PermissionGrantScopeMerchant,
		fixture.merchantAID,
	)
	platformAuth := tenantIntegrationAuthorization(
		t,
		auth.PermissionGrantScopePlatform,
		"",
	)

	merchantPage, err := service.ListMerchants(
		ctx,
		merchantAAuth,
		ListOptions{Limit: MaxListLimit},
	)
	if err != nil {
		t.Fatalf("list Merchant A scope: %v", err)
	}
	if !containsMerchantNo(merchantPage.Items, fixture.merchantANo) ||
		containsMerchantNo(merchantPage.Items, fixture.merchantBNo) {
		t.Fatalf("Merchant-scoped list leaked another tenant: %#v", merchantPage)
	}
	if _, err := service.GetMerchant(
		ctx,
		merchantAAuth,
		fixture.merchantBNo,
	); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant merchant error = %v", err)
	}

	stores, err := service.ListStores(
		ctx,
		merchantAAuth,
		fixture.merchantANo,
		ListOptions{},
	)
	if err != nil || len(stores.Items) != 1 ||
		stores.Items[0].StoreNo != fixture.sharedStoreNo {
		t.Fatalf("Merchant A stores = %#v, error = %v", stores, err)
	}
	if _, err := service.ListStores(
		ctx,
		merchantAAuth,
		fixture.merchantBNo,
		ListOptions{},
	); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant store parent error = %v", err)
	}
	if _, err := service.GetStore(
		ctx,
		merchantAAuth,
		fixture.merchantBNo,
		fixture.sharedStoreNo,
	); !errors.Is(err, ErrNotFound) {
		t.Fatalf("same store_no under another tenant error = %v", err)
	}

	keys, err := service.ListAPIKeys(
		ctx,
		merchantAAuth,
		fixture.merchantANo,
		fixture.sharedStoreNo,
		ListOptions{},
	)
	if err != nil || len(keys.Items) != 1 ||
		keys.Items[0].KeyID != fixture.keyARef {
		t.Fatalf("Merchant A API keys = %#v, error = %v", keys, err)
	}
	if _, err := service.GetAPIKey(
		ctx,
		merchantAAuth,
		fixture.merchantBNo,
		fixture.sharedStoreNo,
		fixture.keyBRef,
	); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant API Key error = %v", err)
	}

	allMerchants, err := service.ListMerchants(
		ctx,
		platformAuth,
		ListOptions{Limit: MaxListLimit},
	)
	if err != nil {
		t.Fatalf("platform merchant list: %v", err)
	}
	merchantA := findMerchant(allMerchants.Items, fixture.merchantANo)
	merchantB := findMerchant(allMerchants.Items, fixture.merchantBNo)
	if merchantA == nil ||
		merchantA.DefaultPricingCurrency.Kind != "FIAT" ||
		merchantB == nil ||
		merchantB.DefaultPricingCurrency.Kind != "CRYPTO" {
		t.Fatalf(
			"FIAT/CRYPTO pricing currencies were not preserved: A=%#v B=%#v",
			merchantA,
			merchantB,
		)
	}

	encoded, err := json.Marshal(keys)
	if err != nil {
		t.Fatalf("marshal API Key page: %v", err)
	}
	lower := strings.ToLower(string(encoded))
	for _, forbidden := range []string{
		fixture.merchantAID,
		fixture.storeAID,
		fixture.keyAID,
		"secret_ciphertext",
		"secret_nonce",
		"secret_hash",
		"secret_key_version",
		"checkout_settings",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	} {
		if strings.Contains(lower, strings.ToLower(forbidden)) {
			t.Fatalf("API Key metadata leaked %q: %s", forbidden, encoded)
		}
	}
}

type tenantIntegrationFixture struct {
	fiatCurrencyID   string
	cryptoCurrencyID string
	fiatCode         string
	cryptoCode       string
	merchantAID      string
	merchantBID      string
	merchantANo      string
	merchantBNo      string
	storeAID         string
	storeBID         string
	sharedStoreNo    string
	keyAID           string
	keyBID           string
	keyARef          string
	keyBRef          string
}

func newTenantIntegrationFixture(t *testing.T) tenantIntegrationFixture {
	t.Helper()
	identifiers := make([]string, 8)
	for index := range identifiers {
		value, err := id.NewUUIDv7()
		if err != nil {
			t.Fatalf("generate fixture UUIDv7: %v", err)
		}
		identifiers[index] = value
	}
	suffix := strings.ReplaceAll(identifiers[0][28:], "-", "")
	suffix = strings.ToLower(suffix)
	return tenantIntegrationFixture{
		fiatCurrencyID:   identifiers[0],
		cryptoCurrencyID: identifiers[1],
		fiatCode:         "TF" + strings.ToUpper(suffix),
		cryptoCode:       "TC" + strings.ToUpper(suffix),
		merchantAID:      identifiers[2],
		merchantBID:      identifiers[3],
		merchantANo:      "m_tenantA" + suffix,
		merchantBNo:      "m_tenantB" + suffix,
		storeAID:         identifiers[4],
		storeBID:         identifiers[5],
		sharedStoreNo:    "s_shared" + suffix,
		keyAID:           identifiers[6],
		keyBID:           identifiers[7],
		keyARef:          "w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		keyBRef:          "w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
}

func insertTenantIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	fixture tenantIntegrationFixture,
) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tenant integration fixture: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(
		ctx,
		`
			INSERT INTO pricing.currencies (
				id, code, kind, name, display_decimals, calculation_decimals
			) VALUES
				($1, $2, 'FIAT', 'Tenant test fiat', 2, 8),
				($3, $4, 'CRYPTO', 'Tenant test crypto', 6, 18)
		`,
		fixture.fiatCurrencyID,
		fixture.fiatCode,
		fixture.cryptoCurrencyID,
		fixture.cryptoCode,
	)
	if err != nil {
		t.Fatalf("insert tenant integration currencies: %v", err)
	}
	_, err = tx.Exec(
		ctx,
		`
			INSERT INTO merchant.merchants (
				id, merchant_no, name, timezone,
				default_pricing_currency_id
			) VALUES
				($1, $2, 'Tenant A', 'UTC', $3),
				($4, $5, 'Tenant B', 'UTC', $6)
		`,
		fixture.merchantAID,
		fixture.merchantANo,
		fixture.fiatCurrencyID,
		fixture.merchantBID,
		fixture.merchantBNo,
		fixture.cryptoCurrencyID,
	)
	if err != nil {
		t.Fatalf("insert tenant integration merchants: %v", err)
	}
	_, err = tx.Exec(
		ctx,
		`
			INSERT INTO merchant.stores (
				id, merchant_id, store_no, name, domain,
				default_pricing_currency_id
			) VALUES
				($1, $2, $3, 'Store A', $4, $5),
				($6, $7, $3, 'Store B', $8, $9)
		`,
		fixture.storeAID,
		fixture.merchantAID,
		fixture.sharedStoreNo,
		strings.ToLower("a."+fixture.merchantANo+".example.invalid"),
		fixture.fiatCurrencyID,
		fixture.storeBID,
		fixture.merchantBID,
		strings.ToLower("b."+fixture.merchantBNo+".example.invalid"),
		fixture.cryptoCurrencyID,
	)
	if err != nil {
		t.Fatalf("insert tenant integration stores: %v", err)
	}
	_, err = tx.Exec(
		ctx,
		`
			INSERT INTO merchant.api_keys (
				id, merchant_id, store_id, key_id,
				secret_ciphertext, secret_nonce, secret_key_version,
				secret_hash, secret_fingerprint, permissions, allowed_ips
			) VALUES
				(
					$1, $2, $3, $4,
					decode(repeat('aa', 32), 'hex'),
					decode(repeat('ab', 12), 'hex'),
					1,
					decode(repeat('ac', 32), 'hex'),
					'0123456789abcdef',
					ARRAY['payment_intent.create'],
					ARRAY['203.0.113.0/24'::cidr]
				),
				(
					$5, $6, $7, $8,
					decode(repeat('ba', 32), 'hex'),
					decode(repeat('bb', 12), 'hex'),
					1,
					decode(repeat('bc', 32), 'hex'),
					'fedcba9876543210',
					ARRAY['payment_intent.create'],
					ARRAY['198.51.100.0/24'::cidr]
				)
		`,
		fixture.keyAID,
		fixture.merchantAID,
		fixture.storeAID,
		fixture.keyARef,
		fixture.keyBID,
		fixture.merchantBID,
		fixture.storeBID,
		fixture.keyBRef,
	)
	if err != nil {
		t.Fatalf("insert tenant integration API keys: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit tenant integration fixture: %v", err)
	}
}

func tenantIntegrationAuthorization(
	t *testing.T,
	scope auth.PermissionGrantScope,
	merchantID string,
) *auth.Authorization {
	t.Helper()
	permissions := []string{
		permissionMerchantRead,
		permissionStoreRead,
		permissionAPIKeyRead,
	}
	grants := make([]auth.PermissionGrant, 0, len(permissions))
	for _, permission := range permissions {
		grants = append(grants, auth.PermissionGrant{
			Permission: permission,
			Scope:      scope,
			MerchantID: merchantID,
		})
	}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("build tenant integration authorization: %v", err)
	}
	return authorization
}

func containsMerchantNo(items []Merchant, merchantNo string) bool {
	return findMerchant(items, merchantNo) != nil
}

func findMerchant(items []Merchant, merchantNo string) *Merchant {
	for index := range items {
		if items[index].MerchantNo == merchantNo {
			result := items[index]
			return &result
		}
	}
	return nil
}
