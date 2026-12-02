package paymentintentpg_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkouttoken"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintentpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintentquote"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintentruntime"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const (
	verticalIntegrationAdvisoryLock = "w2cpay:v23:payment-intent:vertical"
	verticalIntegrationWallet       = "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7"
)

func TestPaymentIntentV23PostgresVerticalIntegration(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	apiURL := os.Getenv("W2CPAY_TEST_DATABASE_API_URL")
	if adminURL == "" || apiURL == "" {
		t.Skip(
			"W2CPAY_TEST_DATABASE_ADMIN_URL and " +
				"W2CPAY_TEST_DATABASE_API_URL are required",
		)
	}

	setupContext, setupCancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	defer setupCancel()

	adminPool, err := pgxpool.New(setupContext, adminURL)
	if err != nil {
		t.Fatalf("open administrator fixture pool: %T", err)
	}
	t.Cleanup(adminPool.Close)
	apiPool, err := pgxpool.New(setupContext, apiURL)
	if err != nil {
		t.Fatalf("open API runtime pool: %T", err)
	}
	t.Cleanup(apiPool.Close)
	if err := adminPool.Ping(setupContext); err != nil {
		t.Fatal("ping administrator fixture pool")
	}
	if err := apiPool.Ping(setupContext); err != nil {
		t.Fatal("ping API runtime pool")
	}

	requireV23DatabaseBoundary(t, setupContext, adminPool, apiPool)

	adminConnection, err := adminPool.Acquire(setupContext)
	if err != nil {
		t.Fatal("acquire administrator fixture connection")
	}
	if _, err = adminConnection.Exec(
		setupContext,
		"SELECT pg_advisory_lock(hashtextextended($1, 0))",
		verticalIntegrationAdvisoryLock,
	); err != nil {
		adminConnection.Release()
		t.Fatal("acquire Payment Intent integration advisory lock")
	}
	t.Cleanup(func() {
		unlockContext, unlockCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer unlockCancel()
		if _, unlockErr := adminConnection.Exec(
			unlockContext,
			"SELECT pg_advisory_unlock(hashtextextended($1, 0))",
			verticalIntegrationAdvisoryLock,
		); unlockErr != nil {
			t.Errorf("release Payment Intent integration advisory lock")
		}
		adminConnection.Release()
	})

	fixture := newVerticalIntegrationFixture(t)
	insertVerticalIntegrationFixture(
		t,
		setupContext,
		adminConnection,
		fixture,
	)
	t.Cleanup(func() {
		cleanupVerticalIntegrationFixture(
			t,
			adminConnection,
			fixture,
		)
	})

	service, closeService := newVerticalIntegrationService(
		t,
		apiPool,
	)
	t.Cleanup(closeService)

	fiatInput := fixture.createInput(
		"ORDER-FIAT-"+fixture.suffix,
		fixture.fiatCode,
		"00100.0000",
		"fiat",
	)
	cryptoInput := fixture.createInput(
		"ORDER-CRYPTO-"+fixture.suffix,
		fixture.cryptoCode,
		"000.00160000",
		"crypto",
	)
	identityInput := fixture.createInput(
		"ORDER-IDENTITY-"+fixture.suffix,
		"USDT",
		"00100.000000",
		"identity",
	)

	fiatCreated := createVerticalPaymentIntent(
		t,
		service,
		fiatInput,
	)
	assertVerticalCreation(
		t,
		fiatCreated,
		fixture.fiatCode,
		"100",
		"100",
		"100.0001",
		"COMPOSITE_2",
	)
	cryptoCreated := createVerticalPaymentIntent(
		t,
		service,
		cryptoInput,
	)
	assertVerticalCreation(
		t,
		cryptoCreated,
		fixture.cryptoCode,
		"0.0016",
		"100",
		"100.0002",
		"COMPOSITE_2",
	)
	identityCreated := createVerticalPaymentIntent(
		t,
		service,
		identityInput,
	)
	assertVerticalCreation(
		t,
		identityCreated,
		"USDT",
		"100",
		"100",
		"100.0003",
		"IDENTITY",
	)
	if fiatCreated.Data.PaymentID == cryptoCreated.Data.PaymentID ||
		fiatCreated.Data.PaymentID == identityCreated.Data.PaymentID ||
		cryptoCreated.Data.PaymentID == identityCreated.Data.PaymentID ||
		fiatCreated.Data.InvoiceNo == cryptoCreated.Data.InvoiceNo ||
		fiatCreated.Data.InvoiceNo == identityCreated.Data.InvoiceNo ||
		cryptoCreated.Data.InvoiceNo == identityCreated.Data.InvoiceNo ||
		fiatCreated.Data.CheckoutURL == cryptoCreated.Data.CheckoutURL ||
		fiatCreated.Data.CheckoutURL == identityCreated.Data.CheckoutURL ||
		cryptoCreated.Data.CheckoutURL == identityCreated.Data.CheckoutURL {
		t.Fatal("independent pricing orders reused a public resource")
	}

	assertVerticalPersistence(
		t,
		setupContext,
		adminConnection,
		fixture,
		fiatCreated,
		cryptoCreated,
		identityCreated,
	)
	removeVerticalQuoteObservations(
		t,
		setupContext,
		adminConnection,
		fixture,
	)

	fiatReplayed := createVerticalPaymentIntent(
		t,
		service,
		fiatInput,
	)
	cryptoReplayed := createVerticalPaymentIntent(
		t,
		service,
		cryptoInput,
	)
	identityReplayed := createVerticalPaymentIntent(
		t,
		service,
		identityInput,
	)
	assertExactVerticalReplay(t, fiatReplayed, fiatCreated)
	assertExactVerticalReplay(t, cryptoReplayed, cryptoCreated)
	assertExactVerticalReplay(t, identityReplayed, identityCreated)

	assertVerticalPersistence(
		t,
		setupContext,
		adminConnection,
		fixture,
		fiatCreated,
		cryptoCreated,
		identityCreated,
	)
}

type verticalIntegrationFixture struct {
	suffix string

	fiatCurrencyID   string
	cryptoCurrencyID string
	usdtCurrencyID   string
	chainAssetID     string
	merchantID       string
	storeID          string
	apiKeyID         string
	issuanceID       string
	walletID         string
	suffixPolicyID   string
	fiatPairID       string
	cryptoPairID     string
	identityPairID   string
	observationIDs   [4]string

	fiatCode   string
	cryptoCode string
	merchantNo string
	storeNo    string
	apiKeyRef  string
}

func newVerticalIntegrationFixture(
	t *testing.T,
) verticalIntegrationFixture {
	t.Helper()
	identifiers := make([]string, 17)
	for index := range identifiers {
		var err error
		identifiers[index], err = id.NewUUIDv7()
		if err != nil {
			t.Fatal("generate Payment Intent integration identifier")
		}
	}
	suffix := strings.ReplaceAll(identifiers[0][24:], "-", "")
	suffix = strings.ToLower(suffix)
	publicEntropy := make([]byte, 20)
	if _, err := rand.Read(publicEntropy); err != nil {
		t.Fatal("generate API Key reference entropy")
	}
	apiKeySuffix := strings.ToLower(
		base32.StdEncoding.WithPadding(base32.NoPadding).
			EncodeToString(publicEntropy),
	)
	clear(publicEntropy)

	return verticalIntegrationFixture{
		suffix:           suffix,
		fiatCurrencyID:   identifiers[0],
		cryptoCurrencyID: identifiers[1],
		usdtCurrencyID:   identifiers[2],
		chainAssetID:     identifiers[3],
		merchantID:       identifiers[4],
		storeID:          identifiers[5],
		apiKeyID:         identifiers[6],
		issuanceID:       identifiers[7],
		walletID:         identifiers[8],
		suffixPolicyID:   identifiers[9],
		fiatPairID:       identifiers[10],
		cryptoPairID:     identifiers[11],
		identityPairID:   identifiers[12],
		observationIDs: [4]string{
			identifiers[13],
			identifiers[14],
			identifiers[15],
			identifiers[16],
		},
		fiatCode:   "USD",
		cryptoCode: "BTC",
		merchantNo: "m_v23_" + suffix,
		storeNo:    "s_v23_" + suffix,
		apiKeyRef:  "w2c_pk_live_" + apiKeySuffix,
	}
}

func (fixture verticalIntegrationFixture) createInput(
	externalOrderID string,
	pricingCurrency string,
	pricingAmount string,
	metadataKind string,
) paymentintent.CreateInput {
	return paymentintent.CreateInput{
		APIKeyID:        fixture.apiKeyID,
		MerchantID:      fixture.merchantID,
		StoreID:         fixture.storeID,
		APIKeyVersion:   1,
		MerchantVersion: 1,
		StoreVersion:    1,
		IdempotencyKeyHash: sha256.Sum256(
			[]byte("vertical:" + externalOrderID),
		),
		ExternalOrderID:  externalOrderID,
		PricingCurrency:  pricingCurrency,
		PricingAmount:    pricingAmount,
		PaymentNetwork:   "TRON",
		PaymentAsset:     "USDT",
		Description:      "v23 vertical integration",
		ExpiresInSeconds: 900,
		Metadata: []byte(
			`{"kind":"` + metadataKind + `","test":"vertical"}`,
		),
		ClientIP: netip.MustParseAddr("198.51.100.23"),
	}
}

func requireV23DatabaseBoundary(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	apiPool *pgxpool.Pool,
) {
	t.Helper()
	var sessionUser string
	if err := apiPool.QueryRow(
		ctx,
		"SELECT session_user",
	).Scan(&sessionUser); err != nil {
		t.Fatal("read API database session principal")
	}
	if sessionUser != "w2cpay_api_login" {
		t.Fatalf(
			"integration requires session_user w2cpay_api_login, got %q",
			sessionUser,
		)
	}

	var (
		version int
		dirty   bool
	)
	if err := adminPool.QueryRow(
		ctx,
		"SELECT version, dirty FROM public.schema_migrations",
	).Scan(&version, &dirty); err != nil {
		t.Fatal("read schema migration state")
	}
	if version != 23 || dirty {
		t.Fatalf(
			"integration requires clean schema v23, got version=%d dirty=%t",
			version,
			dirty,
		)
	}
}

func insertVerticalIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	connection *pgxpool.Conn,
	fixture verticalIntegrationFixture,
) {
	t.Helper()
	tx, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal("begin Payment Intent integration fixture")
	}
	defer func() { _ = tx.Rollback(ctx) }()

	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert pricing currencies",
		`
			INSERT INTO pricing.currencies (
				id, code, kind, name, symbol,
				display_decimals, calculation_decimals, status
			) VALUES
				($1::uuid, $2, 'FIAT', 'US Dollar', '$', 2, 2, 'ACTIVE'),
				($3::uuid, $4, 'CRYPTO', 'Bitcoin', 'BTC', 8, 8, 'ACTIVE'),
				($5::uuid, 'USDT', 'CRYPTO', 'Tether USD', 'USDT', 6, 6, 'ACTIVE')
		`,
		fixture.fiatCurrencyID,
		fixture.fiatCode,
		fixture.cryptoCurrencyID,
		fixture.cryptoCode,
		fixture.usdtCurrencyID,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert payment chain asset",
		`
			INSERT INTO chain.chain_assets (
				id, currency_id, network, chain_id, asset_code,
				token_standard, contract_address,
				contract_address_canonical, decimals, finality_policy,
				status, config_version
			) VALUES (
				$1::uuid, $2::uuid, 'TRON', 'mainnet', 'USDT',
				'TRC20', $3,
				decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex'),
				6, 'SOLIDIFIED', 'ACTIVE', 1
			)
		`,
		fixture.chainAssetID,
		fixture.usdtCurrencyID,
		paymentintent.OfficialTRC20USDT,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert merchant",
		`
			INSERT INTO merchant.merchants (
				id, merchant_no, name, status, timezone,
				default_pricing_currency_id, default_markup_bps, version
			) VALUES (
				$1::uuid, $2, 'V23 Payment Intent Integration',
				'ACTIVE', 'UTC', $3::uuid, 0, 1
			)
		`,
		fixture.merchantID,
		fixture.merchantNo,
		fixture.fiatCurrencyID,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert store",
		`
			INSERT INTO merchant.stores (
				id, merchant_id, store_no, name, domain, status,
				success_url, default_pricing_currency_id,
				invoice_ttl_seconds, late_payment_window_seconds,
				markup_bps, version
			) VALUES (
				$1::uuid, $2::uuid, $3, 'V23 Integration Store',
				$4, 'ACTIVE', $5, $6::uuid, 900, 86400, 0, 1
			)
		`,
		fixture.storeID,
		fixture.merchantID,
		fixture.storeNo,
		"v23-"+fixture.suffix+".example.invalid",
		"https://v23-"+fixture.suffix+".example.invalid/success",
		fixture.fiatCurrencyID,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert API Key metadata",
		`
			INSERT INTO merchant.api_keys (
				id, issuance_id, merchant_id, store_id, key_id,
				secret_envelope_version, secret_ciphertext, secret_nonce,
				secret_key_version, secret_hash, secret_fingerprint,
				permissions, allowed_ips, status, version,
				created_at, updated_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5,
				1, decode(repeat('41', 71), 'hex'),
				decode(repeat('42', 12), 'hex'), 1,
				decode(repeat('43', 32), 'hex'), repeat('43', 8),
				ARRAY['payment_intent.create']::text[],
				ARRAY[]::cidr[], 'ACTIVE', 1,
				statement_timestamp(), statement_timestamp()
			)
		`,
		fixture.apiKeyID,
		fixture.issuanceID,
		fixture.merchantID,
		fixture.storeID,
		fixture.apiKeyRef,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert receiving wallet",
		`
			INSERT INTO wallet.wallets (
				id, merchant_id, chain_asset_id, network, asset,
				address, address_canonical, priority, status,
				health_status, ownership_status, compliance_status,
				compliance_checked_at, compliance_valid_until,
				daily_limit, minimum_amount, maximum_amount,
				max_pending_count, current_pending_count
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, 'TRON', 'USDT',
				$4, decode('4174472e7d35395a6b5add427eecb7f4b62ad2b071', 'hex'),
				10, 'ACTIVE', 'HEALTHY', 'VERIFIED', 'CLEAR',
				statement_timestamp(), statement_timestamp() + interval '1 day',
				'1000000'::numeric, '0.000001'::numeric,
				'1000000'::numeric, 100, 0
			)
		`,
		fixture.walletID,
		fixture.merchantID,
		fixture.chainAssetID,
		verticalIntegrationWallet,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"assign receiving wallet to store",
		`
			INSERT INTO wallet.store_wallets (store_id, wallet_id, status)
			VALUES ($1::uuid, $2::uuid, 'ACTIVE')
		`,
		fixture.storeID,
		fixture.walletID,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert unique-amount suffix policy",
		`
			INSERT INTO payments.store_amount_suffix_policies (
				id, store_id, chain_asset_id, config_version,
				suffix_min_atomic, suffix_max_atomic, suffix_step_atomic,
				soft_limit, hard_limit, status
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, 1,
				'100'::numeric, '6400'::numeric, '100'::numeric,
				48, 64, 'ACTIVE'
			)
		`,
		fixture.suffixPolicyID,
		fixture.storeID,
		fixture.chainAssetID,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert FIAT, CRYPTO, and identity rate pairs",
		`
			INSERT INTO pricing.exchange_rate_pairs (
				id, pricing_currency_id, payment_chain_asset_id,
				min_rate, max_rate, max_quote_age_seconds,
				min_source_count, max_source_deviation_bps,
				max_total_markup_bps, quote_commit_margin_seconds,
				status, config_version
			) VALUES
				(
					$1::uuid, $2::uuid, $3::uuid,
					'0.5'::numeric, '2'::numeric, 300,
					2, 0, 0, 5, 'ACTIVE', 1
				),
				(
					$4::uuid, $5::uuid, $3::uuid,
					'0.000001'::numeric, '0.001'::numeric, 300,
					2, 0, 0, 5, 'ACTIVE', 1
				),
				(
					$6::uuid, $7::uuid, $3::uuid,
					'0.9'::numeric, '1.1'::numeric, 300,
					1, 0, 0, 5, 'ACTIVE', 1
				)
		`,
		fixture.fiatPairID,
		fixture.fiatCurrencyID,
		fixture.chainAssetID,
		fixture.cryptoPairID,
		fixture.cryptoCurrencyID,
		fixture.identityPairID,
		fixture.usdtCurrencyID,
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"insert independent trusted rate observations",
		`
			INSERT INTO pricing.exchange_rate_observations (
				id, rate_pair_id, pair_config_version, source_name,
				trust_domain, source_kind, rate, observed_at,
				valid_until, evidence, evidence_sha256
			) VALUES
				(
					$1::uuid, $2::uuid, 1, 'FIAT_ALPHA',
					'fiat-alpha.example', 'MARKET', '1'::numeric,
					clock_timestamp() - interval '2 seconds',
					clock_timestamp() + interval '240 seconds',
					'{"sequence":"a"}'::jsonb,
					decode(repeat('11', 32), 'hex')
				),
				(
					$3::uuid, $2::uuid, 1, 'FIAT_BETA',
					'fiat-beta.example', 'MARKET', '1'::numeric,
					clock_timestamp() - interval '1 second',
					clock_timestamp() + interval '240 seconds',
					'{"sequence":"b"}'::jsonb,
					decode(repeat('12', 32), 'hex')
				),
				(
					$4::uuid, $5::uuid, 1, 'CRYPTO_ALPHA',
					'crypto-alpha.example', 'MARKET',
					'0.000016'::numeric,
					clock_timestamp() - interval '2 seconds',
					clock_timestamp() + interval '240 seconds',
					'{"sequence":"a"}'::jsonb,
					decode(repeat('21', 32), 'hex')
				),
				(
					$6::uuid, $5::uuid, 1, 'CRYPTO_BETA',
					'crypto-beta.example', 'MARKET',
					'0.000016'::numeric,
					clock_timestamp() - interval '1 second',
					clock_timestamp() + interval '240 seconds',
					'{"sequence":"b"}'::jsonb,
					decode(repeat('22', 32), 'hex')
				)
		`,
		fixture.observationIDs[0],
		fixture.fiatPairID,
		fixture.observationIDs[1],
		fixture.observationIDs[2],
		fixture.cryptoPairID,
		fixture.observationIDs[3],
	)

	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit Payment Intent integration fixture")
	}
}

func verticalFixtureExec(
	t *testing.T,
	ctx context.Context,
	tx pgx.Tx,
	operation string,
	statement string,
	arguments ...any,
) {
	t.Helper()
	if _, err := tx.Exec(ctx, statement, arguments...); err != nil {
		t.Fatalf("%s: %v", operation, err)
	}
}

func newVerticalIntegrationService(
	t *testing.T,
	queryer paymentintentpg.Queryer,
) (*paymentintent.Service, func()) {
	t.Helper()
	quotes, err := paymentintentquote.New(
		queryer,
		paymentintentquote.Options{},
	)
	if err != nil {
		t.Fatal("construct PostgreSQL Payment Intent quote provider")
	}
	return newVerticalIntegrationServiceWithQuotes(
		t,
		queryer,
		quotes,
	)
}

func newVerticalIntegrationServiceWithQuotes(
	t *testing.T,
	queryer paymentintentpg.Queryer,
	quotes paymentintent.QuoteProvider,
) (*paymentintent.Service, func()) {
	t.Helper()
	repository, err := paymentintentpg.New(
		queryer,
		paymentintentpg.Options{ClaimLease: 30 * time.Second},
	)
	if err != nil {
		t.Fatal("construct PostgreSQL Payment Intent repository")
	}

	rootKey := make([]byte, checkouttoken.RootKeySize)
	for index := range rootKey {
		rootKey[index] = byte(index + 1)
	}
	manager, err := checkouttoken.NewManager(
		rootKey,
		checkouttoken.CurrentKeyVersion,
	)
	clear(rootKey)
	if err != nil {
		t.Fatal("construct checkout token manager")
	}
	issuer, err := paymentintentruntime.NewCheckoutTokenIssuer(manager)
	if err != nil {
		_ = manager.Close()
		t.Fatal("construct checkout token issuer")
	}
	checkout, err := paymentintentruntime.NewCheckoutURLBuilder(
		"https://pay.example.invalid",
	)
	if err != nil {
		_ = issuer.Close()
		t.Fatal("construct checkout URL builder")
	}
	service, err := paymentintent.NewService(
		repository,
		quotes,
		issuer,
		checkout,
	)
	if err != nil {
		_ = issuer.Close()
		t.Fatal("construct Payment Intent service")
	}
	return service, func() {
		if closeErr := issuer.Close(); closeErr != nil {
			t.Errorf("close checkout token issuer")
		}
	}
}

func createVerticalPaymentIntent(
	t *testing.T,
	service *paymentintent.Service,
	input paymentintent.CreateInput,
) paymentintent.CreatedPaymentIntent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := service.Create(ctx, input)
	if err != nil {
		t.Fatalf("create Payment Intent: %v", err)
	}
	return result
}

func assertVerticalCreation(
	t *testing.T,
	result paymentintent.CreatedPaymentIntent,
	pricingCurrency string,
	pricingAmount string,
	baseAmount string,
	expectedAmount string,
	quoteSource string,
) {
	t.Helper()
	if result.Disposition != paymentintent.DispositionCreated ||
		result.Data.Status != paymentintent.InitialInvoiceStatus ||
		result.Data.InvoiceVersion != paymentintent.InitialInvoiceVersion ||
		result.Data.Pricing.Currency != pricingCurrency ||
		result.Data.Pricing.Amount != pricingAmount ||
		result.Data.Payment.Network != "TRON" ||
		result.Data.Payment.Standard != "TRC20" ||
		result.Data.Payment.Asset != "USDT" ||
		result.Data.Payment.Contract != paymentintent.OfficialTRC20USDT ||
		result.Data.Payment.Address != verticalIntegrationWallet ||
		result.Data.Payment.BaseAmount != baseAmount ||
		result.Data.Payment.ExpectedAmount != expectedAmount ||
		result.Data.Payment.ReceivedAmount != "0" ||
		result.Data.Payment.ConfirmedAmount != "0" ||
		result.Data.Quote.RateDirection != paymentintent.RateDirection ||
		result.Data.Quote.Source != quoteSource ||
		!result.Data.Quote.AmountLocked ||
		!strings.HasPrefix(
			result.Data.CheckoutURL,
			"https://pay.example.invalid/checkout/w2c_ck_",
		) {
		t.Fatal("created Payment Intent projection is not canonical")
	}
}

func removeVerticalQuoteObservations(
	t *testing.T,
	ctx context.Context,
	connection *pgxpool.Conn,
	fixture verticalIntegrationFixture,
) {
	t.Helper()
	tx, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal("begin quote observation removal")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"revoke quote observation",
		`
			UPDATE pricing.exchange_rate_observations
			SET status = 'REVOKED', revoked_at = clock_timestamp()
			WHERE id = $1::uuid
		`,
		fixture.observationIDs[0],
	)
	verticalFixtureExec(
		t,
		ctx,
		tx,
		"delete quote observations",
		`
			DELETE FROM pricing.exchange_rate_observations
			WHERE id = ANY($1::uuid[])
		`,
		fixture.observationIDs[1:],
	)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit quote observation removal")
	}

	var activeCount int
	if err := connection.QueryRow(
		ctx,
		`
			SELECT count(*)
			FROM pricing.exchange_rate_observations
			WHERE rate_pair_id = ANY($1::uuid[])
			  AND status = 'ACTIVE'
		`,
		[]string{fixture.fiatPairID, fixture.cryptoPairID},
	).Scan(&activeCount); err != nil {
		t.Fatal("count active quote observations")
	}
	if activeCount != 0 {
		t.Fatalf(
			"active quote observation count after removal = %d",
			activeCount,
		)
	}
}

func assertExactVerticalReplay(
	t *testing.T,
	replayed paymentintent.CreatedPaymentIntent,
	created paymentintent.CreatedPaymentIntent,
) {
	t.Helper()
	if replayed.Disposition != paymentintent.DispositionReplayed {
		t.Fatalf(
			"replay disposition = %q",
			replayed.Disposition,
		)
	}
	if replayed.Data != created.Data {
		t.Fatal("idempotent replay changed the immutable projection")
	}
}

func assertVerticalPersistence(
	t *testing.T,
	ctx context.Context,
	connection *pgxpool.Conn,
	fixture verticalIntegrationFixture,
	fiat paymentintent.CreatedPaymentIntent,
	crypto paymentintent.CreatedPaymentIntent,
	identity paymentintent.CreatedPaymentIntent,
) {
	t.Helper()
	var (
		intentCount      int
		invoiceCount     int
		historyCount     int
		outboxCount      int
		idempotencyCount int
		quoteCount       int
		candidateCount   int
	)
	if err := connection.QueryRow(
		ctx,
		`
			SELECT
				(
					SELECT count(*)
					FROM payments.payment_intents AS intent
					WHERE intent.store_id = $1::uuid
					  AND (
						(
							intent.external_order_id = $2
							AND intent.pricing_currency_code = $3
							AND intent.pricing_amount = '100'::numeric
						)
						OR (
							intent.external_order_id = $4
							AND intent.pricing_currency_code = $5
							AND intent.pricing_amount = '0.0016'::numeric
						)
						OR (
							intent.external_order_id = $8
							AND intent.pricing_currency_code = 'USDT'
							AND intent.pricing_amount = '100'::numeric
						)
					  )
				),
				(
					SELECT count(*)
					FROM payments.invoices AS invoice
					JOIN payments.payment_intents AS intent
					  ON intent.id = invoice.payment_intent_id
					WHERE invoice.store_id = $1::uuid
					  AND invoice.status = 'PENDING'
					  AND invoice.base_payment_amount = '100'::numeric
					  AND (
						(
							intent.external_order_id = $2
							AND invoice.invoice_no = $6
							AND invoice.expected_payment_amount =
								'100.0001'::numeric
						)
						OR (
							intent.external_order_id = $4
							AND invoice.invoice_no = $7
							AND invoice.expected_payment_amount =
								'100.0002'::numeric
						)
						OR (
							intent.external_order_id = $8
							AND invoice.invoice_no = $9
							AND invoice.expected_payment_amount =
								'100.0003'::numeric
						)
					  )
				),
				(
					SELECT count(*)
					FROM payments.invoice_status_history AS history
					JOIN payments.invoices AS invoice
					  ON invoice.id = history.invoice_id
					WHERE invoice.store_id = $1::uuid
					  AND history.from_status IS NULL
					  AND history.to_status = 'PENDING'
					  AND history.invoice_version = 1
					  AND history.cause_type = 'SYSTEM'
					  AND history.actor_type = 'SYSTEM'
					  AND history.reason_code = 'INVOICE_CREATED'
				),
				(
					SELECT count(*)
					FROM infra.outbox_events AS event
					JOIN payments.invoices AS invoice
					  ON invoice.id = event.aggregate_id
					WHERE invoice.store_id = $1::uuid
					  AND event.aggregate_type = 'INVOICE'
					  AND event.aggregate_version = 1
					  AND event.event_type = 'payment.created'
				),
				(
					SELECT count(*)
					FROM payments.idempotency_records AS receipt
					WHERE receipt.store_id = $1::uuid
					  AND receipt.route_scope =
						'POST:/api/v1/payment-intents'
					  AND receipt.state = 'COMPLETED'
					  AND receipt.resource_type = 'PAYMENT_INTENT'
					  AND receipt.payment_external_order_id IN ($2, $4, $8)
				),
				(
					SELECT count(*)
					FROM pricing.exchange_rate_quotes AS quote
					WHERE quote.rate_pair_id = ANY($10::uuid[])
					  AND (
						(
							jsonb_array_length(quote.source_rates) = 2
							AND quote.source_name = 'COMPOSITE_2'
						)
						OR (
							jsonb_array_length(quote.source_rates) = 1
							AND quote.source_name = 'IDENTITY'
						  )
					  )
				),
				(
					SELECT count(*)
					FROM pricing.payment_intent_quote_candidates AS candidate
					WHERE candidate.store_id = $1::uuid
					  AND candidate.rate_pair_id = ANY($10::uuid[])
					  AND candidate.status = 'CONSUMED'
					  AND candidate.consumed_at IS NOT NULL
					  AND candidate.consumed_quote_id IS NOT NULL
					  AND NOT EXISTS (
						SELECT 1
						FROM jsonb_array_elements(candidate.source_rates)
							AS source_rate(value)
						WHERE source_rate.value->>'candidate_id'
							IS DISTINCT FROM candidate.id::text
					  )
					  AND EXISTS (
						SELECT 1
						FROM pricing.exchange_rate_quotes AS quote
						WHERE quote.id = candidate.consumed_quote_id
						  AND quote.rate_pair_id = candidate.rate_pair_id
						  AND quote.source_rates = candidate.source_rates
					  )
				)
		`,
		fixture.storeID,
		fiat.Data.OrderID,
		fixture.fiatCode,
		crypto.Data.OrderID,
		fixture.cryptoCode,
		fiat.Data.InvoiceNo,
		crypto.Data.InvoiceNo,
		identity.Data.OrderID,
		identity.Data.InvoiceNo,
		[]string{
			fixture.fiatPairID,
			fixture.cryptoPairID,
			fixture.identityPairID,
		},
	).Scan(
		&intentCount,
		&invoiceCount,
		&historyCount,
		&outboxCount,
		&idempotencyCount,
		&quoteCount,
		&candidateCount,
	); err != nil {
		t.Fatalf("read persisted Payment Intent aggregate: %v", err)
	}
	if intentCount != 3 ||
		invoiceCount != 3 ||
		historyCount != 3 ||
		outboxCount != 3 ||
		idempotencyCount != 3 ||
		quoteCount != 3 ||
		candidateCount != 3 {
		t.Fatalf(
			"persisted counts intents=%d invoices=%d history=%d "+
				"outbox=%d idempotency=%d quotes=%d candidates=%d",
			intentCount,
			invoiceCount,
			historyCount,
			outboxCount,
			idempotencyCount,
			quoteCount,
			candidateCount,
		)
	}
}

func cleanupVerticalIntegrationFixture(
	t *testing.T,
	connection *pgxpool.Conn,
	fixture verticalIntegrationFixture,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := connection.Begin(ctx)
	if err != nil {
		t.Errorf("begin Payment Intent integration cleanup")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	cleanupSteps := []struct {
		name      string
		statement string
		arguments []any
	}{
		{
			name: "detach current invoices",
			statement: `
				UPDATE payments.payment_intents
				SET current_invoice_id = NULL
				WHERE store_id = $1::uuid
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete outbox events",
			statement: `
				DELETE FROM infra.outbox_events
				WHERE aggregate_id IN (
					SELECT id
					FROM payments.invoices
					WHERE store_id = $1::uuid
				)
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete invoice history",
			statement: `
				DELETE FROM payments.invoice_status_history
				WHERE invoice_id IN (
					SELECT id
					FROM payments.invoices
					WHERE store_id = $1::uuid
				)
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete amount reservations",
			statement: `
				DELETE FROM payments.invoice_amount_reservations
				WHERE store_id = $1::uuid
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete invoices",
			statement: `
				DELETE FROM payments.invoices
				WHERE store_id = $1::uuid
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete idempotency records",
			statement: `
				DELETE FROM payments.idempotency_records
				WHERE store_id = $1::uuid
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete payment intents",
			statement: `
				DELETE FROM payments.payment_intents
				WHERE store_id = $1::uuid
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete quote candidates",
			statement: `
				DELETE FROM pricing.payment_intent_quote_candidates
				WHERE store_id = $1::uuid
				  AND rate_pair_id = ANY($2::uuid[])
			`,
			arguments: []any{
				fixture.storeID,
				[]string{
					fixture.fiatPairID,
					fixture.cryptoPairID,
					fixture.identityPairID,
				},
			},
		},
		{
			name: "delete exchange-rate quotes",
			statement: `
				DELETE FROM pricing.exchange_rate_quotes
				WHERE rate_pair_id = ANY($1::uuid[])
			`,
			arguments: []any{
				[]string{
					fixture.fiatPairID,
					fixture.cryptoPairID,
					fixture.identityPairID,
				},
			},
		},
		{
			name: "delete allocation buckets",
			statement: `
				DELETE FROM payments.amount_allocation_buckets
				WHERE store_id = $1::uuid
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete wallet daily counters",
			statement: `
				DELETE FROM wallet.wallet_daily_counters
				WHERE wallet_id = $1::uuid
			`,
			arguments: []any{fixture.walletID},
		},
		{
			name: "delete quote observations",
			statement: `
				DELETE FROM pricing.exchange_rate_observations
				WHERE rate_pair_id = ANY($1::uuid[])
			`,
			arguments: []any{
				[]string{
					fixture.fiatPairID,
					fixture.cryptoPairID,
					fixture.identityPairID,
				},
			},
		},
		{
			name: "delete rate pairs",
			statement: `
				DELETE FROM pricing.exchange_rate_pairs
				WHERE id = ANY($1::uuid[])
			`,
			arguments: []any{
				[]string{
					fixture.fiatPairID,
					fixture.cryptoPairID,
					fixture.identityPairID,
				},
			},
		},
		{
			name: "delete suffix policy",
			statement: `
				DELETE FROM payments.store_amount_suffix_policies
				WHERE id = $1::uuid
			`,
			arguments: []any{fixture.suffixPolicyID},
		},
		{
			name: "delete store wallet assignment",
			statement: `
				DELETE FROM wallet.store_wallets
				WHERE store_id = $1::uuid AND wallet_id = $2::uuid
			`,
			arguments: []any{fixture.storeID, fixture.walletID},
		},
		{
			name: "delete receiving wallet",
			statement: `
				DELETE FROM wallet.wallets
				WHERE id = $1::uuid
			`,
			arguments: []any{fixture.walletID},
		},
		{
			name: "delete API Key metadata",
			statement: `
				DELETE FROM merchant.api_keys
				WHERE id = $1::uuid
			`,
			arguments: []any{fixture.apiKeyID},
		},
		{
			name: "delete store",
			statement: `
				DELETE FROM merchant.stores
				WHERE id = $1::uuid
			`,
			arguments: []any{fixture.storeID},
		},
		{
			name: "delete merchant",
			statement: `
				DELETE FROM merchant.merchants
				WHERE id = $1::uuid
			`,
			arguments: []any{fixture.merchantID},
		},
		{
			name: "delete payment chain asset",
			statement: `
				DELETE FROM chain.chain_assets
				WHERE id = $1::uuid
			`,
			arguments: []any{fixture.chainAssetID},
		},
		{
			name: "delete pricing currencies",
			statement: `
				DELETE FROM pricing.currencies
				WHERE id = ANY($1::uuid[])
			`,
			arguments: []any{
				[]string{
					fixture.fiatCurrencyID,
					fixture.cryptoCurrencyID,
					fixture.usdtCurrencyID,
				},
			},
		},
	}

	for _, step := range cleanupSteps {
		if _, err := tx.Exec(
			ctx,
			step.statement,
			step.arguments...,
		); err != nil {
			t.Errorf("Payment Intent integration cleanup %s: %v", step.name, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Errorf("commit Payment Intent integration cleanup: %v", err)
	}
}
