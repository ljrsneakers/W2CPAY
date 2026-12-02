// Package config loads and validates process configuration.
//
// Sensitive values can be supplied either directly (NAME) or through a
// Docker/Kubernetes secret file (NAME_FILE). Defining both is rejected so that
// deployments cannot silently use an unintended value.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var discoveryLoginPattern = regexp.MustCompile(`^w2cpay_discovery_[a-z0-9_]{1,48}_login$`)

const (
	ComponentAPI                 = "api"
	ComponentWorker              = "worker"
	ComponentWatcher             = "watcher"
	ComponentDiscoveryCollector  = "discovery-collector"
	ComponentDiscoveryAggregator = "discovery-aggregator"
	ComponentDiscoveryPromoter   = "discovery-promoter"
	ComponentMatcher             = "matcher"
	ComponentReconciler          = "reconciler"
	ComponentRateIngestor        = "rate-ingestor"
	ComponentFinalityAttestor    = "finality-attestor"
	ComponentMigrate             = "migrate"
	ComponentCLI                 = "w2cpayctl"

	// CurrentMFASecretKeyVersion is intentionally fixed until the runtime has a
	// reviewed multi-version decrypt keyring and database coverage check.
	// Accepting an arbitrary active version today could make every existing
	// administrator TOTP envelope unreadable after a configuration-only change.
	CurrentMFASecretKeyVersion int32 = 1
)

type Config struct {
	Component             string
	Environment           string
	LogLevel              slog.Level
	ShutdownTimeout       time.Duration
	DependencyTimeout     time.Duration
	HeartbeatInterval     time.Duration
	HeartbeatFile         string
	HTTP                  HTTPConfig
	Database              DatabaseConfig
	AuthDatabase          DatabaseConfig
	ReadonlyDatabase      DatabaseConfig
	Redis                 RedisConfig
	Secrets               SecretsConfig
	MFA                   MFAConfig
	APIKeySecrets         APIKeySecretConfig
	AdminAuth             AdminAuthConfig
	PaymentIntent         PaymentIntentConfig
	Worker                WorkerConfig
	Watcher               WatcherConfig
	DiscoveryProviderAuth DiscoveryProviderAuthConfig
	Matcher               MatcherConfig
	Reconciler            ReconcilerConfig
	RateIngestor          RateIngestorConfig
	FinalityAttestor      FinalityAttestorConfig
	DiscoveryAggregator   DiscoveryAggregatorConfig
	DiscoveryPromoter     DiscoveryPromoterConfig
	MigrationsDir         string
	// CheckoutEnabled gates registration of the public checkout view route
	// (GET /api/public/v1/checkout/:token). It defaults to false so the
	// not-yet-released checkout surface stays unmounted; set
	// W2CPAY_CHECKOUT_ENABLED=true (API component) only once the checkout read
	// path is fixed. API component only.
	CheckoutEnabled bool
	// InvoiceCancelEnabled gates registration of the administrator invoice
	// cancel mutation route (POST
	// /api/admin/v1/invoices/:invoice_no/actions/cancel). It defaults to false:
	// exposing a live funding-path mutation is an owner decision, so the route
	// stays unmounted until W2CPAY_INVOICE_CANCEL_ENABLED=true (API component).
	// API component only.
	InvoiceCancelEnabled bool
	// ManualReviewResolutionEnabled gates registration of the administrator
	// manual-review resolution mutation route (POST
	// /api/admin/v1/invoices/:invoice_no/actions/resolve-no-valid-payment). It
	// defaults to false for the same owner-gated reason as InvoiceCancelEnabled;
	// set W2CPAY_MANUAL_REVIEW_RESOLUTION_ENABLED=true (API component) to mount
	// it. API component only.
	ManualReviewResolutionEnabled bool
	// RateObservationReadEnabled gates registration of the administrator curated
	// raw-rate-observation read route (GET /api/admin/v1/rate-observations). It
	// reads through a SECURITY DEFINER function added by the STAGED migration
	// 000058, which can only apply after the irreversible 000055-000057 cutover and
	// ReleaseSchemaMax > 54. It defaults to false so the endpoint stays unmounted
	// (the function does not exist in ordinary deployments); set
	// W2CPAY_RATE_OBSERVATION_READ_ENABLED=true (API component) only once that
	// migration is live. API component only.
	RateObservationReadEnabled bool
	// QuoteCandidateReadEnabled gates registration of the administrator curated
	// pricing-quote-candidate read route (GET /api/admin/v1/quote-candidates). It
	// reads through a SECURITY DEFINER function added by the STAGED migration
	// 000060, which can only apply after the irreversible 000055-000057 cutover and
	// after ReleaseSchemaMax is raised past 54. It is fail-closed by default
	// (the function does not exist in ordinary deployments); set
	// W2CPAY_QUOTE_CANDIDATE_READ_ENABLED=true (API component) only once that
	// migration is live. API component only.
	QuoteCandidateReadEnabled bool
	// ReconciliationFindingReadEnabled gates registration of the administrator
	// curated payment-reconciliation-finding read route
	// (GET /api/admin/v1/reconciliation-findings). It reads through a SECURITY
	// DEFINER function added by the STAGED migration 000061, which can only apply
	// after the irreversible 000055-000057 cutover and after ReleaseSchemaMax is
	// raised past 54. It is fail-closed by default (the function does not exist in
	// ordinary deployments); set W2CPAY_RECONCILIATION_FINDING_READ_ENABLED=true
	// (API component) only once that migration is live. API component only.
	ReconciliationFindingReadEnabled bool
	// WebhookDeliveryReadEnabled gates registration of the administrator curated
	// webhook-delivery read route (GET /api/admin/v1/webhook-deliveries). It reads
	// through a SECURITY DEFINER function added by the STAGED migration 000062,
	// which can only apply after the irreversible 000055-000057 cutover and after
	// ReleaseSchemaMax is raised past 54. It is fail-closed by default (the function
	// does not exist in ordinary deployments); set
	// W2CPAY_WEBHOOK_DELIVERY_READ_ENABLED=true (API component) only once that
	// migration is live. API component only.
	WebhookDeliveryReadEnabled bool
	// WebhookDeliveryAttemptReadEnabled gates registration of the administrator
	// curated webhook-delivery-attempt read route
	// (GET /api/admin/v1/webhook-delivery-attempts). It is the attempt-level drill
	// down of the webhook-delivery ledger and reads through a SECURITY DEFINER
	// function added by the STAGED migration 000063, which can only apply after the
	// irreversible 000055-000057 cutover and after ReleaseSchemaMax is raised past
	// 54. It is fail-closed by default (the function does not exist in ordinary
	// deployments); set W2CPAY_WEBHOOK_DELIVERY_ATTEMPT_READ_ENABLED=true (API
	// component) only once that migration is live. API component only.
	WebhookDeliveryAttemptReadEnabled bool
	// VerificationAttemptReadEnabled gates registration of the administrator
	// curated webhook-endpoint verification-attempt read route
	// (GET /api/admin/v1/webhook-verification-attempts). No admin runtime role can
	// read any webhook table directly (schema webhook is REVOKE ALL FROM PUBLIC at
	// 000030 and w2cpay_readonly lacks even schema webhook USAGE), so it reads
	// through a SECURITY DEFINER function added by the STAGED migration 000064,
	// which can only apply after the irreversible 000055-000057 cutover and after
	// ReleaseSchemaMax is raised past 54. It is fail-closed by default (the function
	// does not exist in ordinary deployments); set
	// W2CPAY_WEBHOOK_VERIFICATION_ATTEMPT_READ_ENABLED=true (API component) only once
	// that migration is live. API component only.
	VerificationAttemptReadEnabled bool
	// RbacRolePermissionReadEnabled gates registration of the administrator curated
	// RBAC role->permission definition read route
	// (GET /api/admin/v1/rbac-role-permissions). Unlike the 000058-000063 ledger
	// readers, this one is v54-live: the app pool (w2cpay_api) retains direct SELECT
	// on auth.roles/permissions/role_permissions (000004:33 GRANT, net 000005:410
	// REVOKE + 438 re-GRANT, never re-revoked), so the reader reads those catalog
	// tables directly and projects a curated whitelist in Go -- no cutover, no
	// migration, no new grant required. The STAGED migration 000065 ships an
	// equivalent SECURITY DEFINER function as OPTIONAL post-cutover boundary
	// hardening, but the reader does not call it. It is fail-closed by default not
	// because the capability is unavailable (it works on v54) but as an operational
	// opt-in for this sensitive platform-wide permission-matrix surface: set
	// W2CPAY_RBAC_ROLE_PERMISSION_READ_ENABLED=true (API component) to enable it.
	// API component only.
	RbacRolePermissionReadEnabled bool
	// SystemSettingReadEnabled gates registration of the administrator curated
	// system-setting read route (GET /api/admin/v1/system-settings). It reads
	// through a SECURITY DEFINER function added by the STAGED migration 000066 that
	// masks every encrypted value at the database boundary, which can only apply
	// after the irreversible 000055-000057 cutover and after ReleaseSchemaMax is
	// raised past 54. It is fail-closed by default (the function does not exist in
	// ordinary deployments); set W2CPAY_SYSTEM_SETTING_READ_ENABLED=true (API
	// component) only once that migration is live. API component only.
	SystemSettingReadEnabled bool
	// OrphanTransactionReadEnabled gates registration of the administrator curated
	// orphan (UNMATCHED) on-chain-transaction read route
	// (GET /api/admin/v1/orphan-transactions). It reads through a SECURITY DEFINER
	// function added by the STAGED migration 000067, which can only apply after the
	// irreversible 000055-000057 cutover and after ReleaseSchemaMax is raised past
	// 54. It is fail-closed by default (the function does not exist in ordinary
	// deployments); set W2CPAY_ORPHAN_TRANSACTION_READ_ENABLED=true (API component)
	// only once that migration is live. API component only.
	OrphanTransactionReadEnabled bool
}

type HTTPConfig struct {
	Address           string
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
	TrustedProxies    []string
}

type SecretsConfig struct {
	JWTSigningKey       []byte
	ConfigEncryptionKey []byte
	AuthRateLimitKey    []byte
	APIKeyKEKs          map[int32][]byte
}

type MFAConfig struct {
	ActiveSecretKeyVersion int32
}

// APIKeySecretConfig selects the only KEK version allowed for new API Key
// envelopes. SecretsConfig.APIKeyKEKs may additionally contain decrypt-only
// historical versions.
type APIKeySecretConfig struct {
	ActiveKEKVersion int32
}

type DatabaseConfig struct {
	URL             string
	ApplicationName string
	MaxConnections  int32
	MinConnections  int32
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
}

type RedisConfig struct {
	Address      string
	Username     string
	Password     string
	Database     int
	DialTimeout  time.Duration
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	UseTLS       bool
}

type WorkerConfig struct {
	APINoncePurgeInterval             time.Duration
	APINoncePurgeRunTimeout           time.Duration
	APINoncePurgeBatchSize            int
	APINoncePurgeMaxBatches           int
	InvoiceExpiryPollInterval         time.Duration
	InvoiceExpiryRunTimeout           time.Duration
	InvoiceExpiryBatchSize            int
	InvoiceExpiryInitialBackoff       time.Duration
	WebhookPollInterval               time.Duration
	WebhookRunTimeout                 time.Duration
	WebhookBatchSize                  int
	WebhookMaxConcurrency             int
	WebhookLeaseDuration              time.Duration
	WebhookConnectTimeout             time.Duration
	WebhookRequestTimeout             time.Duration
	WebhookMaxResponseBytes           int
	WebhookMaxRedirects               int
	WebhookVerificationPollInterval   time.Duration
	WebhookVerificationRunTimeout     time.Duration
	WebhookVerificationRequestTimeout time.Duration
	WebhookVerificationLeaseDuration  time.Duration
	WebhookVerificationMaxConcurrency int
	FulfillmentHoldPollInterval       time.Duration
	FulfillmentHoldRunTimeout         time.Duration
	FulfillmentHoldBatchSize          int
	FulfillmentHoldInitialBackoff     time.Duration
}

// WatcherConfig contains process-wide ceilings for the TRON discovery
// scanner. The authoritative cursor, rewind depth, provider identity, endpoint
// and request limits are leased from PostgreSQL; environment configuration
// cannot select a chain, token contract, provider or starting height.
type WatcherConfig struct {
	CollectorSlot   string
	PollInterval    time.Duration
	RunTimeout      time.Duration
	BlockWindow     int
	MaxConcurrency  int
	MaxResponseSize int
	MaxCursorLag    int64
	// LegacyCombinedExecution acknowledges that one process and LOGIN can read
	// both provider groups. It is permitted only for non-production fixtures.
	LegacyCombinedExecution bool
}

// DiscoveryProviderAuth is process-local credential material. Only the
// non-secret reference may be compared with a database claim.
type DiscoveryProviderAuthConfig struct {
	Scheme        string
	CredentialRef string
	APIKey        []byte
}

// MatcherConfig contains only process-level scheduler ceilings. Payment
// identity, address, amount, pricing currency, match method and finality
// decisions remain database-authoritative and cannot be supplied through
// process configuration.
type MatcherConfig struct {
	PollInterval   time.Duration
	RunTimeout     time.Duration
	BatchSize      int
	InitialBackoff time.Duration
}

// ReconcilerConfig contains only process-level scheduler ceilings. Candidate
// selection, canonicality/finality evidence, Invoice/Allocation state,
// escalation, notification, and fulfillment eligibility remain
// database-authoritative.
type ReconcilerConfig struct {
	PollInterval   time.Duration
	RunTimeout     time.Duration
	BatchSize      int
	InitialBackoff time.Duration
}

// RateIngestorConfig contains process-wide safety ceilings. Provider-specific
// schedules and timeouts are stored in the trusted database registry and must
// fit inside these limits.
type RateIngestorConfig struct {
	PollInterval    time.Duration
	RunTimeout      time.Duration
	BatchSize       int
	MaxResponseSize int
}

// FinalityAttestorConfig contains only process-level scheduler limits. The
// authoritative provider group, endpoint, request timeout, and claim lease are
// bound by session_user and returned by the database claim function.
type FinalityAttestorConfig struct {
	PollInterval   time.Duration
	RunTimeout     time.Duration
	BatchSize      int
	MaxConcurrency int
}

// DiscoveryAggregatorConfig contains only database scheduler limits. The
// process deliberately has no provider endpoint or credential configuration.
type DiscoveryAggregatorConfig struct {
	PollInterval time.Duration
	RunTimeout   time.Duration
	Lease        time.Duration
}

// DiscoveryPromoterConfig contains only database scheduler limits. Canonical
// observations and transaction facts are never accepted from process config.
type DiscoveryPromoterConfig struct {
	PollInterval time.Duration
	RunTimeout   time.Duration
	Lease        time.Duration
}

// PaymentIntentConfig contains only non-secret runtime policy. Checkout token
// encryption derives a dedicated purpose key from ConfigEncryptionKey.
type PaymentIntentConfig struct {
	CheckoutBaseURL string
	RequestTimeout  time.Duration
	ClaimLease      time.Duration
}

// Load reads the process environment and validates every setting before
// returning. It has no network side effects.
func Load(component string) (cfg Config, returnErr error) {
	if !validComponent(component) {
		return Config{}, fmt.Errorf("unsupported component %q", component)
	}

	// A later validation error must not leave an already-loaded key reachable
	// through this stack frame. Successful callers own the returned buffers and
	// must call WipeSecrets when their process is shutting down.
	defer func() {
		if returnErr != nil {
			cfg.WipeSecrets()
			cfg = Config{}
		}
	}()

	cfg.Component = component
	cfg.Environment = envOrDefault("W2CPAY_ENVIRONMENT", "development")
	cfg.ShutdownTimeout = durationOrDefault("W2CPAY_SHUTDOWN_TIMEOUT", 20*time.Second)
	cfg.DependencyTimeout = durationOrDefault("W2CPAY_DEPENDENCY_TIMEOUT", 3*time.Second)
	cfg.HeartbeatInterval = durationOrDefault("W2CPAY_HEARTBEAT_INTERVAL", 15*time.Second)
	cfg.HeartbeatFile = envOrDefault("W2CPAY_HEARTBEAT_FILE", "/tmp/w2cpay-heartbeat")
	cfg.MigrationsDir = envOrDefault("W2CPAY_MIGRATIONS_DIR", "migrations")
	if component == ComponentWatcher || component == ComponentDiscoveryCollector {
		prefix := "W2CPAY_WATCHER_"
		if component == ComponentDiscoveryCollector {
			prefix = "W2CPAY_DISCOVERY_COLLECTOR_"
		}
		cfg.Watcher = WatcherConfig{
			CollectorSlot: strings.ToUpper(strings.TrimSpace(
				os.Getenv("W2CPAY_DISCOVERY_COLLECTOR_SLOT"),
			)),
			PollInterval: durationOrDefault(
				prefix+"POLL_INTERVAL",
				5*time.Second,
			),
			RunTimeout: durationOrDefault(
				prefix+"RUN_TIMEOUT",
				15*time.Second,
			),
			BlockWindow: intOrDefault(
				map[bool]string{true: prefix + "BATCH_SIZE", false: prefix + "BLOCK_WINDOW"}[component == ComponentDiscoveryCollector],
				16,
			),
			MaxConcurrency: intOrDefault(
				"W2CPAY_WATCHER_MAX_CONCURRENCY",
				4,
			),
			MaxResponseSize: intOrDefault(
				"W2CPAY_WATCHER_MAX_RESPONSE_BYTES",
				2<<20,
			),
			MaxCursorLag: int64(intOrDefault(
				"W2CPAY_WATCHER_MAX_CURSOR_LAG_BLOCKS",
				120,
			)),
			LegacyCombinedExecution: boolOrDefault(
				"W2CPAY_WATCHER_ALLOW_LEGACY_COMBINED_EXECUTION",
				false,
			),
		}
		if component == ComponentDiscoveryCollector {
			cfg.DiscoveryProviderAuth, returnErr = loadDiscoveryProviderAuth(cfg.Environment)
			if returnErr != nil {
				return cfg, returnErr
			}
		}
	}
	if component == ComponentMatcher {
		cfg.Matcher = MatcherConfig{
			PollInterval: durationOrDefault(
				"W2CPAY_MATCHER_POLL_INTERVAL",
				5*time.Second,
			),
			RunTimeout: durationOrDefault(
				"W2CPAY_MATCHER_RUN_TIMEOUT",
				4*time.Second,
			),
			BatchSize: intOrDefault(
				"W2CPAY_MATCHER_BATCH_SIZE",
				100,
			),
			InitialBackoff: durationOrDefault(
				"W2CPAY_MATCHER_INITIAL_BACKOFF",
				time.Second,
			),
		}
	}
	if component == ComponentReconciler {
		cfg.Reconciler = ReconcilerConfig{
			PollInterval: durationOrDefault(
				"W2CPAY_RECONCILER_POLL_INTERVAL",
				10*time.Second,
			),
			RunTimeout: durationOrDefault(
				"W2CPAY_RECONCILER_RUN_TIMEOUT",
				8*time.Second,
			),
			BatchSize: intOrDefault(
				"W2CPAY_RECONCILER_BATCH_SIZE",
				100,
			),
			InitialBackoff: durationOrDefault(
				"W2CPAY_RECONCILER_INITIAL_BACKOFF",
				time.Second,
			),
		}
	}
	if component == ComponentWorker {
		cfg.Worker = WorkerConfig{
			APINoncePurgeInterval: durationOrDefault(
				"W2CPAY_WORKER_API_NONCE_PURGE_INTERVAL",
				time.Minute,
			),
			APINoncePurgeRunTimeout: durationOrDefault(
				"W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT",
				5*time.Second,
			),
			APINoncePurgeBatchSize: intOrDefault(
				"W2CPAY_WORKER_API_NONCE_PURGE_BATCH_SIZE",
				1000,
			),
			APINoncePurgeMaxBatches: intOrDefault(
				"W2CPAY_WORKER_API_NONCE_PURGE_MAX_BATCHES",
				10,
			),
			InvoiceExpiryPollInterval: durationOrDefault(
				"W2CPAY_WORKER_INVOICE_EXPIRY_POLL_INTERVAL",
				10*time.Second,
			),
			InvoiceExpiryRunTimeout: durationOrDefault(
				"W2CPAY_WORKER_INVOICE_EXPIRY_RUN_TIMEOUT",
				8*time.Second,
			),
			InvoiceExpiryBatchSize: intOrDefault(
				"W2CPAY_WORKER_INVOICE_EXPIRY_BATCH_SIZE",
				100,
			),
			InvoiceExpiryInitialBackoff: durationOrDefault(
				"W2CPAY_WORKER_INVOICE_EXPIRY_INITIAL_BACKOFF",
				time.Second,
			),
			WebhookPollInterval: durationOrDefault(
				"W2CPAY_WORKER_WEBHOOK_POLL_INTERVAL",
				time.Second,
			),
			WebhookRunTimeout: durationOrDefault(
				"W2CPAY_WORKER_WEBHOOK_RUN_TIMEOUT",
				12*time.Second,
			),
			WebhookBatchSize: intOrDefault(
				"W2CPAY_WORKER_WEBHOOK_BATCH_SIZE",
				32,
			),
			WebhookMaxConcurrency: intOrDefault(
				"W2CPAY_WORKER_WEBHOOK_MAX_CONCURRENCY",
				4,
			),
			WebhookLeaseDuration: durationOrDefault(
				"W2CPAY_WORKER_WEBHOOK_LEASE_DURATION",
				30*time.Second,
			),
			WebhookConnectTimeout: durationOrDefault(
				"W2CPAY_WORKER_WEBHOOK_CONNECT_TIMEOUT",
				3*time.Second,
			),
			WebhookRequestTimeout: durationOrDefault(
				"W2CPAY_WORKER_WEBHOOK_REQUEST_TIMEOUT",
				8*time.Second,
			),
			WebhookMaxResponseBytes: intOrDefault(
				"W2CPAY_WORKER_WEBHOOK_MAX_RESPONSE_BYTES",
				64<<10,
			),
			WebhookMaxRedirects: intOrDefault(
				"W2CPAY_WORKER_WEBHOOK_MAX_REDIRECTS",
				1,
			),
			WebhookVerificationPollInterval:   durationOrDefault("W2CPAY_WORKER_WEBHOOK_VERIFICATION_POLL_INTERVAL", 2*time.Second),
			WebhookVerificationRunTimeout:     durationOrDefault("W2CPAY_WORKER_WEBHOOK_VERIFICATION_RUN_TIMEOUT", 12*time.Second),
			WebhookVerificationRequestTimeout: durationOrDefault("W2CPAY_WORKER_WEBHOOK_VERIFICATION_REQUEST_TIMEOUT", 8*time.Second),
			WebhookVerificationLeaseDuration:  durationOrDefault("W2CPAY_WORKER_WEBHOOK_VERIFICATION_LEASE_DURATION", 30*time.Second),
			WebhookVerificationMaxConcurrency: intOrDefault("W2CPAY_WORKER_WEBHOOK_VERIFICATION_MAX_CONCURRENCY", 4),
			FulfillmentHoldPollInterval:       durationOrDefault("W2CPAY_WORKER_FULFILLMENT_HOLD_POLL_INTERVAL", 10*time.Second),
			FulfillmentHoldRunTimeout:         durationOrDefault("W2CPAY_WORKER_FULFILLMENT_HOLD_RUN_TIMEOUT", 8*time.Second),
			FulfillmentHoldBatchSize:          intOrDefault("W2CPAY_WORKER_FULFILLMENT_HOLD_BATCH_SIZE", 100),
			FulfillmentHoldInitialBackoff:     durationOrDefault("W2CPAY_WORKER_FULFILLMENT_HOLD_INITIAL_BACKOFF", time.Second),
		}
	}
	if component == ComponentRateIngestor {
		cfg.RateIngestor = RateIngestorConfig{
			PollInterval: durationOrDefault(
				"W2CPAY_RATE_INGESTOR_POLL_INTERVAL",
				5*time.Second,
			),
			RunTimeout: durationOrDefault(
				"W2CPAY_RATE_INGESTOR_RUN_TIMEOUT",
				4*time.Second,
			),
			BatchSize: intOrDefault(
				"W2CPAY_RATE_INGESTOR_BATCH_SIZE",
				32,
			),
			MaxResponseSize: intOrDefault(
				"W2CPAY_RATE_INGESTOR_MAX_RESPONSE_BYTES",
				64<<10,
			),
		}
	}
	if component == ComponentFinalityAttestor {
		cfg.FinalityAttestor = FinalityAttestorConfig{
			PollInterval: durationOrDefault(
				"W2CPAY_FINALITY_ATTESTOR_POLL_INTERVAL",
				10*time.Second,
			),
			RunTimeout: durationOrDefault(
				"W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT",
				8*time.Second,
			),
			BatchSize: intOrDefault(
				"W2CPAY_FINALITY_ATTESTOR_BATCH_SIZE",
				32,
			),
			MaxConcurrency: intOrDefault(
				"W2CPAY_FINALITY_ATTESTOR_MAX_CONCURRENCY",
				4,
			),
		}
	}
	if component == ComponentDiscoveryAggregator {
		cfg.DiscoveryAggregator = DiscoveryAggregatorConfig{
			PollInterval: durationOrDefault("W2CPAY_DISCOVERY_AGGREGATOR_POLL_INTERVAL", 5*time.Second),
			RunTimeout:   durationOrDefault("W2CPAY_DISCOVERY_AGGREGATOR_RUN_TIMEOUT", 4*time.Second),
			Lease:        durationOrDefault("W2CPAY_DISCOVERY_AGGREGATOR_LEASE", 15*time.Second),
		}
	}
	if component == ComponentDiscoveryPromoter {
		cfg.DiscoveryPromoter = DiscoveryPromoterConfig{
			PollInterval: durationOrDefault("W2CPAY_DISCOVERY_PROMOTER_POLL_INTERVAL", 5*time.Second),
			RunTimeout:   durationOrDefault("W2CPAY_DISCOVERY_PROMOTER_RUN_TIMEOUT", 4*time.Second),
			Lease:        durationOrDefault("W2CPAY_DISCOVERY_PROMOTER_LEASE", 15*time.Second),
		}
	}

	levelText := envOrDefault("W2CPAY_LOG_LEVEL", "info")
	if err := cfg.LogLevel.UnmarshalText([]byte(levelText)); err != nil {
		return cfg, fmt.Errorf("W2CPAY_LOG_LEVEL: %w", err)
	}

	cfg.HTTP = HTTPConfig{
		Address:           envOrDefault("W2CPAY_HTTP_ADDR", ":8080"),
		ReadHeaderTimeout: durationOrDefault("W2CPAY_HTTP_READ_HEADER_TIMEOUT", 5*time.Second),
		ReadTimeout:       durationOrDefault("W2CPAY_HTTP_READ_TIMEOUT", 15*time.Second),
		WriteTimeout:      durationOrDefault("W2CPAY_HTTP_WRITE_TIMEOUT", 15*time.Second),
		IdleTimeout:       durationOrDefault("W2CPAY_HTTP_IDLE_TIMEOUT", 60*time.Second),
		MaxHeaderBytes:    intOrDefault("W2CPAY_HTTP_MAX_HEADER_BYTES", 1<<20),
	}

	if component == ComponentAPI {
		trustedProxies, proxyErr := parseTrustedProxies(os.Getenv("W2CPAY_TRUSTED_PROXIES"), cfg.Environment)
		if proxyErr != nil {
			return cfg, proxyErr
		}
		cfg.HTTP.TrustedProxies = trustedProxies
		checkoutBaseURL, checkoutBaseURLSet :=
			os.LookupEnv("W2CPAY_CHECKOUT_BASE_URL")
		if !checkoutBaseURLSet {
			if cfg.Environment == "staging" ||
				cfg.Environment == "production" {
				return cfg, fmt.Errorf(
					"W2CPAY_CHECKOUT_BASE_URL is required in %s",
					cfg.Environment,
				)
			}
			checkoutBaseURL = "https://localhost"
		}
		cfg.PaymentIntent = PaymentIntentConfig{
			CheckoutBaseURL: checkoutBaseURL,
			RequestTimeout: durationOrDefault(
				"W2CPAY_PAYMENT_INTENT_REQUEST_TIMEOUT",
				10*time.Second,
			),
			ClaimLease: durationOrDefault(
				"W2CPAY_PAYMENT_INTENT_CLAIM_LEASE",
				30*time.Second,
			),
		}
		// Fail-closed by default: leave the checkout view route unmounted unless
		// explicitly enabled. See Config.CheckoutEnabled.
		cfg.CheckoutEnabled = boolOrDefault("W2CPAY_CHECKOUT_ENABLED", false)
		// Fail-closed by default: live funding-path mutation routes stay
		// unmounted unless explicitly enabled. See Config.InvoiceCancelEnabled
		// and Config.ManualReviewResolutionEnabled.
		cfg.InvoiceCancelEnabled = boolOrDefault("W2CPAY_INVOICE_CANCEL_ENABLED", false)
		cfg.ManualReviewResolutionEnabled = boolOrDefault(
			"W2CPAY_MANUAL_REVIEW_RESOLUTION_ENABLED",
			false,
		)
		// Fail-closed by default: the curated raw-rate-observation reader depends on
		// the STAGED migration 000058 (post-cutover, ReleaseSchemaMax > 54) and
		// stays unmounted unless explicitly enabled. See
		// Config.RateObservationReadEnabled.
		cfg.RateObservationReadEnabled = boolOrDefault(
			"W2CPAY_RATE_OBSERVATION_READ_ENABLED",
			false,
		)
		// Fail-closed by default: the curated pricing-quote-candidate reader depends
		// on the STAGED migration 000060 (post-cutover, ReleaseSchemaMax > 54) and
		// stays unmounted unless explicitly enabled. See
		// Config.QuoteCandidateReadEnabled.
		cfg.QuoteCandidateReadEnabled = boolOrDefault(
			"W2CPAY_QUOTE_CANDIDATE_READ_ENABLED",
			false,
		)
		// Fail-closed by default: the curated payment-reconciliation-finding reader
		// depends on the STAGED migration 000061 (post-cutover, ReleaseSchemaMax > 54)
		// and stays unmounted unless explicitly enabled. See
		// Config.ReconciliationFindingReadEnabled.
		cfg.ReconciliationFindingReadEnabled = boolOrDefault(
			"W2CPAY_RECONCILIATION_FINDING_READ_ENABLED",
			false,
		)
		// Fail-closed by default: the curated webhook-delivery reader depends on the
		// STAGED migration 000062 (post-cutover, ReleaseSchemaMax > 54) and stays
		// unmounted unless explicitly enabled. See Config.WebhookDeliveryReadEnabled.
		cfg.WebhookDeliveryReadEnabled = boolOrDefault(
			"W2CPAY_WEBHOOK_DELIVERY_READ_ENABLED",
			false,
		)
		// Fail-closed by default: the curated webhook-delivery-attempt reader depends
		// on the STAGED migration 000063 (post-cutover, ReleaseSchemaMax > 54) and
		// stays unmounted unless explicitly enabled. See
		// Config.WebhookDeliveryAttemptReadEnabled.
		cfg.WebhookDeliveryAttemptReadEnabled = boolOrDefault(
			"W2CPAY_WEBHOOK_DELIVERY_ATTEMPT_READ_ENABLED",
			false,
		)
		// Fail-closed by default: the curated webhook-endpoint verification-attempt
		// reader depends on the STAGED migration 000064 (post-cutover,
		// ReleaseSchemaMax > 54) and stays unmounted unless explicitly enabled. See
		// Config.VerificationAttemptReadEnabled.
		cfg.VerificationAttemptReadEnabled = boolOrDefault(
			"W2CPAY_WEBHOOK_VERIFICATION_ATTEMPT_READ_ENABLED",
			false,
		)
		// Fail-closed by default: the curated RBAC role->permission reader works on the
		// v54 release schema today (app pool reads the RBAC catalog directly; no
		// cutover dependency), but stays unmounted unless explicitly enabled as an
		// operational opt-in for this sensitive permission-matrix surface. See
		// Config.RbacRolePermissionReadEnabled.
		cfg.RbacRolePermissionReadEnabled = boolOrDefault(
			"W2CPAY_RBAC_ROLE_PERMISSION_READ_ENABLED",
			false,
		)
		// Fail-closed by default: the curated system-setting reader depends on the
		// STAGED migration 000066 (post-cutover, ReleaseSchemaMax > 54) and stays
		// unmounted unless explicitly enabled. See Config.SystemSettingReadEnabled.
		cfg.SystemSettingReadEnabled = boolOrDefault(
			"W2CPAY_SYSTEM_SETTING_READ_ENABLED",
			false,
		)
		// Fail-closed by default: the curated orphan on-chain-transaction reader
		// depends on the STAGED migration 000067 (post-cutover, ReleaseSchemaMax > 54)
		// and stays unmounted unless explicitly enabled. See
		// Config.OrphanTransactionReadEnabled.
		cfg.OrphanTransactionReadEnabled = boolOrDefault(
			"W2CPAY_ORPHAN_TRANSACTION_READ_ENABLED",
			false,
		)
	}

	databaseURL, err := valueOrFile("W2CPAY_DATABASE_URL", true)
	if err != nil {
		return cfg, err
	}
	cfg.Database = DatabaseConfig{
		URL:             databaseURL,
		ApplicationName: "w2cpay/" + component,
		MaxConnections:  int32(intOrDefault("W2CPAY_DATABASE_MAX_CONNS", 20)),
		MinConnections:  int32(intOrDefault("W2CPAY_DATABASE_MIN_CONNS", 2)),
		MaxConnLifetime: durationOrDefault("W2CPAY_DATABASE_MAX_CONN_LIFETIME", 30*time.Minute),
		MaxConnIdleTime: durationOrDefault("W2CPAY_DATABASE_MAX_CONN_IDLE_TIME", 5*time.Minute),
	}
	if component == ComponentAPI {
		authDatabaseURL, authDatabaseErr := valueOrFile(
			"W2CPAY_AUTH_DATABASE_URL",
			true,
		)
		if authDatabaseErr != nil {
			return cfg, authDatabaseErr
		}
		cfg.AuthDatabase = DatabaseConfig{
			URL:             authDatabaseURL,
			ApplicationName: "w2cpay/api-auth",
			MaxConnections: int32(
				intOrDefault("W2CPAY_AUTH_DATABASE_MAX_CONNS", 10),
			),
			MinConnections: int32(
				intOrDefault("W2CPAY_AUTH_DATABASE_MIN_CONNS", 1),
			),
			MaxConnLifetime: durationOrDefault(
				"W2CPAY_AUTH_DATABASE_MAX_CONN_LIFETIME",
				30*time.Minute,
			),
			MaxConnIdleTime: durationOrDefault(
				"W2CPAY_AUTH_DATABASE_MAX_CONN_IDLE_TIME",
				5*time.Minute,
			),
		}
		readonlyDatabaseURL, readonlyDatabaseErr := valueOrFile(
			"W2CPAY_DATABASE_READONLY_URL",
			true,
		)
		if readonlyDatabaseErr != nil {
			return cfg, readonlyDatabaseErr
		}
		cfg.ReadonlyDatabase = DatabaseConfig{
			URL:             readonlyDatabaseURL,
			ApplicationName: "w2cpay/api-readonly",
			MaxConnections: int32(
				intOrDefault("W2CPAY_DATABASE_READONLY_MAX_CONNS", 10),
			),
			MinConnections: int32(
				intOrDefault("W2CPAY_DATABASE_READONLY_MIN_CONNS", 1),
			),
			MaxConnLifetime: durationOrDefault(
				"W2CPAY_DATABASE_READONLY_MAX_CONN_LIFETIME",
				30*time.Minute,
			),
			MaxConnIdleTime: durationOrDefault(
				"W2CPAY_DATABASE_READONLY_MAX_CONN_IDLE_TIME",
				5*time.Minute,
			),
		}
	}

	if component == ComponentAPI {
		cfg.Secrets.JWTSigningKey, err = secretKeyOrFile("W2CPAY_JWT_SIGNING_KEY", 32)
		if err != nil {
			return cfg, err
		}
		cfg.Secrets.AuthRateLimitKey, err = exactSecretKeyOrFile(
			"W2CPAY_AUTH_RATE_LIMIT_KEY",
			32,
		)
		if err != nil {
			return cfg, err
		}
		cfg.Secrets.APIKeyKEKs, cfg.APIKeySecrets.ActiveKEKVersion, err =
			loadAPIKeyKEKKeyring()
		if err != nil {
			return cfg, err
		}
		cfg.AdminAuth, err = loadAdminAuthConfig(cfg.Environment)
		if err != nil {
			return cfg, err
		}
	}
	if needsEncryptionKey(component) {
		cfg.Secrets.ConfigEncryptionKey, err = secretKeyOrFile("W2CPAY_CONFIG_ENCRYPTION_KEY", 32)
		if err != nil {
			return cfg, err
		}
	}
	if needsMFASecretKeyVersion(component) {
		keyVersion := intOrDefault("W2CPAY_MFA_SECRET_KEY_VERSION", 1)
		if keyVersion != int(CurrentMFASecretKeyVersion) {
			return cfg, fmt.Errorf(
				"W2CPAY_MFA_SECRET_KEY_VERSION must be %d until multi-version key rotation is implemented",
				CurrentMFASecretKeyVersion,
			)
		}
		cfg.MFA.ActiveSecretKeyVersion = int32(keyVersion)
	}

	if needsRedis(component) {
		cfg.Redis.Address, err = valueOrFile("W2CPAY_REDIS_ADDR", true)
		if err != nil {
			return cfg, err
		}
		cfg.Redis.Username, err = valueOrFile("W2CPAY_REDIS_USERNAME", false)
		if err != nil {
			return cfg, err
		}
		cfg.Redis.Password, err = valueOrFile("W2CPAY_REDIS_PASSWORD", false)
		if err != nil {
			return cfg, err
		}
		cfg.Redis.Database = intOrDefault("W2CPAY_REDIS_DB", 0)
		cfg.Redis.DialTimeout = durationOrDefault(
			"W2CPAY_REDIS_DIAL_TIMEOUT",
			3*time.Second,
		)
		cfg.Redis.ReadTimeout = durationOrDefault(
			"W2CPAY_REDIS_READ_TIMEOUT",
			2*time.Second,
		)
		cfg.Redis.WriteTimeout = durationOrDefault(
			"W2CPAY_REDIS_WRITE_TIMEOUT",
			2*time.Second,
		)
		tlsText := envOrDefault("W2CPAY_REDIS_TLS", "false")
		cfg.Redis.UseTLS, err = strconv.ParseBool(tlsText)
		if err != nil {
			return cfg, fmt.Errorf("W2CPAY_REDIS_TLS: %w", err)
		}
	}

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	var problems []error

	switch c.Environment {
	case "development", "test", "staging", "production":
	default:
		problems = append(problems, fmt.Errorf("W2CPAY_ENVIRONMENT must be development, test, staging, or production"))
	}
	if c.Component == ComponentAPI && len(c.Secrets.JWTSigningKey) < 32 {
		problems = append(problems, fmt.Errorf("W2CPAY_JWT_SIGNING_KEY must carry at least 32 bytes"))
	}
	if c.Component == ComponentAPI && len(c.Secrets.AuthRateLimitKey) != 32 {
		problems = append(
			problems,
			fmt.Errorf("W2CPAY_AUTH_RATE_LIMIT_KEY must carry exactly 32 bytes"),
		)
	}
	if c.Component == ComponentAPI &&
		len(c.Secrets.AuthRateLimitKey) == 32 &&
		(bytes.Equal(
			c.Secrets.AuthRateLimitKey,
			c.Secrets.JWTSigningKey,
		) ||
			bytes.Equal(
				c.Secrets.AuthRateLimitKey,
				c.Secrets.ConfigEncryptionKey,
			)) {
		problems = append(
			problems,
			fmt.Errorf(
				"W2CPAY_AUTH_RATE_LIMIT_KEY must be independent from JWT and configuration encryption keys",
			),
		)
	}
	if c.Component == ComponentAPI {
		if err := validateAPIKeyKEKConfig(
			c.Secrets.APIKeyKEKs,
			c.APIKeySecrets.ActiveKEKVersion,
			c.Secrets.JWTSigningKey,
			c.Secrets.ConfigEncryptionKey,
			c.Secrets.AuthRateLimitKey,
		); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentWorker {
		if err := validateWorkerConfig(c.Worker, c.ShutdownTimeout); err != nil {
			problems = append(problems, err)
		}
		if err := validateWorkerDatabaseBoundary(
			c.Database,
			c.Environment,
		); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentWatcher || c.Component == ComponentDiscoveryCollector {
		if err := validateWatcherConfig(
			c.Watcher,
			c.ShutdownTimeout,
		); err != nil {
			problems = append(problems, err)
		}
		if err := validateWatcherDatabaseBoundary(
			c.Database,
			c.Environment,
		); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentMatcher {
		if err := validateMatcherConfig(
			c.Matcher,
			c.ShutdownTimeout,
		); err != nil {
			problems = append(problems, err)
		}
		if err := validateMatcherDatabaseBoundary(
			c.Database,
			c.Environment,
		); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentReconciler {
		if err := validateReconcilerConfig(
			c.Reconciler,
			c.ShutdownTimeout,
		); err != nil {
			problems = append(problems, err)
		}
		if err := validateReconcilerDatabaseBoundary(
			c.Database,
			c.Environment,
		); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentRateIngestor {
		if err := validateRateIngestorConfig(
			c.RateIngestor,
			c.ShutdownTimeout,
		); err != nil {
			problems = append(problems, err)
		}
		if err := validateRateIngestorDatabaseBoundary(
			c.Database,
			c.Environment,
		); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentFinalityAttestor {
		if err := validateFinalityAttestorConfig(
			c.FinalityAttestor,
			c.ShutdownTimeout,
		); err != nil {
			problems = append(problems, err)
		}
		if err := validateFinalityAttestorDatabaseBoundary(
			c.Database,
			c.Environment,
		); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentDiscoveryAggregator {
		a := c.DiscoveryAggregator
		if a.PollInterval < time.Second || a.PollInterval > time.Minute ||
			a.RunTimeout < 100*time.Millisecond || a.RunTimeout > a.PollInterval ||
			a.Lease < 5*time.Second || a.Lease > 5*time.Minute ||
			(c.ShutdownTimeout > 0 && a.RunTimeout >= c.ShutdownTimeout) {
			problems = append(problems, errors.New("invalid discovery aggregator scheduler limits"))
		}
		if err := validateDiscoveryAggregatorDatabaseBoundary(c.Database, c.Environment); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentDiscoveryPromoter {
		p := c.DiscoveryPromoter
		if p.PollInterval < time.Second || p.PollInterval > time.Minute ||
			p.RunTimeout < 100*time.Millisecond || p.RunTimeout > p.PollInterval ||
			p.Lease < 5*time.Second || p.Lease > 5*time.Minute ||
			p.Lease%time.Second != 0 ||
			(c.ShutdownTimeout > 0 && p.RunTimeout >= c.ShutdownTimeout) {
			problems = append(problems, errors.New("invalid discovery promoter scheduler limits"))
		}
		if err := validateDiscoveryPromoterDatabaseBoundary(c.Database, c.Environment); err != nil {
			problems = append(problems, err)
		}
	}
	if needsEncryptionKey(c.Component) &&
		len(c.Secrets.ConfigEncryptionKey) != 32 {
		problems = append(
			problems,
			fmt.Errorf(
				"W2CPAY_CONFIG_ENCRYPTION_KEY must carry exactly 32 bytes",
			),
		)
	}
	if needsMFASecretKeyVersion(c.Component) &&
		c.MFA.ActiveSecretKeyVersion != CurrentMFASecretKeyVersion {
		problems = append(
			problems,
			fmt.Errorf(
				"W2CPAY_MFA_SECRET_KEY_VERSION must be %d until multi-version key rotation is implemented",
				CurrentMFASecretKeyVersion,
			),
		)
	}
	if c.ShutdownTimeout < time.Second || c.ShutdownTimeout > 2*time.Minute {
		problems = append(problems, fmt.Errorf("W2CPAY_SHUTDOWN_TIMEOUT must be between 1s and 2m"))
	}
	if c.DependencyTimeout < 100*time.Millisecond || c.DependencyTimeout > 30*time.Second {
		problems = append(problems, fmt.Errorf("W2CPAY_DEPENDENCY_TIMEOUT must be between 100ms and 30s"))
	}
	if c.HeartbeatInterval < time.Second || c.HeartbeatInterval > 10*time.Minute {
		problems = append(problems, fmt.Errorf("W2CPAY_HEARTBEAT_INTERVAL must be between 1s and 10m"))
	}
	if needsHeartbeat(c.Component) {
		if c.HeartbeatInterval > 30*time.Second {
			problems = append(problems, fmt.Errorf("W2CPAY_HEARTBEAT_INTERVAL must not exceed 30s for runtime schedulers"))
		}
		marker := strings.TrimSpace(c.HeartbeatFile)
		cleanMarker := filepath.Clean(marker)
		portableMarker := filepath.ToSlash(cleanMarker)
		linuxTemp := strings.HasPrefix(portableMarker, "/tmp/")
		relativeNative, relativeErr := filepath.Rel(filepath.Clean(os.TempDir()), cleanMarker)
		nativeTemp := relativeErr == nil && relativeNative != ".." &&
			!strings.HasPrefix(relativeNative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relativeNative)
		if marker == "" || strings.ContainsRune(marker, 0) || (!linuxTemp && !nativeTemp) {
			problems = append(problems, fmt.Errorf("W2CPAY_HEARTBEAT_FILE must be inside the system temporary directory"))
		}
	}
	if err := validateDatabase("W2CPAY_DATABASE_URL", c.Database); err != nil {
		problems = append(problems, err)
	}
	if c.Component == ComponentAPI {
		if err := validateDatabase(
			"W2CPAY_AUTH_DATABASE_URL",
			c.AuthDatabase,
		); err != nil {
			problems = append(problems, err)
		}
		if err := validateDatabase(
			"W2CPAY_DATABASE_READONLY_URL",
			c.ReadonlyDatabase,
		); err != nil {
			problems = append(problems, err)
		}
		if err := validateAPIDatabaseBoundary(
			c.Database,
			c.AuthDatabase,
			c.ReadonlyDatabase,
			c.Environment,
		); err != nil {
			problems = append(problems, err)
		}
		if err := validatePaymentIntentConfig(
			c.PaymentIntent,
			c.Environment,
		); err != nil {
			problems = append(problems, err)
		}
	}
	if needsRedis(c.Component) {
		if err := validateRedis(c.Redis); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentAPI {
		if err := validateHTTP(c.HTTP, c.Environment); err != nil {
			problems = append(problems, err)
		}
		if err := validateAdminAuthConfig(c.AdminAuth); err != nil {
			problems = append(problems, err)
		}
	}
	if c.Component == ComponentMigrate {
		if strings.TrimSpace(c.MigrationsDir) == "" {
			problems = append(problems, fmt.Errorf("W2CPAY_MIGRATIONS_DIR cannot be empty"))
		}
	}
	return errors.Join(problems...)
}

func validateDatabase(name string, c DatabaseConfig) error {
	if strings.TrimSpace(c.URL) == "" {
		return fmt.Errorf("%s is required", name)
	}
	if _, err := parseDatabaseConnectionTarget(name, c.URL); err != nil {
		return err
	}
	if c.MinConnections < 0 || c.MaxConnections < 1 || c.MinConnections > c.MaxConnections {
		return fmt.Errorf("database connection limits are invalid")
	}
	if c.MaxConnLifetime < time.Minute || c.MaxConnIdleTime < 10*time.Second {
		return fmt.Errorf("database connection lifetimes are too short")
	}
	return nil
}

type databaseConnectionTarget struct {
	username string
	host     string
	port     uint16
	database string
}

var forbiddenDatabaseURLQueryKeys = map[string]struct{}{
	"database":              {},
	"dbname":                {},
	"host":                  {},
	"hostaddr":              {},
	"options":               {},
	"passfile":              {},
	"password":              {},
	"port":                  {},
	"replication":           {},
	"role":                  {},
	"search_path":           {},
	"service":               {},
	"servicefile":           {},
	"session_authorization": {},
	"user":                  {},
}

// parseDatabaseConnectionTarget validates the URL authority against the exact
// pgx parser used by postgres.Open. PostgreSQL URL query parameters otherwise
// take precedence over authority fields (for example ?user=postgres), which
// would let a DSN pass a least-privilege username check but connect as a
// different principal or to a different database.
func parseDatabaseConnectionTarget(
	name string,
	raw string,
) (databaseConnectionTarget, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return databaseConnectionTarget{}, fmt.Errorf("%s is invalid", name)
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return databaseConnectionTarget{}, fmt.Errorf(
			"%s must use postgres or postgresql scheme",
			name,
		)
	}
	authorityHost := parsed.Hostname()
	authorityDatabase := strings.TrimPrefix(parsed.Path, "/")
	if authorityHost == "" || authorityDatabase == "" {
		return databaseConnectionTarget{}, fmt.Errorf(
			"%s must include host and database name",
			name,
		)
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return databaseConnectionTarget{}, fmt.Errorf(
			"%s has an invalid query",
			name,
		)
	}
	for key := range query {
		if _, forbidden := forbiddenDatabaseURLQueryKeys[strings.ToLower(key)]; forbidden {
			return databaseConnectionTarget{}, fmt.Errorf(
				"%s must not override connection identity or target in its query",
				name,
			)
		}
	}

	authorityPort := uint64(5432)
	if rawPort := parsed.Port(); rawPort != "" {
		authorityPort, err = strconv.ParseUint(rawPort, 10, 16)
		if err != nil || authorityPort == 0 {
			return databaseConnectionTarget{}, fmt.Errorf(
				"%s has an invalid port",
				name,
			)
		}
	}

	poolConfig, err := pgxpool.ParseConfig(raw)
	if err != nil {
		return databaseConnectionTarget{}, fmt.Errorf("%s is invalid", name)
	}
	effective := poolConfig.ConnConfig
	authorityUsername := databaseUsername(parsed)
	if effective.User != authorityUsername ||
		!strings.EqualFold(effective.Host, authorityHost) ||
		effective.Port != uint16(authorityPort) ||
		effective.Database != authorityDatabase {
		return databaseConnectionTarget{}, fmt.Errorf(
			"%s authority does not match the effective PostgreSQL connection",
			name,
		)
	}
	return databaseConnectionTarget{
		username: effective.User,
		host:     effective.Host,
		port:     effective.Port,
		database: effective.Database,
	}, nil
}

func validateAPIDatabaseBoundary(
	apiDatabase DatabaseConfig,
	authDatabase DatabaseConfig,
	readonlyDatabase DatabaseConfig,
	environment string,
) error {
	if environment != "staging" && environment != "production" {
		return nil
	}

	apiTarget, apiErr := parseDatabaseConnectionTarget(
		"W2CPAY_DATABASE_URL",
		apiDatabase.URL,
	)
	authTarget, authErr := parseDatabaseConnectionTarget(
		"W2CPAY_AUTH_DATABASE_URL",
		authDatabase.URL,
	)
	readonlyTarget, readonlyErr := parseDatabaseConnectionTarget(
		"W2CPAY_DATABASE_READONLY_URL",
		readonlyDatabase.URL,
	)
	if apiErr != nil || authErr != nil || readonlyErr != nil {
		return errors.Join(apiErr, authErr, readonlyErr)
	}

	if apiTarget.username != "w2cpay_api_login" {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL must use w2cpay_api_login in %s",
			environment,
		)
	}
	if authTarget.username != "w2cpay_auth_login" {
		return fmt.Errorf(
			"W2CPAY_AUTH_DATABASE_URL must use w2cpay_auth_login in %s",
			environment,
		)
	}
	if readonlyTarget.username != "w2cpay_readonly_login" {
		return fmt.Errorf(
			"W2CPAY_DATABASE_READONLY_URL must use w2cpay_readonly_login in %s",
			environment,
		)
	}
	if !sameDatabaseTarget(apiTarget, authTarget) {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL and W2CPAY_AUTH_DATABASE_URL must target the same PostgreSQL database in %s",
			environment,
		)
	}
	if !sameDatabaseTarget(apiTarget, readonlyTarget) {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL and W2CPAY_DATABASE_READONLY_URL must target the same PostgreSQL database in %s",
			environment,
		)
	}
	return nil
}

func validateWorkerConfig(
	worker WorkerConfig,
	shutdownTimeout time.Duration,
) error {
	var problems []error
	if worker.APINoncePurgeInterval < 10*time.Second ||
		worker.APINoncePurgeInterval > 5*time.Minute {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WORKER_API_NONCE_PURGE_INTERVAL must be between 10s and 5m",
			),
		)
	}
	if worker.APINoncePurgeRunTimeout < 100*time.Millisecond ||
		worker.APINoncePurgeRunTimeout > 30*time.Second {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT must be between 100ms and 30s",
			),
		)
	}
	if worker.APINoncePurgeRunTimeout > worker.APINoncePurgeInterval {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT must not exceed its interval",
			),
		)
	}
	if shutdownTimeout > 0 &&
		worker.APINoncePurgeRunTimeout >= shutdownTimeout {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT must be shorter than W2CPAY_SHUTDOWN_TIMEOUT",
			),
		)
	}
	if worker.APINoncePurgeBatchSize < 1 ||
		worker.APINoncePurgeBatchSize > 10000 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WORKER_API_NONCE_PURGE_BATCH_SIZE must be between 1 and 10000",
			),
		)
	}
	if worker.APINoncePurgeMaxBatches < 1 ||
		worker.APINoncePurgeMaxBatches > 100 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WORKER_API_NONCE_PURGE_MAX_BATCHES must be between 1 and 100",
			),
		)
	}
	if worker.InvoiceExpiryPollInterval < time.Second ||
		worker.InvoiceExpiryPollInterval > time.Minute {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_INVOICE_EXPIRY_POLL_INTERVAL must be between 1s and 1m",
		))
	}
	if worker.InvoiceExpiryRunTimeout < 100*time.Millisecond ||
		worker.InvoiceExpiryRunTimeout > 30*time.Second ||
		worker.InvoiceExpiryRunTimeout > worker.InvoiceExpiryPollInterval {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_INVOICE_EXPIRY_RUN_TIMEOUT must be between 100ms and 30s and not exceed poll interval",
		))
	}
	if shutdownTimeout > 0 && worker.InvoiceExpiryRunTimeout >= shutdownTimeout {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_INVOICE_EXPIRY_RUN_TIMEOUT must be shorter than W2CPAY_SHUTDOWN_TIMEOUT",
		))
	}
	if worker.InvoiceExpiryBatchSize < 1 || worker.InvoiceExpiryBatchSize > 100 {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_INVOICE_EXPIRY_BATCH_SIZE must be between 1 and 100",
		))
	}
	if worker.InvoiceExpiryInitialBackoff < 100*time.Millisecond ||
		worker.InvoiceExpiryInitialBackoff > worker.InvoiceExpiryPollInterval {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_INVOICE_EXPIRY_INITIAL_BACKOFF must be between 100ms and poll interval",
		))
	}
	if worker.WebhookPollInterval < time.Second ||
		worker.WebhookPollInterval > time.Minute {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_POLL_INTERVAL must be between 1s and 1m",
		))
	}
	if worker.WebhookRunTimeout < time.Second ||
		worker.WebhookRunTimeout > 30*time.Second {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_RUN_TIMEOUT must be between 1s and 30s",
		))
	}
	if shutdownTimeout > 0 && worker.WebhookRunTimeout >= shutdownTimeout {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_RUN_TIMEOUT must be shorter than W2CPAY_SHUTDOWN_TIMEOUT",
		))
	}
	if worker.WebhookBatchSize < 1 || worker.WebhookBatchSize > 100 {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_BATCH_SIZE must be between 1 and 100",
		))
	}
	if worker.WebhookMaxConcurrency < 1 ||
		worker.WebhookMaxConcurrency > 16 ||
		worker.WebhookMaxConcurrency > worker.WebhookBatchSize {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_MAX_CONCURRENCY must be between 1 and 16 and not exceed batch size",
		))
	}
	if worker.WebhookLeaseDuration <= worker.WebhookRunTimeout ||
		worker.WebhookLeaseDuration > 5*time.Minute {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_LEASE_DURATION must exceed run timeout and not exceed 5m",
		))
	}
	if worker.WebhookConnectTimeout < 100*time.Millisecond ||
		worker.WebhookConnectTimeout > 5*time.Second {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_CONNECT_TIMEOUT must be between 100ms and 5s",
		))
	}
	if worker.WebhookRequestTimeout < time.Second ||
		worker.WebhookRequestTimeout > worker.WebhookRunTimeout ||
		worker.WebhookConnectTimeout >= worker.WebhookRequestTimeout {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_REQUEST_TIMEOUT must be at least 1s, not exceed run timeout, and exceed connect timeout",
		))
	}
	if worker.WebhookMaxResponseBytes < 1024 ||
		worker.WebhookMaxResponseBytes > 64<<10 {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_MAX_RESPONSE_BYTES must be between 1024 and 65536",
		))
	}
	if worker.WebhookMaxRedirects < 0 || worker.WebhookMaxRedirects > 1 {
		problems = append(problems, errors.New(
			"W2CPAY_WORKER_WEBHOOK_MAX_REDIRECTS must be between 0 and 1",
		))
	}
	if worker.WebhookVerificationPollInterval < time.Second || worker.WebhookVerificationPollInterval > time.Minute {
		problems = append(problems, errors.New("W2CPAY_WORKER_WEBHOOK_VERIFICATION_POLL_INTERVAL must be between 1s and 1m"))
	}
	if worker.WebhookVerificationRunTimeout < time.Second || worker.WebhookVerificationRunTimeout > 30*time.Second || (shutdownTimeout > 0 && worker.WebhookVerificationRunTimeout >= shutdownTimeout) {
		problems = append(problems, errors.New("W2CPAY_WORKER_WEBHOOK_VERIFICATION_RUN_TIMEOUT must be between 1s and 30s and shorter than shutdown timeout"))
	}
	if worker.WebhookVerificationRequestTimeout < time.Second || worker.WebhookVerificationRequestTimeout > 15*time.Second || worker.WebhookVerificationRequestTimeout > worker.WebhookVerificationRunTimeout {
		problems = append(problems, errors.New("W2CPAY_WORKER_WEBHOOK_VERIFICATION_REQUEST_TIMEOUT must be between 1s and 15s and not exceed run timeout"))
	}
	if worker.WebhookVerificationLeaseDuration <= worker.WebhookVerificationRunTimeout || worker.WebhookVerificationLeaseDuration > time.Minute {
		problems = append(problems, errors.New("W2CPAY_WORKER_WEBHOOK_VERIFICATION_LEASE_DURATION must exceed run timeout and not exceed 1m"))
	}
	if worker.WebhookVerificationMaxConcurrency < 1 || worker.WebhookVerificationMaxConcurrency > 16 {
		problems = append(problems, errors.New("W2CPAY_WORKER_WEBHOOK_VERIFICATION_MAX_CONCURRENCY must be between 1 and 16"))
	}
	if worker.FulfillmentHoldPollInterval < time.Second || worker.FulfillmentHoldPollInterval > time.Minute {
		problems = append(problems, errors.New("W2CPAY_WORKER_FULFILLMENT_HOLD_POLL_INTERVAL must be between 1s and 1m"))
	}
	if worker.FulfillmentHoldRunTimeout < 100*time.Millisecond || worker.FulfillmentHoldRunTimeout > 30*time.Second || worker.FulfillmentHoldRunTimeout > worker.FulfillmentHoldPollInterval || (shutdownTimeout > 0 && worker.FulfillmentHoldRunTimeout >= shutdownTimeout) {
		problems = append(problems, errors.New("W2CPAY_WORKER_FULFILLMENT_HOLD_RUN_TIMEOUT must be between 100ms and 30s, not exceed poll interval, and be shorter than shutdown timeout"))
	}
	if worker.FulfillmentHoldBatchSize < 1 || worker.FulfillmentHoldBatchSize > 100 {
		problems = append(problems, errors.New("W2CPAY_WORKER_FULFILLMENT_HOLD_BATCH_SIZE must be between 1 and 100"))
	}
	if worker.FulfillmentHoldInitialBackoff < 100*time.Millisecond || worker.FulfillmentHoldInitialBackoff > worker.FulfillmentHoldPollInterval {
		problems = append(problems, errors.New("W2CPAY_WORKER_FULFILLMENT_HOLD_INITIAL_BACKOFF must be between 100ms and poll interval"))
	}
	return errors.Join(problems...)
}

func validateWorkerDatabaseBoundary(
	database DatabaseConfig,
	environment string,
) error {
	if environment != "staging" && environment != "production" {
		return nil
	}
	target, err := parseDatabaseConnectionTarget(
		"W2CPAY_DATABASE_URL",
		database.URL,
	)
	if err != nil {
		return err
	}
	if target.username != "w2cpay_worker_login" {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL must use w2cpay_worker_login in %s",
			environment,
		)
	}
	return nil
}

func validateWatcherConfig(
	watcher WatcherConfig,
	shutdownTimeout time.Duration,
) error {
	var problems []error
	if watcher.CollectorSlot != "A" && watcher.CollectorSlot != "B" {
		problems = append(problems, errors.New(
			"W2CPAY_DISCOVERY_COLLECTOR_SLOT must be A or B",
		))
	}
	if watcher.PollInterval < time.Second ||
		watcher.PollInterval > time.Minute {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WATCHER_POLL_INTERVAL must be between 1s and 1m",
			),
		)
	}
	if watcher.RunTimeout < time.Second ||
		watcher.RunTimeout > 30*time.Second {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WATCHER_RUN_TIMEOUT must be between 1s and 30s",
			),
		)
	}
	if shutdownTimeout > 0 && watcher.RunTimeout >= shutdownTimeout {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WATCHER_RUN_TIMEOUT must be shorter than W2CPAY_SHUTDOWN_TIMEOUT",
			),
		)
	}
	if watcher.BlockWindow < 1 || watcher.BlockWindow > 100 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WATCHER_BLOCK_WINDOW must be between 1 and 100",
			),
		)
	}
	if watcher.MaxConcurrency < 1 ||
		watcher.MaxConcurrency > 16 ||
		watcher.MaxConcurrency > watcher.BlockWindow {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WATCHER_MAX_CONCURRENCY must be between 1 and 16 and not exceed the block window",
			),
		)
	}
	if watcher.MaxResponseSize < 64<<10 ||
		watcher.MaxResponseSize > 4<<20 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WATCHER_MAX_RESPONSE_BYTES must be between 65536 and 4194304",
			),
		)
	}
	if watcher.MaxCursorLag < 1 || watcher.MaxCursorLag > 1_000_000 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_WATCHER_MAX_CURSOR_LAG_BLOCKS must be between 1 and 1000000",
			),
		)
	}
	return errors.Join(problems...)
}

func validateWatcherDatabaseBoundary(
	database DatabaseConfig,
	environment string,
) error {
	if environment != "staging" && environment != "production" {
		return nil
	}
	target, err := parseDatabaseConnectionTarget(
		"W2CPAY_DATABASE_URL",
		database.URL,
	)
	if err != nil {
		return err
	}
	if !ValidDiscoveryLogin(target.username) {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL must use an independent w2cpay_discovery_*_login in %s",
			environment,
		)
	}
	return nil
}

// ValidDiscoveryLogin recognizes the dedicated LOGIN namespace reserved for
// one-provider-group-per-process discovery collectors.
func ValidDiscoveryLogin(username string) bool {
	return discoveryLoginPattern.MatchString(username)
}

func validateDiscoveryAggregatorDatabaseBoundary(database DatabaseConfig, environment string) error {
	if environment != "staging" && environment != "production" {
		return nil
	}
	target, err := parseDatabaseConnectionTarget("W2CPAY_DATABASE_URL", database.URL)
	if err != nil {
		return err
	}
	if target.username != "w2cpay_discovery_aggregator_login" {
		return fmt.Errorf("W2CPAY_DATABASE_URL must use w2cpay_discovery_aggregator_login in %s", environment)
	}
	return nil
}

func validateDiscoveryPromoterDatabaseBoundary(database DatabaseConfig, environment string) error {
	if environment != "staging" && environment != "production" {
		return nil
	}
	target, err := parseDatabaseConnectionTarget("W2CPAY_DATABASE_URL", database.URL)
	if err != nil {
		return err
	}
	if target.username != "w2cpay_discovery_promoter_login" {
		return fmt.Errorf("W2CPAY_DATABASE_URL must use w2cpay_discovery_promoter_login in %s", environment)
	}
	return nil
}

// DatabaseUsername extracts the configured PostgreSQL LOGIN without exposing
// the password or other connection metadata to process errors or logs.
func DatabaseUsername(databaseURL string) (string, error) {
	target, err := parseDatabaseConnectionTarget("W2CPAY_DATABASE_URL", databaseURL)
	if err != nil || target.username == "" {
		return "", errors.New("invalid database login")
	}
	return target.username, nil
}

func validateMatcherConfig(
	matcher MatcherConfig,
	shutdownTimeout time.Duration,
) error {
	var problems []error
	if matcher.PollInterval < time.Second ||
		matcher.PollInterval > time.Minute {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_MATCHER_POLL_INTERVAL must be between 1s and 1m",
			),
		)
	}
	if matcher.RunTimeout < 100*time.Millisecond ||
		matcher.RunTimeout > 30*time.Second {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_MATCHER_RUN_TIMEOUT must be between 100ms and 30s",
			),
		)
	}
	if matcher.RunTimeout > matcher.PollInterval {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_MATCHER_RUN_TIMEOUT must not exceed its poll interval",
			),
		)
	}
	if shutdownTimeout > 0 && matcher.RunTimeout >= shutdownTimeout {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_MATCHER_RUN_TIMEOUT must be shorter than W2CPAY_SHUTDOWN_TIMEOUT",
			),
		)
	}
	if matcher.BatchSize < 1 || matcher.BatchSize > 100 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_MATCHER_BATCH_SIZE must be between 1 and 100",
			),
		)
	}
	if matcher.InitialBackoff < 100*time.Millisecond ||
		matcher.InitialBackoff > matcher.PollInterval {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_MATCHER_INITIAL_BACKOFF must be between 100ms and its poll interval",
			),
		)
	}
	return errors.Join(problems...)
}

func validateMatcherDatabaseBoundary(
	database DatabaseConfig,
	environment string,
) error {
	if environment != "staging" && environment != "production" {
		return nil
	}
	target, err := parseDatabaseConnectionTarget(
		"W2CPAY_DATABASE_URL",
		database.URL,
	)
	if err != nil {
		return err
	}
	if target.username != "w2cpay_matcher_login" {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL must use w2cpay_matcher_login in %s",
			environment,
		)
	}
	return nil
}

func validateReconcilerConfig(
	reconciler ReconcilerConfig,
	shutdownTimeout time.Duration,
) error {
	var problems []error
	if reconciler.PollInterval < time.Second ||
		reconciler.PollInterval > time.Minute {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RECONCILER_POLL_INTERVAL must be between 1s and 1m",
			),
		)
	}
	if reconciler.RunTimeout < 100*time.Millisecond ||
		reconciler.RunTimeout > 30*time.Second {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RECONCILER_RUN_TIMEOUT must be between 100ms and 30s",
			),
		)
	}
	if reconciler.RunTimeout > reconciler.PollInterval {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RECONCILER_RUN_TIMEOUT must not exceed its poll interval",
			),
		)
	}
	if shutdownTimeout > 0 &&
		reconciler.RunTimeout >= shutdownTimeout {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RECONCILER_RUN_TIMEOUT must be shorter than W2CPAY_SHUTDOWN_TIMEOUT",
			),
		)
	}
	if reconciler.BatchSize < 1 || reconciler.BatchSize > 100 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RECONCILER_BATCH_SIZE must be between 1 and 100",
			),
		)
	}
	if reconciler.InitialBackoff < 100*time.Millisecond ||
		reconciler.InitialBackoff > reconciler.PollInterval {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RECONCILER_INITIAL_BACKOFF must be between 100ms and its poll interval",
			),
		)
	}
	return errors.Join(problems...)
}

func validateReconcilerDatabaseBoundary(
	database DatabaseConfig,
	environment string,
) error {
	if environment != "staging" && environment != "production" {
		return nil
	}
	target, err := parseDatabaseConnectionTarget(
		"W2CPAY_DATABASE_URL",
		database.URL,
	)
	if err != nil {
		return err
	}
	if target.username != "w2cpay_reconciler_login" {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL must use w2cpay_reconciler_login in %s",
			environment,
		)
	}
	return nil
}

func validateRateIngestorConfig(
	rateIngestor RateIngestorConfig,
	shutdownTimeout time.Duration,
) error {
	var problems []error
	if rateIngestor.PollInterval < time.Second ||
		rateIngestor.PollInterval > time.Minute {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RATE_INGESTOR_POLL_INTERVAL must be between 1s and 1m",
			),
		)
	}
	if rateIngestor.RunTimeout < 100*time.Millisecond ||
		rateIngestor.RunTimeout > 30*time.Second {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RATE_INGESTOR_RUN_TIMEOUT must be between 100ms and 30s",
			),
		)
	}
	if rateIngestor.RunTimeout > rateIngestor.PollInterval {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RATE_INGESTOR_RUN_TIMEOUT must not exceed its poll interval",
			),
		)
	}
	if shutdownTimeout > 0 &&
		rateIngestor.RunTimeout >= shutdownTimeout {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RATE_INGESTOR_RUN_TIMEOUT must be shorter than W2CPAY_SHUTDOWN_TIMEOUT",
			),
		)
	}
	if rateIngestor.BatchSize < 1 || rateIngestor.BatchSize > 100 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RATE_INGESTOR_BATCH_SIZE must be between 1 and 100",
			),
		)
	}
	if rateIngestor.MaxResponseSize < 1024 ||
		rateIngestor.MaxResponseSize > 1<<20 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_RATE_INGESTOR_MAX_RESPONSE_BYTES must be between 1024 and 1048576",
			),
		)
	}
	return errors.Join(problems...)
}

func validateRateIngestorDatabaseBoundary(
	database DatabaseConfig,
	environment string,
) error {
	if environment != "staging" && environment != "production" {
		return nil
	}
	target, err := parseDatabaseConnectionTarget(
		"W2CPAY_DATABASE_URL",
		database.URL,
	)
	if err != nil {
		return err
	}
	if target.username != "w2cpay_rate_ingestor_login" {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL must use w2cpay_rate_ingestor_login in %s",
			environment,
		)
	}
	return nil
}

func validateFinalityAttestorConfig(
	attestor FinalityAttestorConfig,
	shutdownTimeout time.Duration,
) error {
	var problems []error
	if attestor.PollInterval < time.Second ||
		attestor.PollInterval > time.Minute {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_FINALITY_ATTESTOR_POLL_INTERVAL must be between 1s and 1m",
			),
		)
	}
	if attestor.RunTimeout < time.Second ||
		attestor.RunTimeout > 30*time.Second {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT must be between 1s and 30s",
			),
		)
	}
	if attestor.RunTimeout > attestor.PollInterval {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT must not exceed its poll interval",
			),
		)
	}
	if shutdownTimeout > 0 &&
		attestor.RunTimeout >= shutdownTimeout {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT must be shorter than W2CPAY_SHUTDOWN_TIMEOUT",
			),
		)
	}
	if attestor.BatchSize < 1 || attestor.BatchSize > 100 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_FINALITY_ATTESTOR_BATCH_SIZE must be between 1 and 100",
			),
		)
	}
	if attestor.MaxConcurrency < 1 ||
		attestor.MaxConcurrency > 16 {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_FINALITY_ATTESTOR_MAX_CONCURRENCY must be between 1 and 16",
			),
		)
	}
	if attestor.MaxConcurrency > attestor.BatchSize {
		problems = append(
			problems,
			errors.New(
				"W2CPAY_FINALITY_ATTESTOR_MAX_CONCURRENCY must not exceed its batch size",
			),
		)
	}
	return errors.Join(problems...)
}

var finalityAttestorLoginPattern = regexp.MustCompile(
	`^w2cpay_finality_[a-z0-9_]{1,48}_login$`,
)

func validateFinalityAttestorDatabaseBoundary(
	database DatabaseConfig,
	environment string,
) error {
	if environment != "staging" && environment != "production" {
		return nil
	}
	target, err := parseDatabaseConnectionTarget(
		"W2CPAY_DATABASE_URL",
		database.URL,
	)
	if err != nil {
		return err
	}
	username := target.username
	if !finalityAttestorLoginPattern.MatchString(username) {
		return fmt.Errorf(
			"W2CPAY_DATABASE_URL must use a purpose-specific "+
				"w2cpay_finality_<provider>_login principal in %s",
			environment,
		)
	}
	return nil
}

func databaseUsername(parsed *url.URL) string {
	if parsed == nil || parsed.User == nil {
		return ""
	}
	return parsed.User.Username()
}

func sameDatabaseTarget(
	left databaseConnectionTarget,
	right databaseConnectionTarget,
) bool {
	return strings.EqualFold(left.host, right.host) &&
		left.port == right.port &&
		left.database == right.database
}

func validateRedis(c RedisConfig) error {
	host, port, err := net.SplitHostPort(c.Address)
	if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return fmt.Errorf("W2CPAY_REDIS_ADDR must be host:port")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("W2CPAY_REDIS_ADDR has an invalid port")
	}
	if c.Database < 0 || c.Database > 15 {
		return fmt.Errorf("W2CPAY_REDIS_DB must be between 0 and 15")
	}
	for name, value := range map[string]time.Duration{
		"W2CPAY_REDIS_DIAL_TIMEOUT":  c.DialTimeout,
		"W2CPAY_REDIS_READ_TIMEOUT":  c.ReadTimeout,
		"W2CPAY_REDIS_WRITE_TIMEOUT": c.WriteTimeout,
	} {
		if value < 100*time.Millisecond || value > 30*time.Second {
			return fmt.Errorf("%s must be between 100ms and 30s", name)
		}
	}
	return nil
}

func validateHTTP(c HTTPConfig, environment string) error {
	if _, err := net.ResolveTCPAddr("tcp", c.Address); err != nil {
		return fmt.Errorf("W2CPAY_HTTP_ADDR is invalid: %w", err)
	}
	for name, value := range map[string]time.Duration{
		"W2CPAY_HTTP_READ_HEADER_TIMEOUT": c.ReadHeaderTimeout,
		"W2CPAY_HTTP_READ_TIMEOUT":        c.ReadTimeout,
		"W2CPAY_HTTP_WRITE_TIMEOUT":       c.WriteTimeout,
		"W2CPAY_HTTP_IDLE_TIMEOUT":        c.IdleTimeout,
	} {
		if value < time.Second || value > 5*time.Minute {
			return fmt.Errorf("%s must be between 1s and 5m", name)
		}
	}
	if c.MaxHeaderBytes < 8<<10 || c.MaxHeaderBytes > 4<<20 {
		return fmt.Errorf("W2CPAY_HTTP_MAX_HEADER_BYTES must be between 8192 and 4194304")
	}
	if _, err := parseTrustedProxies(strings.Join(c.TrustedProxies, ","), environment); err != nil {
		return err
	}
	return nil
}

func valueOrFile(name string, required bool) (string, error) {
	direct, directOK := os.LookupEnv(name)
	fileName, fileOK := os.LookupEnv(name + "_FILE")
	if directOK && fileOK {
		return "", fmt.Errorf("%s and %s_FILE cannot both be set", name, name)
	}

	var value string
	switch {
	case directOK:
		value = direct
	case fileOK:
		if strings.TrimSpace(fileName) == "" {
			return "", fmt.Errorf("%s_FILE cannot be empty", name)
		}
		clean := filepath.Clean(fileName)
		data, err := os.ReadFile(clean)
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", name, err)
		}
		if len(data) > 64<<10 {
			return "", fmt.Errorf("%s_FILE exceeds 64 KiB", name)
		}
		value = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	}
	if required && strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%s or %s_FILE is required", name, name)
	}
	return value, nil
}

func envOrDefault(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}

func durationOrDefault(name string, fallback time.Duration) time.Duration {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return -1
	}
	return parsed
}

func intOrDefault(name string, fallback int) int {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return -1
	}
	return parsed
}

func boolOrDefault(name string, fallback bool) bool {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func validComponent(component string) bool {
	switch component {
	case ComponentAPI, ComponentWorker, ComponentWatcher, ComponentDiscoveryCollector, ComponentDiscoveryAggregator, ComponentDiscoveryPromoter, ComponentMatcher,
		ComponentReconciler,
		ComponentRateIngestor, ComponentFinalityAttestor,
		ComponentMigrate, ComponentCLI:
		return true
	default:
		return false
	}
}

func needsRedis(component string) bool {
	return component == ComponentAPI || component == ComponentWorker
}

func needsHeartbeat(component string) bool {
	return component == ComponentWorker ||
		component == ComponentWatcher ||
		component == ComponentDiscoveryCollector ||
		component == ComponentDiscoveryAggregator ||
		component == ComponentDiscoveryPromoter ||
		component == ComponentMatcher ||
		component == ComponentReconciler ||
		component == ComponentRateIngestor ||
		component == ComponentFinalityAttestor
}
